# SPDX-FileCopyrightText: 2026 Cryptnox SA
# SPDX-License-Identifier: LGPL-3.0-only OR LicenseRef-Commercial

"""Quickstart planner: which steps run for each starting card state."""

import contextlib
import json
from types import SimpleNamespace

import pytest
from _cardfakes import HOSTILE, HOSTILE_SHOWN, QueueConn, terminal_text
from click.testing import CliRunner
from rich.errors import MarkupError

from cryptnox_id_cli.applets.piv.piv import PivApplet
from cryptnox_id_cli.cli.commands import piv as piv_cmd
from cryptnox_id_cli.cli.commands.piv import quickstart as piv_quickstart
from cryptnox_id_cli.cli.commands.piv.quickstart import preflight as quickstart_preflight
from cryptnox_id_cli.cli.commands.piv.quickstart import report as quickstart_report
from cryptnox_id_cli.cli.commands.piv.quickstart import steps as quickstart_steps
from cryptnox_id_cli.cli.commands.piv.quickstart.plan import (
    CardFacts,
    PlannedStep,
    QuickstartOptions,
    _apply_pin_truth,
    _plan_quickstart,
)
from cryptnox_id_cli.cli.context import AppContext
from cryptnox_id_cli.transport.errors import CryptnoxError, StatusWordError
from cryptnox_id_cli.transport.pcsc import CardSession

OPTS = QuickstartOptions(slot=0x9C, mechanism=0x11, cert_mode="self-signed", include_preperso=False)


def _facts(**overrides) -> CardFacts:
    base = {
        "pin_configured": False,
        "puk_configured": False,
        "structure_present": True,
        "key_object_present": True,
        "cert_present": False,
        "chuid_present": False,
        "ccc_present": False,
    }
    base.update(overrides)
    return CardFacts(**base)


def _runs(steps) -> list[str]:
    return [s.step for s in steps if s.run]


def _step(steps, name: str):
    return next(s for s in steps if s.step == name)


BLANK = {"structure_present": False, "key_object_present": False}


def test_structure_missing_without_flag_is_a_hard_error():
    with pytest.raises(CryptnoxError, match="piv perso load-config"):
        _plan_quickstart(_facts(**BLANK), OPTS)


def test_structure_missing_with_flag_runs_everything():
    opts = QuickstartOptions(0x9C, 0x11, "self-signed", include_preperso=True)
    steps = _plan_quickstart(_facts(**BLANK), opts)
    assert _runs(steps) == [
        "preperso-load-config",
        "set-pin",
        "set-puk",
        "generate-key",
        "certificate",
        "write-chuid",
        "write-ccc",
        "smoke-test",
    ]
    assert {s.step: s.reason for s in steps}["create-key-object"] == "provided by the profile"


def test_structure_missing_and_profile_without_the_object_creates_it_after_load_config():
    opts = QuickstartOptions(
        0x9A, 0x07, "none", include_preperso=True, profile_provides_key_object=False
    )
    steps = _plan_quickstart(_facts(**BLANK), opts)
    assert _runs(steps)[:2] == ["preperso-load-config", "create-key-object"]


def test_object_missing_in_an_existing_structure_points_at_create_key_object():
    """The 6E27 loop: a structure can only grow, so load-config must never be re-run
    over it. Without the flag the error names the targeted fix."""
    with pytest.raises(CryptnoxError, match="piv perso create-key-object --slot") as info:
        _plan_quickstart(_facts(key_object_present=False), OPTS)
    assert "load-config" not in str(info.value).split("create-key-object")[0]


def test_object_missing_in_an_existing_structure_creates_only_the_object():
    opts = QuickstartOptions(0x9A, 0x07, "none", include_preperso=True)
    steps = _plan_quickstart(_facts(key_object_present=False), opts)
    runs = _runs(steps)
    assert runs[0] == "create-key-object"
    assert "preperso-load-config" not in runs
    assert {s.step: s.reason for s in steps}["preperso-load-config"] == "structure present"


def test_preperso_skipped_when_structure_present():
    steps = _plan_quickstart(_facts(), OPTS)
    assert _runs(steps) == [
        "set-pin",
        "set-puk",
        "generate-key",
        "certificate",
        "write-chuid",
        "write-ccc",
        "smoke-test",
    ]
    assert steps[0].reason == "structure present"


def test_partially_personalized_runs_only_the_gaps():
    facts = _facts(pin_configured=True, chuid_present=True)
    steps = _plan_quickstart(facts, OPTS)
    assert _runs(steps) == ["set-puk", "generate-key", "certificate", "write-ccc", "smoke-test"]
    by_name = {s.step: s for s in steps}
    assert by_name["set-pin"].reason == "PIN already set"
    assert by_name["write-chuid"].reason == "already present"


@pytest.mark.parametrize(
    ("facts", "opts"),
    [
        (
            _facts(key_object_can_sign=False),
            QuickstartOptions(0x9A, 0x11, "none", include_preperso=False),
        ),
        (
            _facts(key_object_present=False),
            QuickstartOptions(0x9A, 0x11, "none", include_preperso=True, new_object_can_sign=False),
        ),
    ],
    ids=["existing-key", "key-object-to-create"],
)
def test_smoke_test_is_skipped_for_a_key_that_cannot_sign(facts, opts):
    smoke = _step(_plan_quickstart(facts, opts), "smoke-test")
    assert not smoke.run
    assert smoke.reason == "the slot's key cannot sign"


def test_smoke_test_runs_when_the_role_is_unknown():
    smoke = _step(_plan_quickstart(_facts(), OPTS), "smoke-test")
    assert smoke.run and smoke.reason is None


def test_fully_personalized_runs_smoke_only():
    facts = _facts(
        pin_configured=True,
        puk_configured=True,
        cert_present=True,
        chuid_present=True,
        ccc_present=True,
    )
    steps = _plan_quickstart(facts, OPTS)
    assert _runs(steps) == ["smoke-test"]
    assert {s.step: s.reason for s in steps}["generate-key"] == (
        "certificate present - keeping the existing key"
    )


def test_existing_certificate_protects_the_key():
    steps = _plan_quickstart(_facts(cert_present=True), OPTS)
    runs = _runs(steps)
    assert "generate-key" not in runs and "certificate" not in runs


def test_cert_mode_none_skips_certificate_but_generates():
    opts = QuickstartOptions(0x9C, 0x11, "none", include_preperso=False)
    steps = _plan_quickstart(_facts(), opts)
    runs = _runs(steps)
    assert "certificate" not in runs and "generate-key" in runs
    assert {s.step: s.reason for s in steps}["certificate"] == "--cert-mode none"


# ----------------------------------------------------------- CLI wiring ---- #
def _invoke(args, monkeypatch=None, facts=None, state="PivPrePersonalized"):
    from click.testing import CliRunner

    from cryptnox_id_cli.cli.commands import piv as piv_cmd
    from cryptnox_id_cli.cli.context import AppContext

    if monkeypatch is not None:

        class _DummySession:
            def __enter__(self):
                return self

            def __exit__(self, *exc):
                pass

            def transmit(self, *a, **k):  # pragma: no cover - guard
                raise AssertionError("dry-run must not touch the card")

        monkeypatch.setattr(AppContext, "open_session", lambda self: _DummySession())
        monkeypatch.setattr(
            piv_quickstart, "_collect_quickstart_facts", lambda session, ref, mech: (facts, state)
        )
    return CliRunner().invoke(piv_cmd.command, args, obj=AppContext(json=True))


def test_quickstart_dry_run_sends_nothing(monkeypatch):
    result = _invoke(["quickstart", "--dry-run"], monkeypatch, _facts())
    assert result.exit_code == 0, result.output
    assert "would-run" in result.output and "smoke-test" in result.output


def test_quickstart_dry_run_structure_missing_errors(monkeypatch):
    result = _invoke(["quickstart", "--dry-run"], monkeypatch, _facts(**BLANK))
    assert result.exit_code != 0
    assert isinstance(result.exception, CryptnoxError)


def _invoke_capturing_mechanism(args, monkeypatch, facts=None, state="PivPrePersonalized"):
    """Like _invoke, but records the (ref, mechanism) quickstart actually resolved, so a
    default can be asserted on directly rather than inferred from rendered output."""
    from click.testing import CliRunner

    from cryptnox_id_cli.cli.commands import piv as piv_cmd
    from cryptnox_id_cli.cli.context import AppContext

    seen: dict = {}

    class _DummySession:
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            pass

        def transmit(self, *a, **k):  # pragma: no cover - guard
            raise AssertionError("dry-run must not touch the card")

    def _spy(session, ref, mech):
        seen["ref"], seen["mech"] = ref, mech
        return facts, state

    monkeypatch.setattr(AppContext, "open_session", lambda self: _DummySession())
    monkeypatch.setattr(piv_quickstart, "_collect_quickstart_facts", _spy)
    result = CliRunner().invoke(piv_cmd.command, args, obj=AppContext(json=True))
    return result, seen


def test_quickstart_defaults_to_rsa_on_ms_logon_9a(monkeypatch):
    """The default stays ECC everywhere except the Windows shape (ms-logon + 9A): the
    Windows inbox minidriver does not enumerate EC keys, so an ECC card there is
    useless for its purpose. RSA-2048 is the default there, and the run says so."""
    from cryptnox_id_cli.applets.piv import perso as perso_mod

    result, seen = _invoke_capturing_mechanism(
        ["quickstart", "--profile", "ms-logon", "--slot", "9A", "--dry-run"],
        monkeypatch,
        _facts(),
    )
    assert result.exit_code == 0, result.output
    assert seen["mech"] == perso_mod.ALGORITHMS["RSA2048"]
    assert "RSA2048" in result.output


def test_quickstart_explicit_ecc_on_ms_logon_9a_stays_quiet(monkeypatch):
    """An operator who explicitly chose ECC on the Windows shape made a decision;
    honor it without the warning."""
    from cryptnox_id_cli.applets.piv import perso as perso_mod

    result, seen = _invoke_capturing_mechanism(
        [
            "quickstart",
            "--profile",
            "ms-logon",
            "--slot",
            "9A",
            "--algorithm",
            "ECCP256",
            "--dry-run",
        ],
        monkeypatch,
        _facts(),
    )
    assert result.exit_code == 0, result.output
    assert seen["mech"] == perso_mod.ALGORITHMS["ECCP256"]
    assert "RSA2048" not in result.output


def test_quickstart_keeps_the_ecc_default_everywhere_else(monkeypatch):
    """The RSA default is scoped to ms-logon + 9A; no other invocation changes behaviour."""
    from cryptnox_id_cli.applets.piv import perso as perso_mod

    _, seen = _invoke_capturing_mechanism(["quickstart", "--dry-run"], monkeypatch, _facts())
    assert seen["mech"] == perso_mod.ALGORITHMS["ECCP256"]

    # ms-logon but a different slot: 9C has no RSA key object, so it must stay ECC.
    _, seen = _invoke_capturing_mechanism(
        ["quickstart", "--profile", "ms-logon", "--slot", "9C", "--dry-run"],
        monkeypatch,
        _facts(),
    )
    assert seen["mech"] == perso_mod.ALGORITHMS["ECCP256"]


def test_quickstart_accepts_explicit_rsa_for_ms_logon_9a(monkeypatch):
    result, _ = _invoke_capturing_mechanism(
        [
            "quickstart",
            "--profile",
            "ms-logon",
            "--slot",
            "9A",
            "--algorithm",
            "RSA2048",
            "--dry-run",
        ],
        monkeypatch,
        _facts(),
    )
    assert result.exit_code == 0, result.output


def test_quickstart_rejects_rsa_outside_the_ms_logon_9a_shape(monkeypatch):
    """Only ms-logon's 9A gets an RSA key object from a built-in profile, so RSA anywhere
    else is refused unless the card already has the object. The shape is profile AND
    slot: each single-condition variant must reject too, or a regression to checking
    only one of them would slip through."""
    missing = _facts(key_object_present=False)
    for args in (
        ["--slot", "9C"],  # both wrong
        ["--slot", "9A"],  # right slot, wrong profile
        ["--profile", "ms-logon", "--slot", "9C"],  # right profile, wrong slot
    ):
        result, _ = _invoke_capturing_mechanism(
            ["quickstart", *args, "--algorithm", "RSA2048", "--dry-run"], monkeypatch, missing
        )
        assert result.exit_code == 2, args
        assert "ms-logon" in result.output


def test_quickstart_accepts_rsa_where_the_card_has_the_object(monkeypatch):
    """A card that already carries the RSA object (added with create-key-object, say)."""
    result, _ = _invoke_capturing_mechanism(
        ["quickstart", "--slot", "9A", "--algorithm", "RSA2048", "--dry-run"],
        monkeypatch,
        _facts(key_object_present=True),
    )
    assert result.exit_code == 0, result.output


def test_quickstart_rsa_without_the_key_object_points_at_create_key_object(monkeypatch):
    from cryptnox_id_cli.applets.piv import perso as perso_mod

    result, seen = _invoke_capturing_mechanism(
        [
            "quickstart",
            "--profile",
            "ms-logon",
            "--slot",
            "9A",
            "--algorithm",
            "RSA2048",
            "--dry-run",
        ],
        monkeypatch,
        _facts(key_object_present=False),
    )
    assert result.exit_code != 0
    assert isinstance(result.exception, CryptnoxError)
    assert "create-key-object --slot 9A --algorithm RSA2048" in str(result.exception)
    # Pin that it was the RSA (slot, mechanism) object that was looked up and found missing,
    # otherwise this test is indistinguishable from the plain ECC structure-missing one.
    assert seen["mech"] == perso_mod.ALGORITHMS["RSA2048"]


# ------------------------------------------------- facts from the key-object listing --- #
SELECT_PIV = "00A404000BA00000030800001000010000"
APT = (
    "616F4F0BA000000308000010000100"
    "79074F05A000000308"
    "500B43727970746E6F78504956"
    "5F5049687474703A2F2F6E766C707562732E6E6973742E676F762F6E697374707562732F"
    "5370656369616C5075626C69636174696F6E732F4E4953542E53502E3830302D37332D342E706466"
)
KEY_9A_ECC = "53158B019A8C01018D010091019B8E01118F0101900110"
VERIFIER_PIN = "53248B01808C013F8D01008E01068F010890010691010092010093010094010095010096015A"


def _ext(ident: int, index: int = 0) -> str:
    return f"00CB3F{index:02X}055C032F{ident:04X}00"


def _session(mock_connection, exchanges: dict[str, str]):
    from cryptnox_id_cli.transport.pcsc import CardSession

    return CardSession(mock_connection("3B00", {SELECT_PIV: f"{APT}|9000", **exchanges}, []))


def test_facts_distinguish_a_missing_object_from_a_missing_structure(mock_connection):
    """A 9A ECC object and a PIN verifier exist; RSA-2048 on 9A does not. That is
    'structure present, object missing', which must not be read as 'no structure'."""
    from cryptnox_id_cli.applets.piv import inventory as inv
    from cryptnox_id_cli.cli.commands.piv.quickstart.facts import _collect_quickstart_facts

    exchanges = {
        _ext(inv.ID_KEY): f"{KEY_9A_ECC}|9000",
        _ext(inv.ID_VERIFIER): f"{VERIFIER_PIN}|9000",
    }
    facts, _ = _collect_quickstart_facts(_session(mock_connection, exchanges), 0x9A, 0x07)
    assert facts.structure_present is True
    assert facts.key_object_present is False
    facts, _ = _collect_quickstart_facts(_session(mock_connection, exchanges), 0x9A, 0x11)
    assert facts.key_object_present is True


@pytest.mark.parametrize(
    ("puk", "deny", "reason"),
    [
        ("|6F00", [], "the card answered the PUK probe with SW=6F00: Unknown card error"),
        (None, ["00200081"], "the PUK probe failed."),
    ],
    ids=["unknown-answer", "probe-failed"],
)
def test_facts_refuse_a_verifier_the_probe_left_unknown(mock_connection, puk, deny, reason):
    from cryptnox_id_cli.cli.commands.piv.quickstart.facts import _collect_quickstart_facts

    exchanges = {SELECT_PIV: f"{APT}|9000", "00200080": "|63C3"}
    if puk:
        exchanges["00200081"] = puk
    session = CardSession(mock_connection("3B00", exchanges, deny))
    with pytest.raises(CryptnoxError) as exc:
        _collect_quickstart_facts(session, 0x9C, 0x11)
    assert type(exc.value) is CryptnoxError
    assert str(exc.value).startswith("quickstart cannot tell whether the PIN and PUK are set: ")
    assert reason in str(exc.value)


def test_facts_count_more_than_fifteen_tries_as_unset(mock_connection):
    from cryptnox_id_cli.cli.commands.piv.quickstart.facts import _collect_quickstart_facts

    exchanges = {"00200080": "|63D4", "00200081": "|63D4"}
    facts, state = _collect_quickstart_facts(_session(mock_connection, exchanges), 0x9C, 0x11)
    assert (facts.pin_configured, facts.puk_configured) == (False, False)
    assert state == "PivPrePersonalized"


def test_facts_without_any_listed_object_mean_no_structure(mock_connection):
    from cryptnox_id_cli.cli.commands.piv.quickstart.facts import _collect_quickstart_facts

    facts, _ = _collect_quickstart_facts(_session(mock_connection, {}), 0x9C, 0x11)
    assert facts.structure_present is False
    assert facts.key_object_present is False


def test_facts_fall_back_to_the_probe_when_the_listing_is_withheld(mock_connection):
    """restrict-enumeration set: the applet answers 6986, and the one (slot, mechanism)
    probe decides again, as it did before the listing existed."""
    from cryptnox_id_cli.applets.piv import inventory as inv
    from cryptnox_id_cli.applets.piv import keyimport
    from cryptnox_id_cli.cli.commands.piv.quickstart.facts import _collect_quickstart_facts

    probe = keyimport.probe_apdu(0x9C, 0x11).to_bytes().hex().upper()
    withheld = {_ext(inv.ID_KEY): "|6986", _ext(inv.ID_VERIFIER): "|6986"}
    facts, _ = _collect_quickstart_facts(
        _session(mock_connection, {**withheld, probe: "|6982"}), 0x9C, 0x11
    )
    assert facts.key_object_present is True and facts.structure_present is True
    facts, _ = _collect_quickstart_facts(
        _session(mock_connection, {**withheld, probe: "|6A86"}), 0x9C, 0x11
    )
    assert facts.key_object_present is False and facts.structure_present is False


def test_facts_read_whether_the_key_signs(mock_connection):
    """9A holds an AUTHENTICATE-only ECC key and a SIGN+AUTHENTICATE RSA key."""
    from cryptnox_id_cli.applets.piv import inventory as inv
    from cryptnox_id_cli.cli.commands.piv.quickstart.facts import _collect_quickstart_facts

    key_9a_rsa_sign = KEY_9A_ECC.replace("8E01118F0101", "8E01078F0105")
    exchanges = {
        _ext(inv.ID_KEY, 0): f"{KEY_9A_ECC}|9000",
        _ext(inv.ID_KEY, 1): f"{key_9a_rsa_sign}|9000",
        _ext(inv.ID_VERIFIER): f"{VERIFIER_PIN}|9000",
    }
    facts, _ = _collect_quickstart_facts(_session(mock_connection, exchanges), 0x9A, 0x11)
    assert facts.key_object_can_sign is False
    assert facts.signing_siblings == ("RSA2048",)
    facts, _ = _collect_quickstart_facts(_session(mock_connection, exchanges), 0x9A, 0x07)
    assert facts.key_object_can_sign is True
    assert facts.signing_siblings == ()


def test_facts_leave_the_role_unknown_when_the_listing_is_withheld(mock_connection):
    from cryptnox_id_cli.applets.piv import inventory as inv
    from cryptnox_id_cli.applets.piv import keyimport
    from cryptnox_id_cli.cli.commands.piv.quickstart.facts import _collect_quickstart_facts

    probe = keyimport.probe_apdu(0x9A, 0x11).to_bytes().hex().upper()
    withheld = {_ext(inv.ID_KEY): "|6986", _ext(inv.ID_VERIFIER): "|6986", probe: "|6982"}
    facts, _ = _collect_quickstart_facts(_session(mock_connection, withheld), 0x9A, 0x11)
    assert facts.key_object_present is True and facts.key_object_can_sign is None


def test_facts_carry_the_finalized_state(mock_connection):
    from cryptnox_id_cli.applets.piv import inventory as inv
    from cryptnox_id_cli.cli.commands.piv.quickstart.facts import _collect_quickstart_facts

    secured = "531880010F8101008201008301008401008501008601008701FF"
    exchanges = {_ext(inv.ID_KEY): f"{KEY_9A_ECC}|9000", _ext(inv.ID_STATUS): f"{secured}|9000"}
    facts, _ = _collect_quickstart_facts(_session(mock_connection, exchanges), 0x9A, 0x11)
    assert facts.applet_secured is True
    facts, _ = _collect_quickstart_facts(
        _session(mock_connection, {_ext(inv.ID_KEY): f"{KEY_9A_ECC}|9000"}), 0x9A, 0x11
    )
    assert facts.applet_secured is False


def _ecc_cert_object() -> str:
    import datetime

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    from cryptnox_id_cli.util import tlv

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "old 9A")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(now)
        .not_valid_after(now + datetime.timedelta(days=1))
        .sign(key, hashes.SHA256())
    )
    der = cert.public_bytes(serialization.Encoding.DER)
    return tlv.build(0x53, tlv.build(0x70, der) + tlv.build(0x71, b"\x00")).hex().upper()


@pytest.mark.parametrize(("ecc_role", "replaced"), [("01", True), ("05", False)])
def test_facts_judge_the_certificate_by_its_key(mock_connection, ecc_role, replaced):
    """The 9A certificate is for the ECC key. Working on the RSA object, it counts as
    present unless that ECC key cannot sign (the repair case, where it is replaced)."""
    from cryptnox_id_cli.applets.piv import inventory as inv
    from cryptnox_id_cli.cli.commands.piv.quickstart.facts import _collect_quickstart_facts

    ecc = KEY_9A_ECC.replace("8F0101", f"8F01{ecc_role}")
    rsa_sign = KEY_9A_ECC.replace("8E01118F0101", "8E01078F0105")
    exchanges = {
        _ext(inv.ID_KEY, 0): f"{ecc}|9000",
        _ext(inv.ID_KEY, 1): f"{rsa_sign}|9000",
        "00CB3FFF055C035FC10500": f"{_ecc_cert_object()}|9000",
    }
    facts, _ = _collect_quickstart_facts(_session(mock_connection, exchanges), 0x9A, 0x07)
    assert facts.cert_present is False and facts.other_cert == "ECCP256"
    assert facts.other_cert_replaceable is replaced
    assert facts.listing_withheld is False
    facts, _ = _collect_quickstart_facts(_session(mock_connection, exchanges), 0x9A, 0x11)
    assert facts.cert_present is True and facts.other_cert is None


def test_facts_treat_a_certificate_for_a_missing_key_as_replaceable(mock_connection):
    """The 9A certificate is ECC P-256, but 9A holds only an RSA object: the certificate
    belongs to no key on the card, so quickstart may replace it."""
    from cryptnox_id_cli.applets.piv import inventory as inv
    from cryptnox_id_cli.cli.commands.piv.quickstart.facts import _collect_quickstart_facts

    rsa_sign = KEY_9A_ECC.replace("8E01118F0101", "8E01078F0105")
    exchanges = {
        _ext(inv.ID_KEY): f"{rsa_sign}|9000",
        "00CB3FFF055C035FC10500": f"{_ecc_cert_object()}|9000",
    }
    facts, _ = _collect_quickstart_facts(_session(mock_connection, exchanges), 0x9A, 0x11)
    assert facts.key_object_present is False and facts.cert_present is False
    assert facts.other_cert == "ECCP256" and facts.other_cert_replaceable is True


def test_facts_with_a_withheld_listing_never_call_a_certificate_replaceable(mock_connection):
    from cryptnox_id_cli.applets.piv import inventory as inv
    from cryptnox_id_cli.applets.piv import keyimport
    from cryptnox_id_cli.cli.commands.piv.quickstart.facts import _collect_quickstart_facts

    probe = keyimport.probe_apdu(0x9A, 0x07).to_bytes().hex().upper()
    exchanges = {
        _ext(inv.ID_KEY): "|6986",
        _ext(inv.ID_VERIFIER): "|6986",
        probe: "|6982",
        "00CB3FFF055C035FC10500": f"{_ecc_cert_object()}|9000",
    }
    facts, _ = _collect_quickstart_facts(_session(mock_connection, exchanges), 0x9A, 0x07)
    assert facts.listing_withheld is True
    assert facts.other_cert == "ECCP256" and facts.other_cert_replaceable is False


def test_quickstart_csr_requires_csr_out():
    result = _invoke(["quickstart", "--cert-mode", "csr"])
    assert result.exit_code == 2
    assert "--csr-out" in result.output


def test_quickstart_cert_mode_rejects_non_sign_capable_slots():
    result = _invoke(["quickstart", "--slot", "9D"])
    assert result.exit_code == 2
    assert "ms-logon" in result.output


def test_quickstart_slot_9a_accepted_for_ms_logon_cards(monkeypatch):
    # 9A is allowed (the ms-logon profile makes it SIGN-capable); dry-run plans normally.
    result = _invoke(
        ["quickstart", "--slot", "9A", "--profile", "ms-logon", "--dry-run"],
        monkeypatch,
        _facts(),
    )
    assert result.exit_code == 0, result.output
    assert "would-run" in result.output


def test_quickstart_unknown_profile_is_an_error():
    result = _invoke(["quickstart", "--profile", "nope"])
    assert result.exit_code != 0
    assert result.exception is not None  # ProfileError via the error funnel


# ------------------------------------------------- pre-flight PIN truth check --- #
# The probe answers 63CX even for a verifier with no value; only a VERIFY tells them apart.


def _pre_flight(monkeypatch, sw: int):
    """Run quickstart on a card whose PIN looks set, with the pre-flight VERIFY answered ``sw``.

    Returns whether the plan was adjusted for a valueless verifier (None when quickstart
    stopped first) and the result.
    """
    conn = QueueConn([(b"", sw >> 8, sw & 0xFF)])
    seen: list[bool] = []

    def stop(steps, empty):
        seen.append(empty)
        raise CryptnoxError("stop after the pre-flight")

    monkeypatch.setattr(quickstart_preflight, "_apply_pin_truth", stop)
    monkeypatch.setattr(
        quickstart_steps,
        "_set_verifier",
        lambda *a, **k: (_ for _ in ()).throw(AssertionError("write reached the card")),
    )
    result = _quickstart(monkeypatch, conn, _facts(pin_configured=True))
    assert len(conn.sent) == 1 and conn.sent[0][:4] == bytes.fromhex("00200080")
    return (seen[0] if seen else None), result


def _quickstart(monkeypatch, conn, facts: CardFacts, *args: str, yes: bool = True):
    """Run quickstart over ``conn`` on a card described by ``facts``."""

    @contextlib.contextmanager
    def open_session(self):
        yield CardSession(conn)

    monkeypatch.setattr(AppContext, "open_session", open_session)
    monkeypatch.setattr(
        piv_quickstart, "_collect_quickstart_facts", lambda session, ref, mech: (facts, "PivState")
    )
    monkeypatch.setattr(quickstart_preflight, "_select", PivApplet)
    monkeypatch.setenv("CRYPTNOX_PIV_PIN", "999999")
    return CliRunner().invoke(
        piv_cmd.command,
        ["quickstart", "--default-keys", *args],
        obj=AppContext(json=True, yes=yes),
    )


def test_pin_truth_match(monkeypatch):
    assert _pre_flight(monkeypatch, 0x9000)[0] is False


def test_pin_truth_empty_verifier(monkeypatch):
    assert _pre_flight(monkeypatch, 0x6A88)[0] is True


@pytest.mark.parametrize(
    ("sw", "left"),
    [(0x63C4, "4 tries left"), (0x63C0, "no retry limit")],
    ids=["tries-left", "no-retry-limit"],
)
def test_quickstart_mismatch_aborts_before_any_write(monkeypatch, sw, left):
    verdict, result = _pre_flight(monkeypatch, sw)
    assert verdict is None
    assert type(result.exception) is CryptnoxError
    assert f"does not match ({left})" in str(result.exception)
    assert "smoke-test step would have used otherwise" in str(result.exception)


def test_a_mismatch_with_no_signing_step_left_names_only_the_spent_retry(monkeypatch):
    conn = QueueConn([(b"", 0x63, 0xC4)])
    personalized = _facts(
        pin_configured=True,
        puk_configured=True,
        cert_present=True,
        chuid_present=True,
        ccc_present=True,
        key_object_can_sign=False,
    )
    result = _quickstart(monkeypatch, conn, personalized, "--cert-mode", "none")
    message = str(result.exception)
    assert "consumed one retry. Provide the card's PIN" in message
    assert "would have used otherwise" not in message


def test_pin_truth_other_answers_keep_exit_6(monkeypatch):
    verdict, result = _pre_flight(monkeypatch, 0x6985)
    assert verdict is None
    assert isinstance(result.exception, StatusWordError) and result.exception.exit_code == 6


def test_a_personalized_card_whose_key_cannot_sign_runs_nothing_and_asks_nothing(monkeypatch):
    conn = QueueConn([(b"", 0x90, 0x00)])
    personalized = _facts(
        pin_configured=True,
        puk_configured=True,
        cert_present=True,
        chuid_present=True,
        ccc_present=True,
        key_object_can_sign=False,
    )
    result = _quickstart(monkeypatch, conn, personalized, "--cert-mode", "none", yes=False)
    assert result.exit_code == 0, result.output
    steps = {s["step"]: s for s in json.loads(result.stdout)["steps"]}
    assert {s["status"] for s in steps.values()} == {"skipped"}
    assert steps["smoke-test"]["reason"] == "the slot's key cannot sign"
    assert len(conn.sent) == 1 and conn.sent[0][:4] == bytes.fromhex("00200080")
    assert "nothing left to run" in result.stderr


def test_a_dry_run_shows_the_smoke_test_skipped_for_a_key_that_cannot_sign(monkeypatch):
    conn = QueueConn([])
    facts = _facts(key_object_can_sign=False)
    result = _quickstart(monkeypatch, conn, facts, "--cert-mode", "none", "--dry-run")
    assert result.exit_code == 0, result.output
    planned = {s["step"]: s for s in json.loads(result.stdout)["steps"]}
    assert planned["smoke-test"] == {
        "step": "smoke-test",
        "status": "skip",
        "reason": "the slot's key cannot sign",
    }
    assert conn.sent == []


def _skip_plan():
    return [
        PlannedStep("preperso-load-config", False, "structure present"),
        PlannedStep("set-pin", False, "PIN already set"),
        PlannedStep("set-puk", False, "PUK already set"),
        PlannedStep("generate-key", True),
        PlannedStep("smoke-test", True),
    ]


def test_apply_pin_truth_empty_flips_both_verifier_steps():
    steps = _apply_pin_truth(_skip_plan(), True)
    by = {s.step: s for s in steps}
    assert by["set-pin"].run and "no value" in (by["set-pin"].reason or "")
    assert by["set-puk"].run and "valueless" in (by["set-puk"].reason or "")
    assert by["generate-key"].run  # untouched
    assert not by["preperso-load-config"].run  # untouched


def test_apply_pin_truth_match_upgrades_the_reason_only():
    steps = _apply_pin_truth(_skip_plan(), False)
    by = {s.step: s for s in steps}
    assert not by["set-pin"].run and by["set-pin"].reason == "PIN already set (verified)"
    assert not by["set-puk"].run  # PUK claim left alone when the PIN proved true


def test_apply_pin_truth_never_unflips_a_planned_step():
    planned = [PlannedStep("set-pin", True), PlannedStep("set-puk", True)]
    for empty in (False, True):
        assert all(s.run for s in _apply_pin_truth(planned, empty))


def test_facts_with_a_withheld_listing_replace_a_certificate_whose_key_is_absent(mock_connection):
    from cryptnox_id_cli.applets.piv import inventory as inv
    from cryptnox_id_cli.applets.piv import keyimport
    from cryptnox_id_cli.cli.commands.piv.quickstart.facts import _collect_quickstart_facts

    probe = keyimport.probe_apdu(0x9A, 0x11).to_bytes().hex().upper()
    exchanges = {
        _ext(inv.ID_KEY): "|6986",
        _ext(inv.ID_VERIFIER): "|6986",
        probe: "|6A86",
        "00CB3FFF055C035FC10500": f"{_ecc_cert_object()}|9000",
    }
    facts, _ = _collect_quickstart_facts(_session(mock_connection, exchanges), 0x9A, 0x11)
    assert facts.key_object_present is False
    assert facts.other_cert == "ECCP256" and facts.other_cert_replaceable is True


def _result_for(reader: str | None, *, json_mode: bool, note: str = "") -> None:
    app = AppContext(json=json_mode)
    app.resolved_reader = reader
    run = SimpleNamespace(
        app=app,
        slot="9C",
        alg="ECCP256",
        cert_mode="self-signed",
        profile=SimpleNamespace(name="ssh"),
        outputs={},
    )
    executed = [{"step": "generate-key", "status": "ok", "reason": note}]
    quickstart_report._show_result(run, executed, "PivPrePersonalized", "PivPersonalized", False)


@pytest.mark.xfail(
    strict=True, raises=MarkupError, reason="a closing tag in the note breaks the table"
)
def test_result_shows_step_notes_escaped(capsys):
    _result_for("R", json_mode=False, note=HOSTILE)
    assert HOSTILE_SHOWN in terminal_text(capsys.readouterr().out)


PASTED_AS_IS = pytest.mark.xfail(
    strict=True, raises=AssertionError, reason="the name goes into the command as it is"
)


@pytest.mark.parametrize(
    ("reader", "pasted"),
    [
        ("ACS ACR39U ICC Reader [PICC] 01 00", '"ACS ACR39U ICC Reader [PICC] 01 00"'),
        ("Lecteur à puce 0", '"Lecteur à puce 0"'),
        ("ACS x & calc | rem 00", '"ACS x & calc | rem 00"'),
        pytest.param("ACS $(touch pwned) `id` 00", '"<your contact reader>"', marks=PASTED_AS_IS),
        pytest.param("ACS %PATH% 00", '"<your contact reader>"', marks=PASTED_AS_IS),
        pytest.param(HOSTILE, '"<your contact reader>"', marks=PASTED_AS_IS),
        (None, '"<your contact reader>"'),
    ],
    ids=["plain", "non-ascii", "ampersand", "shell-syntax", "percent", "control", "no-reader"],
)
def test_suggested_commands_paste_the_reader_name_safely(capsys, reader, pasted):
    _result_for(reader, json_mode=True)
    commands = json.loads(capsys.readouterr().out)["next"]
    assert commands[0] == f"yubico-piv-tool -r {pasted} -a status"
