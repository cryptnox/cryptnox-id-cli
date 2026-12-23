# SPDX-FileCopyrightText: 2026 Cryptnox SA
# SPDX-License-Identifier: LGPL-3.0-only OR LicenseRef-Commercial

"""The ``remote`` command group: wiring, output shape, gates. No socket, no card."""

import contextlib
import json

import pytest
from _cardfakes import HOSTILE, HOSTILE_SHOWN, terminal_text, wire_session
from click.testing import CliRunner

from cryptnox_id_cli.cli.commands.remote import run as remote_run
from cryptnox_id_cli.cli.context import AppContext
from cryptnox_id_cli.cli.main import main as root
from cryptnox_id_cli.remote import channel as rchannel

ATR = "3BFA1300FF910131FE000031C173C84000009000D2"
CPLC_CMD = "80CA9F7F00"
CPLC_RESP = (
    "9F7F2A4790D6004700000000004301012345670042000000000000000002507231323334350000000000000000"
)
SELECT_ISD = "00A4040008A00000015100000000"
SELECT_WALLET = "00A4040007A000001000011200"


class ScriptedChannel:
    def __init__(self, script):
        self.script = list(script)
        self.sent: list[dict] = []
        self.closed = False

    def send(self, message: str) -> None:
        self.sent.append(json.loads(message))

    def recv(self, timeout=None) -> str:
        return json.dumps(self.script.pop(0))

    def close(self) -> None:
        self.closed = True


@pytest.fixture
def wired(monkeypatch, mock_connection):
    """Patch the reader, the card and the channel; return the scripted channel."""
    conn = mock_connection(
        ATR,
        {SELECT_ISD: "6F108408A000000151000000A5049F6501FF|9000", CPLC_CMD: f"{CPLC_RESP}|9000"},
        [],
    )
    wire_session(monkeypatch, conn, reader_name="Fake Reader 00 00")
    holder: dict = {"conn": conn}

    @contextlib.contextmanager
    def fake_open(url, **kwargs):
        holder["url"] = url
        yield holder["channel"]

    monkeypatch.setattr(rchannel, "open_channel", fake_open)
    monkeypatch.delenv(rchannel.URL_ENV, raising=False)

    def arm(script):
        holder["channel"] = ScriptedChannel(script)
        return holder["channel"]

    holder["arm"] = arm
    return holder


def run(args, **kwargs):
    return CliRunner().invoke(root, args, **kwargs)


# --------------------------------------------------------------------------- #
# Wiring                                                                      #
# --------------------------------------------------------------------------- #
def test_group_is_registered_with_both_read_only_commands():
    result = run(["remote", "--help"])
    assert result.exit_code == 0
    assert "authenticate" in result.output
    assert "inspect" in result.output


def test_dry_run_refuses_before_anything_opens(monkeypatch):
    def boom(*a, **k):
        raise AssertionError("reader must not be opened under --dry-run")

    monkeypatch.setattr(AppContext, "open_session", boom)
    result = run(["--dry-run", "remote", "inspect"])
    assert result.exit_code != 0
    assert "nothing was sent to the card" in result.output


# --------------------------------------------------------------------------- #
# A whole operation through the command                                       #
# --------------------------------------------------------------------------- #
def test_authenticate_json_payload(wired):
    channel = wired["arm"](
        [
            {"type": "pow_challenge", "challenge": "0011223344556677", "bits": 4},
            {"type": "atr"},
            {"type": "log", "msg": "hello from the service"},
            {"type": "apdu", "hex": CPLC_CMD},
            {"type": "result", "ok": True, "cplc_uid": "4301012345670042", "atr": ATR},
        ]
    )
    result = run(["--json", "remote", "authenticate"])
    assert result.exit_code == 0, result.output
    payload = json.loads(result.stdout)

    assert payload["op"] == "authenticate"
    assert payload["endpoint"] == rchannel.PRODUCTION_URL
    assert wired["url"] == rchannel.PRODUCTION_URL
    assert payload["card"]["atr"] == ATR
    assert payload["card"]["cplc_uid"] == "4301012345670042"
    assert payload["card"]["ic_serial"] == "01234567"
    assert payload["result"]["ok"] is True
    assert payload["verified_locally"] == {"cplc_uid_matches": True, "atr_matches": True}
    assert payload["relay"]["apdus_relayed"] == 1
    assert payload["relay"]["pow_bits"] == 4
    assert payload["relay"]["service_log"] == ["hello from the service"]
    assert [f["type"] for f in channel.sent] == ["hello", "pow", "atr_resp", "apdu_resp"]
    assert channel.sent[0]["op"] == "authenticate"


def test_mismatch_between_service_and_card_is_reported_not_hidden(wired):
    wired["arm"]([{"type": "result", "ok": True, "cplc_uid": "0000000000000000"}])
    result = run(["--json", "remote", "authenticate"])
    assert result.exit_code == 17  # printed, then refused: the tool's own check failed
    assert json.loads(result.stdout)["verified_locally"]["cplc_uid_matches"] is False
    assert "local verification failed: cplc_uid_matches" in result.stderr


def test_human_output_separates_asserted_from_verified(wired):
    wired["arm"]([{"type": "result", "ok": True, "piv_ssd": {"present": False}}])
    result = run(["remote", "inspect"])
    assert result.exit_code == 0, result.output
    assert "asserted by the service" in result.output
    assert "Verified locally" in result.output
    assert "piv_ssd" in result.output


INIT_UPDATE_KVN0 = "80500000081122334455667788" + "00"
INIT_UPDATE_KVN2 = "80500200081122334455667788" + "00"


def test_inspect_probes_are_counted_and_warned_about(wired):
    conn = wired["conn"]
    conn._exchanges[INIT_UPDATE_KVN0] = "00" * 28 + "|9000"
    wired["arm"](
        [
            {"type": "apdu", "hex": INIT_UPDATE_KVN0},
            {"type": "apdu", "hex": INIT_UPDATE_KVN2},
            {"type": "result", "ok": True},
        ]
    )
    result = run(["--json", "remote", "inspect"])
    assert result.exit_code == 0, result.output
    assert json.loads(result.stdout)["relay"]["open_initialize_updates"] == {"isd": 2}
    assert "left 2 INITIALIZE UPDATEs without a completed authentication" in result.stderr
    assert "card manager: 2" in result.stderr


def test_no_warning_when_the_service_sends_no_initialize_update(wired):
    wired["arm"]([{"type": "apdu", "hex": CPLC_CMD}, {"type": "result", "ok": True}])
    result = run(["--json", "remote", "inspect"])
    assert result.exit_code == 0, result.output
    assert json.loads(result.stdout)["relay"]["open_initialize_updates"] == {}
    assert "INITIALIZE UPDATE" not in result.stderr


def test_a_failed_operation_still_warns_about_open_probes(wired):
    wired["arm"]([{"type": "apdu", "hex": INIT_UPDATE_KVN2}, {"type": "result", "ok": False}])
    result = run(["--json", "remote", "inspect"])
    assert result.exit_code == 16
    assert "left 1 INITIALIZE UPDATE without a completed authentication" in result.stderr


# --------------------------------------------------------------------------- #
# Failures map to their exit codes and JSON shapes                            #
# --------------------------------------------------------------------------- #
def test_policy_refusal_exits_15_with_the_header(wired):
    wired["arm"]([{"type": "apdu", "hex": SELECT_WALLET}])
    result = run(["--json", "remote", "inspect"])
    assert result.exit_code == 15
    error = json.loads(result.stdout)
    assert error["error"] == "remote_policy"
    assert error["apdu_header"] == "00A40400"


def test_service_failure_exits_16_with_the_result(wired):
    wired["arm"]([{"type": "result", "ok": False, "error": "rate limit"}])
    result = run(["--json", "remote", "inspect"])
    assert result.exit_code == 16
    error = json.loads(result.stdout)
    assert error["error"] == "remote_failed"
    assert error["result"]["error"] == "rate limit"


def test_protocol_violation_exits_14(wired):
    wired["arm"]([{"type": "nonsense"}])
    result = run(["--json", "remote", "inspect"])
    assert result.exit_code == 14
    assert json.loads(result.stdout)["error"] == "remote_protocol"


def test_card_is_released_even_when_the_operation_fails(wired, monkeypatch):
    released = []
    monkeypatch.setattr(wired["conn"], "disconnect", lambda: released.append(True))
    wired["arm"]([{"type": "nonsense"}])
    run(["--json", "remote", "inspect"])
    assert released == [True]


# --------------------------------------------------------------------------- #
# Endpoint override                                                           #
# --------------------------------------------------------------------------- #
def test_env_override_redirects_read_only_ops_and_warns(wired, monkeypatch):
    monkeypatch.setenv(rchannel.URL_ENV, "ws://localhost:9999")
    wired["arm"]([{"type": "result", "ok": True}])
    result = run(["remote", "inspect"])
    assert result.exit_code == 0, result.output
    assert wired["url"] == "ws://localhost:9999"
    assert "non-production endpoint" in result.output


def test_env_override_to_a_remote_plain_ws_is_refused(wired, monkeypatch):
    monkeypatch.setenv(rchannel.URL_ENV, "ws://piv.cryptnox.com")
    result = run(["--json", "remote", "inspect"])
    assert result.exit_code == 13
    assert json.loads(result.stdout)["error"] == "remote_connect"


def test_endpoint_helper_refuses_override_for_operations_that_change_the_card(monkeypatch):
    monkeypatch.setenv(rchannel.URL_ENV, "ws://localhost:9999")
    with pytest.raises(Exception, match="runs only against the production service"):
        remote_run.endpoint("reset")


# --------------------------------------------------------------------------- #
# Transcript                                                                  #
# --------------------------------------------------------------------------- #
def test_relayed_commands_reach_the_apdu_log(wired, tmp_path):
    log = tmp_path / "apdu.log"
    wired["arm"]([{"type": "apdu", "hex": CPLC_CMD}, {"type": "result", "ok": True}])
    result = run(["--apdu-log", str(log), "remote", "inspect"])
    assert result.exit_code == 0, result.output
    text = log.read_text()
    assert "relay > " + CPLC_CMD in text
    assert "relay < " + CPLC_RESP + "9000" in text
    # The tool's own pre-flight reads carry no prefix, so a capture tells them apart.
    assert "\n> " + SELECT_ISD in text


def test_app_context_apdu_trace_writes_and_traces(tmp_path):
    app = AppContext(apdu_log_path=str(tmp_path / "t.log"), verbose=False)
    app.apdu_trace("> 00A4040000")
    app.close()
    assert "> 00A4040000" in (tmp_path / "t.log").read_text()


# --------------------------------------------------------------------------- #
# Text from the service reaches the terminal as text                          #
# --------------------------------------------------------------------------- #
def test_service_text_with_markup_reaches_the_terminal_as_written(wired):
    wired["arm"]([{"type": "result", "ok": False, "error": "install [/opt/x.cap] failed"}])
    result = run(["remote", "inspect"])
    assert result.exit_code == 16, result.output
    assert "install [/opt/x.cap] failed" in result.stderr


def test_generic_result_values_are_stripped_of_control_sequences(wired):
    odd = {"type": "result", "ok": True, "note": "fine\x1b[31m [red]x", "n": {"a": "\x1b[0m"}}
    wired["arm"]([odd])
    result = run(["remote", "authenticate"])
    assert result.exit_code == 0, result.output
    assert "note: fine [red]x" in result.output
    assert "\x1b" not in result.output


# --------------------------------------------------------------------------- #
# The channel the service reports, on the read-only operations                #
# --------------------------------------------------------------------------- #
def test_hardened_channel_is_shown_without_a_warning(wired):
    chan = {"scp": "SCP03", "level": "0x33", "mode": "hardened", "responses_authenticated": True}
    wired["arm"]([{"type": "result", "ok": True, "channel": chan}])
    result = run(["remote", "inspect"])
    assert result.exit_code == 0, result.output
    assert (
        "Admin channel: SCP03 level 0x33, hardened (the card authenticates and encrypts "
        "its answers)" in result.output
    )
    assert "warning" not in result.output


def test_legacy_channel_on_an_scp02_card_is_shown_without_a_warning(wired):
    chan = {"scp": "SCP02", "level": "0x03", "mode": "legacy", "responses_authenticated": False}
    wired["arm"]([{"type": "result", "ok": True, "channel": chan}])
    result = run(["remote", "inspect"])
    assert result.exit_code == 0, result.output
    assert "SCP02 level 0x03, legacy (the card's answers are not authenticated)" in result.output
    assert "warning" not in result.output


def test_an_unknown_channel_mode_is_shown_as_the_service_wrote_it(wired):
    chan = {"scp": "SCP03", "level": "0x13", "mode": "odd\x1b[31m"}
    wired["arm"]([{"type": "result", "ok": True, "channel": chan}])
    result = run(["remote", "inspect"])
    assert result.exit_code == 0, result.output
    assert "Admin channel: SCP03 level 0x13, odd, as the service reports it" in result.output


# --------------------------------------------------------------------------- #
# A recognised refusal is reworded, and the service's own sentence stays       #
# --------------------------------------------------------------------------- #
def test_a_recognised_refusal_keeps_the_service_sentence_as_a_note(wired):
    said = "rate limit for card 6183187507216221; retry in 6s"
    wired["arm"]([{"type": "result", "ok": False, "error": said}])
    result = run(["remote", "inspect"])
    assert result.exit_code == 16, result.output
    assert f"the service said: {said}" in result.output
    assert "accepts the next one in 6 seconds" in result.stderr


def test_an_unrecognised_refusal_is_not_repeated_as_a_note(wired):
    wired["arm"]([{"type": "result", "ok": False, "error": "rate limit"}])
    result = run(["remote", "inspect"])
    assert result.exit_code == 16, result.output
    assert "the service said" not in result.output
    assert "reported inspect as failed: rate limit" in result.stderr


@pytest.mark.xfail(
    strict=True, raises=AssertionError, reason="control characters reach the terminal"
)
def test_inspect_shows_the_endpoint_and_reader_escaped(wired, monkeypatch):
    wire_session(monkeypatch, wired["conn"], reader_name=HOSTILE)
    monkeypatch.setenv(rchannel.URL_ENV, f"ws://localhost:9999/{HOSTILE}")
    wired["arm"]([{"type": "result", "ok": True}])
    text = terminal_text(run(["remote", "inspect"]).output)
    assert f"non-production endpoint: ws://localhost:9999/{HOSTILE_SHOWN}" in text
    assert f"remote inspect via ws://localhost:9999/{HOSTILE_SHOWN}" in text
    assert f"Reader: {HOSTILE_SHOWN}" in text
