# SPDX-FileCopyrightText: 2026 Cryptnox SA
# SPDX-License-Identifier: LGPL-3.0-only OR LicenseRef-Commercial

"""``report`` — machine-readable, secret-safe status reports.

Reports contain only non-secret, shareable data: states, versions, object
presence, public identifiers. No PINs, keys, private material or sensitive
APDU payloads — by construction (they reuse the read-only inspectors).
"""

from __future__ import annotations

import contextlib
import datetime
import json

import click
from rich.console import Console
from rich.markup import escape

from cryptnox_id_cli import CLI_NAME, __version__
from cryptnox_id_cli.applets.fido.ctap import Ctap2Client, describe_get_info
from cryptnox_id_cli.applets.mifare.desfire import DesfireNotSelectedError, DesfireTransport
from cryptnox_id_cli.cli.commands.info import _read_cplc
from cryptnox_id_cli.cli.context import AppContext
from cryptnox_id_cli.cli.outfiles import OutputPath, write_file
from cryptnox_id_cli.state import StateDetector
from cryptnox_id_cli.state.model import CardState, GenuinenessState
from cryptnox_id_cli.transport.elevation import FIDO_WINDOWS_MESSAGE
from cryptnox_id_cli.transport.errors import (
    AppletNotFoundError,
    CardAccessDeniedError,
    CryptnoxError,
)


@click.group("report")
def command() -> None:
    """Export readable, secret-safe JSON reports."""


def _envelope(kind: str) -> dict[str, object]:
    return {
        "report": kind,
        "generated_by": f"{CLI_NAME} {__version__}",
        "generated_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "safe_to_share": True,
    }


def _detect_card(app: AppContext) -> tuple[CardState, dict[str, str] | None]:
    with app.open_session() as session:
        return StateDetector(session).detect(), _read_cplc(session)


def _card_section(
    app: AppContext, state: CardState, cplc: dict[str, str] | None
) -> dict[str, object]:
    return {"reader": app.resolved_reader, "state": state.to_dict(), "cplc": cplc}


def _piv_section(app: AppContext) -> dict[str, object]:
    with app.open_session() as session:
        st = StateDetector(
            session, probe_fido=False, probe_desfire=False, probe_genuine=False
        ).detect()
    return {
        "state": st.piv.label,
        "apt": st.piv_apt.to_dict() if st.piv_apt else None,
        "pin": st.piv_pin.to_dict() if st.piv_pin else None,
        "puk": st.piv_puk.to_dict() if st.piv_puk else None,
        "objects_present": st.piv_objects,
        "secured": st.piv_secured,
        "notes": st.notes,
    }


def _mifare_section(app: AppContext) -> dict[str, object]:
    try:
        with app.open_session() as session:
            dtx = DesfireTransport(session)
            version = dtx.get_version().to_dict()
            free = None
            with contextlib.suppress(CryptnoxError):
                free = dtx.get_free_memory()
            aids = [a.hex().upper() for a in dtx.application_ids()]
        return {
            "state": "DesfireReachable",
            "version": version,
            "free_memory": free,
            "applications": aids,
        }
    except DesfireNotSelectedError:
        return {
            "state": "DesfireNeedsContactlessReader",
            "note": "DESFire (the default MIFARE applet) did not answer on this interface.",
        }
    except CryptnoxError as exc:
        return {"state": "Unknown", "error": str(exc)}


def _genuine_section(app: AppContext, state: CardState | None = None) -> dict[str, object]:
    """The detector's genuineness reading, so this section and the card section agree."""
    if state is None:
        try:
            with app.open_session() as session:
                state = StateDetector(session, probe_piv=False).detect()
        except CryptnoxError as exc:
            return {"state": "Unknown", "error": str(exc)}
    if state.genuine is GenuinenessState.UNKNOWN:
        return {"state": state.genuine.label, "error": state.genuine_note}
    section: dict[str, object] = {"state": state.genuine.label}
    if state.genuine in (GenuinenessState.PRESENT, GenuinenessState.PERSONALIZED):
        section["leaf_subject"] = state.genuine_leaf_subject
        section["info"] = state.genuine_info
    section["note"] = state.genuine_note
    return section


def _fido_section(app: AppContext) -> dict[str, object]:
    try:
        with app.open_session() as session:
            ctap = Ctap2Client(session)
            version = ctap.select()
            info = describe_get_info(ctap.get_info())
        return {"state": "FidoPersonalized", "select_version": version, "get_info": info}
    except CardAccessDeniedError:
        return {"state": "FidoBlockedByOS", "note": FIDO_WINDOWS_MESSAGE}
    except AppletNotFoundError:
        return {"state": "FidoNotPresent"}
    except CryptnoxError as exc:
        return {"state": "Unknown", "error": str(exc)}


def _emit(app: AppContext, payload: dict[str, object], out: str | None) -> None:
    text = json.dumps(payload, indent=2, default=str)
    if out:
        write_file(out, text + "\n")

    def human(c: Console) -> None:
        if out:
            c.print(f"[green]Report written to {escape(out)}[/green] (secret-safe JSON).")
        else:
            c.print(text, markup=False)

    app.out.result(payload, human)


def _out_option(fn):
    return click.option("--out", "out_", type=OutputPath(), help="Write the JSON report to FILE.")(
        fn
    )


@command.command("card")
@_out_option
@click.pass_obj
def card(app: AppContext, out_: str | None) -> None:
    """Full card detection report (all three functions)."""
    payload = _envelope("card")
    state, cplc = _detect_card(app)
    payload.update(_card_section(app, state, cplc))
    _emit(app, payload, out_)


@command.command("piv")
@_out_option
@click.pass_obj
def piv(app: AppContext, out_: str | None) -> None:
    """PIV applet report."""
    payload = _envelope("piv")
    payload["piv"] = _piv_section(app)
    _emit(app, payload, out_)


@command.command("mifare")
@_out_option
@click.pass_obj
def mifare(app: AppContext, out_: str | None) -> None:
    """MIFARE DESFire report."""
    payload = _envelope("mifare")
    payload["mifare"] = _mifare_section(app)
    _emit(app, payload, out_)


@command.command("fido")
@_out_option
@click.pass_obj
def fido(app: AppContext, out_: str | None) -> None:
    """FIDO2 authenticator report."""
    payload = _envelope("fido")
    payload["fido"] = _fido_section(app)
    _emit(app, payload, out_)


@command.command("genuine")
@_out_option
@click.pass_obj
def genuine(app: AppContext, out_: str | None) -> None:
    """Genuineness applet report (state only)."""
    payload = _envelope("genuine")
    payload["genuine"] = _genuine_section(app)
    _emit(app, payload, out_)


@command.command("full")
@_out_option
@click.pass_obj
def full(app: AppContext, out_: str | None) -> None:
    """Everything: card + per-function sections (DESFire probed first)."""
    payload = _envelope("full")
    # DESFire first: it answers only while no JavaCard applet is selected.
    payload["mifare"] = _mifare_section(app)
    state, cplc = _detect_card(app)
    payload["card"] = _card_section(app, state, cplc)
    payload["piv"] = _piv_section(app)
    payload["fido"] = _fido_section(app)
    payload["genuine"] = _genuine_section(app, state)
    _emit(app, payload, out_)
