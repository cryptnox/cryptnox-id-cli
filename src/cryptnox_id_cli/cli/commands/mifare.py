# SPDX-FileCopyrightText: 2026 Cryptnox SA
# SPDX-License-Identifier: LGPL-3.0-only OR LicenseRef-Commercial

"""``mifare`` — MIFARE DESFire EV2 (contactless; reads AND writes).

DESFire is the card's default applet; these commands need a DESFire-capable
contactless reader and the card freshly presented (no JavaCard applet selected).
Several commands modify or erase card contents (``write``, ``record clear``,
``app delete``, and the irreversible ``format``).
"""

from __future__ import annotations

import contextlib
import os
import sys
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

import click
from rich.console import Console
from rich.markup import escape

from cryptnox_id_cli.applets.mifare import desfire as df
from cryptnox_id_cli.applets.mifare.desfire import DesfireTransport
from cryptnox_id_cli.applets.mifare.ev1 import (
    authenticate_iso,
    change_picc_key_to_aes,
    format_picc_iso,
)
from cryptnox_id_cli.applets.mifare.ev2 import (
    MAX_COMMAND_FRAME,
    Ev2Error,
    Ev2Session,
    authenticate_ev2_first,
    change_file_settings,
    change_key_cross,
    change_key_same,
    change_key_settings,
    command_full,
    command_macked,
    create_std_data_file,
    format_picc,
    get_file_settings,
    get_key_settings,
    sdm_decrypt_picc,
    sdm_file_read_mac,
)
from cryptnox_id_cli.cli.context import AppContext
from cryptnox_id_cli.output.render import escape_untrusted
from cryptnox_id_cli.transport.errors import CryptnoxError
from cryptnox_id_cli.util.hexutil import from_hex


@click.group("mifare")
def command() -> None:
    """Manage the MIFARE DESFire EV2 function (contactless; default applet)."""


@command.command("version")
@click.pass_obj
def version(app: AppContext) -> None:
    """Show the DESFire hardware/software version, storage size and UID."""
    with app.open_session() as session:
        info = DesfireTransport(session).get_version().to_dict()

    def human(c: Console) -> None:
        c.print("[bold]MIFARE DESFire[/bold]")
        c.print(f"  Vendor:   {info['vendor']}")
        c.print(f"  Hardware: v{info['hardware_version']}  software: v{info['software_version']}")
        if info["generation"]:
            c.print(f"  Generation: DESFire {info['generation']}")
        c.print(f"  Storage:  {info['storage_bytes']} bytes")
        c.print(f"  UID:      {info['uid']}")
        c.print(f"  Protocol: {info['protocol']}  batch: {info['batch']}  {info['production']}")

    app.out.result(info, human)


@command.command("info")
@click.pass_obj
def info(app: AppContext) -> None:
    """Detect DESFire: version, free memory and application list."""
    with app.open_session() as session:
        dtx = DesfireTransport(session)
        version_info = dtx.get_version().to_dict()
        free = None
        with contextlib.suppress(CryptnoxError):
            free = dtx.get_free_memory()
        aids = [a.hex().upper() for a in dtx.application_ids()]
    payload = {**version_info, "free_memory": free, "applications": aids}

    def human(c: Console) -> None:
        c.print("[bold]MIFARE DESFire EV2[/bold]")
        c.print(f"  Vendor/HW: {payload['vendor']} v{payload['hardware_version']}")
        c.print(f"  Storage:   {payload['storage_bytes']} bytes")
        c.print(f"  UID:       {payload['uid']}")
        c.print(f"  Free mem:  {free if free is not None else 'n/a'}")
        c.print(f"  Applications ({len(aids)}): {', '.join(aids) if aids else 'none'}")

    app.out.result(payload, human)


@command.command("free-memory")
@click.pass_obj
def free_memory(app: AppContext) -> None:
    """Show free EEPROM (bytes), if the card permits the query."""
    with app.open_session() as session:
        free = DesfireTransport(session).get_free_memory()
    app.out.result({"free_memory": free}, lambda c: c.print(f"Free memory: {free} bytes"))


@command.group("apps")
def apps() -> None:
    """DESFire applications."""


@apps.command("list")
@click.pass_obj
def apps_list(app: AppContext) -> None:
    """List application IDs (AIDs)."""
    with app.open_session() as session:
        aids = [a.hex().upper() for a in DesfireTransport(session).application_ids()]

    def human(c: Console) -> None:
        if not aids:
            c.print("No applications (only the PICC master level).")
            return
        table = app.out.table("#", "AID")
        for i, aid in enumerate(aids):
            table.add_row(str(i), aid)
        c.print(table)

    app.out.result({"applications": aids}, human)


@command.group("files")
def files() -> None:
    """DESFire files."""


@files.command("list")
@click.option("--aid", required=True, help="Application AID, 3 bytes hex (e.g. 010203).")
@click.pass_obj
def files_list(app: AppContext, aid: str) -> None:
    """List file IDs in an application."""
    aid_bytes = from_hex(aid)
    with app.open_session() as session:
        dtx = DesfireTransport(session)
        dtx.select_application(aid_bytes)
        file_ids = dtx.file_ids()

    def human(c: Console) -> None:
        if not file_ids:
            c.print(f"No files in application {aid.upper()}.")
            return
        c.print(f"Files in {aid.upper()}: {', '.join(f'{f:02X}' for f in file_ids)}")

    app.out.result({"aid": aid.upper(), "files": [f"{f:02X}" for f in file_ids]}, human)


def _resolve_aes_key(app: AppContext, zero_key: bool, key_env: str | None) -> bytes:
    """Resolve a 16-byte AES key from --zero-key (factory default) or an env var."""
    if zero_key and key_env:
        raise click.UsageError("--zero-key and --key-env are mutually exclusive; pass only one.")
    if zero_key:
        key = bytes(16)
    elif key_env:
        value = os.environ.get(key_env)
        if not value:
            raise CryptnoxError(f"environment variable {key_env} is not set.")
        key = from_hex(value)
        if len(key) != 16:
            raise CryptnoxError("DESFire EV2 keys must be 16 bytes (AES-128).")
    else:
        raise click.UsageError("provide --zero-key (factory default) or --key-env NAME")
    app.redactor.register(key)
    return key


def _resolve_picc_key(app: AppContext, zero_key: bool, key_env: str | None) -> bytes:
    """The PICC master key from --zero-key or an env var: 16 bytes, AES-128 or 2K3DES."""
    if zero_key and key_env:
        raise click.UsageError("--zero-key and --key-env are mutually exclusive; pass only one.")
    if zero_key:
        key = bytes(16)
    elif key_env:
        value = os.environ.get(key_env)
        if not value:
            raise CryptnoxError(f"environment variable {key_env} is not set.")
        key = from_hex(value)
        if len(key) != 16:
            raise CryptnoxError("the PICC master key must be 16 bytes (AES-128 or 2K3DES).")
    else:
        raise click.UsageError("provide --zero-key (factory default) or --key-env NAME")
    app.redactor.register(key)
    return key


_PICC_KEY_TYPES = {0x00: "DES/2K3DES", 0x40: "3K3DES", 0x80: "AES"}


def _picc_key_type(dtx: DesfireTransport) -> int:
    dtx.select_application(bytes(3))  # AID 000000 = PICC (master application) level
    _settings, key_type, _max_keys = dtx.get_key_settings()
    if key_type not in (0x00, 0x80):
        kind = _PICC_KEY_TYPES.get(key_type, f"0x{key_type:02X}")
        raise CryptnoxError(f"the PICC master key is {kind}; this tool handles AES and 2K3DES.")
    return key_type


def _aid3(aid: str) -> bytes:
    aid_bytes = from_hex(aid)
    if len(aid_bytes) != 3:
        raise click.BadParameter("DESFire AID must be 3 bytes hex, e.g. 010203")
    return aid_bytes


@command.group("app")
def app_group() -> None:
    """Create / delete / select DESFire applications."""


@app_group.command("create")
@click.option("--aid", required=True, help="New application AID, 3 bytes hex.")
@click.option("--keys", "num_keys", default=3, show_default=True, type=int)
@click.option("--key-type", default="aes", show_default=True, help="Only 'aes' is supported.")
@click.pass_obj
def app_create(app: AppContext, aid: str, num_keys: int, key_type: str) -> None:
    """Create an application (AES keys; new keys default to all-zero)."""
    if key_type.lower() != "aes":
        raise click.BadParameter("only AES applications are supported (no legacy DES/3DES)")
    aid_bytes = _aid3(aid)
    app.out.warn("this modifies the DESFire file system.")
    if not app.yes and not click.confirm(f"Create application {aid.upper()}?", default=False):
        raise click.Abort()
    with app.open_session() as session:
        DesfireTransport(session).create_application(aid_bytes, num_keys=num_keys)
    app.out.result(
        {"aid": aid.upper(), "created": True, "keys": num_keys, "key_type": "AES"},
        lambda c: c.print(
            f"[green]Created application {aid.upper()}[/green] ({num_keys} AES keys)."
        ),
    )


def _check_application_gone(dtx: DesfireTransport, aid: str, aid_bytes: bytes) -> None:
    """Select the AID after DeleteApplication; the card must not find it."""
    status, _ = dtx.raw_command(df.CMD_SELECT_APPLICATION, aid_bytes, context="SelectApplication")
    if status == df.STATUS_OK:
        raise CryptnoxError(
            f"DeleteApplication: the card answered OK, but application {aid.upper()} still "
            "selects, so it was not deleted."
        )
    if status != df.STATUS_APPLICATION_NOT_FOUND:
        raise df.DesfireError(status, "SelectApplication")


@app_group.command("delete")
@click.option("--aid", required=True, help="Application AID, 3 bytes hex.")
@click.option("--key-no", default=0, show_default=True, type=int, help="App master key number.")
@click.option(
    "--zero-key",
    is_flag=True,
    help="Authenticate with the all-zero AES key (publicly known factory default) first.",
)
@click.option("--key-env", help="Authenticate with the AES key from this env var (hex).")
@click.pass_obj
def app_delete(app: AppContext, aid: str, key_no: int, zero_key: bool, key_env: str | None) -> None:
    """Delete an application and ALL its files (authenticates first if a key is given)."""
    aid_bytes = _aid3(aid)
    app.out.warn(
        f"this permanently deletes application {aid.upper()} and all its files. The card "
        "does not return the memory they used; only `mifare format` frees it."
    )
    if not app.yes and not click.confirm(f"Delete application {aid.upper()}?", default=False):
        raise click.Abort()
    with app.open_session() as session:
        dtx = DesfireTransport(session)
        if zero_key or key_env:
            key = _resolve_aes_key(app, zero_key, key_env)
            dtx.select_application(aid_bytes)
            ev2 = authenticate_ev2_first(dtx, key_no, key)
            # Deleting the selected app ends the session; the OK reply carries no MAC.
            command_macked(
                dtx,
                ev2,
                df.CMD_DELETE_APPLICATION,
                bytes(aid_bytes),
                context="DeleteApplication",
                terminates_session=True,
            )
        else:
            dtx.delete_application(aid_bytes)
        # The OK carries no MAC, so check the application is gone before reporting it.
        _check_application_gone(dtx, aid, aid_bytes)
    app.out.result(
        {"aid": aid.upper(), "deleted": True},
        lambda c: c.print(f"[green]Deleted application {aid.upper()}.[/green]"),
    )


@command.group("keys")
def keys_group() -> None:
    """DESFire key operations."""


@keys_group.command("authenticate")
@click.option("--aid", required=True, help="Application AID, 3 bytes hex.")
@click.option("--key-no", default=0, show_default=True, type=int)
@click.option(
    "--zero-key", is_flag=True, help="Use the all-zero AES key (publicly known factory default)."
)
@click.option("--key-env", help="Environment variable holding the AES key (hex).")
@click.pass_obj
def keys_authenticate(
    app: AppContext, aid: str, key_no: int, zero_key: bool, key_env: str | None
) -> None:
    """AuthenticateEV2First with an AES key (proves the key and the session crypto)."""
    aid_bytes = _aid3(aid)
    key = _resolve_aes_key(app, zero_key, key_env)
    with app.open_session() as session:
        dtx = DesfireTransport(session)
        dtx.select_application(aid_bytes)
        ev2 = authenticate_ev2_first(dtx, key_no, key)
    app.out.result(
        {"aid": aid.upper(), "key_no": key_no, "authenticated": True, "ti": ev2.ti.hex().upper()},
        lambda c: c.print(
            f"[green]EV2 authentication OK[/green] (key {key_no}, TI {ev2.ti.hex().upper()})."
        ),
    )


@keys_group.command("change")
@click.option("--aid", required=True, help="Application AID, 3 bytes hex.")
@click.option("--key-no", default=0, show_default=True, type=int, help="Key number to change.")
@click.option(
    "--zero-key",
    is_flag=True,
    help="CURRENT value of the target key is all-zero (publicly known factory default).",
)
@click.option("--key-env", help="Env var with the CURRENT value of the target key (hex).")
@click.option("--new-key-env", required=True, help="Env var with the NEW 16-byte AES key (hex).")
@click.option("--key-version", default=0, show_default=True, type=int)
@click.option(
    "--auth-key-no",
    type=int,
    default=None,
    help="Cross-key change: authenticate with THIS key (e.g. 0, the app master) instead.",
)
@click.option(
    "--auth-zero-key",
    is_flag=True,
    help="Cross-key: the auth key is all-zero (publicly known factory default).",
)
@click.option("--auth-key-env", help="Cross-key: env var with the auth key (hex).")
@click.pass_obj
def keys_change(
    app: AppContext,
    aid: str,
    key_no: int,
    zero_key: bool,
    key_env: str | None,
    new_key_env: str,
    key_version: int,
    auth_key_no: int | None,
    auth_zero_key: bool,
    auth_key_env: str | None,
) -> None:
    """Change a DESFire AES key.

    Same-key (default): authenticate with the key being changed; pass its current value
    via --zero-key/--key-env. Cross-key: authenticate with a different key
    (--auth-key-no plus --auth-zero-key/--auth-key-env, typically the app master key 0)
    while --zero-key/--key-env give the CURRENT value of the target key - the card needs
    it to recover and CRC-check the new key (a wrong value is cleanly rejected).
    """
    aid_bytes = _aid3(aid)
    current = _resolve_aes_key(app, zero_key, key_env)
    new_value = os.environ.get(new_key_env)
    if not new_value:
        raise CryptnoxError(f"environment variable {new_key_env} is not set.")
    new_key = from_hex(new_value)
    if len(new_key) != 16:
        raise CryptnoxError("new AES key must be 16 bytes (AES-128).")
    app.redactor.register(new_key)
    cross = auth_key_no is not None and auth_key_no != key_no
    if (auth_zero_key or auth_key_env) and not cross:
        raise click.UsageError(
            "--auth-* options need --auth-key-no set to a key other than --key-no "
            "(that is what makes it a cross-key change)."
        )
    auth_key = None
    if cross:
        if not (auth_zero_key or auth_key_env):
            raise click.UsageError(
                "cross-key change needs --auth-zero-key or --auth-key-env "
                "(the key you authenticate with)."
            )
        auth_key = _resolve_aes_key(app, auth_zero_key, auth_key_env)
    app.out.warn(
        f"changing key {key_no} of {aid.upper()} - keep the new key safe; a lost/wrong key "
        "can lock the application (recoverable only via the PICC master key)."
    )
    if not app.yes and not click.confirm("Proceed with the key change?", default=False):
        raise click.Abort()
    with app.open_session() as session:
        dtx = DesfireTransport(session)
        dtx.select_application(aid_bytes)
        if cross and auth_key is not None and auth_key_no is not None:
            ev2 = authenticate_ev2_first(dtx, auth_key_no, auth_key)
            change_key_cross(dtx, ev2, key_no, new_key, current, key_version=key_version)
        else:
            ev2 = authenticate_ev2_first(dtx, key_no, current)
            change_key_same(dtx, ev2, key_no, new_key, key_version=key_version)
            # The card's OK to this ChangeKey carries no MAC, so only the new key proves it.
            try:
                authenticate_ev2_first(dtx, key_no, new_key)
            except (df.DesfireError, Ev2Error) as exc:
                raise Ev2Error(
                    "ChangeKey: the card answered OK, but the new key does not authenticate; "
                    f"key {key_no} may still hold its old value."
                ) from exc
    app.out.result(
        {
            "aid": aid.upper(),
            "key_no": key_no,
            "changed": True,
            "mode": "cross" if cross else "same",
            "auth_key_no": auth_key_no if cross else key_no,
        },
        lambda c: c.print(
            f"[green]Changed key {key_no}[/green] of {aid.upper()} "
            + (
                f"(cross-key; authenticated with key {auth_key_no}). "
                "Re-authenticate with the new key now."
                if cross
                else "(same-key); the new key authenticates."
            )
        ),
    )


@files.command("create-standard")
@click.option("--aid", required=True, help="Application AID, 3 bytes hex.")
@click.option("--file-id", required=True, type=str, help="File number, hex (e.g. 01).")
@click.option("--size", required=True, type=int, help="File size in bytes.")
@click.option("--full", is_flag=True, help="CommMode.FULL (encrypted); key-0 for read+write.")
@click.pass_obj
def files_create_standard(app: AppContext, aid: str, file_id: str, size: int, full: bool) -> None:
    """Create a standard data file. Default: MAC comm, free read / key-0 write.
    With --full: encrypted (FULL) comm, key-0 for both read and write."""
    aid_bytes = _aid3(aid)
    file_no = int(file_id, 16)
    comm, access = (df.COMM_FULL, 0x0000) if full else (df.COMM_MAC, df.READ_FREE_REST_KEY_0)
    app.out.warn("this modifies the DESFire file system.")
    if not app.yes and not click.confirm(
        f"Create file {file_no:02X} ({size} B) in {aid.upper()}?", default=False
    ):
        raise click.Abort()
    with app.open_session() as session:
        dtx = DesfireTransport(session)
        dtx.select_application(aid_bytes)
        dtx.create_std_data_file(file_no, size, comm=comm, access=access)
    mode = "FULL/encrypted, key-0 r+w" if full else "free read, key-0 wr"
    app.out.result(
        {"aid": aid.upper(), "file": f"{file_no:02X}", "size": size, "full": full, "created": True},
        lambda c: c.print(
            f"[green]Created standard file {file_no:02X}[/green] ({size} B, {mode})."
        ),
    )


@command.command("write")
@click.option("--aid", required=True, help="Application AID, 3 bytes hex.")
@click.option("--file-id", required=True, type=str, help="File number, hex.")
@click.option("--in", "in_", type=click.Path(exists=True, dir_okay=False), help="Data file.")
@click.option("--data", "data_hex", help="Inline data as hex (alternative to --in).")
@click.option("--offset", default=0, show_default=True, type=int)
@click.option("--full", is_flag=True, help="CommMode.FULL (encrypt the data on the wire).")
@click.option("--key-no", default=0, show_default=True, type=int)
@click.option(
    "--zero-key", is_flag=True, help="Use the all-zero AES key (publicly known factory default)."
)
@click.option("--key-env", help="Environment variable holding the AES key (hex).")
@click.pass_obj
def write(
    app: AppContext,
    aid: str,
    file_id: str,
    in_: str | None,
    data_hex: str | None,
    offset: int,
    full: bool,
    key_no: int,
    zero_key: bool,
    key_env: str | None,
) -> None:
    """Write data to a file (EV2-authenticated). MACed by default, encrypted with --full."""
    if bool(in_) == bool(data_hex):
        raise click.UsageError("provide exactly one of --in or --data")
    payload = Path(in_).read_bytes() if in_ else from_hex(data_hex or "")
    aid_bytes = _aid3(aid)
    file_no = int(file_id, 16)
    key = _resolve_aes_key(app, zero_key, key_env)
    app.out.warn(f"this overwrites data in file {file_no:02X} of {aid.upper()} on the card.")
    if not app.yes and not click.confirm(
        f"Write {len(payload)} bytes to file {file_no:02X} at offset {offset}?", default=False
    ):
        raise click.Abort()
    with app.open_session() as session:
        dtx = DesfireTransport(session)
        dtx.select_application(aid_bytes)
        ev2 = authenticate_ev2_first(dtx, key_no, key)
        header = dtx.data_header(file_no, offset, len(payload))
        if full:
            command_full(
                dtx,
                ev2,
                df.CMD_WRITE_DATA,
                header=header,
                plaintext=payload,
                context="WriteData (FULL)",
            )
        else:
            # Large payloads are split automatically (0x91AF chaining) by command_macked.
            command_macked(dtx, ev2, df.CMD_WRITE_DATA, header + payload, context="WriteData")
    app.out.result(
        {
            "aid": aid.upper(),
            "file": f"{file_no:02X}",
            "written": len(payload),
            "offset": offset,
            "full": full,
        },
        lambda c: c.print(
            f"[green]Wrote {len(payload)} bytes[/green] to file {file_no:02X} "
            f"({'EV2 encrypted' if full else 'EV2 MACed'})."
        ),
    )


@command.command("read")
@click.option("--aid", required=True, help="Application AID, 3 bytes hex.")
@click.option("--file-id", required=True, type=str, help="File number, hex.")
@click.option("--offset", default=0, show_default=True, type=int)
@click.option("--length", default=0, show_default=True, type=int, help="0 = whole file.")
@click.option("--out", "out_", type=click.Path(dir_okay=False), help="Write bytes to FILE.")
@click.option("--full", is_flag=True, help="CommMode.FULL (decrypt); needs a key and --length.")
@click.option("--key-no", default=0, show_default=True, type=int)
@click.option(
    "--zero-key",
    is_flag=True,
    help="Use the all-zero AES key (publicly known factory default; FULL only).",
)
@click.option("--key-env", help="Env var holding the AES key (FULL only).")
@click.pass_obj
def read(
    app: AppContext,
    aid: str,
    file_id: str,
    offset: int,
    length: int,
    out_: str | None,
    full: bool,
    key_no: int,
    zero_key: bool,
    key_env: str | None,
) -> None:
    """Read data from a file. Plain by default (free-read files); --full decrypts (EV2)."""
    aid_bytes = _aid3(aid)
    file_no = int(file_id, 16)
    if full and length <= 0:
        raise click.UsageError("--full requires --length (the number of bytes to read).")
    with app.open_session() as session:
        dtx = DesfireTransport(session)
        dtx.select_application(aid_bytes)
        if full:
            key = _resolve_aes_key(app, zero_key, key_env)
            ev2 = authenticate_ev2_first(dtx, key_no, key)
            data = command_full(
                dtx,
                ev2,
                df.CMD_READ_DATA,
                header=dtx.data_header(file_no, offset, length),
                response_len=length,
                context="ReadData (FULL)",
            )
        else:
            data = dtx.read_data_plain(file_no, offset, length)
    if out_:
        Path(out_).write_bytes(data)
    # Parity with `piv objects read`: pass read-back bytes through the redactor so a
    # registered secret never echoes to stdout/JSON (file content is otherwise non-secret).
    shown_hex = None if out_ else app.redactor.mask(data.hex().upper())
    payload = {
        "aid": aid.upper(),
        "file": f"{file_no:02X}",
        "length": len(data),
        "out": out_,
        "hex": shown_hex,
    }
    app.out.result(
        payload,
        lambda c: c.print(
            f"[green]Read {len(data)} bytes -> {out_}[/green]"
            if out_
            else f"file {file_no:02X} ({len(data)} B): {shown_hex}"
        ),
    )


@command.command("format")
@click.option("--key-no", default=0, show_default=True, type=int, help="PICC master key number.")
@click.option(
    "--zero-key",
    is_flag=True,
    help="PICC master key is all-zero, AES or 2K3DES (publicly known factory default).",
)
@click.option("--key-env", help="Env var with the PICC master key, AES or 2K3DES (hex).")
@click.option(
    "--i-understand-this-erases-all-applications",
    "understood",
    is_flag=True,
    help="Required for non-interactive use.",
)
@click.pass_obj
def format_command(
    app: AppContext, key_no: int, zero_key: bool, key_env: str | None, understood: bool
) -> None:
    """IRREVERSIBLY erase ALL DESFire applications and files (the PICC master key is kept)."""
    app.out.warn(
        "This ERASES every DESFire application and file on the card. "
        "The PICC master key and its settings are kept."
    )
    if not understood:
        if app.json or not sys.stdin.isatty():
            raise CryptnoxError(
                "mifare format needs --i-understand-this-erases-all-applications non-interactively."
            )
        if click.prompt("Type FORMAT-PICC to continue") != "FORMAT-PICC":
            raise click.Abort()
    key = _resolve_picc_key(app, zero_key, key_env)
    with app.open_session() as session:
        dtx = DesfireTransport(session)
        if _picc_key_type(dtx) == 0x80:
            format_picc(dtx, authenticate_ev2_first(dtx, key_no, key))
        else:
            format_picc_iso(dtx, authenticate_iso(dtx, key_no, key))
    app.out.result(
        {"formatted": True},
        lambda c: c.print(
            "[green]PICC formatted.[/green] All applications and files erased; "
            "the PICC master key is unchanged."
        ),
    )


@keys_group.command("picc-to-aes")
@click.option(
    "--zero-key",
    is_flag=True,
    help="The CURRENT 2K3DES PICC master key is all-zero (publicly known factory default).",
)
@click.option("--key-env", help="Env var with the CURRENT 2K3DES PICC master key (hex).")
@click.option("--new-key-env", help="Env var with the NEW 16-byte AES key (hex).")
@click.option(
    "--new-zero-key",
    is_flag=True,
    help="Make the new AES key all-zero (publicly known; development cards only).",
)
@click.option("--key-version", default=0, show_default=True, type=click.IntRange(0, 255))
@click.pass_obj
def keys_picc_to_aes(
    app: AppContext,
    zero_key: bool,
    key_env: str | None,
    new_key_env: str | None,
    new_zero_key: bool,
    key_version: int,
) -> None:
    """Replace a 2K3DES PICC master key with an AES-128 key.

    The AES key is what `mifare format` and the other AES commands authenticate with.
    This tool has no way back to 2K3DES.
    """
    if bool(new_key_env) == new_zero_key:
        raise click.UsageError("provide exactly one of --new-key-env NAME or --new-zero-key")
    current = _resolve_picc_key(app, zero_key, key_env)
    new_key = _resolve_aes_key(app, new_zero_key, new_key_env)
    if new_zero_key:
        app.out.warn("the new AES key is the publicly known all-zero key; anyone can use it.")
    with app.open_session() as session:
        dtx = DesfireTransport(session)
        # The new key is confirmed with AuthenticateEV2First, which EV1 does not have.
        if dtx.get_version().generation == "EV1":
            raise CryptnoxError(
                "this card's DESFire is EV1; picc-to-aes needs EV2 or later to use the new key."
            )
        if _picc_key_type(dtx) != 0x00:
            raise CryptnoxError("the PICC master key is already AES.")
        app.out.warn(
            "this replaces the PICC master key; keep the new key safe, it is needed to format "
            "the card or change its settings."
        )
        if not app.yes and not click.confirm("Replace the PICC master key?", default=False):
            raise click.Abort()
        change_picc_key_to_aes(dtx, authenticate_iso(dtx, 0, current), new_key, version=key_version)
        dtx.select_application(bytes(3))
        authenticate_ev2_first(dtx, 0, new_key)
    app.out.result(
        {"picc_master_key": "AES", "key_version": key_version, "new_key_authenticates": True},
        lambda c: c.print(
            "[green]PICC master key is now AES-128[/green]; the new key authenticates."
        ),
    )


@command.group("value")
def value_group() -> None:
    """DESFire value files (credit / debit with transactions)."""


def _comm_mode(full: bool) -> int:
    return df.COMM_FULL if full else df.COMM_MAC


@value_group.command("create")
@click.option("--aid", required=True, help="Application AID, 3 bytes hex.")
@click.option("--file-id", required=True, type=str, help="File number, hex.")
@click.option("--initial", default=0, show_default=True, type=int, help="Initial value.")
@click.option("--lower", default=0, show_default=True, type=int, help="Lower limit.")
@click.option("--upper", default=1_000_000, show_default=True, type=int, help="Upper limit.")
@click.option("--full", is_flag=True, help="CommMode.FULL (encrypted).")
@click.pass_obj
def value_create(
    app: AppContext, aid: str, file_id: str, initial: int, lower: int, upper: int, full: bool
) -> None:
    """Create a value file (comm mode MAC, or FULL with --full; key 0 for get/credit/debit)."""
    aid_bytes = _aid3(aid)
    file_no = int(file_id, 16)
    app.out.warn("this modifies the DESFire file system.")
    if not app.yes and not click.confirm(
        f"Create value file {file_no:02X} in {aid.upper()} (initial {initial})?", default=False
    ):
        raise click.Abort()
    with app.open_session() as session:
        dtx = DesfireTransport(session)
        dtx.select_application(aid_bytes)
        dtx.create_value_file(file_no, lower, upper, initial, comm=_comm_mode(full))
    app.out.result(
        {
            "aid": aid.upper(),
            "file": f"{file_no:02X}",
            "initial": initial,
            "full": full,
            "created": True,
        },
        lambda c: c.print(
            f"[green]Created value file {file_no:02X}[/green] (initial {initial}, "
            f"limits {lower}..{upper}{', FULL' if full else ''})."
        ),
    )


_COMMAND_RIGHTS = {
    df.CMD_READ_RECORDS: (df.Right.READ, df.Right.READ_WRITE),
    df.CMD_WRITE_RECORD: (df.Right.WRITE, df.Right.READ_WRITE),
    df.CMD_CLEAR_RECORD_FILE: (df.Right.READ_WRITE,),
    df.CMD_GET_VALUE: (df.Right.READ, df.Right.WRITE, df.Right.READ_WRITE),
    df.CMD_DEBIT: (df.Right.READ, df.Right.WRITE, df.Right.READ_WRITE),
    df.CMD_CREDIT: (df.Right.READ_WRITE,),
}
_SETTINGS_HIDDEN = (df.STATUS_PERMISSION_DENIED, df.STATUS_AUTHENTICATION_ERROR)


def _plain_file_access(dtx: DesfireTransport, file_no: int) -> df.FileAccess | None:
    """GetFileSettings before authenticating; ``None`` when the application hides it."""
    try:
        return dtx.file_settings(file_no)
    except df.DesfireError as exc:
        if exc.status in _SETTINGS_HIDDEN:
            return None
        raise


def _maced_file_access(
    dtx: DesfireTransport, ev2: Ev2Session, file_no: int, key_no: int
) -> df.FileAccess:
    try:
        return df.parse_file_settings(get_file_settings(dtx, ev2, file_no))
    except df.DesfireError as exc:
        if exc.status in _SETTINGS_HIDDEN:
            raise CryptnoxError(
                f"The application hides the settings of file {file_no:02X} from key {key_no}, "
                "so its communication mode is unknown. The application master key "
                "(--key-no 0) can read them."
            ) from exc
        raise


@dataclass
class _FileChannel:
    """One command's channel to one file."""

    dtx: DesfireTransport
    cmd: int
    file_no: int

    def header(self, span: tuple[int, int] | None) -> bytes:
        """The file number, then offset and length when ``span`` is given."""
        if span is None:
            return bytes([self.file_no])
        return self.dtx.data_header(self.file_no, *span)


@dataclass
class _PlainChannel(_FileChannel):
    """The command's right is free and the key does not hold it: the card talks plain,
    outside any session."""

    def send(
        self, data: bytes = b"", *, context: str, span: tuple[int, int] | None = None
    ) -> bytes:
        header = self.header(span)
        if len(header + data) > MAX_COMMAND_FRAME:
            raise CryptnoxError(
                f"{context}: in plain, at most {MAX_COMMAND_FRAME - len(header)} data bytes fit "
                f"in one frame; got {len(data)}."
            )
        return self.dtx.command(self.cmd, header + data, context=context)

    def commit(self) -> None:
        self.dtx.command(df.CMD_COMMIT_TXN, context="CommitTransaction")


@dataclass
class _SessionChannel(_FileChannel):
    """An EV2 session: the data is MACed, or encrypted on a FULL file."""

    ev2: Ev2Session
    full: bool

    def send(
        self, data: bytes = b"", *, context: str, span: tuple[int, int] | None = None
    ) -> bytes:
        header = self.header(span)
        if self.full:
            return command_full(
                self.dtx,
                self.ev2,
                self.cmd,
                header=header,
                plaintext=data,
                context=f"{context} (FULL)",
            )
        return command_macked(self.dtx, self.ev2, self.cmd, header + data, context=context)

    def commit(self) -> None:
        command_macked(self.dtx, self.ev2, df.CMD_COMMIT_TXN, context="CommitTransaction")


def _open_channel(
    dtx: DesfireTransport, aid_bytes: bytes, file_no: int, key_no: int, key: bytes, cmd: int
) -> _PlainChannel | _SessionChannel:
    rights = _COMMAND_RIGHTS[cmd]
    access = _plain_file_access(dtx, file_no)
    if access is not None and access.free_for(key_no, *rights):
        return _PlainChannel(dtx, cmd, file_no)
    ev2 = authenticate_ev2_first(dtx, key_no, key)
    if access is None:
        access = _maced_file_access(dtx, ev2, file_no, key_no)
        if access.free_for(key_no, *rights):
            dtx.select_application(aid_bytes)  # a session refuses a plain commit; this ends it
            return _PlainChannel(dtx, cmd, file_no)
    return _SessionChannel(dtx, cmd, file_no, ev2, access.full)


@contextlib.contextmanager
def _file_channel(
    app: AppContext,
    aid: str,
    file_no: int,
    key_no: int,
    zero_key: bool,
    key_env: str | None,
    *,
    cmd: int,
) -> Iterator[_PlainChannel | _SessionChannel]:
    """Select the application and open a channel for ``cmd`` on the file."""
    aid_bytes = _aid3(aid)
    key = _resolve_aes_key(app, zero_key, key_env)
    with app.open_session() as session:
        dtx = DesfireTransport(session)
        dtx.select_application(aid_bytes)
        yield _open_channel(dtx, aid_bytes, file_no, key_no, key, cmd)


@value_group.command("get")
@click.option("--aid", required=True, help="Application AID, 3 bytes hex.")
@click.option("--file-id", required=True, type=str, help="File number, hex.")
@click.option("--key-no", default=0, show_default=True, type=int)
@click.option(
    "--zero-key", is_flag=True, help="Use the all-zero AES key (publicly known factory default)."
)
@click.option("--key-env", help="Env var holding the AES key (hex).")
@click.pass_obj
def value_get(
    app: AppContext, aid: str, file_id: str, key_no: int, zero_key: bool, key_env: str | None
) -> None:
    """Read a value file's current value (EV2 MACed, or decrypted when the file is FULL)."""
    file_no = int(file_id, 16)
    with _file_channel(
        app, aid, file_no, key_no, zero_key, key_env, cmd=df.CMD_GET_VALUE
    ) as channel:
        data = channel.send(context="GetValue")
    value = df.parse_value(data)
    app.out.result(
        {"aid": aid.upper(), "file": f"{file_no:02X}", "value": value},
        lambda c: c.print(f"value file {file_no:02X}: [bold]{value}[/bold]"),
    )


def _credit_debit(app, aid, file_id, amount, key_no, zero_key, key_env, *, cmd, verb):
    file_no = int(file_id, 16)
    with _file_channel(app, aid, file_no, key_no, zero_key, key_env, cmd=cmd) as channel:
        channel.send(amount.to_bytes(4, "little", signed=True), context=verb)
        channel.commit()
    app.out.result(
        {"aid": aid.upper(), "file": f"{file_no:02X}", verb.lower(): amount, "committed": True},
        lambda c: c.print(
            f"[green]{verb} {amount}[/green] on value file {file_no:02X} (committed)."
        ),
    )


@value_group.command("credit")
@click.option("--aid", required=True, help="Application AID, 3 bytes hex.")
@click.option("--file-id", required=True, type=str, help="File number, hex.")
@click.option("--amount", required=True, type=int, help="Amount to add.")
@click.option("--key-no", default=0, show_default=True, type=int)
@click.option(
    "--zero-key", is_flag=True, help="Use the all-zero AES key (publicly known factory default)."
)
@click.option("--key-env", help="Env var holding the AES key (hex).")
@click.pass_obj
def value_credit(app, aid, file_id, amount, key_no, zero_key, key_env):
    """Credit (add to) a value file, then commit the transaction."""
    _credit_debit(
        app, aid, file_id, amount, key_no, zero_key, key_env, cmd=df.CMD_CREDIT, verb="Credit"
    )


@value_group.command("debit")
@click.option("--aid", required=True, help="Application AID, 3 bytes hex.")
@click.option("--file-id", required=True, type=str, help="File number, hex.")
@click.option("--amount", required=True, type=int, help="Amount to subtract.")
@click.option("--key-no", default=0, show_default=True, type=int)
@click.option(
    "--zero-key", is_flag=True, help="Use the all-zero AES key (publicly known factory default)."
)
@click.option("--key-env", help="Env var holding the AES key (hex).")
@click.pass_obj
def value_debit(app, aid, file_id, amount, key_no, zero_key, key_env):
    """Debit (subtract from) a value file, then commit the transaction."""
    _credit_debit(
        app, aid, file_id, amount, key_no, zero_key, key_env, cmd=df.CMD_DEBIT, verb="Debit"
    )


@command.group("record")
def record_group() -> None:
    """DESFire record files (linear / cyclic)."""


@record_group.command("create")
@click.option("--aid", required=True, help="Application AID, 3 bytes hex.")
@click.option("--file-id", required=True, type=str, help="File number, hex.")
@click.option("--record-size", required=True, type=int, help="Bytes per record.")
@click.option("--max-records", required=True, type=int, help="Max records (cyclic keeps 1 spare).")
@click.option("--cyclic", is_flag=True, help="Cyclic (ring) instead of linear.")
@click.option("--full", is_flag=True, help="CommMode.FULL (encrypted).")
@click.pass_obj
def record_create(
    app: AppContext,
    aid: str,
    file_id: str,
    record_size: int,
    max_records: int,
    cyclic: bool,
    full: bool,
) -> None:
    """Create a record file (comm mode MAC, or FULL with --full; key 0 for write and read)."""
    aid_bytes = _aid3(aid)
    file_no = int(file_id, 16)
    kind = "cyclic" if cyclic else "linear"
    app.out.warn("this modifies the DESFire file system.")
    if not app.yes and not click.confirm(
        f"Create {kind} record file {file_no:02X} ({max_records}x{record_size}B)?", default=False
    ):
        raise click.Abort()
    with app.open_session() as session:
        dtx = DesfireTransport(session)
        dtx.select_application(aid_bytes)
        comm = _comm_mode(full)
        dtx.create_record_file(file_no, record_size, max_records, cyclic=cyclic, comm=comm)
    app.out.result(
        {
            "aid": aid.upper(),
            "file": f"{file_no:02X}",
            "kind": kind,
            "record_size": record_size,
            "max_records": max_records,
            "full": full,
            "created": True,
        },
        lambda c: c.print(
            f"[green]Created {kind} record file {file_no:02X}[/green] "
            f"({max_records} x {record_size} B{', FULL' if full else ''})."
        ),
    )


@record_group.command("write")
@click.option("--aid", required=True, help="Application AID, 3 bytes hex.")
@click.option("--file-id", required=True, type=str, help="File number, hex.")
@click.option("--in", "in_", type=click.Path(exists=True, dir_okay=False), help="Record data file.")
@click.option("--data", "data_hex", help="Inline record data as hex.")
@click.option("--key-no", default=0, show_default=True, type=int)
@click.option(
    "--zero-key", is_flag=True, help="Use the all-zero AES key (publicly known factory default)."
)
@click.option("--key-env", help="Env var holding the AES key (hex).")
@click.pass_obj
def record_write(
    app: AppContext,
    aid: str,
    file_id: str,
    in_: str | None,
    data_hex: str | None,
    key_no: int,
    zero_key: bool,
    key_env: str | None,
) -> None:
    """Append a record (EV2 MACed, or encrypted when the file is FULL) and commit."""
    if bool(in_) == bool(data_hex):
        raise click.UsageError("provide exactly one of --in or --data")
    payload = Path(in_).read_bytes() if in_ else from_hex(data_hex or "")
    file_no = int(file_id, 16)
    with _file_channel(
        app, aid, file_no, key_no, zero_key, key_env, cmd=df.CMD_WRITE_RECORD
    ) as channel:
        channel.send(payload, context="WriteRecord", span=(0, len(payload)))
        channel.commit()
    app.out.result(
        {"aid": aid.upper(), "file": f"{file_no:02X}", "written": len(payload), "committed": True},
        lambda c: c.print(
            f"[green]Wrote a {len(payload)}-byte record[/green] to {file_no:02X} (committed)."
        ),
    )


@record_group.command("read")
@click.option("--aid", required=True, help="Application AID, 3 bytes hex.")
@click.option("--file-id", required=True, type=str, help="File number, hex.")
@click.option("--count", default=0, show_default=True, type=int, help="Records to read (0 = all).")
@click.option("--offset", default=0, show_default=True, type=int, help="Record offset.")
@click.option("--key-no", default=0, show_default=True, type=int)
@click.option(
    "--zero-key", is_flag=True, help="Use the all-zero AES key (publicly known factory default)."
)
@click.option("--key-env", help="Env var holding the AES key (hex).")
@click.pass_obj
def record_read(
    app: AppContext,
    aid: str,
    file_id: str,
    count: int,
    offset: int,
    key_no: int,
    zero_key: bool,
    key_env: str | None,
) -> None:
    """Read records (EV2 MACed, or decrypted when the file is FULL)."""
    file_no = int(file_id, 16)
    with _file_channel(
        app, aid, file_no, key_no, zero_key, key_env, cmd=df.CMD_READ_RECORDS
    ) as channel:
        data = channel.send(context="ReadRecords", span=(offset, count))
    app.out.result(
        {
            "aid": aid.upper(),
            "file": f"{file_no:02X}",
            "length": len(data),
            "hex": app.redactor.mask(data.hex().upper()),
        },
        lambda c: c.print(
            f"records of {file_no:02X} ({len(data)} B): {app.redactor.mask(data.hex().upper())}"
        ),
    )


@record_group.command("clear")
@click.option("--aid", required=True, help="Application AID, 3 bytes hex.")
@click.option("--file-id", required=True, type=str, help="File number, hex.")
@click.option("--key-no", default=0, show_default=True, type=int)
@click.option(
    "--zero-key", is_flag=True, help="Use the all-zero AES key (publicly known factory default)."
)
@click.option("--key-env", help="Env var holding the AES key (hex).")
@click.pass_obj
def record_clear(
    app: AppContext, aid: str, file_id: str, key_no: int, zero_key: bool, key_env: str | None
) -> None:
    """Clear all records and commit."""
    file_no = int(file_id, 16)
    app.out.warn(f"this permanently erases ALL records in file {file_no:02X} of {aid.upper()}.")
    if not app.yes and not click.confirm(f"Clear record file {file_no:02X}?", default=False):
        raise click.Abort()
    with _file_channel(
        app, aid, file_no, key_no, zero_key, key_env, cmd=df.CMD_CLEAR_RECORD_FILE
    ) as channel:
        channel.send(context="ClearRecordFile")
        channel.commit()
    app.out.result(
        {"aid": aid.upper(), "file": f"{file_no:02X}", "cleared": True},
        lambda c: c.print(f"[green]Cleared record file {file_no:02X}[/green] (committed)."),
    )


@command.group("sdm")
def sdm_group() -> None:
    """DESFire EV3 Secure Dynamic Messaging (SDM / SUN) - per NXP AN12196.

    Configures a free-read NDEF file so the card mirrors an encrypted UID + read counter
    and an SDMMAC into its URL on every read; `sdm read` decrypts and verifies them. The
    application must already exist with at least 3 AES keys (SDM uses key 2 to encrypt the
    PICCData and key 1 for the MAC); on a fresh app those keys are all-zero.
    """


def _require_sdm(dtx: DesfireTransport) -> None:
    version = dtx.get_version()
    if version.generation in ("EV1", "EV2"):
        raise CryptnoxError(
            f"this card's DESFire is {version.generation} (software version "
            f"{version.sw_major}.{version.sw_minor}); Secure Dynamic Messaging needs "
            "DESFire EV3."
        )


@sdm_group.command("setup")
@click.option("--aid", required=True, help="Application AID, 3 bytes hex (app needs >=3 keys).")
@click.option("--file-id", required=True, type=str, help="File number, hex (e.g. 02).")
@click.option("--url", default="https://cryptnox.example/t", show_default=True)
@click.option(
    "--zero-key",
    is_flag=True,
    help="App master key 0 is the all-zero AES key (publicly known factory default).",
)
@click.option("--key-env", help="Env var holding the app master key 0 AES key (hex).")
@click.pass_obj
def sdm_setup(
    app: AppContext, aid: str, file_id: str, url: str, zero_key: bool, key_env: str | None
) -> None:
    """Create an SDM-enabled file, write its NDEF URL template, and configure SDM (EV3 only).

    Everything goes in under the application master key (key 0): pass --zero-key (the
    publicly known factory default of a fresh application) or --key-env NAME. Afterwards only
    that key can create or delete files in the application.
    """
    aid_bytes = _aid3(aid)
    file_no = int(file_id, 16)
    if not 0 <= file_no <= 0x1F:
        raise click.BadParameter("file number is 00 to 1F", param_hint="--file-id")
    key = _resolve_aes_key(app, zero_key, key_env)
    prefix = (url + "?picc=").encode()
    picc_off = len(prefix)
    sep = b"&c="
    mac_off = picc_off + 32 + len(sep)  # PICCData mirror is 32 ASCII hex chars
    template = prefix + b"0" * 32 + sep + b"0" * 16  # CMAC mirror is 16 ASCII hex chars
    size = max(len(template), 96)

    def le3(n: int) -> bytes:
        return n.to_bytes(3, "little")

    with app.open_session() as session:
        dtx = DesfireTransport(session)
        _require_sdm(dtx)
        app.out.warn(
            "creates + configures an SDM file (EV3); needs an app with >=3 AES keys. Then only "
            "the application master key can create or delete files in the application."
        )
        if not app.yes and not click.confirm(
            f"Set up SDM on file {file_no:02X} of {aid.upper()}?", default=False
        ):
            raise click.Abort()
        dtx.select_application(aid_bytes)
        _require_free_file_number(dtx, file_no)
        # A wrong key stops here, before anything on the card changes.
        ev2 = authenticate_ev2_first(dtx, 0, key)
        cleared = _prepare_sdm_application(dtx, ev2, aid)
        # NXP AN12196 rights, set at creation so only key 0 can ever write the file.
        access = df.READ_FREE_REST_KEY_0
        settings = (
            bytes([0x40])
            + access.to_bytes(2, "little")
            + bytes([0xC1, 0xF1, 0x21])
            + le3(picc_off)
            + le3(mac_off)
            + le3(mac_off)
        )
        created = False
        try:
            # SDM is set only at creation; MAC mode guards the template once key 0 is secret.
            create_std_data_file(dtx, ev2, file_no, size, comm=df.COMM_MAC, access=access, sdm=True)
            created = True
            command_macked(
                dtx,
                ev2,
                df.CMD_WRITE_DATA,
                DesfireTransport.data_header(file_no, 0, len(template)) + template,
                context="WriteData (SDM template)",
            )
            change_file_settings(dtx, ev2, file_no, settings, context="ChangeFileSettings SDM")
        except CryptnoxError:
            _warn_what_is_left(app, aid, file_no, cleared=cleared, created=created)
            raise
    lines = [
        f"[green]SDM configured[/green] on file {file_no:02X} of {aid.upper()}.",
        f"  template: {escape(template.decode())}",
        "  only the application master key can create or delete files in the application",
    ]
    if zero_key:
        lines.append("  key 0 is still the all-zero factory key: change it before deployment")
    app.out.result(
        {"aid": aid.upper(), "file": f"{file_no:02X}", "sdm": True, "template": template.decode()},
        lambda c: c.print("\n".join(lines)),
    )


def _require_free_file_number(dtx: DesfireTransport, file_no: int) -> None:
    """A taken number would fail only after the application's key settings changed."""
    try:
        taken = dtx.file_ids()
    except df.DesfireError as exc:
        if exc.status in _SETTINGS_HIDDEN:
            return  # the application hides its file list; the create reports the clash
        raise
    if file_no in taken:
        raise CryptnoxError(
            f"File {file_no:02X} already exists in this application; pick a free --file-id."
        )


def _warn_what_is_left(app: AppContext, aid: str, file_no: int, *, cleared: bool, created: bool):
    """A stopped setup can leave changes that only key 0 can undo, so say which."""
    if created:
        app.out.warn(
            f"file {file_no:02X} in {aid.upper()} is only partly set up, and only key 0 can "
            "delete it: remove the application with `mifare app delete` and --key-env (or "
            "--zero-key), then set it up again."
        )
    elif cleared:
        app.out.warn(
            f"free create/delete in {aid.upper()} is now cleared and no file was made: run "
            "sdm setup again, with a free --file-id if the number was taken."
        )


def _prepare_sdm_application(dtx: DesfireTransport, ev2: Ev2Session, aid: str) -> bool:
    """Before the SDM file exists: make sure the application has SDM's keys 1 and 2, and
    leave creating and deleting files to its master key, so only key 0 can delete and
    recreate the file. True when this cleared free create/delete."""
    key_settings = get_key_settings(dtx, ev2)
    if key_settings.max_keys < 3:
        raise CryptnoxError(
            f"Application {aid.upper()} has {key_settings.max_keys} key(s); SDM uses keys 1 "
            "and 2, so it needs at least 3."
        )
    settings = key_settings.settings
    if not settings & df.KeySetting.FREE_CREATE_DELETE:
        return False
    if not settings & df.KeySetting.SETTINGS_CHANGEABLE:
        raise CryptnoxError(
            f"Application {aid.upper()} lets anyone create and delete files, and its key "
            f"settings (0x{settings:02X}) cannot change, so the SDM file could be deleted and "
            "replaced without a key."
        )
    change_key_settings(dtx, ev2, settings & ~int(df.KeySetting.FREE_CREATE_DELETE))
    return True


@sdm_group.command("read")
@click.option("--aid", required=True, help="Application AID, 3 bytes hex.")
@click.option("--file-id", required=True, type=str, help="File number, hex.")
@click.pass_obj
def sdm_read(app: AppContext, aid: str, file_id: str) -> None:
    """Free-read the SDM file; decrypt the mirrored PICCData and verify the SDMMAC (AN12196).

    Verification assumes the SDM keys (app keys 2 and 1) still hold their all-zero value,
    the publicly known factory default of a fresh application. A tag whose SDM keys were
    rotated fails this check while being perfectly genuine.
    """
    import re

    aid_bytes = _aid3(aid)
    file_no = int(file_id, 16)
    with app.open_session() as session:
        dtx = DesfireTransport(session)
        _require_sdm(dtx)
        dtx.select_application(aid_bytes)
        # The unused end of the file reads back as NULs.
        text = dtx.read_data_plain(file_no, 0, 0).rstrip(b"\x00").decode("ascii", "replace")
    m_picc = re.search(r"picc=([0-9A-Fa-f]{32})", text)
    m_cmac = re.search(r"&c=([0-9A-Fa-f]{16})", text)
    if not (m_picc and m_cmac):
        raise CryptnoxError("no SDM mirrors (picc=/&c=) found in the file - is SDM configured?")
    zero = bytes(16)  # SDM keys are app keys 2/1, all-zero on a fresh app
    uid, ctr = sdm_decrypt_picc(zero, bytes.fromhex(m_picc.group(1)))
    valid = sdm_file_read_mac(zero, uid, ctr, b"") == bytes.fromhex(m_cmac.group(1))
    payload = {
        "url": text,
        "uid": uid.hex().upper(),
        "read_counter": ctr,
        "sdmmac_valid": valid,
        "keys_assumed": "all-zero factory default (app keys 2/1)",
    }

    def human(c: Console) -> None:
        c.print(f"NDEF: {escape_untrusted(text)}")
        c.print(f"  decrypted UID: {uid.hex().upper()}")
        c.print(f"  read counter:  {ctr}")
        if valid:
            c.print("  SDMMAC: [green]verified[/green] (with the all-zero factory default keys)")
        else:
            c.print(
                "  SDMMAC: [red]did not verify with the all-zero factory default keys[/red]\n"
                "  a tag whose SDM keys were rotated fails this check while being genuine\n"
                "  (the decrypted UID and counter above are then garbage as well)."
            )

    app.out.result(payload, human)
