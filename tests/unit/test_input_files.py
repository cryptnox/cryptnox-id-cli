# SPDX-FileCopyrightText: 2026 Cryptnox SA
# SPDX-License-Identifier: LGPL-3.0-only OR LicenseRef-Commercial

"""Input files: one that cannot be read, or is not UTF-8 text, stops the command cleanly."""

from __future__ import annotations

import os
import stat
import sys

import pytest
from _cardfakes import needs_posix_user, run, self_signed_der

GIVEN_CERT = "<a certificate file>"
SIGNING = ["--slot", "9C", "--subject", "CN=x"]
MIFARE = ["--aid", "010203", "--file-id", "01"]
UTF16 = b"\xff\xfe" + '["00A4040000"]'.encode("utf-16-le")
needs_socket_files = pytest.mark.skipif(
    not sys.platform.startswith("linux"), reason="needs a socket file made with mknod"
)


def _option(command, option, *rest):
    return pytest.param(command, option, list(rest), id=" ".join([*command, option or "PATH"]))


INPUT_OPTIONS = [
    _option(["apdu", "transcript"], "--file"),
    _option(["piv", "verify-attestation"], "--csr"),
    _option(["piv", "perso", "import-key"], "--key", "--slot", "9C"),
    _option(["piv", "perso", "import-p12"], "--p12", "--slot", "9C"),
    _option(["piv", "perso", "generate-csr"], "--public-key", *SIGNING),
    _option(["piv", "perso", "self-sign-cert"], "--public-key", *SIGNING),
    _option(["piv", "perso", "import-cert"], "--cert", "--slot", "9C"),
    _option(["piv", "perso", "import-cert"], "--csr", "--slot", "9C", "--cert", GIVEN_CERT),
    _option(["piv", "perso", "write-object"], "--file", "--object", "chuid"),
    _option(["piv", "perso", "load-config"], "--file"),
    _option(["mifare", "write"], "--in", *MIFARE),
    _option(["mifare", "record", "write"], "--in", *MIFARE),
    _option(["remote", "key-sheet"], None),
]


@needs_socket_files
@pytest.mark.parametrize(("command", "option", "rest"), INPUT_OPTIONS)
@pytest.mark.xfail(
    strict=True,
    raises=AssertionError,
    reason="an input file that cannot be read ends in a traceback",
)
def test_every_input_file_that_cannot_be_read_stops_the_command(
    no_card, tmp_path, command, option, rest
):
    sock = tmp_path / "in.sock"
    os.mknod(sock, stat.S_IFSOCK | 0o600)
    cert = tmp_path / "cert.der"
    cert.write_bytes(self_signed_der("given"))
    rest = [str(cert) if arg == GIVEN_CERT else arg for arg in rest]
    argv = [*command, *([option] if option else []), str(sock), *rest]
    result = run(argv, env={"CRYPTNOX_KEYSHEET_PASSWORD": "x"})
    assert result.exit_code == 1, result.output
    assert f"error: could not read {sock}: No such device or address" in result.output


@needs_posix_user
@pytest.mark.xfail(
    strict=True,
    raises=AssertionError,
    reason="an input file that cannot be read ends in a traceback",
)
def test_an_input_file_the_access_check_lets_through_is_still_refused(
    no_card, tmp_path, monkeypatch
):
    monkeypatch.setattr(os, "access", lambda path, mode, **kwargs: True)
    locked = tmp_path / "transcript.json"
    locked.write_text('["00A4040000"]', encoding="utf-8")
    locked.chmod(0o000)
    result = run(["apdu", "transcript", "--file", str(locked)])
    assert result.exit_code == 1, result.output
    assert f"error: could not read {locked}: Permission denied" in result.output


@pytest.mark.parametrize(
    "command",
    [
        pytest.param(["apdu", "transcript"], id="apdu transcript --file"),
        pytest.param(["piv", "perso", "load-config"], id="piv perso load-config --file"),
    ],
)
@pytest.mark.xfail(
    strict=True, raises=AssertionError, reason="text that is not UTF-8 ends in a traceback"
)
def test_text_that_is_not_utf8_is_an_input_error(no_card, tmp_path, command):
    utf16 = tmp_path / "utf16.txt"
    utf16.write_bytes(UTF16)
    result = run([*command, "--file", str(utf16)])
    assert result.exit_code == 2, result.output
    assert f"error: could not read {utf16}: it is not UTF-8 text" in result.output
