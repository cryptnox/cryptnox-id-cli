# SPDX-FileCopyrightText: 2026 Cryptnox SA
# SPDX-License-Identifier: LGPL-3.0-only OR LicenseRef-Commercial

"""Output files: refused when the command line is read if they cannot be written."""

from __future__ import annotations

import os

import pytest
from _cardfakes import run

from cryptnox_id_cli.cli.context import AppContext
from cryptnox_id_cli.cli.outfiles import write_file
from cryptnox_id_cli.transport.errors import CryptnoxError

GIVEN_FILE = "<an existing file>"
SIGNING = ["--slot", "9C", "--subject", "CN=x", "--public-key", GIVEN_FILE]


def _option(command, option, *rest):
    return pytest.param(command, option, list(rest), id=" ".join([*command, option]))


OUTPUT_OPTIONS = [
    *(_option(["report", kind], "--out") for kind in ("card", "piv", "mifare", "fido")),
    *(_option(["report", kind], "--out") for kind in ("genuine", "full")),
    _option(["remote", "attest"], "--out"),
    _option(["factory", "card", "fuse"], "--out"),
    _option(["piv", "certs", "export"], "--out", "--slot", "9C"),
    _option(["piv", "export-attestation"], "--out"),
    _option(["piv", "objects", "read"], "--out", "--object", "chuid"),
    _option(["piv", "perso", "generate-key"], "--out", "--slot", "9C"),
    _option(["piv", "perso", "import-key"], "--public-out", "--slot", "9C", "--key", GIVEN_FILE),
    _option(["piv", "perso", "generate-csr"], "--out", *SIGNING),
    _option(["piv", "perso", "self-sign-cert"], "--out", *SIGNING),
    _option(["piv", "perso", "generate-chuid"], "--out"),
    _option(["piv", "perso", "generate-ccc"], "--out"),
    _option(["piv", "perso", "generate-discovery"], "--out"),
    _option(["piv", "perso", "init-config"], "--out"),
    _option(["piv", "perso", "export-config"], "--out"),
    _option(["piv", "quickstart"], "--csr-out"),
    _option(["piv", "quickstart"], "--cert-out"),
    _option(["piv", "quickstart"], "--public-out"),
    _option(["mifare", "read"], "--out", "--aid", "010203", "--file-id", "01"),
]
GENERATE_CHUID_OUT = ["piv", "perso", "generate-chuid", "--out"]
needs_posix_user = pytest.mark.skipif(
    os.name == "nt" or os.geteuid() == 0, reason="needs POSIX permissions and a non-root user"
)


@pytest.fixture
def no_card(monkeypatch):
    """A command that gets as far as the card fails the test."""

    def refuse(self):
        raise AssertionError("the command ran")

    monkeypatch.setattr(AppContext, "open_session", refuse)


def _a_file(tmp_path):
    path = tmp_path / "file"
    path.write_bytes(b"")
    return path


@pytest.mark.parametrize(("command", "option", "rest"), OUTPUT_OPTIONS)
def test_every_output_file_is_checked_before_the_command_runs(
    no_card, tmp_path, command, option, rest
):
    given = str(_a_file(tmp_path))
    rest = [given if arg == GIVEN_FILE else arg for arg in rest]
    result = run([*command, option, str(tmp_path / "missing" / "out.bin"), *rest])
    assert result.exit_code == 2, result.output
    assert "does not exist" in result.output


@pytest.mark.parametrize(
    ("path_in", "message"),
    [
        pytest.param(lambda tmp: tmp / "missing" / "o.bin", "does not exist", id="missing-dir"),
        pytest.param(lambda tmp: tmp / "missing" / ".." / "o.bin", "does not exist", id="dot-dot"),
        pytest.param(lambda tmp: f"{tmp / 'new'}{os.sep}", "does not exist", id="trailing-sep"),
        pytest.param(lambda tmp: _a_file(tmp) / "o.bin", "Not a directory", id="under-a-file"),
        pytest.param(lambda tmp: tmp / "a\x00b.bin", "embedded null", id="nul-in-path"),
        pytest.param(lambda tmp: tmp / ("a" * 300), "File name too long", id="long-name"),
        pytest.param(lambda tmp: "", "The path is empty", id="empty"),
    ],
)
def test_an_output_file_that_cannot_be_written_is_refused(tmp_path, path_in, message):
    result = run([*GENERATE_CHUID_OUT, str(path_in(tmp_path))])
    assert result.exit_code == 2, result.output
    assert message in result.output


@needs_posix_user
def test_a_read_only_output_file_is_refused(tmp_path):
    out = tmp_path / "o.bin"
    out.write_bytes(b"kept")
    out.chmod(0o444)
    result = run([*GENERATE_CHUID_OUT, str(out)])
    assert result.exit_code == 2, result.output
    assert "is not writable" in result.output
    assert out.read_bytes() == b"kept"


@needs_posix_user
def test_an_output_file_in_a_read_only_directory_is_refused(tmp_path):
    folder = tmp_path / "ro"
    folder.mkdir()
    folder.chmod(0o555)
    try:
        result = run([*GENERATE_CHUID_OUT, str(folder / "o.bin")])
    finally:
        folder.chmod(0o755)
    assert result.exit_code == 2, result.output
    assert "is not writable" in result.output


def test_a_directory_is_refused_as_an_output_file(tmp_path):
    result = run([*GENERATE_CHUID_OUT, str(tmp_path)])
    assert result.exit_code == 2, result.output
    assert "is a directory" in result.output


def test_write_file_names_the_file_it_could_not_write(tmp_path):
    out = tmp_path / "missing" / "o.bin"
    with pytest.raises(CryptnoxError, match=r"could not write .*o\.bin: No such file"):
        write_file(str(out), b"x")


def test_an_exclusive_write_never_replaces_a_file(tmp_path):
    out = tmp_path / "o.bin"
    out.write_bytes(b"kept")
    with pytest.raises(CryptnoxError, match="File exists"):
        write_file(str(out), b"new", exclusive=True)
    assert out.read_bytes() == b"kept"


def test_text_that_utf8_cannot_encode_is_a_clear_error(tmp_path):
    with pytest.raises(CryptnoxError, match="could not write"):
        write_file(str(tmp_path / "o.txt"), "caf\udce9")
