# SPDX-FileCopyrightText: 2026 Cryptnox SA
# SPDX-License-Identifier: LGPL-3.0-only OR LicenseRef-Commercial

"""``--apdu-log``: a file that cannot be written stops the command before it runs."""

from __future__ import annotations

import errno
import io
import json
import os
import shlex

import pytest
from _cardfakes import CONTACT_READER, QueueConn, run

from cryptnox_id_cli.cli import context
from cryptnox_id_cli.cli.commands import doctor as doctor_cmd
from cryptnox_id_cli.transport.pcsc import ReaderInfo

SEND = ["apdu", "send", "--hex", "00A4040000"]
REFUSED = "error: the APDU transcript could not be written to"


@pytest.fixture
def missing_log(tmp_path) -> str:
    return str(tmp_path / "missing" / "apdu.log")


@pytest.fixture
def pcsc_calls(monkeypatch) -> list[str]:
    """Each reader lookup and connection, from a card session or from doctor's own checks."""
    calls: list[str] = []

    def reader_states():
        calls.append("reader_states")
        return [ReaderInfo(0, CONTACT_READER, True, bytes.fromhex("3B00"))]

    def pick_reader(preference):
        calls.append("pick_reader")
        return CONTACT_READER

    def connect(name):
        calls.append("connect")
        return QueueConn([])

    for module in (context, doctor_cmd):
        monkeypatch.setattr(module, "pick_reader", pick_reader)
        monkeypatch.setattr(module, "connect", connect)
    monkeypatch.setattr(doctor_cmd, "reader_states", reader_states)
    return calls


@pytest.mark.parametrize(
    "path_in",
    [
        pytest.param(lambda tmp: tmp / "missing" / "apdu.log", id="missing-directory"),
        pytest.param(lambda tmp: tmp, id="directory"),
        pytest.param(lambda tmp: tmp / "a\x00b.log", id="nul-in-path"),
        pytest.param(
            lambda tmp: "/dev/full",
            id="device-full",
            marks=pytest.mark.skipif(not os.path.exists("/dev/full"), reason="needs /dev/full"),
        ),
    ],
)
@pytest.mark.xfail(
    strict=True, raises=AssertionError, reason="the log opens late and its error escapes"
)
def test_a_file_that_cannot_be_written_stops_the_command(pcsc_calls, tmp_path, path_in):
    result = run(["--apdu-log", str(path_in(tmp_path)), *SEND])
    assert result.exit_code == 2, result.output
    assert REFUSED in result.output
    assert pcsc_calls == []


@pytest.mark.parametrize(
    "command",
    [
        pytest.param(["doctor"], id="doctor"),
        pytest.param(["report", "mifare"], id="report-mifare"),
        pytest.param(["report", "fido"], id="report-fido"),
        pytest.param(["report", "genuine"], id="report-genuine"),
        pytest.param(
            ["piv", "perso", "load-config", "--profile", "ms-logon-nfc", "--dry-run"],
            id="load-config-dry-run",
        ),
        pytest.param(["shell"], id="shell"),
    ],
)
@pytest.mark.xfail(
    strict=True, raises=AssertionError, reason="the log opens late and its error escapes"
)
def test_no_command_catches_the_refusal_or_looks_for_a_reader(pcsc_calls, missing_log, command):
    result = run(["--apdu-log", missing_log, *command], input="exit\n")
    assert result.exit_code == 2, result.output
    assert REFUSED in result.output
    assert pcsc_calls == []


@pytest.mark.parametrize(
    "command",
    [
        pytest.param(["piv", "--help"], id="group-help"),
        pytest.param([*SEND, "--help"], id="command-help"),
        pytest.param([*SEND, "--no-such-option"], id="usage-error"),
        pytest.param(["--dry-run", "piv", "perso", "set-pin"], id="dry-run-refusal"),
    ],
)
def test_help_usage_errors_and_dry_run_refusals_leave_the_file_alone(
    pcsc_calls, tmp_path, missing_log, command
):
    assert REFUSED not in run(["--apdu-log", missing_log, *command]).output
    log = tmp_path / "apdu.log"
    run(["--apdu-log", str(log), *command])
    assert not log.exists()


@pytest.mark.xfail(
    strict=True, raises=AssertionError, reason="the log opens late and its error escapes"
)
def test_with_json_the_refusal_is_a_json_error(pcsc_calls, missing_log):
    result = run(["--json", "--apdu-log", missing_log, *SEND])
    assert result.exit_code == 2, result.output
    error = json.loads(result.stdout)
    assert error["error"] == "invalid_input"
    assert error["message"].startswith("the APDU transcript could not be written to ")


@pytest.mark.xfail(
    strict=True, raises=AssertionError, reason="the log opens late and its error escapes"
)
def test_the_shell_reports_a_refused_file_on_each_line_and_keeps_going(pcsc_calls, missing_log):
    line = shlex.join(["--apdu-log", missing_log, *SEND])
    result = run(["shell"], input=f"{line}\n{line}\nexit\n")
    assert result.exit_code == 0, result.output
    assert result.output.count(REFUSED) == 2


@pytest.mark.xfail(
    strict=True, raises=AssertionError, reason="the log opens late and its error escapes"
)
def test_a_file_that_takes_no_data_is_closed_again(monkeypatch, pcsc_calls, tmp_path):
    class Full(io.StringIO):
        def flush(self):
            raise OSError(errno.ENOSPC, "No space left on device")

    full = Full()
    monkeypatch.setattr(context, "open", lambda *args, **kwargs: full, raising=False)
    result = run(["--apdu-log", str(tmp_path / "apdu.log"), *SEND])
    assert result.exit_code == 2, result.output
    assert "No space left on device" in result.output
    assert full.closed
