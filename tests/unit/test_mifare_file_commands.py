# SPDX-FileCopyrightText: 2026 Cryptnox SA
# SPDX-License-Identifier: LGPL-3.0-only OR LicenseRef-Commercial

"""``mifare`` listing, create, value, record, ``keys authenticate`` and ``format`` commands.

Plain commands run against a scripted card. The value and record commands run in EV2 MAC
mode against ``MacFile``, which checks every command MAC and MACs every answer.
"""

from __future__ import annotations

import json

import pytest
from _cardfakes import RecordingConn, ResponseAdapter, fake_tty, run, run_both_modes, wire_session
from test_ev2 import RNDB, FakeEv2Card, file_settings, full_answer, full_command_data
from test_mifare_commands import TI, Ev2Card

from cryptnox_id_cli.applets.mifare import desfire as df
from cryptnox_id_cli.applets.mifare import ev2
from cryptnox_id_cli.cli.commands import mifare as mifare_cmd

AID = "010203"
GET_VERSION = "9060000000"
EV2_VERSION = "04010112001A0504010102001A050411223344556601020304052021"
GET_FREE = "906E000000"
GET_AIDS = "906A000000"
SELECT_APP = "905A00000301020300"
GET_FILE_IDS = "906F000000"
GET_KEY_SETTINGS = "9045000000"
GET_FILE_SETTINGS_03 = "90F50000010300"
GET_FILE_SETTINGS_04 = "90F50000010400"
RECORD = b"RECORD-PLAINTEXT"
OK = (b"", 0x91, 0x00)


def _scripted(monkeypatch, answers: dict[str, tuple[bytes, int, int]]) -> ResponseAdapter:
    """Answers by exact command hex; anything else is refused with ILLEGAL_COMMAND_CODE."""
    conn = ResponseAdapter(RecordingConn(([], 0x91, 0x1C)), answers=answers)
    wire_session(monkeypatch, conn)
    return conn


def _recorder(monkeypatch) -> RecordingConn:
    """A card that accepts every command; the test reads what was sent."""
    conn = RecordingConn(([], 0x91, 0x00))
    wire_session(monkeypatch, conn)
    return conn


def test_version_reports_the_hardware_and_software(monkeypatch):
    _scripted(monkeypatch, {GET_VERSION: (bytes.fromhex(EV2_VERSION), 0x91, 0x00)})
    as_json, human = run_both_modes(["mifare", "version"])
    payload = json.loads(as_json.stdout)
    assert (payload["vendor"], payload["generation"], payload["uid"]) == (
        "NXP",
        "EV2",
        "04112233445566",
    )
    assert payload["storage_bytes"] == 8192
    text = " ".join(human.output.split())
    assert "Generation: DESFire EV2" in text and "UID: 04112233445566" in text
    assert "batch: 0102030405 week 20/year 21" in text


@pytest.mark.parametrize(
    ("free", "aids", "free_shown", "aids_shown"),
    [
        (
            (bytes.fromhex("001000"), 0x91, 0x00),
            b"\x01\x02\x03\xaa\xbb\xcc",
            "4096",
            "010203, AABBCC",
        ),
        ((b"", 0x91, 0x9D), b"", "n/a", "none"),
    ],
    ids=["two-apps", "free-memory-refused-no-apps"],
)
def test_info_shows_version_free_memory_and_applications(
    monkeypatch, free, aids, free_shown, aids_shown
):
    _scripted(
        monkeypatch,
        {
            GET_VERSION: (bytes.fromhex(EV2_VERSION), 0x91, 0x00),
            GET_FREE: free,
            GET_AIDS: (aids, 0x91, 0x00),
        },
    )
    as_json, human = run_both_modes(["mifare", "info"])
    payload = json.loads(as_json.stdout)
    assert payload["free_memory"] == (None if free_shown == "n/a" else int(free_shown))
    text = " ".join(human.output.split())
    assert f"Free mem: {free_shown}" in text
    assert f"Applications ({len(aids) // 3}): {aids_shown}" in text


def test_free_memory(monkeypatch):
    _scripted(monkeypatch, {GET_FREE: (bytes.fromhex("002000"), 0x91, 0x00)})
    as_json, human = run_both_modes(["mifare", "free-memory"])
    assert json.loads(as_json.stdout) == {"free_memory": 8192}
    assert "Free memory: 8192 bytes" in human.output


@pytest.mark.parametrize(
    ("aids", "shown"),
    [(b"\x01\x02\x03\xaa\xbb\xcc", ["010203", "AABBCC"]), (b"", [])],
    ids=["two", "none"],
)
def test_apps_list(monkeypatch, aids, shown):
    _scripted(monkeypatch, {GET_AIDS: (aids, 0x91, 0x00)})
    as_json, human = run_both_modes(["mifare", "apps", "list"])
    assert json.loads(as_json.stdout) == {"applications": shown}
    if shown:
        assert all(aid in human.output for aid in shown)
    else:
        assert "No applications (only the PICC master level)." in human.output


@pytest.mark.parametrize(
    ("ids", "shown"), [(b"\x01\x02", ["01", "02"]), (b"", [])], ids=["two", "none"]
)
def test_files_list(monkeypatch, ids, shown):
    _scripted(monkeypatch, {SELECT_APP: OK, GET_FILE_IDS: (ids, 0x91, 0x00)})
    as_json, human = run_both_modes(["mifare", "files", "list", "--aid", AID])
    assert json.loads(as_json.stdout) == {"aid": AID, "files": shown}
    expected = f"Files in {AID}: 01, 02" if shown else f"No files in application {AID}."
    assert expected in human.output


def _frames(conn: RecordingConn) -> list[str]:
    return [f.hex().upper() for f in conn.frames]


def test_app_create_sends_the_aid_and_the_key_count(monkeypatch):
    conn = _recorder(monkeypatch)
    as_json, human = run_both_modes(
        ["--yes", "mifare", "app", "create", "--aid", AID, "--keys", "5"]
    )
    assert json.loads(as_json.stdout) == {"aid": AID, "created": True, "keys": 5, "key_type": "AES"}
    assert _frames(conn)[0] == "90CA000005" + AID + "0F8500"
    assert f"Created application {AID} (5 AES keys)." in human.output


def test_app_create_refuses_a_key_type_other_than_aes(monkeypatch):
    conn = _recorder(monkeypatch)
    result = run(["--yes", "mifare", "app", "create", "--aid", AID, "--key-type", "des"])
    assert result.exit_code == 2 and "only AES applications are supported" in result.output
    assert conn.frames == []


@pytest.mark.parametrize(
    ("full", "comm_access", "mode"),
    [(False, "0100E0", "free read, key-0 wr"), (True, "030000", "FULL/encrypted, key-0 r+w")],
    ids=["mac", "full"],
)
def test_files_create_standard(monkeypatch, full, comm_access, mode):
    conn = _recorder(monkeypatch)
    args = ["--yes", "mifare", "files", "create-standard", "--aid", AID, "--file-id", "02"]
    args += ["--size", "32", *(["--full"] if full else [])]
    as_json, human = run_both_modes(args)
    assert json.loads(as_json.stdout) == {
        "aid": AID,
        "file": "02",
        "size": 32,
        "full": full,
        "created": True,
    }
    assert _frames(conn)[:2] == [SELECT_APP, "90CD00000702" + comm_access + "200000" + "00"]
    assert f"Created standard file 02 (32 B, {mode})." in human.output


CREATE_MODES = [
    pytest.param(False, df.COMM_MAC, "", id="mac"),
    pytest.param(True, df.COMM_FULL, ", FULL", id="full"),
]


@pytest.mark.parametrize(("full", "comm", "shown"), CREATE_MODES)
def test_value_create_sends_the_limits_and_the_initial_value(monkeypatch, full, comm, shown):
    conn = _recorder(monkeypatch)
    args = ["--yes", "mifare", "value", "create", "--aid", AID, "--file-id", "03"]
    args += ["--initial", "5", "--lower", "-10", "--upper", "100", *(["--full"] if full else [])]
    as_json, human = run_both_modes(args)
    assert json.loads(as_json.stdout) == {
        "aid": AID,
        "file": "03",
        "initial": 5,
        "full": full,
        "created": True,
    }
    sent = conn.frames[1]
    assert sent[1] == df.CMD_CREATE_VALUE_FILE and sent[5] == 0x03
    body = sent[5 : 5 + sent[4]]
    assert body[1] == comm
    lower, upper, value = (
        int.from_bytes(body[i : i + 4], "little", signed=True) for i in (4, 8, 12)
    )
    assert (lower, upper, value) == (-10, 100, 5)
    assert f"Created value file 03 (initial 5, limits -10..100{shown})." in human.output


@pytest.mark.parametrize(("full", "comm", "shown"), CREATE_MODES)
@pytest.mark.parametrize(
    ("cyclic", "cmd", "kind"), [(False, 0xC1, "linear"), (True, 0xC0, "cyclic")]
)
def test_record_create(monkeypatch, cyclic, cmd, kind, full, comm, shown):
    conn = _recorder(monkeypatch)
    args = ["--yes", "mifare", "record", "create", "--aid", AID, "--file-id", "04"]
    args += ["--record-size", "16", "--max-records", "5", *(["--cyclic"] if cyclic else [])]
    as_json, human = run_both_modes([*args, *(["--full"] if full else [])])
    payload = json.loads(as_json.stdout)
    assert (payload["kind"], payload["record_size"], payload["max_records"]) == (kind, 16, 5)
    assert payload["full"] is full
    sent = conn.frames[1]
    assert sent[1] == cmd and sent[5] == 0x04
    body = sent[5 : 5 + sent[4]]
    assert body[1] == comm
    assert body[4:7] == (16).to_bytes(3, "little") and body[7:10] == (5).to_bytes(3, "little")
    assert f"Created {kind} record file 04 (5 x 16 B{shown})." in human.output


@pytest.mark.parametrize(
    "args",
    [
        ["app", "create", "--aid", AID],
        ["files", "create-standard", "--aid", AID, "--file-id", "02", "--size", "32"],
        ["value", "create", "--aid", AID, "--file-id", "03"],
        [
            "record",
            "create",
            "--aid",
            AID,
            "--file-id",
            "04",
            "--record-size",
            "8",
            "--max-records",
            "2",
        ],
    ],
    ids=["app", "standard", "value", "record"],
)
def test_declining_a_create_sends_nothing(monkeypatch, args):
    conn = _recorder(monkeypatch)
    result = run(["mifare", *args], input="n\n")
    assert result.exit_code != 0
    assert conn.frames == []


def test_keys_authenticate_reports_the_transaction_identifier(monkeypatch):
    wire_session(
        monkeypatch, ResponseAdapter(FakeEv2Card(bytes(16), RNDB, TI), answers={SELECT_APP: OK})
    )
    args = ["mifare", "keys", "authenticate", "--aid", AID, "--key-no", "1", "--zero-key"]
    as_json, human = run_both_modes(args)
    assert json.loads(as_json.stdout) == {
        "aid": AID,
        "key_no": 1,
        "authenticated": True,
        "ti": TI.hex().upper(),
    }
    assert f"EV2 authentication OK (key 1, TI {TI.hex().upper()})." in human.output


class MacFile:
    """The card side of EV2 MAC-mode commands: checks each command MAC, MACs each answer."""

    settings = b""

    def __init__(self, k_enc: bytes, k_mac: bytes, ti: bytes, records: bytes = b"") -> None:
        self.s = ev2.Ev2Session(k_enc=k_enc, k_mac=k_mac, ti=ti)
        self.records = records
        self.received: list[tuple[int, bytes]] = []

    def transmit(self, raw: bytes):
        cmd, body = raw[1], raw[5 : 5 + raw[4]] if len(raw) > 5 else b""
        data, mact = body[:-8], body[-8:]
        if self.s.command_mac(cmd, data) != mact:
            return [], 0x91, 0x1E
        self.received.append((cmd, data))
        self.s.cmd_ctr += 1
        reply = self.answer(cmd)
        return list(reply + self.s.response_mac(0x00, reply)), 0x91, 0x00

    def answer(self, cmd: int) -> bytes:
        if cmd == df.CMD_GET_FILE_SETTINGS:
            return self.settings
        return self.records if cmd == df.CMD_READ_RECORDS else b""


INTEGRITY_ERROR = 0x1E


class FullFile(MacFile):
    """A FULL-mode file: decrypts the data after each command header, encrypts read answers."""

    HEADER_LEN = {df.CMD_WRITE_RECORD: 7, df.CMD_CREDIT: 1, df.CMD_DEBIT: 1}

    def __init__(self, k_enc: bytes, k_mac: bytes, ti: bytes, records: bytes = b"") -> None:
        super().__init__(k_enc, k_mac, ti, records)
        self.plain: list[tuple[int, bytes]] = []

    def transmit(self, raw: bytes):
        cmd, body = raw[1], raw[5 : 5 + raw[4]] if len(raw) > 5 else b""
        enc = body[self.HEADER_LEN.get(cmd, len(body)) : -8]
        if len(enc) % 16:
            return [], 0x91, df.STATUS_LENGTH_ERROR  # data sent in the clear
        if enc:
            unpadded = full_command_data(self.s, enc).rstrip(b"\x00")
            if not unpadded.endswith(b"\x80"):
                return [], 0x91, INTEGRITY_ERROR
            self.plain.append((cmd, unpadded[:-1]))
        return super().transmit(raw)

    def answer(self, cmd: int) -> bytes:
        if cmd == df.CMD_READ_RECORDS:
            return full_answer(self.s, self.records)
        return super().answer(cmd)


def _mac_card(
    monkeypatch, records: bytes = b"", answers=None, file_cls=MacFile, **card
) -> tuple[Ev2Card, ResponseAdapter]:
    def make_sm(k_enc, k_mac, ti):
        return file_cls(k_enc, k_mac, ti, records)

    card = Ev2Card(bytes(16), make_sm, **card)
    conn = ResponseAdapter(card, answers=answers)
    wire_session(monkeypatch, conn)
    return card, conn


@pytest.mark.parametrize(
    ("verb", "cmd", "amount"), [("credit", df.CMD_CREDIT, 7), ("debit", df.CMD_DEBIT, 3)]
)
def test_credit_and_debit_are_maced_and_committed(monkeypatch, verb, cmd, amount):
    card, _ = _mac_card(monkeypatch)
    args = ["mifare", "value", verb, "--aid", AID, "--file-id", "03", "--amount", str(amount)]
    as_json, human = run_both_modes([*args, "--zero-key"])
    assert json.loads(as_json.stdout) == {
        "aid": AID,
        "file": "03",
        verb: amount,
        "committed": True,
    }
    sent = card.sessions[0].received
    assert sent == [
        (cmd, b"\x03" + amount.to_bytes(4, "little", signed=True)),
        (df.CMD_COMMIT_TXN, b""),
    ]
    assert f"{verb.capitalize()} {amount} on value file 03 (committed)." in human.output


@pytest.mark.parametrize(
    ("verb", "cmd", "amount"), [("credit", df.CMD_CREDIT, 7), ("debit", df.CMD_DEBIT, 3)]
)
def test_credit_and_debit_on_a_full_mode_file_are_encrypted(monkeypatch, verb, cmd, amount):
    card, _ = _mac_card(monkeypatch, file_cls=FullFile, comm=df.COMM_FULL)
    args = ["--json", "mifare", "value", verb, "--aid", AID, "--file-id", "03"]
    result = run([*args, "--amount", str(amount), "--zero-key"])
    assert result.exit_code == 0, result.output
    assert json.loads(result.stdout) == {"aid": AID, "file": "03", verb: amount, "committed": True}
    session = card.sessions[0]
    assert session.plain == [(cmd, amount.to_bytes(4, "little", signed=True))]
    assert [sent for sent, _ in session.received] == [cmd, df.CMD_COMMIT_TXN]


@pytest.mark.parametrize("source", ["data", "file"])
def test_record_write_appends_and_commits(monkeypatch, tmp_path, source):
    card, _ = _mac_card(monkeypatch)
    record = bytes(range(8))
    path = tmp_path / "rec.bin"
    path.write_bytes(record)
    given = ["--data", record.hex()] if source == "data" else ["--in", str(path)]
    args = ["mifare", "record", "write", "--aid", AID, "--file-id", "04", *given, "--zero-key"]
    as_json, human = run_both_modes(args)
    assert json.loads(as_json.stdout) == {"aid": AID, "file": "04", "written": 8, "committed": True}
    header = df.DesfireTransport.data_header(4, 0, 8)
    assert card.sessions[0].received == [
        (df.CMD_WRITE_RECORD, header + record),
        (df.CMD_COMMIT_TXN, b""),
    ]
    assert "Wrote a 8-byte record to 04 (committed)." in human.output


def test_record_write_to_a_full_mode_file_is_encrypted(monkeypatch):
    card, _ = _mac_card(monkeypatch, file_cls=FullFile, comm=df.COMM_FULL)
    record = bytes(range(8))
    args = ["--json", "mifare", "record", "write", "--aid", AID, "--file-id", "04"]
    result = run([*args, "--data", record.hex(), "--zero-key"])
    assert result.exit_code == 0, result.output
    session = card.sessions[0]
    assert session.plain == [(df.CMD_WRITE_RECORD, record)]
    assert session.received[0][1][:7] == df.DesfireTransport.data_header(4, 0, len(record))
    assert [sent for sent, _ in session.received] == [df.CMD_WRITE_RECORD, df.CMD_COMMIT_TXN]


def test_record_clear_of_a_full_mode_file_is_committed(monkeypatch):
    card, _ = _mac_card(monkeypatch, file_cls=FullFile, comm=df.COMM_FULL)
    args = ["--json", "--yes", "mifare", "record", "clear", "--aid", AID, "--file-id", "04"]
    result = run([*args, "--zero-key"])
    assert result.exit_code == 0, result.output
    assert card.sessions[0].received == [
        (df.CMD_CLEAR_RECORD_FILE, b"\x04"),
        (df.CMD_COMMIT_TXN, b""),
    ]


def test_record_write_needs_exactly_one_source(monkeypatch, tmp_path):
    _mac_card(monkeypatch)
    args = ["mifare", "record", "write", "--aid", AID, "--file-id", "04", "--zero-key"]
    assert "provide exactly one of --in or --data" in run(args).output
    path = tmp_path / "rec.bin"
    path.write_bytes(b"x")
    assert (
        "provide exactly one of --in or --data"
        in run([*args, "--data", "00", "--in", str(path)]).output
    )


@pytest.mark.parametrize("comm", [0x00, df.COMM_MAC, 0x02], ids=["plain", "mac", "plain-alt"])
def test_record_read_returns_the_records(monkeypatch, comm):
    records = bytes(range(0x10, 0x20))
    card, _ = _mac_card(monkeypatch, records, comm=comm)
    args = [
        "mifare",
        "record",
        "read",
        "--aid",
        AID,
        "--file-id",
        "04",
        "--count",
        "2",
        "--offset",
        "1",
    ]
    as_json, human = run_both_modes([*args, "--zero-key"])
    payload = json.loads(as_json.stdout)
    assert (payload["length"], payload["hex"]) == (16, records.hex().upper())
    assert card.sessions[0].received == [
        (df.CMD_READ_RECORDS, df.DesfireTransport.data_header(4, 1, 2))
    ]
    assert f"records of 04 (16 B): {records.hex().upper()}" in human.output


READ_RECORDS = ["mifare", "record", "read", "--aid", AID, "--file-id", "04", "--zero-key"]


def test_record_read_decrypts_a_full_mode_file(monkeypatch):
    records = RECORD
    _, conn = _mac_card(monkeypatch, records, file_cls=FullFile, comm=df.COMM_FULL)
    as_json, human = run_both_modes(READ_RECORDS)
    assert json.loads(as_json.stdout)["hex"] == records.hex().upper()
    assert f"records of 04 (16 B): {records.hex().upper()}" in human.output
    sent = [command[:4] for command in conn.log]
    assert sent.index("90F5") < sent.index(f"90{ev2.CMD_AUTHENTICATE_EV2_FIRST:02X}")


@pytest.mark.parametrize("refusal", [0x9D, 0xAE], ids=["permission-denied", "authentication"])
def test_record_read_stays_maced_when_the_card_hides_the_file_settings(monkeypatch, refusal):
    records = bytes(range(16))
    _mac_card(monkeypatch, records, {GET_FILE_SETTINGS_04: (b"", 0x91, refusal)})
    assert json.loads(run(["--json", *READ_RECORDS]).stdout)["hex"] == records.hex().upper()


@pytest.mark.parametrize(
    ("comm", "file_cls"), [(df.COMM_MAC, MacFile), (df.COMM_FULL, FullFile)], ids=["mac", "full"]
)
@pytest.mark.xfail(strict=True, reason="hidden settings fall back to MAC")
def test_record_read_asks_key_0_for_settings_the_application_hides(monkeypatch, comm, file_cls):
    records = RECORD
    card, conn = _mac_card(monkeypatch, records, file_cls=file_cls, comm=comm, hides_settings=True)
    result = run(["--json", *READ_RECORDS])
    assert result.exit_code == 0, result.output
    assert json.loads(result.stdout)["hex"] == records.hex().upper()
    settings = [command for command in conn.log if command.startswith("90F5")]
    assert settings[0] == GET_FILE_SETTINGS_04 and len(settings) == 2


@pytest.mark.xfail(strict=True, reason="hidden settings fall back to MAC")
def test_record_read_refuses_when_the_application_hides_settings_from_the_key(monkeypatch):
    _, conn = _mac_card(monkeypatch, bytes(16), hides_settings=True)
    result = run(["--json", *READ_RECORDS, "--key-no", "1"])
    assert result.exit_code == 1, result.output
    assert "hides the settings of file 04 from key 1" in result.stdout
    assert "--key-no 0" in result.stdout
    assert not any(command.startswith("90BB") for command in conn.log)


class _NoSuchFile(Ev2Card):
    def _file_settings(self, raw: bytes):
        status = df.STATUS_AUTHENTICATION_ERROR if self.key_no is None else 0xF0
        return [], 0x91, status


@pytest.mark.xfail(strict=True, reason="hidden settings fall back to MAC")
def test_record_read_stops_when_key_0_finds_no_such_file(monkeypatch):
    card = _NoSuchFile(bytes(16), lambda k_enc, k_mac, ti: MacFile(k_enc, k_mac, ti))
    conn = ResponseAdapter(card)
    wire_session(monkeypatch, conn)
    result = run(["--json", *READ_RECORDS])
    assert result.exit_code == df.DesfireError.exit_code, result.output
    assert "GetFileSettings: DESFire status FILE_NOT_FOUND" in result.stdout
    assert not any(command.startswith("90BB") for command in conn.log)


def test_a_key_that_holds_the_right_reads_a_free_read_file_in_its_mode(monkeypatch):
    records = RECORD
    _mac_card(monkeypatch, records, file_cls=FullFile, comm=df.COMM_FULL, access=0xE000)
    result = run(["--json", *READ_RECORDS])
    assert result.exit_code == 0, result.output
    assert json.loads(result.stdout)["hex"] == records.hex().upper()


def _plain(cmd: int, data: bytes = b"") -> str:
    return f"90{cmd:02X}0000{len(data):02X}{data.hex().upper()}00" if data else f"90{cmd:02X}000000"


FREE_RIGHT_CASES = [
    pytest.param(
        ["record", "read", "--aid", AID, "--file-id", "04"],
        0xE000,
        {_plain(df.CMD_READ_RECORDS, df.DesfireTransport.data_header(4, 0, 0)): RECORD},
        {"hex": RECORD.hex().upper()},
        id="record-read",
    ),
    pytest.param(
        ["value", "get", "--aid", AID, "--file-id", "04"],
        0xE000,
        {_plain(df.CMD_GET_VALUE, b"\x04"): (42).to_bytes(4, "little")},
        {"value": 42},
        id="value-get",
    ),
    pytest.param(
        ["record", "write", "--aid", AID, "--file-id", "04", "--data", "0102030405"],
        0x0E00,
        {
            _plain(
                df.CMD_WRITE_RECORD,
                df.DesfireTransport.data_header(4, 0, 5) + bytes([1, 2, 3, 4, 5]),
            ): b"",
            _plain(df.CMD_COMMIT_TXN): b"",
        },
        {"written": 5, "committed": True},
        id="record-write",
    ),
    pytest.param(
        ["record", "clear", "--aid", AID, "--file-id", "04"],
        0x00E0,
        {_plain(df.CMD_CLEAR_RECORD_FILE, b"\x04"): b"", _plain(df.CMD_COMMIT_TXN): b""},
        {"cleared": True},
        id="record-clear",
    ),
    pytest.param(
        ["value", "credit", "--aid", AID, "--file-id", "04", "--amount", "5"],
        0x00E0,
        {
            _plain(df.CMD_CREDIT, b"\x04" + (5).to_bytes(4, "little")): b"",
            _plain(df.CMD_COMMIT_TXN): b"",
        },
        {"credit": 5, "committed": True},
        id="value-credit",
    ),
    pytest.param(
        ["value", "debit", "--aid", AID, "--file-id", "04", "--amount", "2"],
        0xE000,
        {
            _plain(df.CMD_DEBIT, b"\x04" + (2).to_bytes(4, "little")): b"",
            _plain(df.CMD_COMMIT_TXN): b"",
        },
        {"debit": 2, "committed": True},
        id="value-debit",
    ),
]


@pytest.mark.parametrize(("args", "access", "plain", "expected"), FREE_RIGHT_CASES)
@pytest.mark.xfail(strict=True, reason="every file command authenticates")
def test_a_free_right_the_key_does_not_hold_goes_plain_without_a_session(
    monkeypatch, args, access, plain, expected
):
    answers = {
        SELECT_APP: OK,
        GET_FILE_SETTINGS_04: (file_settings(df.COMM_FULL, access), 0x91, 0x00),
        **{command: (reply, 0x91, 0x00) for command, reply in plain.items()},
    }
    conn = ResponseAdapter(
        RecordingConn(([], 0x91, df.STATUS_AUTHENTICATION_ERROR)), answers=answers
    )
    wire_session(monkeypatch, conn)
    result = run(["--json", "--yes", "mifare", *args, "--key-no", "1", "--zero-key"])
    assert result.exit_code == 0, result.output
    assert expected.items() <= json.loads(result.stdout).items()
    assert conn.log == [SELECT_APP, GET_FILE_SETTINGS_04, *plain]


@pytest.mark.parametrize(
    ("answer", "code", "message"),
    [
        ((b"", 0x91, 0xF0), df.DesfireError.exit_code, "FILE_NOT_FOUND"),
        ((b"\x03\x03\x00", 0x91, 0x00), 1, "GetFileSettings: response too short (3 bytes)"),
    ],
    ids=["file-not-found", "short-answer"],
)
def test_record_read_stops_on_file_settings_it_cannot_use(monkeypatch, answer, code, message):
    _mac_card(monkeypatch, bytes(16), {GET_FILE_SETTINGS_04: answer})
    result = run(["--json", *READ_RECORDS])
    assert result.exit_code == code, result.output
    assert message in result.stdout


class _CountsDisconnects(ResponseAdapter):
    def __init__(self, card, answers) -> None:
        super().__init__(card, answers=answers)
        self.disconnects = 0

    def disconnect(self) -> None:
        self.disconnects += 1


@pytest.mark.parametrize(
    ("answers", "step"),
    [
        pytest.param(
            {SELECT_APP: (b"", 0x91, df.STATUS_APPLICATION_NOT_FOUND)},
            "SelectApplication",
            id="select",
        ),
        pytest.param(
            {SELECT_APP: OK, GET_FILE_SETTINGS_03: (file_settings(df.COMM_MAC), 0x91, 0x00)},
            "AuthenticateEV2First",
            id="authenticate",
        ),
    ],
)
def test_a_value_command_closes_the_connection_when_it_fails(monkeypatch, answers, step):
    refuses = RecordingConn(([], 0x91, df.STATUS_AUTHENTICATION_ERROR))
    conn = _CountsDisconnects(refuses, answers=answers)
    wire_session(monkeypatch, conn)
    result = run(
        ["--json", "mifare", "value", "get", "--aid", AID, "--file-id", "03", "--zero-key"]
    )
    assert result.exit_code == df.DesfireError.exit_code, result.output
    assert f"{step}: DESFire status" in result.stdout
    assert conn.disconnects == 1


def test_a_maced_command_the_card_refuses_surfaces_its_status(monkeypatch):
    class BadMacFile(MacFile):
        def transmit(self, raw):
            self.s.cmd_ctr += 5  # out of step: every MAC the host sends now looks wrong
            return super().transmit(raw)

    card = Ev2Card(bytes(16), BadMacFile)
    wire_session(monkeypatch, ResponseAdapter(card))
    args = ["--json", "mifare", "value", "credit", "--aid", AID, "--file-id", "03", "--amount", "1"]
    result = run([*args, "--zero-key"])
    assert result.exit_code == df.DesfireError.exit_code, result.output
    assert "INTEGRITY_ERROR" in result.stdout


FORMAT = ["mifare", "format", "--zero-key", "--i-understand-this-erases-all-applications"]


def test_format_of_an_aes_picc_authenticates_and_sends_format_picc(monkeypatch):
    card = Ev2Card(bytes(16), MacFile)
    conn = ResponseAdapter(card, answers={GET_KEY_SETTINGS: (b"\x0f\x81", 0x91, 0x00)})
    wire_session(monkeypatch, conn)
    as_json, human = run_both_modes(FORMAT)
    assert json.loads(as_json.stdout) == {"formatted": True}
    assert card.sessions[0].received == [(df.CMD_FORMAT_PICC, b"")]
    assert conn.log[0] == "905A00000300000000"  # the PICC level
    assert "PICC formatted." in human.output


def test_format_refuses_a_3k3des_picc_key(monkeypatch):
    _scripted(monkeypatch, {"905A00000300000000": OK, GET_KEY_SETTINGS: (b"\x0f\x41", 0x91, 0x00)})
    result = run(FORMAT)
    assert result.exit_code == 1
    assert "the PICC master key is 3K3DES; this tool handles AES and 2K3DES." in result.output


def test_format_needs_the_flag_without_a_terminal(monkeypatch):
    conn = _recorder(monkeypatch)
    result = run(["mifare", "format", "--zero-key"])
    assert result.exit_code == 1
    assert "needs --i-understand-this-erases-all-applications non-interactively" in result.output
    assert conn.frames == []


def test_format_on_a_terminal_wants_the_phrase(monkeypatch):
    conn = _recorder(monkeypatch)
    fake_tty(monkeypatch, mifare_cmd)
    result = run(["mifare", "format", "--zero-key"], input="format\n")
    assert result.exit_code != 0
    assert "Type FORMAT-PICC to continue" in result.output
    assert conn.frames == []


@pytest.mark.parametrize(
    ("extra", "env", "message"),
    [
        (["--zero-key", "--key-env", "K"], {"K": "00" * 16}, "mutually exclusive"),
        (["--key-env", "K"], {}, "environment variable K is not set"),
        (["--key-env", "K"], {"K": "0011"}, "must be 16 bytes (AES-128 or 2K3DES)"),
        ([], {}, "provide --zero-key (factory default) or --key-env NAME"),
    ],
    ids=["both", "unset", "short", "neither"],
)
def test_format_key_source_errors(monkeypatch, extra, env, message):
    conn = _recorder(monkeypatch)
    monkeypatch.delenv("K", raising=False)
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    result = run(["mifare", "format", "--i-understand-this-erases-all-applications", *extra])
    assert result.exit_code != 0
    assert message in result.output
    assert conn.frames == []


@pytest.mark.parametrize(
    ("extra", "env", "message"),
    [
        (["--zero-key", "--key-env", "K"], {"K": "00" * 16}, "mutually exclusive"),
        (["--key-env", "K"], {"K": "0011"}, "DESFire EV2 keys must be 16 bytes (AES-128)"),
    ],
    ids=["both", "short"],
)
def test_aes_key_source_errors(monkeypatch, extra, env, message):
    conn = _recorder(monkeypatch)
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    result = run(["mifare", "keys", "authenticate", "--aid", AID, *extra])
    assert result.exit_code != 0
    assert message in result.output
    assert conn.frames == []


@pytest.mark.xfail(strict=True, reason="every file command authenticates")
def test_a_plain_write_too_big_for_one_frame_is_refused_before_sending(monkeypatch):
    answers = {
        SELECT_APP: OK,
        GET_FILE_SETTINGS_04: (file_settings(df.COMM_FULL, 0x0E00), 0x91, 0x00),
    }
    conn = ResponseAdapter(
        RecordingConn(([], 0x91, df.STATUS_AUTHENTICATION_ERROR)), answers=answers
    )
    wire_session(monkeypatch, conn)
    args = ["--json", "mifare", "record", "write", "--aid", AID, "--file-id", "04"]
    result = run([*args, "--data", bytes(42).hex(), "--key-no", "1", "--zero-key"])
    assert result.exit_code == 1, result.output
    assert "WriteRecord: in plain, at most 41 data bytes fit in one frame; got 42." in result.stdout
    assert conn.log == [SELECT_APP, GET_FILE_SETTINGS_04]


@pytest.mark.xfail(strict=True, reason="hidden settings fall back to MAC")
def test_key_0_without_the_right_ends_its_session_for_a_free_right(monkeypatch):
    plain_read = _plain(df.CMD_READ_RECORDS, df.DesfireTransport.data_header(4, 0, 0))
    _, conn = _mac_card(
        monkeypatch,
        answers={plain_read: (RECORD, 0x91, 0x00)},
        comm=df.COMM_FULL,
        access=0xE111,
        hides_settings=True,
    )
    result = run(["--json", *READ_RECORDS])
    assert result.exit_code == 0, result.output
    assert json.loads(result.stdout)["hex"] == RECORD.hex().upper()
    assert conn.log[-2:] == [SELECT_APP, plain_read]


def test_credit_needs_read_write_so_a_free_read_still_authenticates(monkeypatch):
    answers = {
        SELECT_APP: OK,
        GET_FILE_SETTINGS_04: (file_settings(df.COMM_FULL, 0xE000), 0x91, 0x00),
    }
    conn = ResponseAdapter(
        RecordingConn(([], 0x91, df.STATUS_AUTHENTICATION_ERROR)), answers=answers
    )
    wire_session(monkeypatch, conn)
    args = ["--json", "mifare", "value", "credit", "--aid", AID, "--file-id", "04"]
    result = run([*args, "--amount", "5", "--key-no", "1", "--zero-key"])
    assert result.exit_code == df.DesfireError.exit_code, result.output
    assert "AuthenticateEV2First" in result.stdout
