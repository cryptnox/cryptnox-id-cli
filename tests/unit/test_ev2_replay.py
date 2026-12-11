# SPDX-FileCopyrightText: 2026 Cryptnox SA
# SPDX-License-Identifier: LGPL-3.0-only OR LicenseRef-Commercial

"""An EV2 exchange is bound to its session and to its place in it: the host refuses an answer
replayed from another session or from an earlier command, and never sends the same command
twice, in MAC and in FULL mode."""

from __future__ import annotations

from dataclasses import replace

import pytest
from _cardfakes import QueueConn
from test_ev2 import _full_answer, _mac_answer
from test_ev2_misbehaving_cards import dtx, session

from cryptnox_id_cli.applets.mifare import desfire as df
from cryptnox_id_cli.applets.mifare import ev2

RECORDS = bytes(range(16))
READ = df.DesfireTransport.data_header(1, 0, 0)
WRITE = df.DesfireTransport.data_header(1, 0, len(RECORDS))
OTHER_TI = bytes.fromhex("01020304")


def _read_maced(conn: QueueConn, s: ev2.Ev2Session) -> bytes:
    return ev2.command_macked(dtx(conn), s, df.CMD_READ_RECORDS, READ)


def _read_full(conn: QueueConn, s: ev2.Ev2Session) -> bytes:
    return ev2.command_full(dtx(conn), s, df.CMD_READ_RECORDS, header=READ)


IN_MAC_AND_FULL_MODE = [
    pytest.param(_mac_answer, _read_maced, id="mac"),
    pytest.param(_full_answer, _read_full, id="full"),
]

#: The card's side of another session's first command.
OTHER_SESSIONS = [
    pytest.param(
        ev2.Ev2Session(k_enc=b"\x11" * 16, k_mac=b"\x22" * 16, ti=session().ti, cmd_ctr=1),
        id="other-keys",
    ),
    pytest.param(replace(session(ctr=1), ti=OTHER_TI), id="other-ti"),
]


@pytest.mark.parametrize("other", OTHER_SESSIONS)
@pytest.mark.parametrize(("answer_of", "read"), IN_MAC_AND_FULL_MODE)
def test_an_answer_from_another_session_is_refused(answer_of, read, other):
    replayed = answer_of(other, RECORDS)
    with pytest.raises(ev2.Ev2Error, match="response MAC verification failed"):
        read(QueueConn([(replayed, 0x91, 0x00)]), session())


@pytest.mark.parametrize(("answer_of", "read"), IN_MAC_AND_FULL_MODE)
def test_an_answer_from_an_earlier_command_is_refused(answer_of, read):
    first = answer_of(session(ctr=1), RECORDS)
    conn = QueueConn([(first, 0x91, 0x00)] * 2)
    s = session()
    assert read(conn, s) == RECORDS
    with pytest.raises(ev2.Ev2Error, match="response MAC verification failed"):
        read(conn, s)


def _write_maced(conn: QueueConn, s: ev2.Ev2Session) -> None:
    ev2.command_macked(dtx(conn), s, df.CMD_WRITE_RECORD, WRITE + RECORDS)


def _write_full(conn: QueueConn, s: ev2.Ev2Session) -> None:
    ev2.command_full(dtx(conn), s, df.CMD_WRITE_RECORD, header=WRITE, plaintext=RECORDS)


#: A MACed write repeats its data in the clear; a FULL write encrypts it afresh each time.
WRITES = [
    pytest.param(_write_maced, False, id="mac"),
    pytest.param(_write_full, True, id="full"),
]


def _without_mac(frame: bytes) -> bytes:
    """The command frame minus its trailing MACt and Le byte."""
    return frame[:-9]


def _assert_same_command_sent_differently(first: bytes, second: bytes, data_differs: bool):
    assert first[1] == second[1] == df.CMD_WRITE_RECORD and len(first) == len(second)
    assert first != second
    assert (_without_mac(first) != _without_mac(second)) is data_differs


@pytest.mark.parametrize(("write", "data_differs"), WRITES)
def test_the_next_command_of_a_session_goes_out_differently(write, data_differs):
    s = session()
    oks = [_mac_answer(session(ctr=n), b"") for n in (1, 2)]
    conn = QueueConn([(ok, 0x91, 0x00) for ok in oks])
    write(conn, s)
    write(conn, s)
    _assert_same_command_sent_differently(*conn.sent, data_differs)


@pytest.mark.parametrize(("write", "data_differs"), WRITES)
def test_the_first_command_of_another_session_goes_out_differently(write, data_differs):
    sent = []
    for ti in (session().ti, OTHER_TI):
        conn = QueueConn([(_mac_answer(replace(session(ctr=1), ti=ti), b""), 0x91, 0x00)])
        write(conn, replace(session(), ti=ti))
        sent += conn.sent
    _assert_same_command_sent_differently(*sent, data_differs)
