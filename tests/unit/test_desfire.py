# SPDX-FileCopyrightText: 2026 Cryptnox SA
# SPDX-License-Identifier: LGPL-3.0-only OR LicenseRef-Commercial

"""DESFire transport tests: native framing, 91AF frame chaining, parsers, errors."""

import pytest
from _cardfakes import QueueConn

from cryptnox_id_cli.applets.mifare import desfire
from cryptnox_id_cli.applets.mifare.desfire import (
    DesfireError,
    DesfireFrameTooLargeError,
    DesfireTransport,
)
from cryptnox_id_cli.transport.errors import CryptnoxError
from cryptnox_id_cli.transport.pcsc import CardSession


def test_frame_encoding():
    assert DesfireTransport._frame(0x60).hex().upper() == "9060000000"
    assert (
        DesfireTransport._frame(0x5A, bytes.fromhex("010203")).hex().upper() == "905A00000301020300"
    )


def test_get_version_chains_three_frames():
    frames = [
        (bytes.fromhex("04810042001805"), 0x91, 0xAF),  # HW (storage 0x18 = 4K)
        (bytes.fromhex("04810142001805"), 0x91, 0xAF),  # SW
        (bytes.fromhex("0102030405060700112233445566"), 0x91, 0x00),  # UID/batch/prod
    ]
    conn = QueueConn(frames)
    version = DesfireTransport(CardSession(conn)).get_version()
    assert version.hw_vendor == 0x04
    assert version.storage_bytes == 4096
    assert version.uid.hex().upper() == "01020304050607"
    # Two GET_ADDITIONAL_FRAME (0xAF) commands were issued after the first.
    assert sum(1 for a in conn.sent if a[1] == 0xAF) == 2


def test_error_status_raises():
    conn = QueueConn([(b"", 0x91, 0xA0)])  # APPLICATION_NOT_FOUND
    with pytest.raises(DesfireError) as exc:
        DesfireTransport(CardSession(conn)).command(0x5A, bytes.fromhex("AABBCC"))
    assert exc.value.status == 0xA0


def test_parse_application_ids():
    aids = desfire.parse_application_ids(bytes.fromhex("010203AABBCC"))
    assert aids == [bytes.fromhex("010203"), bytes.fromhex("AABBCC")]


def test_status_name():
    assert desfire.status_name(0x00) == "OPERATION_OK"
    assert desfire.status_name(0xAE) == "AUTHENTICATION_ERROR"
    assert desfire.status_name(0x77) == "0x77"


def test_frame_rejects_oversized_data():
    # >255 bytes can't fit one short native frame; must be a clean error, not ValueError.
    with pytest.raises(DesfireFrameTooLargeError):
        DesfireTransport._frame(0x3D, b"\x00" * 256)


def test_create_value_file_frame():
    conn = QueueConn([(b"", 0x91, 0x00)])
    DesfireTransport(CardSession(conn)).create_value_file(0x01, 0, 1000, 100)
    sent = conn.sent[0]
    assert sent[1] == desfire.CMD_CREATE_VALUE_FILE
    body = sent[5:-1]
    assert body[0] == 0x01 and body[1] == 0x01  # file no, comm = MAC
    assert body[2:4] == b"\x00\x00"  # access 0x0000 (key-0 for all ops)
    assert body[4:8] == (0).to_bytes(4, "little", signed=True)  # lower
    assert body[8:12] == (1000).to_bytes(4, "little", signed=True)  # upper
    assert body[12:16] == (100).to_bytes(4, "little", signed=True)  # value
    assert body[16] == 0x00  # limited credit


def test_file_settings_give_the_mode_and_who_holds_each_right():
    full_record_file_read_free = bytes.fromhex("030300E0100000040000010000")
    access = desfire.parse_file_settings(full_record_file_read_free)
    right = desfire.Right
    assert access.full
    assert access.holders(right.READ) == {desfire.ACCESS_FREE}
    assert access.holders(right.WRITE, right.READ_WRITE, right.CHANGE) == {0}
    assert access.free_for(1, right.READ, right.READ_WRITE)
    assert not access.free_for(0, right.READ, right.READ_WRITE)
    assert not access.free_for(1, right.WRITE, right.READ_WRITE)


def test_key_settings_name_the_settings_the_key_type_and_the_key_count():
    an_ev3_answer = bytes.fromhex("0F83")
    key_settings = desfire.parse_key_settings(an_ev3_answer)
    assert key_settings == (0x0F, 0x80, 3)
    assert (key_settings.settings, key_settings.key_type, key_settings.max_keys) == (0x0F, 0x80, 3)
    assert desfire.parse_key_settings(bytes.fromhex("2B8E")) == (0x2B, 0x80, 14)


def test_parse_value():
    assert desfire.parse_value(bytes.fromhex("64000000")) == 100
    assert desfire.parse_value((-5).to_bytes(4, "little", signed=True)) == -5
    for answer in (b"\x01\x02", bytes(16)):
        with pytest.raises(CryptnoxError, match="GetValue: expected 4 bytes"):
            desfire.parse_value(answer)


def test_create_record_file_frames():
    conn = QueueConn([(b"", 0x91, 0x00)])
    DesfireTransport(CardSession(conn)).create_record_file(0x03, 8, 4)
    sent = conn.sent[0]
    assert sent[1] == desfire.CMD_CREATE_LINEAR_RECORD_FILE
    body = sent[5:-1]
    assert body[0] == 0x03 and body[1] == 0x01  # file no, comm = MAC
    assert body[2:4] == b"\x00\x00"  # access
    assert body[4:7] == (8).to_bytes(3, "little")  # record size
    assert body[7:10] == (4).to_bytes(3, "little")  # max records
    conn2 = QueueConn([(b"", 0x91, 0x00)])
    DesfireTransport(CardSession(conn2)).create_record_file(0x03, 8, 4, cyclic=True)
    assert conn2.sent[0][1] == desfire.CMD_CREATE_CYCLIC_RECORD_FILE
