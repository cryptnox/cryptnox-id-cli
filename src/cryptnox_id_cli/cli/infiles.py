# SPDX-FileCopyrightText: 2026 Cryptnox SA
# SPDX-License-Identifier: LGPL-3.0-only OR LicenseRef-Commercial

"""Files a command reads: a failed read, or text that is not UTF-8, names the file."""

from __future__ import annotations

import io

from cryptnox_id_cli.transport.errors import CryptnoxError, InputError


def read_file(path: str) -> bytes:
    """The bytes of ``path``; a failed read names the file."""
    try:
        with open(path, "rb") as fh:
            return fh.read()
    except OSError as exc:
        raise CryptnoxError(f"could not read {path}: {exc.strerror or exc}") from exc


def read_text(path: str) -> str:
    """The UTF-8 text of ``path`` without a byte order mark; other text is an input error."""
    data = read_file(path)
    try:
        # utf-8-sig: PowerShell 5.1 writes a byte order mark, which json.loads rejects.
        return io.TextIOWrapper(io.BytesIO(data), encoding="utf-8-sig").read()
    except UnicodeDecodeError as exc:
        raise InputError(f"could not read {path}: it is not UTF-8 text") from exc
