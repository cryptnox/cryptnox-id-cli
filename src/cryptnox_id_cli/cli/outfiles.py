# SPDX-FileCopyrightText: 2026 Cryptnox SA
# SPDX-License-Identifier: LGPL-3.0-only OR LicenseRef-Commercial

"""Files a command writes: checked when the command line is read; a failed write names the file."""

from __future__ import annotations

import os
from typing import Any

import click
from rich.markup import escape

from cryptnox_id_cli.output.render import Output
from cryptnox_id_cli.transport.errors import CryptnoxError


class OutputPath(click.Path):
    """A file the command writes, refused before the command runs when it cannot be written."""

    def __init__(self) -> None:
        super().__init__(dir_okay=False, writable=True)

    def convert(self, value: Any, param: click.Parameter | None, ctx: click.Context | None) -> Any:
        if not value:
            self.fail("The path is empty.", param, ctx)
        try:
            os.stat(value)
        except FileNotFoundError:
            parent = os.path.dirname(value) or os.curdir
            if not os.path.isdir(parent):
                self.fail(f"Directory {parent!r} does not exist.", param, ctx)
            if not os.access(parent, os.W_OK | os.X_OK):
                self.fail(f"Directory {parent!r} is not writable.", param, ctx)
        # ValueError: a NUL in the path.
        except (OSError, ValueError) as exc:
            reason = getattr(exc, "strerror", None) or str(exc)
            self.fail(f"File {value!r} cannot be written: {reason}.", param, ctx)
        return super().convert(value, param, ctx)


def _owner_only(path: str, flags: int) -> int:
    return os.open(path, flags, 0o600)


def write_file(
    path: str, data: bytes | str, *, private: bool = False, exclusive: bool = False
) -> None:
    """Write ``data`` to ``path``; a failure becomes a CryptnoxError that names the file.

    ``private`` creates a new file readable by its owner only; ``exclusive`` refuses an
    existing file.
    """
    text = isinstance(data, str)
    mode = ("x" if exclusive else "w") + ("" if text else "b")
    try:
        with open(
            path,
            mode,
            encoding="utf-8" if text else None,
            opener=_owner_only if private else None,
        ) as fh:
            fh.write(data)
    # ValueError: text that UTF-8 cannot encode.
    except (OSError, ValueError) as exc:
        reason = getattr(exc, "strerror", None) or str(exc)
        raise CryptnoxError(f"could not write {path}: {reason}") from exc


def write_file_or_warn(out: Output, path: str, data: bytes | str, instead: str) -> bool:
    """Write ``data`` to ``path`` after the card changed; on failure warn instead of stopping."""
    try:
        write_file(path, data)
    except CryptnoxError as exc:
        out.warn(f"{escape(str(exc))}; {instead}")
        return False
    return True
