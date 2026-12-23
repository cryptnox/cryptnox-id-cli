# SPDX-FileCopyrightText: 2026 Cryptnox SA
# SPDX-License-Identifier: LGPL-3.0-only OR LicenseRef-Commercial

"""The per-invocation application context shared by all commands."""

from __future__ import annotations

import contextlib
from dataclasses import dataclass, field
from typing import TextIO

from cryptnox_id_cli import CLI_NAME
from cryptnox_id_cli.output.render import Output
from cryptnox_id_cli.secrets.redaction import Redactor
from cryptnox_id_cli.transport.errors import InputError
from cryptnox_id_cli.transport.pcsc import CardSession, RawConnection, connect, pick_reader


@dataclass
class AppContext:
    reader: str | None = None
    json: bool = False
    verbose: bool = False
    apdu_log_path: str | None = None
    dry_run: bool = False
    yes: bool = False
    timeout: int = 15
    no_color: bool = False
    elevated_result_out: str | None = None

    resolved_reader: str | None = field(default=None, init=False)
    out: Output = field(init=False)
    redactor: Redactor = field(init=False)
    _log_fh: TextIO | None = field(default=None, init=False)

    def __post_init__(self) -> None:
        self.out = Output(
            json=self.json,
            no_color=self.no_color,
            verbose=self.verbose,
            result_path=self.elevated_result_out,
        )
        self.redactor = Redactor()

    def _trace(self, line: str) -> None:
        if self.verbose:
            self.out.err.print(f"[dim]apdu {line}[/dim]")

    def ensure_apdu_log(self) -> TextIO | None:
        """The ``--apdu-log`` file, opened once with its header flushed.

        Raises :class:`InputError` when the file cannot be written. Each command calls this
        before it runs.
        """
        if self.apdu_log_path and self._log_fh is None:
            fh: TextIO | None = None
            try:
                fh = open(self.apdu_log_path, "a", encoding="utf-8")  # noqa: SIM115
                fh.write(f"# {CLI_NAME} APDU transcript (secrets redacted)\n")
                # Flushed now, so a file that takes no data fails here and not mid-command.
                fh.flush()
            # ValueError: a NUL in the path.
            except (OSError, ValueError) as exc:
                if fh is not None:
                    with contextlib.suppress(OSError):
                        fh.close()
                reason = getattr(exc, "strerror", None) or str(exc)
                raise InputError(
                    f"the APDU transcript could not be written to {self.apdu_log_path}: {reason}"
                ) from exc
            self._log_fh = fh
        return self._log_fh

    def apdu_trace(self, line: str) -> None:
        """Record one already-redacted transcript line (log file + verbose trace).

        The same sink :class:`CardSession` writes to, for code that transmits
        outside a session.
        """
        fh = self.ensure_apdu_log()
        if fh is not None:
            fh.write(line + "\n")
            fh.flush()
        self._trace(line)

    def make_session(self, conn: RawConnection, *, reader_name: str | None = None) -> CardSession:
        """Wrap an already-open connection in a CardSession with our redactor/log."""
        return CardSession(
            conn,
            redactor=self.redactor,
            apdu_log=self.ensure_apdu_log(),
            trace=self._trace,
            reader_name=reader_name,
        )

    def open_session(self) -> CardSession:
        """Connect to the resolved reader (Cryptnox/ACS-first) and return a CardSession."""
        name = pick_reader(self.reader)
        self.resolved_reader = name
        return self.make_session(connect(name), reader_name=name)

    def close(self) -> None:
        if self._log_fh is not None:
            try:
                self._log_fh.close()
            finally:
                self._log_fh = None
