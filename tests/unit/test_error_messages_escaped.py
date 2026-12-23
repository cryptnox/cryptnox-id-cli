# SPDX-FileCopyrightText: 2026 Cryptnox SA
# SPDX-License-Identifier: LGPL-3.0-only OR LicenseRef-Commercial

"""Error messages show outside text with its control characters escaped.

An error can quote a reader name, a profile file or the service's answer. Its control
characters are shown as escapes, so they cannot recolour or rewrite the terminal; its line
breaks stay, because the CLI writes some messages over several lines itself.
"""

from __future__ import annotations

import pytest
from _cardfakes import HOSTILE, HOSTILE_SHOWN, run

from cryptnox_id_cli.cli.context import AppContext
from cryptnox_id_cli.transport.errors import CryptnoxError


@pytest.mark.xfail(
    strict=True, raises=AssertionError, reason="control characters reach the terminal"
)
def test_error_messages_show_outside_text_escaped_and_keep_their_line_breaks(monkeypatch):
    def refuse(self, *args, **kwargs):
        raise CryptnoxError(f"reader {HOSTILE} failed.\nRe-run with --reader.")

    monkeypatch.setattr(AppContext, "open_session", refuse)
    result = run(["info"])
    assert result.exit_code == 1
    assert "\x1b" not in result.output
    shown = HOSTILE_SHOWN.replace("\\n", "\n")
    assert f"error: reader {shown} failed.\nRe-run with --reader." in result.output
