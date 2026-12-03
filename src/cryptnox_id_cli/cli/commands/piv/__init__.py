# SPDX-FileCopyrightText: 2026 Cryptnox SA
# SPDX-License-Identifier: LGPL-3.0-only OR LicenseRef-Commercial

"""The ``piv`` command: PIV management and personalization.

Read-only views (info, status, discover, slots, inventory, validate), certificates,
data objects, attestation, PIN and PUK operations, the SCP03 admin channel,
quickstart, and the ``perso`` group: pre-personalization (``preperso``), PIN and PUK
values, on-card and imported keys, CSRs and certificates, data objects, smoke-test.
"""

from __future__ import annotations

import click

from . import admin, attestation, certs, objects, perso, pin, preperso, quickstart, views


@click.group("piv")
def command() -> None:
    """Manage the PIV applet (status, PIN, certs, objects, personalization)."""


command.add_command(views.info)
command.add_command(views.status)
command.add_command(views.discover)
command.add_command(views.slots)
command.add_command(views.inventory)
command.add_command(certs.certs)
command.add_command(attestation.export_attestation)
command.add_command(attestation.verify_attestation)
command.add_command(objects.objects)
command.add_command(pin.pin)
command.add_command(pin.puk)
command.add_command(admin.admin)
command.add_command(perso.preperso_redirect)
command.add_command(perso.perso)
command.add_command(views.validate)
command.add_command(quickstart.quickstart)

for _cmd in preperso.COMMANDS:
    perso.perso.add_command(_cmd)
del _cmd
