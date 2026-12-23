Troubleshooting
===============

First stop, always:

.. code-block:: console

   $ cryptnox-id doctor

It checks the PC/SC service, readers, transport, and each card function, and
says what to fix.

Quick hits:

* **FIDO commands fail on Windows** — run from an Administrator terminal.
* **DESFire not answering** — use a DESFire-capable *contactless* reader.
* **A PIN step fails over NFC** — the PIN, the PUK and the PIN-protected keys are
  contact-only (the ``ms-logon-nfc`` profile opens the PIN and the 9A keys to
  NFC); administration works over both interfaces unless the applet's
  contactless-administration lock is set, as it is on a card the remote
  service reinstalled.
* **A new certificate does not show in** ``certutil -scinfo`` — Windows can keep
  the certificate it first enumerated from a card, because the import does not
  change the CHUID the cache is keyed to. Pull the card out and put it back; if
  the old certificate is still listed, restart. Then delete the replaced
  certificate from the user's Personal store
  (:doc:`/piv/windows-logon-and-remote-desktop`).
* **Remote Desktop has no card, or its prompt does not offer it** — see
  :ref:`windows-rdp-no-card`.
* **yubico-piv-tool sees nothing** — pass your reader: ``-r <substring>``.
* **Two readers hold a card** — the CLI refuses to guess; pass ``--reader``.

Reader and transport
----------------------

**"No PC/SC readers found" / cannot reach the PC/SC service.**
Windows: ensure the *Smart Card* service (``SCardSvr``) is running. Linux: start
``pcscd`` and install ``libccid``. macOS: PC/SC is built in.

**Multiple readers, wrong one picked.**
The CLI prefers ACS readers. Pass ``--reader <index>`` or a name substring
(``--reader "ACR1252 1S CL Reader PICC"``). ``cryptnox-id readers`` shows the
indices.

**Reader compatibility (DESFire).**
DESFire native commands are passed through correctly by the **ACS ACR1252**
(PICC interface). The **HID OMNIKEY 5422CL is incompatible** — DESFire frames go
unanswered (and the link can wedge into ``SCARD_E_READER_UNAVAILABLE``); PIV and
GlobalPlatform still work on it. Use a DESFire-capable reader for ``mifare``
commands.

Status words and errors
-------------------------

**``SCARD_E_NO_ACCESS 0x80100027`` on ``fido`` commands.**
Windows blocks non-elevated PC/SC access to the FIDO CTAP AID. Run the command
from an **Administrator terminal**; the CLI prints exactly this guidance and can
relaunch itself elevated.

**``6D00`` to DESFire commands (even contactless).**
A JavaCard applet (e.g. PIV) is currently selected and answering the interface.
DESFire is the card's **default applet**: re-present the card or open a fresh
connection without selecting anything, on a DESFire-capable reader. The CLI's
detector probes DESFire first for this reason.

**``6700`` (wrong length) on large PIV writes.**
A full certificate does not fit one short APDU, and extended length is rejected
on these transports. The CLI sends large objects via **ISO command chaining**
(CLA ``0x10``); ``import-cert`` does this automatically.

**``6700`` on ``SELECT PIV``, only over a contactless reader
(``info`` shows PIV as ``Unknown``).**
The multi-applet card rejects the *first* case-4 ISO SELECT (data **+ Le**)
issued right after a DESFire native-command session, and the composite detector
(``info`` / ``doctor`` / ``report full``) probes DESFire first. The identical
SELECT sent as **case-3** (no Le) is accepted and returns the FCI, so the CLI
retries once without Le. Standalone ``piv …`` commands are never affected. If
you script raw ``apdu`` calls, drop the trailing Le on the SELECT that follows
DESFire native commands.

**``6E27``-style failure on the second admin command in one SCP03 session.**
This JCOP 4.5 card accepts only **one application APDU per applet-directed SCP03
session**. The CLI opens a fresh SCP03 channel per admin/perso command (and uses
ISO command chaining when one logical command must span blocks), so you should
not hit this in normal use — only when scripting raw ``apdu`` calls.

**``PIN verification refused (SW=6982)`` on the first command that asks for the
PIN, and ``piv status`` / ``piv pin status`` say the PIN is not usable over this
interface, right after ``set-pin`` succeeded.**
You are on a contactless (NFC/PICC) reader. The PIN and PUK verifiers are
**contact-only** on every built-in profile but ``ms-logon-nfc``, and so are
the 9A/9C/9D keys;
only the admin channel (``load-config``, ``set-pin``, ``set-puk``,
``generate-key``, ``import-cert``, ``write-standard-objects``) works over
both interfaces, which is why pre-personalization and personalization got
that far. (One exception: on-card RSA generation that needs the
management-key fallback, since 9B is contact-only too.) The PIN you set is
on the card. Move it to a contact reader and continue with the step that
failed. Over NFC the card offers the PIN-less functions only: the CHUID, the
card-authentication certificate and the 9E card-authentication key.

**``6985`` (conditions not satisfied) on ``generate-csr`` / signing.**
The slot's key has the wrong role. Signing needs a key whose role includes
**SIGN**, such as **9C** (or a 9A provisioned with the ``ssh`` / ``ms-logon``
profile); a default-profile 9A is AUTHENTICATE-only and refuses ``GENERAL
AUTHENTICATE`` signing. The error names the key's role, and ``piv inventory``
lists the role of every key object. A role cannot be changed; to give the slot
a signing key, add a key object for another algorithm with ``piv perso
create-key-object`` (see :doc:`/piv/piv-commands`). See
:doc:`/piv/pre-personalization-profiles`.

**``6986`` on ``piv inventory``.**
The applet's ``restrict-enumeration`` config flag is set, so the structure
listing needs the admin role. Version, state and config are still readable.

**``0xAE AUTHENTICATION_ERROR`` on ``mifare app delete``.**
Deleting an application requires authentication. Pass ``--zero-key`` (factory
default) or ``--key-env NAME``; the CLI then authenticates and sends a MACed
DeleteApplication.

**``0xAE AUTHENTICATION_ERROR`` on ``mifare files create-standard``, ``value create`` or
``record create``.**
The application has no free create/delete, for example after ``mifare sdm setup``,
so creating a file needs the application master key, which these commands do not
send. Create those files in another application.

**``0x9D PERMISSION_DENIED`` on ``mifare write``.**
The file's write access condition needs a key you have not authenticated with,
or you authenticated with the wrong key number. Check ``--key-no`` and the
file's access rights.

FIDO2
-------

**Nothing happens / access denied even as Administrator.**
Confirm the terminal is truly elevated (``fido info`` prints a non-elevated
warning otherwise). Some security software also brokers WebAuthn; close other
FIDO clients.

Genuineness
-------------

**``genuine`` reports "applet not found" on a contactless reader.**
The genuineness applet is **contact-only**: it does not answer over the
contactless interface (SELECT returns ``6A82``). Use a contact reader (e.g. ACS
ACR39U). ``info``, ``report genuine`` and the card section of ``report full``
show ``GenuinenessNeedsContactReader`` when DESFire is reachable, i.e. you are
on a contactless interface.

**``genuine verify``: proof of possession ``valid`` but chain ``not verified``
(``NOT proven``).**
No Cryptnox genuineness root is pinned, so the chain cannot be anchored — the
tool reports ``NOT proven`` rather than silently passing. Pass ``--anchors DIR``
with the trust anchor, or bundle the pinned root. A **dev** card chains to a
throwaway dev root: ``genuine verify --anchors <dev-ca-dir>``.

**Genuineness is not the ISD / PIV-SSD check.**
``genuine verify`` proves the attestation applet's device key and certificate
chain. It does **not** verify the per-card ISD or PIV-SSD keys (KDF/HSM-derived)
— this tool has no access to those secrets, and the output says so. The
per-card PIV-SSD key set is key version 2 of the PIV security domain; see
:ref:`piv-admin-key-rotation` for what it is and why to leave it in place.

Remote service
--------------

``remote`` commands exit with a code that names the failure class (see
:doc:`/exit-codes`):

- **13** ``remote_connect``: the service could not be reached or the TLS
  handshake failed. Check the network; the endpoint is fixed to
  ``wss://piv.cryptnox.com``. With ``CRYPTNOX_REMOTE_URL`` set, only
  ``authenticate`` and ``inspect`` run, and only to ``wss://`` or loopback.
- **14** ``remote_protocol``: the service sent a frame the tool cannot
  interpret. Update the tool; if the newest version fails the same way,
  report it with the message.
- **15** ``remote_policy``: the service asked for a card command the relay
  policy refuses; the message names the command header. Nothing was sent to
  the card for that command and the operation stopped. This is the tool
  protecting the card; report the header so the policy can be reviewed.
- **16** ``remote_failed``: the exchange completed and the service reported
  the operation as failed; the error object carries the service's result.
  A per-card rate limit exists; wait before retrying. A ``dev-reset``
  refused because the card cannot prove it is genuine, or a
  ``reset --default-keys`` refused for lack of a factory token, left the card
  untouched: contact Cryptnox support to have the card re-provisioned.
  A failed ``consumer-lock`` names the step it stopped at and the service's
  note on what can still be recovered; keys delivered before the failure are
  saved or shown all the same, and the output says where they went.
- **17** ``key_sheet``: for ``remote key-sheet``, the file did not decrypt;
  check the passphrase. For ``consumer-lock``, the service reported success
  but the delivered keys are lost or failed a check: they did not open with
  this run's key; the sheet file could not be written and standard error was
  not a terminal to show them on; their check values did not match, or the
  sheet was made for another card; a run that delivers keys received none; or
  the service delivered keys the run did not ask for and there was nowhere to
  put them. The error says which. Keys that failed a check are still saved or
  shown as delivered.

When |cli| stops a ``consumer-lock`` itself, with 15 for a refused command or
12 when the card stopped answering, the time limit ran out or the run was
interrupted twice, it sends nothing more to the card and waits up to 30
seconds for the service's result. Keys delivered before the stop are then
saved or shown, the service's recovery note is printed, and with ``--json``
the error object carries the result. When a run fails after a command that
writes reached the card, |cli| warns that the card may be partly changed,
names the keys the relayed commands could have replaced or sealed, and says
whether a ``reset`` can still rebuild it.

``remote consumer-lock`` stops with "the card's PIN holds no value" (or the
PUK, or both) under ``--ssd-key1 seal``: after that lock nobody can open the
admin channel, which sets a first PIN and a first PUK, so a PUK without a
value could never be given one, and a PIN only with the PUK. Run ``piv perso
set-pin`` and ``piv perso set-puk`` first, after ``piv perso load-config
--profile cryptnox-default`` on a card that has no PIV structure yet, or keep
key version 1 with ``--ssd-key1 keep`` or ``provided``. The service was not
contacted and the card is unchanged.

``remote reset``, ``remote dev-reset`` and ``remote consumer-lock`` refuse to run non-interactively
without ``--i-understand-this-is-irreversible``, and ``--yes`` is not
accepted for them. ``remote attest`` refuses non-interactively without
``--yes`` when the slot or the attestation container already holds a
certificate.


yubico-piv-tool interop
-------------------------

**``yubico-piv-tool`` sees nothing / "failed to connect".**
It defaults to Yubico's own reader-name matching. Pass your reader explicitly
with ``-r <substring>``. Note that ``yubico-piv-tool`` gates its connect on the
applet answering a Yubico firmware-version query — OpenSC and the Windows
minidriver use standard PIV discovery instead and are unaffected. See the interop
matrix in :doc:`/piv/quick-start-a-working-piv-card`.

Getting a shareable diagnostic
--------------------------------

.. code-block:: console

   $ cryptnox-id report full --out report.json

Writes a secret-safe JSON snapshot of all three functions to attach to a bug
report. It never contains PINs or keys.
