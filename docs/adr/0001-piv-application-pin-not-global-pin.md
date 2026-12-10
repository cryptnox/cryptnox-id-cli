# 1. The PIV Application PIN, and no Global PIN

## Context

PIV (NIST SP 800-73-4) defines two cardholder PINs. The PIV Application PIN, key
reference `80`, belongs to the PIV applet. The Global PIN, key reference `00`, belongs
to the card platform: it is the GlobalPlatform global CVM, shared with every applet that
opts into it. The PIV applet on these cards can use either.

The Discovery Object's PIN Usage Policy (tag `5F2F`, SP 800-73-4 Part 1, 3.3.2) tells
middleware which PINs are present and which is primary. In the first byte, `40` marks
the Application PIN and `20` the Global PIN. In the second byte, `10` makes the
Application PIN primary and `20` the Global PIN.

One PIN shared by PIV, FIDO2 and DESFire cannot work, because the three verify in
incompatible ways:

- PIV verifies with VERIFY, a CVM that can bind to the global CVM.
- FIDO2's clientPIN is not a CVM. The host hashes the PIN and runs it through the PIN/UV
  auth protocol to obtain a token (`applets/fido/pinproto.py`). An authenticator that
  checked the global CVM instead would no longer follow CTAP2.
- DESFire has no PIN. Access is mutual authentication with symmetric keys the reader
  holds.

Of the three, only PIV can use the global CVM, and each is driven by its own host stack
(the PC/SC minidriver, WebAuthn, a contactless reader) that prompts on its own. The same
PIN value set in two places is still two secrets, with two retry counters and two change
flows that drift apart.

For PIV alone, the Global PIN is the wrong default for these cards:

- It is set through the card manager, not the admin channel, so PIV provisioning would
  depend on the card's master key.
- Its retry counter is card-wide: blocking it locks every applet that relies on it, not
  only PIV.
- The Windows minidriver path is little tested with cards whose primary PIN is the Global
  PIN, which puts Windows logon and Remote Desktop at risk.
- A Global PIN can only be discovered through the Discovery Object, which the standard
  objects flow does not write.

## Options

1. **The Application PIN only.**
2. **A Global PIN option for PIV in pre-personalization.** It ties PIV to the card
   manager, widens a lockout to the whole card, and risks Windows interoperability, for
   no gain on these cards.
3. **One PIN shared by PIV, FIDO2 and DESFire.** Not possible: the three verification
   models do not meet, and FIDO2 and DESFire cannot use the global CVM.
4. **The same PIN value set on PIV and FIDO2 during personalization.** It looks like one
   PIN but is two independent secrets that drift apart, and DESFire has no PIN to set.

## Decision

Option 1.

PIV uses the Application PIN, key reference `80`, provisioned over the admin channel and
independent of the card manager's key. No command offers a Global PIN, and no PIN is
shared across PIV, FIDO2 and DESFire. A Discovery Object this tool writes carries PIN
Usage Policy `40 10` (Application PIN, primary): `generate_discovery()` takes no policy
argument, and the code has no Global PIN key reference.

## Consequences

Any PIV middleware works with the card, and the Windows logon and Remote Desktop flow is
unchanged. PIV provisioning stays apart from the card manager, and a PIN lockout reaches
only PIV.

On a card with several GlobalPlatform applets that each want a PIN, the cardholder
manages more than one. That does not arise with PIV, FIDO2 and DESFire.

A deployment that needs one cardholder PIN across several GlobalPlatform applets needs a
later ADR that supersedes this one. It would add a card-manager step that sets the global
PIN, applet configuration that binds the PIV verifier to key reference `00`, a Discovery
Object with PIN Usage Policy `60 20` (both, Global primary) or `20 20` (Global only), and
a check of Windows logon before release.
