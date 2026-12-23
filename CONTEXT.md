# Cryptnox ID CLI

Management tooling for a smartcard family carrying three independent functions - PIV
identity credentials, FIDO2 passkeys, and MIFARE DESFire contactless applications.
The language below keeps the functions, their interfaces, and their administration
models from blurring into each other.

## Language

### The card

**Card function**:
One of the three independent capabilities on the card: PIV, FIDO2, or MIFARE DESFire.
Functions share the plastic but not state, keys, or admin channels.
_Avoid_: applet (DESFire is not a JavaCard applet), app, mode

**Contact interface**:
The wired ISO 7816 interface; the only interface where the PIN, the PUK, the
PIN-protected keys and the management key (9B) work. The admin channel works over
both interfaces unless the applet's contactless-administration lock is set, which the
remote service does when it reinstalls the applet. One profile departs from this: `ms-logon-nfc`, for the build with
FIPS mode off, opens the PIN and the 9A keys to the contactless interface.
_Avoid_: chip mode

**Contactless interface**:
The ISO 14443 (PICC) interface; the only interface where DESFire answers.
_Avoid_: NFC mode (phone NFC follows different rules than PC/SC contactless)

**Contactless limit**:
A lower try allowance the applet can give the PIN or PUK over the contactless
interface. It comes out of the same counter as the contact tries: once wrong values
on either interface bring that counter down to the gap between the contact and the
contactless retries, contactless commands answer as if the verifier were blocked
while contact tries remain. Only a check from a contact reader tells the two apart.
_Avoid_: blocked (for a limit reached over contactless only)

**No retry limit**:
A PIN or PUK the applet keeps without a try count: a wrong value never blocks it,
and the card reports no number of tries left.
_Avoid_: blocked, zero tries

**Card manager**:
The card's issuer security domain (`A000000151000000`). It holds the card's lifecycle
and administers what is loaded on the card; its key is the card's master key.
_Avoid_: master applet

**Fuse**:
The manufacturer's last step on the whole card: the JCOP configuration is sealed,
the card's lifecycle is set to SECURED and the card-manager key is replaced. It
cannot be undone. A fused card still loads and deletes applets for whoever holds
the card-manager key. Finalize is the PIV applet's own lock and is a different step.
The remote service's `fused` setting means something else: a card manager on a key
derived per card from Cryptnox's master key.
_Avoid_: finalize (applet-level), lock (only one part of it), "fused" for a card's
key tier

### PIV structure and lifecycle

**Pre-personalization**:
The step that creates the PIV applet's structure - containers, key objects,
verifiers - from a profile, once per card before personalization. Cards ship
without it. It decides what _can_ exist on the card.
_Avoid_: provisioning (ambiguous), setup

**Personalization**:
Filling the pre-personalized structure with PIN/PUK values, keys, certificates, and
data objects. It decides what _does_ exist.
_Avoid_: provisioning, enrollment

**Personalization state**:
A ladder, never a boolean: pre-personalized, partially personalized, personalized.
Output state labels follow the ladder. Finalized (SECURED) is reported beside the
ladder, not as a rung: finalize locks the structure only, so a secured applet can
sit at any rung. Where the interface refuses the PIN probe, the rung is read from
the data objects alone and the PIN's own state is reported as not readable.
_Avoid_: initialized, blank, done

**Inventory**:
The applet's own listing of its structure - key objects, verifiers, containers and
config flags with their access rules - read without authentication.
_Avoid_: dump, snapshot (export-config is a different, observed-state file)

**Profile**:
A named pre-personalization configuration, such as `cryptnox-default` or `ms-logon`.
_Avoid_: template, preset

**FIPS-mode build**:
The PIV applet as cards ship with it, built with the applet's FIPS mode on. That
mode bounds what a profile may ask for: a PIN of at least 6 digits, at most 15
retries, no PIN over the contactless interface without secure messaging. Its
counterpart, the *build with FIPS mode off*, is the same applet without those
bounds; the remote service installs either on request. The applet reports which
one it is in its status, read without authentication.
_Avoid_: FIPS card, FIPS-certified (a build is not a certification claim), variant
(the service's protocol word, kept for the option `--piv-variant` only)

**Slot**:
A PIV key reference (9A authentication, 9C signature, 9D key management, 9E card
authentication) holding at most one private key.
_Avoid_: container (that holds bytes, not keys)

**Data object**:
A PIV container addressed by its object identifier: CHUID, CCC, certificates,
Discovery. A certificate and its slot's key are separate things.
_Avoid_: file, record (DESFire vocabulary)

**Discovery Object**:
The optional PIV data object carrying the PIN usage policy - the one PIV object
returned bare rather than wrapped. Absence is a normal, spec-legal state.
_Avoid_: discovery file

**Quickstart**:
The one-shot personalization chain from blank card to usable credential, which skips
completed steps and resumes after a failure.
_Avoid_: init, enroll

**Smoke test**:
A sign/verify round trip with an on-card key, proving the credential works.
_Avoid_: self-test (the FIDO2 credential self-test is a different operation)

### Keys and administration

**Admin channel**:
The SCP02/SCP03 secure channel to the PIV applet, through which PIV writes go. The
one exception is reading back a large generated public key, which some cards deliver
only after management-key authentication.
_Avoid_: management key (a different key with a different authentication - see
Management key)

**Hardened channel**:
The admin channel at SCP03 security level 0x33, where the card authenticates and
encrypts its answers as well as the commands, so nothing between the service and the
card can alter what the card says. The legacy level (0x03, and every SCP02 channel)
protects the commands only; the remote service issues no key attestation over it.
_Avoid_: encrypted channel, full channel

**Management key (9B)**:
The PIV applet's own AES administration key at key reference 9B. It authenticates over
plain APDUs (GENERAL AUTHENTICATE, mutual) and authorizes writes to the key objects it
administers, which is every key object unless a profile names another. Contact-only.
The CLI uses it for one thing: finishing on-card key generation when the admin channel
cannot return the full public-key template. Its value comes from `--default-keys` or
`PIV_MGMT_KEY`.
_Avoid_: admin key (collides with the admin channel), Yubico-style management key (it
does not replace the admin channel and no PIN/PUK operation uses it)

**Default keys**:
The publicly documented GlobalPlatform test key value. It authenticates convenience,
not identity: a card still on default keys is administrable by anyone.
_Avoid_: factory secret, our keys

### Trust

**Genuineness**:
The card-level attestation function: a device key proves possession by signing a
challenge, and its certificate chain anchors to a pinned trust anchor. The verdict
is GENUINE only when both hold.
_Avoid_: attestation (alone - see Key attestation)

**Key attestation**:
The per-key PIV attestation: a factory-issued leaf certificate for one slot's key,
validated against a pinned trust anchor.
_Avoid_: genuineness, device cert

**Pinned trust anchor**:
A root CA shipped with the package, or added from `$CRYPTNOX_TRUST_DIR` or
`genuine verify --anchors`. A chain is trusted only because it terminates at
a pinned root, never because a root arrived with the card; an uncovered chain is
unverifiable, never passing.
_Avoid_: CA bundle, system trust

### MIFARE DESFire

**Secure Dynamic Messaging (SDM)**:
The DESFire EV3 mechanism that embeds per-read authentication data (UID, counter,
MAC) into a file's NDEF content. EV3-only.
_Avoid_: SUN (the message SDM produces, not the mechanism)

**Free access right**:
A file access right set to ``E``: the card grants that operation without a key, and talks
plain to a key that does not hold the right.

**Free create/delete**:
An application key setting that lets anyone create and delete files in the application.
``sdm setup`` clears it, leaving both to the application master key.

**Hidden file settings**:
An application without free directory listing answers GetFileSettings only in an EV2
session with its application master key.

### Remote service

**Remote service**:
The Cryptnox-operated service that performs PIV lifecycle operations needing keys
that never leave Cryptnox, with the card in the holder's own reader. It drives; the
tool relays.
_Avoid_: cloud, backend, API (it is an operation partner, not a data source)

**Relay**:
The tool's role during a remote operation: transmit each command the service sends
to the card and return the answer verbatim. The relay never sends a command of its
own and never reassembles a chained response.
_Avoid_: proxy, tunnel (both suggest transparency; the relay refuses)

**Relay policy**:
The fail-closed allow-list the relay applies to every command before it reaches the
card: which applet may be selected, which instructions may pass, how many
authentication attempts each security domain may see. A refusal ends the operation.
_Avoid_: firewall, filter (a filter drops; the policy stops)

**Consumer lock**:
The remote operation that hands a card to its owner alone: the service replaces the
card-manager key and the PIV security domain's key version 2 with random keys it
discards, and key version 1 and the management key as the owner chooses. Nobody,
Cryptnox included, can administer the card's GlobalPlatform layer afterwards. It
cannot be undone.
_Avoid_: hard lock, fuse (the manufacturer's step)

**Key sheet**:
The keys a consumer lock delivers to the owner, encrypted to a one-time key of the
run that asked for them; on disk, a passphrase-protected `CNXKS1` file.
_Avoid_: key file, backup (the card keeps no copy to restore)

### Tool behavior

**Dry run**:
The mode that writes nothing to the card: commands that can plan show their intended
actions, and commands that cannot plan refuse to run.
_Avoid_: simulation, preview (card responses are not simulated)
