Windows logon & Remote Desktop
==============================

Windows reads the card through its inbox PIV minidriver: no Cryptnox driver
is needed on the PC or on the remote computer. This guide personalizes the
card for Windows logon, locally and over Remote Desktop. Over Remote Desktop
the card reaches Windows by one of four routes, depending on how the remote
computer is joined (Active Directory, Microsoft Entra ID, or neither) and on
Network Level Authentication (NLA): see `Remote Desktop`_.

How it has to look
------------------

Windows reads the logon certificate from slot **9A** (PIV Authentication) via
the inbox PIV minidriver. The applet only performs client-authentication
signing for keys created with a SIGN-capable role, so the card must be
pre-personalized with the **ms-logon profile** (its 9A keys are
``AUTHENTICATE+SIGN``, and it adds an importable RSA-2048 object on 9A).

Logon needs a **contact** reader, or the contact slot of a combo reader. Over
contactless this applet accepts a PIN only inside PIV secure messaging (the
SP 800-73-4 virtual contact interface); the ``ms-logon`` profile creates the
PIN for contact use only, and the inbox minidriver has no documented support
for secure messaging. A card that must log on over NFC needs another applet
build and the ``ms-logon-nfc`` profile: see `Logon with the card on an NFC
reader`_.

The certificate itself is dictated by the directory that checks it, Active
Directory or Microsoft Entra ID, not by the card:

* issued by a CA that directory trusts for logon — a self-signed certificate
  can never log on. In Active Directory that is a CA in the domain's
  **NTAuth** store: an AD CS enterprise CA is published there automatically,
  another CA with ``certutil -dspublish -f ca.cer RootCA`` and
  ``certutil -dspublish -f ca.cer NTAuthCA``. In Entra ID it is a CA
  registered for certificate-based authentication in the tenant (see
  `Microsoft Entra ID`_);
* with the contents of a smart-card-logon template: *Client Authentication*
  and *Smart Card Logon* EKUs, the user's **UPN in the Subject Alternative
  Name** (*Other Name: Principal Name*), key usage *Digital Signature* and a
  Subject Key Identifier;
* in Active Directory, since the KB5014754 strong-mapping enforcement,
  carrying the **SID security extension** — Active Directory Certificate
  Services adds it automatically when issuing against a user from a current
  template on an up-to-date CA. A certificate from a CA outside the domain
  needs an explicit strong mapping instead, for example
  ``Set-ADUser jdoe -Replace @{altSecurityIdentities='X509:<SKI>0123456789abcdef0123456789abcdef01234567'}``,
  where ``X509:<SKI>`` is typed as is and the hex after it is the
  certificate's Subject Key Identifier;
* the key in 9A must be **RSA** — see below.

.. important::

   **Use an RSA key on Windows. The inbox PIV minidriver does not enumerate EC
   keys.**

   With an EC key in 9A, Windows does not merely reject the certificate, it
   never builds a key container at all: ``certutil -scinfo`` reports
   ``NTE_BAD_KEYSET``, nothing appears in the Windows certificate store, and no
   application can offer the credential. The card looks empty rather than
   broken, which makes this easy to misdiagnose.

   This is a property of the Windows driver, not of this card. The same test
   reproduces on a YubiKey 5, and P-384 fails the same way as P-256.

   Because of this, ``piv quickstart`` defaults to RSA-2048 on the
   ``ms-logon`` and ``ms-logon-nfc`` profiles with slot 9A, the Windows
   shapes, and to ECC everywhere else. The examples below pass
   ``--algorithm RSA2048`` all the same, so a copied command stays right if
   the shape changes. The RSA key is still
   generated **on-card** and never leaves it, so choosing RSA costs nothing in
   key protection.

   If a deployment genuinely requires ECC on Windows, that needs a third-party
   minidriver (Yubico's supports P-256/P-384), which is outside the
   no-extra-software path this guide describes.

Step 0 — pre-personalize with the ms-logon profile (once per card)
------------------------------------------------------------------

.. code-block:: console

   $ cryptnox-id piv perso load-config --profile ms-logon --default-keys
   $ cryptnox-id piv quickstart --profile ms-logon --include-preperso \
        --slot 9A --algorithm RSA2048 --cert-mode csr --csr-out 9a.csr.pem --default-keys

The second form does everything in one shot — PIN, PUK, an on-card **RSA-2048**
key in 9A (the private key never leaves the card), a CSR for your CA, and the
CHUID/CCC objects Windows expects. It reports the key type it chose as it runs.

On a card that returns at most 256 bytes of a public key over the admin
channel, the RSA generation finishes behind the PIV management key (``9B``),
and a card fresh from pre-personalization holds no value for it
(:doc:`/piv/piv-personalization`). ``quickstart`` then stops at
``generate-key`` and names the command that loads one. Run it, then repeat the
same ``quickstart`` command; it skips the steps already done:

.. code-block:: console

   $ cryptnox-id piv perso set-mgmt-key --default-keys

Step 1 — get the certificate issued
-----------------------------------

Two paths; pick the one your PKI supports. Path A2 is Path A run by an
administrator for another user.

**Path A — CSR to the CA (key stays on-card).** Submit ``9a.csr.pem`` against
a smart-card-logon template and import the issued certificate:

.. code-block:: console

   $ certreq -submit -attrib "CertificateTemplate:SmartcardLogon" 9a.csr.pem 9a-issued.cer
   $ cryptnox-id piv perso import-cert --slot 9A --cert 9a-issued.cer --csr 9a.csr.pem

``--csr`` makes the import refuse a certificate whose public key is not the
one in the CSR, which is what happens when an enrollment tool generated a key
of its own instead of signing the card's request. A certificate for another
key would be written without complaint and fail only at logon.

A Windows machine that has already enumerated the card can keep presenting the
certificate it found first: the minidriver's cache is keyed to the card's
CHUID, which the import does not change. Pull the card out of the reader and
put it back, which can be enough, also for a card redirected into a Remote
Desktop session. If the old certificate is still listed, restart. Then delete
the replaced certificate from the user's Personal store (``certmgr.msc`` ->
Personal -> Certificates): Windows leaves it there, it still points at the key
on the card, and sign-in prompts keep offering it.

**Path A2: enroll on behalf of another user (enrollment agent).** An
administrator provisioning a card for another Active Directory user cannot use
the MMC *Enroll on behalf of* wizard: it generates a new key in software, so
the issued certificate does not match the key in 9A. Instead, wrap the card's
CSR in a CMC request that names the user and is signed with the
administrator's enrollment agent certificate, and submit that. The key stays on
the card.

The CA needs, once:

* an enrollment agent certificate for the administrator, from the *Enrollment
  Agent* template (extended key usage *Certificate Request Agent*,
  ``1.3.6.1.4.1.311.20.2.1``), with its private key in the administrator's
  certificate store;
* a smart-card-logon template, schema version 2 or later, with one authorized
  signature and the application policy *Certificate Request Agent* under
  *Issuance Requirements*, the subject built from Active Directory with the UPN
  in the alternative name, Enroll permission for the enrollment agent, private
  key archival off, and a minimum key size no larger than the card's key
  (2048);
* if the CA restricts enrollment agents (CA properties, *Enrollment Agents*),
  an entry that allows this agent for this template and these users.

On the administrator's Windows machine, find the agent certificate's
thumbprint:

.. code-block:: powershell

   Get-ChildItem Cert:\CurrentUser\My |
       Where-Object { $_.EnhancedKeyUsageList.ObjectId -contains '1.3.6.1.4.1.311.20.2.1' } |
       Format-List Subject, Thumbprint, NotAfter

Wrap the CSR from Step 0 with :download:`eobo-wrap.ps1
<../../scripts/windows/eobo-wrap.ps1>` (Windows PowerShell and the built-in
CertEnroll COM objects, nothing to install) and check the result:

.. code-block:: powershell

   .\eobo-wrap.ps1 -CsrPath .\9a.csr.pem -RequesterName "CONTOSO\jdoe" -AgentThumbprint <thumbprint>
   certutil -dump .\eobo-cmc.req

``-MachineStore`` takes the agent certificate from the computer's store instead
of the user's. ``certutil -dump`` should show the requester name, the card's
request unchanged inside, and the agent certificate as the signer. Submit the
request and import the issued certificate:

.. code-block:: console

   $ certreq -submit -config "<CA host>\<CA name>" -attrib "CertificateTemplate:<template>" eobo-cmc.req jdoe.cer
   $ cryptnox-id piv perso import-cert --slot 9A --cert jdoe.cer --csr 9a.csr.pem

As in Path A, ``--csr`` refuses a certificate issued for another key.

.. note::

   The wrap is tested on Windows: ``certutil -dump`` shows the requester name,
   the unchanged inner request and the agent's signature. Submission to a CA
   and logon with the issued certificate are not tested.

The script:

.. literalinclude:: ../../scripts/windows/eobo-wrap.ps1
   :language: powershell
   :lines: 4-

**Path B — PKI-issued PKCS#12 (centralized key generation).** If your PKI
delivers a ``.pfx``/``.p12``, one command imports both the key and the
certificate:

.. code-block:: console

   $ cryptnox-id piv perso import-p12 --slot 9A --p12 user.pfx

(The container password comes from a masked prompt or
``CRYPTNOX_PIV_P12_PASSWORD``; chain certificates inside the container are
ignored — PIV stores the entity certificate.)

Step 2 — verify Windows sees the card
-------------------------------------

.. code-block:: console

   $ certutil -scinfo

You should see the card bind to the PIV minidriver ("Identity Device (NIST SP
800-73 [PIV])") and the 9A certificate listed.

Windows logon, like OpenSC, uses **standard PIV discovery and standard PIV
commands only** — an ``ms-logon`` card lists its certificate and produces a
PIN-verified signature with the 9A key under OpenSC (tested with the ECC key
on 9A; on-card signing with the RSA-2048 key is separately verified via the
CLI's smoke test). The Yubico-specific connect requirement of
``yubico-piv-tool`` (see the :doc:`/piv/quick-start-a-working-piv-card` interop note) plays no role in logon.

.. note::

   **If another vendor's smart-card middleware is installed** (SafeNet/Thales,
   etc.), its ATR mask may claim this card before Windows runs PIV discovery,
   handing it to the wrong driver. The fix is an administrator-level smart
   card registry association (Calais database) mapping this card's exact ATR
   to the PIV class minidriver — reversible, per machine. On machines without
   competing middleware, no configuration is needed.

Step 3 — log on
---------------

* **Local/interactive**: select the smart-card credential tile and enter the
  PIV PIN.
* **Remote Desktop**: in ``mstsc`` the card is redirected by default (Show
  Options -> Local Resources -> More… -> *Smart cards or Windows Hello for
  Business*), but **not** when the connection starts from a saved, unsigned
  ``.rdp`` file. Which prompt asks for the PIN depends on the route: see
  `Remote Desktop`_.

Remote Desktop
--------------

Tested from a Windows 11 Enterprise 26H2 client (Entra-joined) with a contact
reader, against Windows 11 and Windows Server 2022 targets, with an RSA-2048
key in 9A and |cli| 1.3.0. Points taken from Microsoft's documentation and not
tested are marked.

.. list-table::
   :header-rows: 1
   :widths: 22 26 26 8 18

   * - Route
     - Remote computer
     - Where the PIN is typed
     - NLA
     - Result
   * - Route 1: card inside the session
     - Any Windows, even standalone
     - In the session, when a program uses the card
     - On
     - Works
   * - Route 2: Entra *web account* sign-in
     - Joined to Microsoft Entra ID
     - On the client, in a Microsoft sign-in prompt
     - On
     - Works
   * - Route 3: card at the remote logon screen
     - Entra-joined, or member of an AD domain
     - On the remote logon screen
     - **Off**
     - Works
   * - Route 4: card with NLA in a domain
     - Member of an Active Directory domain
     - On the client, in the Remote Desktop credential prompt
     - On
     - Works
   * - Not possible
     - Entra-joined only, card chosen in the Remote Desktop credential prompt
     - —
     - On
     - Fails: this needs Kerberos, which a cloud-only set-up does not have

.. important::

   **A saved, unsigned .rdp file does not redirect the card by default.**
   Windows shows a *Remote Desktop Connection security warning* for it, in
   which *Smart cards or Windows Hello for Business* is **unticked**, even
   when the file contains ``redirectsmartcards:i:1``. Tick
   it before *Connect*, or the session has no card. The same box also passes
   the client user's Windows Hello credential into the session: it appeared
   there as a sign-in choice and its certificate was copied into the remote
   user's certificate store.

Route 1 — card inside a password session
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Nothing to set up on the server. Sign in with a password; inside the session
``certutil -scinfo`` lists the reader and the card, and programs can use the
certificate. On a standalone target the card cannot be the logon credential:
the prompt answers *No valid certificates were found on this smart card*.

Microsoft Entra ID
~~~~~~~~~~~~~~~~~~

Entra ID calls this certificate-based authentication. Configured through
Microsoft Graph as a Global Administrator (the Entra admin center offers the
same settings; its screens were not walked through):

.. code-block:: text

   POST https://graph.microsoft.com/v1.0/directory/publicKeyInfrastructure/certificateBasedAuthConfigurations
   { "displayName": "Smart card CAs" }

   POST https://graph.microsoft.com/v1.0/directory/publicKeyInfrastructure/certificateBasedAuthConfigurations/{id}/certificateAuthorities
   { "certificateAuthorityType": "root", "certificate": "<base64 of the DER file>" }

   PATCH https://graph.microsoft.com/v1.0/policies/authenticationMethodsPolicy/authenticationMethodConfigurations/x509Certificate
   { "@odata.type": "#microsoft.graph.x509CertificateAuthenticationMethodConfiguration",
     "state": "enabled",
     "includeTargets": [ { "targetType": "group", "id": "<group object id>" } ] }

* Permissions: ``PublicKeyInfrastructure.ReadWrite.All`` for the CA,
  ``Policy.ReadWrite.AuthenticationMethod`` for the method. Enable it for a
  pilot group, not for everyone.
* Do **not** send a ``displayName`` for the CA itself: Graph answers 400
  *Invalid value specified for property 'displayName'*. Entra names the CA
  from its subject.
* It took about 20 minutes until the sign-in page offered the certificate;
  earlier attempts return ``AADSTS90036``.
* With the tenant's default settings the UPN in the Subject Alternative Name
  matched the user's ``userPrincipalName`` without further mapping. Entra
  counts the certificate as **single-factor** by default.
* From Microsoft's documentation, not tested: without a CRL address on the CA
  entry Entra does not check revocation, so revoking a card's certificate does
  not block its sign-in; ``certauth.login.microsoftonline.com`` and its
  sub-domains must be reachable without TLS inspection.

Route 2 — Entra web account sign-in
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

For a target joined to Entra ID; NLA stays on. On the target, once, as a local
administrator, allow the user:

.. code-block:: console

   $ net localgroup "Remote Desktop Users" /add "AzureAD\alice@example.com"

On the client: ``mstsc`` -> Show Options -> Advanced -> *Use a web account to
sign in to the remote computer* (``enablerdsaadauth:i:1`` in a ``.rdp`` file),
and the target's **name as registered in Entra ID** (an IP address is
refused). A Windows Security prompt *Select a Certificate* appears for
``certauth.login.microsoftonline.com``: pick the card's certificate and type
the PIN. With ``username:s:<UPN>`` in the ``.rdp`` file the prompt goes
straight to the certificate.

* Answer within about 90 seconds, or the target drops the connection and the
  client stays on *Configuring remote session…* until it fails; connect again.
  The prompt can open behind other windows.
* Pick the certificate issued by the CA registered in Entra; any other gives
  ``AADSTS500191``. Stale certificates for the same card in the Personal store
  are still offered — delete them.
* On a Windows 10 or 11 target, a user logged on at that PC gets a 30-second
  question and is then disconnected (client editions allow one interactive
  session).
* After one sign-in, Entra single sign-on lets later connections for that user
  open without the certificate prompt and without the PIN, even with the card
  removed. To end it, remove the account under Settings -> Accounts -> Email &
  accounts on the client, or revoke the user's sign-in sessions. Requiring the
  card at every connection is a Conditional Access policy with sign-in
  frequency *Every time* (Microsoft's documentation; not tested).

Route 3 — card at the remote logon screen (NLA off)
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

The client does no authentication: the target shows its logon screen, sees
the redirected card and checks it itself, against Entra ID or the domain. It
works for Entra-joined and domain targets, also from clients outside the
domain.

* Target: System Properties -> Remote -> untick *Allow connections only from
  computers running Remote Desktop with Network Level Authentication* (or
  ``UserAuthentication = 0`` (DWORD) under
  ``HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp``).
* Client: a ``.rdp`` file with ``enablecredsspsupport:i:0`` and
  ``redirectsmartcards:i:1``, and the smart card box ticked in the security
  warning.
* Logon screen: Windows 11 — *Sign-in options* -> smart card icon -> PIN;
  Windows Server 2022 — *Other user* -> *Sign-in options* -> smart card icon ->
  PIN. The screen is cut off after about a minute without input.

With NLA off, anyone who can reach the Remote Desktop port gets a logon screen
before proving who they are.

Route 4 — Active Directory with NLA
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Enter the server's **DNS name**, not an IP address (Kerberos needs the name).
In *Windows Security: Enter your credentials* click **More choices** and pick
the entry marked *Smart card credential* — scroll if needed; *Security device
credential* entries are Windows Hello, not the card — then the PIN.

The PIN is typed once but the card is used **twice**: the client first gets a
Kerberos ticket for NLA, then the server logs the user on to the desktop with
the redirected card and asks the domain controller itself. So redirection must
be allowed, and the server must itself trust the CA and reach its CRL (a
domain member gets the trust from the domain). The user needs to be in
*Remote Desktop Users* on the server; on a domain controller only
administrators may sign in. The domain controllers need a certificate with the
*KDC Authentication* usage (AD CS: template ``KerberosAuthentication``, then
``Restart-Service kdc``). On the domain controller, event 4768 with
pre-authentication type 15 or 16 and the card's CA as issuer, once from the
client's address and once from the server's, proves the card was used.

From a client **outside the domain** (tested from Windows 11 26H2), the client
needs:

* to be joined to Microsoft Entra ID, as the tested client was: on a client in
  no domain and not Entra-joined, the credential prompt does not offer the
  card at all, so use route 3 there;
* DNS for the domain and a path to a domain controller and the server — check
  with ``nltest /dsgetdc:<domain>``;
* the root of the CA that issued the domain controllers' certificate in the
  computer's Trusted Root store (``certutil -addstore Root root.cer``,
  elevated); the tests used one CA for the domain controllers and the card;
* a CRL for that CA that it can fetch. The AD CS default CRL address is an LDAP
  path only domain members can use: publish the CRL over HTTP and put that
  address in the certificates, at least the domain controllers' (in the test
  the CRL was installed on the client by hand);
* a card certificate whose subject is the user's directory name with ``DC=``
  parts, as AD CS issues it.

An NTAuth entry on that client is not needed.

.. warning::

   Do not define the domain by hand with ``ksetup /addkdc`` or
   ``ksetup /addhosttorealmmap``. Windows then treats it as a foreign Kerberos
   realm, and on Windows 11 26H2 the smart-card sign-in fails *after* the
   domain controller issued the tickets, with *An authentication error has
   occurred. The supplied user buffer is not valid for the requested
   operation.* A password still works because Windows falls back to NTLM,
   which a smart card cannot do. Remove the entries and let DNS find the
   domain.

.. _windows-rdp-no-card:

When Remote Desktop does not see the card
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Run ``certutil -scinfo`` on the client first, then in a command prompt opened
by the card holder **inside** the session.

* *The Microsoft Smart Card Resource Manager is not running* inside the
  session: the card is not redirected. Either the client did not ask for it
  (the ``.rdp`` security-warning box, Local Resources -> More…, or
  ``redirectsmartcards:i:0``), or the server forbids it with the policy *Do not
  allow smart card device redirection* — check with
  ``reg query "HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services" /v fEnableSmartCard``
  (``0x0`` = blocked). Redirection is per session: run from another session,
  SSH, PowerShell remoting or a service, the check shows the same message.
* *Cannot retrieve Provider Name for Identity Device (NIST SP 800-73 [PIV])*:
  the card-type registration is missing on that computer. Restore the key
  ``HKLM\SOFTWARE\Microsoft\Cryptography\Calais\SmartCards\Identity Device (NIST SP 800-73 [PIV])``
  with ``80000001`` = ``C:\Windows\System32\msclmd.dll``,
  ``Crypto Provider`` = ``Microsoft Base Smart Card Crypto Provider`` and
  ``Smart Card Key Storage Provider`` = ``Microsoft Smart Card Key Storage Provider``.
* *A certification authority could not be contacted for authentication*: the
  card was chosen with NLA but no domain controller is reachable. For an
  Entra-only target use route 2 or 3; for a domain target, give the client DNS
  and a path to a domain controller (see route 4) or use route 3.
* *The revocation status of the domain controller certificate used for
  smartcard authentication could not be determined*: the client cannot fetch
  the CRL of the domain controller's certificate (typical outside the domain).
* *This computer can't connect to the remote computer because smart card
  credentials are not available…*: the card's certificate is not in the user's
  Personal store on the client — re-insert the card while logged on.

Logon with the card on an NFC reader
------------------------------------

Windows needs three things from the card over the reader it is on: the 9A
certificate, a key container (RSA only, as above), and a signature after the
PIN. Over NFC the first two work with any card set up as above once the
certificate can be read there. The PIN does not: the PIV applet cards ship
with, the **FIPS-mode build**, accepts a PIN over the contactless interface
only inside secure messaging, and answers ``6982`` to the plain PIN the inbox
minidriver sends.

The same applet built with FIPS mode off accepts a plain PIN over contactless,
when the PIN was created for it. Four commands set a card up that way; all run
on a **contact** reader, and the first erases the card's PIV keys and
certificates:

.. code-block:: console

   $ cryptnox-id remote reset --fips-off
   $ cryptnox-id piv perso load-config --profile ms-logon-nfc --default-keys
   $ cryptnox-id piv perso set-mgmt-key --default-keys
   $ cryptnox-id piv quickstart --profile ms-logon-nfc \
        --slot 9A --algorithm RSA2048 --cert-mode csr --csr-out 9a.csr.pem --default-keys

``remote reset --fips-off`` has the Cryptnox remote PIV service reinstall the
applet as the build with FIPS mode off (:doc:`/remote/remote-guide`). The
``ms-logon-nfc`` profile is ``ms-logon`` with the PIN accepted over
contactless, the 9A keys usable there after the PIN, and the 9A certificate
and the CCC readable there (:doc:`/piv/pre-personalization-profiles`).
``set-mgmt-key`` gives the management key (``9B``) its value, which the
on-card RSA generation of the last command needs
(:doc:`/piv/piv-personalization`). Steps 1 to 3 are then the same, with the
card on the NFC reader for the logon.

With a card set up by these commands on a contactless reader, Windows
identifies it as a PIV card, its inbox minidriver builds the key container
for the 9A certificate, and the Smart Card Key Storage Provider signs with the
9A key after the PIN, all over NFC. With |cli| over the same reader the PIN is
accepted, 9A signs and 9C is refused. On a client joined to a domain whose
enterprise CA issued the 9A certificate from a smart-card-logon template, the
sign-in screen offers the card under the account's name, and the PIN over NFC
completes the logon by Kerberos PKINIT: the domain controller's event 4768
shows pre-authentication type 16 and the card's certificate. Locking and
unlocking the session with the card work the same way.

What this costs:

* **The PIN crosses the radio link in clear.** Anyone who can listen to the
  exchange between the card and the reader learns it. On the contact
  interface and inside secure messaging it is not exposed this way.
* **The card is not a FIPS-validated configuration.** ``piv inventory`` and
  ``remote inspect`` report the build; never present such a card as FIPS
  validated.
* **Three wrong PINs over NFC stop the PIN over NFC**, not the card: the other
  three tries stay for the contact interface, where a correct PIN restores
  the count. The PUK is contact only in this profile, so unblocking a PIN
  needs a contact reader.
* The 9A certificate, and with it the name of its holder, can be read by any
  NFC reader the card comes close to.

The settings are permanent once written. Going back to a contact-only PIN
means another ``remote reset``, which erases the PIV function again.

Scope and limits
----------------

* Smart-card logon needs a directory that checks the certificate: an
  **Active Directory domain**, or **Microsoft Entra ID** with certificate-based
  authentication (tested with an Entra-joined target, routes 2 and 3 of
  `Remote Desktop`_). A standalone Windows machine cannot use the card as its
  logon credential; the card can still be redirected into a password session
  (route 1).
* Enrollment runs through |cli| (CSR or PKCS#12). Windows-side enrollment
  tools that write directly to the card (certreq onto the card, MMC
  enrollment, *Enroll on behalf of*) use the Yubico-style management model and
  do not apply; this card administers over SCP03. To enroll for another user,
  use Path A2.
* The Active Directory path (Kerberos PKINIT against a domain controller)
  needs a domain whose NTAuth store holds the issuing CA (an AD CS enterprise
  CA, or another CA published by hand) and domain controllers with a KDC
  certificate; the Entra path needs the CA registered in the tenant. The
  card-side personalization and minidriver recognition are verifiable
  standalone with ``certutil -scinfo``.

Next steps
----------

* :doc:`/piv/quick-start-a-working-piv-card` — the general PIV quick start and tooling interop
* :doc:`/piv/pre-personalization-profiles` — what the ms-logon profile defines
* :doc:`/piv/piv-commands` — ``import-key``, ``import-p12``, ``quickstart``
