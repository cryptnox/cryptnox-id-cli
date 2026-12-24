Exit codes
==========

|cli| exits non-zero on any failure; the code identifies the failure class.
With ``--json``, errors are also emitted as a JSON object carrying the matching
machine token (see :doc:`/json-output`).

.. list-table::
   :header-rows: 1
   :widths: 10 30 60

   * - Code
     - Token
     - Meaning
   * - 0
     - —
     - Success.
   * - 1
     - ``error`` (and specific tokens such as ``key_import``)
     - Generic CLI error not covered by a more specific class.
   * - 2
     - — / ``invalid_input`` / ``desfire_frame_too_large``
     - Command-line usage error (unknown option, bad parameter, a value that is
       not valid hex, a PIN or PUK that is not 4 to 8 bytes long). Also
       used by one DESFire transport-limit error.
   * - 3
     - ``no_readers`` / ``reader_not_found`` / ``no_card`` / ``secret_input``
     - No usable reader/card, or a required secret could not be obtained
       safely (e.g. no TTY for a prompt and no environment variable).
   * - 4
     - ``card_access_denied``
     - The OS refused card access — on Windows this is the FIDO applet without
       an Administrator terminal.
   * - 5
     - ``applet_not_found`` / ``desfire_not_selected``
     - The requested function is not reachable on this card/interface.
   * - 6
     - ``status_word``
     - The card rejected a command (the message carries the ISO status word).
       A refused PIN, PUK, certificate import or object write also ends with
       this code, after printing its result object in place of an error
       object (see :doc:`/json-output`).
   * - 7
     - ``scp03_error`` / ``mgmt_key``
     - SCP03 secure-channel failure (wrong admin keys, cryptogram mismatch), or
       PIV management-key (``9B``) authentication failed.
   * - 8
     - ``profile_error``
     - Pre-personalization profile parse/validation failure.
   * - 9
     - ``desfire_error``
     - A DESFire command returned an error status.
   * - 10
     - ``ctap_error``
     - A FIDO2/CTAP command returned an error status.
   * - 11
     - ``ev2_error``
     - DESFire secure-messaging (session/MAC) failure.
   * - 12
     - ``remote_error``
     - A remote PIV service operation failed for a reason without a more
       specific class.
   * - 13
     - ``remote_connect``
     - The remote PIV service could not be reached, or the TLS handshake
       failed. Also used when a setting in the environment stops the
       connection: an ``SSLKEYLOGFILE`` that cannot be written, a proxy URL
       that is not valid, or a SOCKS proxy without the ``python-socks``
       package.
   * - 14
     - ``remote_protocol``
     - The remote PIV service sent something the client cannot interpret
       safely.
   * - 15
     - ``remote_policy``
     - The remote PIV service asked for a card command the relay policy
       refuses to send. The message names the command header.
   * - 16
     - ``remote_failed``
     - The exchange completed, but the remote PIV service reported the
       operation as failed.
   * - 17
     - ``key_sheet``, or none
     - A ``remote`` operation ended, but a check |cli| makes on its own did
       not hold (a ``false`` under ``verified_locally``): the returned key
       attestation did not verify, the card does not carry the applet build
       asked for, the card is not the one the service reports. The result
       object is printed in place of an error object (see :doc:`/json-output`).
       With the token ``key_sheet``: a key sheet could not be decrypted or
       read, a wrong passphrase or a damaged file; or, for ``consumer-lock``,
       the service reported success but the delivered keys are lost or failed
       a check: keys that do not open with this run's key; a sheet file that
       could not be written, with no terminal to show the keys on; check
       values that do not match, or a sheet made for another card; no keys in
       a run that delivers them; or keys the run did not ask for, with nowhere
       to put them.
