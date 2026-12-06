# RFC 3161 fixtures

Real FreeTSA (https://freetsa.org) material, fetched 2026-11-21 (Europe/Berlin, 16:43 CET).
All test data is self-made; no real receipts.

- `data.txt` - the file that was timestamped (SHA-256 `4702e4ff...661e`).
- `token.tsr.b64` - base64 of the `TimeStampResp` FreeTSA returned for
  `openssl ts -query -data data.txt -sha256 -cert`. genTime 2026-11-21T15:43:30Z. Signed ECDSA
  P-384 / SHA-512; the token embeds the TSA and root certificates.
- `cacert.crt` - FreeTSA root CA, from https://freetsa.org/files/cacert.pem (valid to 2041), stored as `.crt` because the repo ignores `*.pem`.
- `tsa.crt` - FreeTSA signer certificate, from https://freetsa.org/files/tsa.crt (valid to 2040-02).
  Kept for provenance; the tests use the copy inside the token.
- `other-ca.crt` - an unrelated self-signed test CA generated locally, for the wrong-CA test.

`openssl ts -verify -data data.txt -in <resp> -CAfile cacert.crt -untrusted tsa.crt` reports OK.
genTime is fixed, so the tests do not age with the clock.
