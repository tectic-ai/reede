# Security policy

## Report a vulnerability

Use [Report a vulnerability](https://github.com/tectic-ai/reede/security/advisories/new) on GitHub.
Only the maintainers can read the report. Do not open a public issue for something that can be
exploited, and never send real tenant data, tokens or private keys.

Tell us the affected version, the smallest steps that show the problem, what you expected, what
happened instead and what an attacker gains. We confirm a report within five working days, keep you
informed until it is fixed, and name you in the advisory if you want that.

Test only on systems that belong to you or that you may test. The services of Tectic and of others
are not in scope.

## Supported versions

| Version | Security fixes |
|---|---|
| latest release | yes |
| older releases before 1.0 | no, please update |

From 1.0 on, the periods in [docs/stability.md](docs/stability.md#support-period) apply.

## What counts

We treat these as vulnerabilities:

- a forged, edited, reordered or cut chain of receipts that `verify` accepts although its options
  should refuse it;
- a call that gets past the policy, budget, egress, lease or approval check it goes through;
- a sandbox set up as in [docs/sandbox.md](docs/sandbox.md) that reaches a host it may not reach;
- a private key or a credential that ends up in a log, a receipt or an error.

These are known limits, not vulnerabilities:

- A valid receipt proves that the holder of the key signed that statement, and that the chain was not
  changed. It does not prove that the signer told the truth.
- Whether an export is complete can only be checked against a head or count that you trust.
- A valid RFC 3161 token does not show that its authority is legally qualified.
- The in-memory stores are references for tests and small tools.
- The library does not secure the host it runs on.

No independent security audit has been done yet. Release checksums detect damage in transit; without
a signature they do not show who published a file.

## Reviews so far

No outside firm has reviewed Reede. Before 1.0 the maintainers checked receipts, keys and the
verifier with AI tools and their own attack tests, and fixed what that found. See the
[changelog](CHANGELOG.md).
