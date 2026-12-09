# badkeys integration

The [badkeys](https://github.com/badkeys/badkeys) integration checks a certificate's public key for known vulnerabilities and compromised keys, such as ROCA, Debian weak keys, Fermat-factorable RSA moduli, shared prime factors, and keys appearing in badkeys' blocklists. It checks certificates and precertificates only; it does not lint CRLs or OCSP responses. ML-DSA keys are only checked against badkeys' blocklists.

For a Merkle Tree Certificate (`*_mtc` profiles), badkeys checks the MTC's subject public key, including an ML-DSA key. It is not applicable to `*_tbscertentry` profiles, because a `TBSCertificateLogEntry` contains only a hash of the subject public key.

## Installation

The official pkimetal container includes badkeys and its Python runtime. badkeys' blocklists are downloaded (with `badkeys-cli --update-bl`) when the container image is built, so they reflect the blocklists available at that time; use a newer image to pick up blocklist updates.

For other installations, badkeys must be importable by `python3`, with `cryptography` 49.0.0 or later (and, optionally, pyOpenSSL, which badkeys uses for certificates that `cryptography` cannot parse). By default, pkimetal looks for a badkeys installation managed by pipx and uses its site-packages directory. If badkeys is installed elsewhere, configure `linter.badkeys.pythonDir` to the directory from which the worker's `python3` process can import the `badkeys` package. pkimetal refuses to start if badkeys is enabled and no directory can be determined.

## Configuration

badkeys is enabled by default with one worker process. Set `numProcesses` to zero to disable it, or to a larger positive value to run multiple workers.

```yaml
linter:
  badkeys:
    numProcesses: 1
    pythonDir: autodetect
```

The corresponding environment variables are `PKIMETAL_LINTER_BADKEYS_NUMPROCESSES` and `PKIMETAL_LINTER_BADKEYS_PYTHONDIR`.

## Findings

The worker runs all of badkeys' checks, including its warning checks (RSA key size, exponent, and bias) and the extra checks (`pattern`, `xzbackdoor`) that badkeys does not run by default.

Severity | Finding | When
--- | --- | ---
`info` | `Key ok` | No check reported a problem.
`info` | `<check>/<subtest>` | An `unusual_keysize` or `exponent_*` subtest reported an unusual but not vulnerable RSA key.
`error` | `<check>[/<subtest>] vulnerability` | Any other check detected a vulnerability, e.g. `blocklist/debianssl vulnerability` or `roca vulnerability`.
`warning` | `Unsupported key type` | badkeys could not process the key's algorithm or curve.
`warning` | `No key found` | No public key was found in the certificate.
`fatal` | `Unparseable input` | badkeys could not parse the certificate.
`fatal` | `Exception: <type>: <message>` | badkeys raised an unexpected exception. The message is truncated to a single line of at most 1,024 characters, and the worker continues to serve subsequent requests.

The `pattern` and `xzbackdoor` checks are known to have a higher false-positive rate than badkeys' default checks, so treat their findings with care.

See [shared linter integration settings](pkimetal.md) for worker timeouts, restarts, and pkimetal's own findings.
