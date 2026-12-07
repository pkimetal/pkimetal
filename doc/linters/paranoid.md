# Paranoid integration

The [Paranoid](https://github.com/google/paranoid_crypto) integration checks RSA and EC public keys, and ECDSA signatures, for cryptographic weaknesses such as those caused by flawed key generation or poor randomness. Paranoid is typically around 50 times slower than pkimetal's other linters, so by default it only checks CA certificates.

## Installation

The official pkimetal container includes Paranoid's key and signature checks and their Python runtime. Paranoid's optional randomness-test extension is not used.

For other installations, Paranoid (`paranoid_crypto`, with its generated protobuf modules) and `cryptography` must be importable by `python3`. By default, pkimetal looks for a `paranoid-crypto` installation managed by pipx and uses its site-packages directory. If Paranoid is installed elsewhere, configure `linter.paranoid.pythonDir` to the directory from which the worker's `python3` process can import the `paranoid_crypto` package. pkimetal refuses to start if Paranoid is enabled and no directory can be determined.

Each worker initializes Paranoid's checks before signalling that it is ready, so start-up is slower than for other linters; requests are not sent to a worker until it is ready.

## Configuration

Paranoid is enabled by default with one worker process. Set `numProcesses` to zero to disable it, or to a larger positive value to run multiple workers. The `enable*` settings select which kinds of artifacts Paranoid lints; profiles for disabled artifact types are reported as not applicable.

```yaml
linter:
  paranoid:
    numProcesses: 1
    pythonDir: autodetect
    enableCACertificates: true     # Root, subordinate, and cross-certificate profiles.
    enableLeafCertificates: false  # All other certificate, precertificate, and Merkle Tree Certificate profiles (but not `*_tbscertentry` profiles).
    enableCRLs: false
    enableOCSPResponses: false
```

The corresponding environment variables are `PKIMETAL_LINTER_PARANOID_NUMPROCESSES`, `PKIMETAL_LINTER_PARANOID_PYTHONDIR`, `PKIMETAL_LINTER_PARANOID_ENABLECACERTIFICATES`, `PKIMETAL_LINTER_PARANOID_ENABLELEAFCERTIFICATES`, `PKIMETAL_LINTER_PARANOID_ENABLECRLS`, and `PKIMETAL_LINTER_PARANOID_ENABLEOCSPRESPONSES`.

Before enabling leaf certificates, CRLs, or OCSP responses, make sure that you have enough Paranoid workers for your linting volume, and that `linter.backendTimeout` and `server.requestTimeout` allow for Paranoid's run time.

## What is checked

- **Certificates and precertificates:** the subject public key is checked with all of Paranoid's RSA or EC key checks. If the certificate is self-issued (its subject equals its issuer), is signed with ECDSA, and its signature verifies with its own key, the signature is also checked with Paranoid's ECDSA signature checks.
- **OCSP responses:** the public key of each certificate included in the response is checked. If the response is signed with ECDSA by one of those certificates (i.e. by a delegated OCSP responder), the signature is also checked. Unsuccessful responses contain no key or signature, so nothing is checked.
- **CRLs:** CRLs contain no public key, and the issuer's key is not available, so no checks are run.

To-be-signed input is linted with a dummy signature, so signature checks do not apply to it.

## Findings

Field | Severity | Finding | When
--- | --- | --- | ---
`subjectPublicKeyInfo`, `certificates[<n>].subjectPublicKeyInfo`, or `signature` | `warning` or `error` | `Paranoid detected a potential cryptographic weakness: <test name>` | A Paranoid check failed. Checks with Paranoid severity up to medium are reported as `warning`; higher-severity checks as `error`. The `Code` is `paranoid.<test name>`.
`subjectPublicKeyInfo` or `certificates[<n>].subjectPublicKeyInfo` | `notice` | `Public key algorithm or curve is not supported by Paranoid` | The key is neither RSA nor EC, or is on a curve that Paranoid does not support.
(empty) | `notice` | `No public key is present in this artifact; Paranoid key checks were not run` | The input is a CRL, or an OCSP response without certificates.
`signature` | `info` | `Signature checks require an ECDSA signature and its signer public key; no applicable signature was checked` | No signature could be checked (see [What is checked](#what-is-checked)).
(empty) | `fatal` | `Exception: <message>` | Paranoid or the input parser raised an unexpected exception. The worker continues to serve subsequent requests.

No finding is reported for checks that pass.

See [shared linter integration settings](pkimetal.md) for worker timeouts, restarts, and pkimetal's own findings.
