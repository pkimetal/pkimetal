# rocacheck integration

The [rocacheck](https://github.com/titanous/rocacheck) integration checks whether a certificate's RSA public key is a ROCA weak key ([CVE-2017-15361](https://www.cve.org/CVERecord?id=CVE-2017-15361)), as required by the CA/Browser Forum TLS Baseline Requirements. It runs in the pkimetal process, and does not lint CRLs or OCSP responses.

## Installation

rocacheck is compiled into pkimetal; no separate runtime or data files are needed.

## Configuration

rocacheck is enabled by default with one goroutine. Set `numGoroutines` to zero to disable it, or to a larger positive value to lint multiple certificates concurrently.

```yaml
linter:
  rocacheck:
    numGoroutines: 1
```

The corresponding environment variable is `PKIMETAL_LINTER_ROCACHECK_NUMGOROUTINES`.

## Findings

Each request produces exactly one finding:

Severity | Finding | When
--- | --- | ---
`info` | `Public Key is not a ROCA weak key` | The key is not a ROCA weak key. This finding is also reported for non-RSA keys, which cannot be affected by ROCA.
`error` | `Public Key is a ROCA weak key` | The RSA modulus has the structure produced by the vulnerable Infineon RSALib key generator.

See [shared linter integration settings](pkimetal.md) for request queueing, stuck-instance detection, and pkimetal's own findings.
