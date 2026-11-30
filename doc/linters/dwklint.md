# dwklint integration

The [dwklint](https://github.com/CVE-2008-0166/dwklint) integration checks whether a certificate's public key is a Debian weak key ([CVE-2008-0166](https://www.cve.org/CVERecord?id=CVE-2008-0166)), as required by the CA/Browser Forum TLS Baseline Requirements. It runs in the pkimetal process, and does not lint CRLs or OCSP responses.

## Installation

dwklint is compiled into pkimetal, but it needs a SQLite database of Debian weak key blocklists, from the [dwk_blocklists_sqlite3](https://github.com/CVE-2008-0166/dwk_blocklists_sqlite3) repository. The official pkimetal container includes this database, and its path is embedded in the pkimetal executable at build time.

For other installations, download `dwk_blocklists.sqlite3` and configure `linter.dwklint.blocklistDBPath` to its path. A configured `blocklistDBPath` takes precedence over the embedded path. pkimetal refuses to start if dwklint is enabled and no database path is set, or if the database cannot be opened.

## Configuration

dwklint is enabled by default with one goroutine. dwklint's database connection can only be used by one goroutine at a time, so `numGoroutines` must be `0` (disabled) or `1`; any other value prevents startup.

```yaml
linter:
  dwklint:
    numGoroutines: 1
    blocklistDBPath: ""
```

The corresponding environment variables are `PKIMETAL_LINTER_DWKLINT_NUMGOROUTINES` and `PKIMETAL_LINTER_DWKLINT_BLOCKLISTDBPATH`.

## Findings

dwklint looks up a fingerprint of the RSA modulus, or of the ECDSA public key's x-coordinate (P-256, P-384, or P-521), in the blocklist for that key algorithm and size. Each request produces exactly one finding:

Severity | Finding | When
--- | --- | ---
`info` | `Public Key is not a Debian weak key` | The key is not in the applicable blocklist.
`notice` | `No Debian weak key blocklist is available for this key algorithm/size, but Public Key is larger than RSA-8192` | No blocklist exists for this RSA key size, but the TLS Baseline Requirements do not require such large keys to be checked.
`warning` | `No Debian weak key blocklist is available for this key algorithm/size` | The key's algorithm, curve, or size is not covered by any blocklist, so it could not be checked.
`error` | `Public Key is a Debian weak key` | The key is in the blocklist.
`fatal` | `Public Key could not be decoded for Debian weak key check` | The key could not be decoded, or the database lookup failed.
`fatal` | `Could not parse certificate: <error>` | The certificate could not be parsed.

See [shared linter integration settings](pkimetal.md) for request queueing, stuck-instance detection, and pkimetal's own findings.
