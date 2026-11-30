# certlint integration

The [certlint](https://github.com/certlint/certlint) integration checks certificates and precertificates against RFC 5280, the X.509 ASN.1 schema, and (for TLS server certificate profiles) the CA/Browser Forum TLS Baseline Requirements and EV Guidelines. It does not lint CRLs or OCSP responses.

## Installation

The official pkimetal container includes certlint, with its native extension already built, and a Ruby runtime.

For other installations, install Ruby, then build certlint's native extension (`ruby extconf.rb && make` in certlint's `ext` directory) and configure `linter.certlint.rubyDir` to the root of the certlint source tree (the directory containing `lib` and `ext`). When `rubyDir` is `autodetect`, pkimetal uses the directory embedded at build time (`/usr/local/pkimetal/certlint` in the official container), or `/usr/local/certlint` if none was embedded.

The certlint version reported by pkimetal is embedded at build time; if it was not, pkimetal asks Ruby for `CertLint::VERSION` at startup.

## Configuration

certlint is enabled by default with one worker process. Set `numProcesses` to zero to disable it, or to a larger positive value to run multiple workers.

```yaml
linter:
  certlint:
    numProcesses: 1
    rubyDir: autodetect
```

The corresponding environment variables are `PKIMETAL_LINTER_CERTLINT_NUMPROCESSES` and `PKIMETAL_LINTER_CERTLINT_RUBYDIR`.

## Lint selection

Every certificate is first checked by certlint's PEM linter. Then:

- For TLS BR and EV Guidelines certificate profiles (`tbr_*` and `tevg_*` certificate profiles, and ETSI TLS server certificate profiles), certlint's `CABLint` is run. This includes certlint's generic checks plus its CA/Browser Forum checks.
- For all other certificate profiles, only certlint's generic (RFC 5280 and ASN.1) checks are run.

## Findings

certlint's messages are reported as-is, with the severity given by certlint's single-letter prefix: `D` (`debug`), `I` (`info`), `N` (`notice`), `W` (`warning`), `E` (`error`), `B` (`bug`), or `F` (`fatal`). certlint does not provide finding codes or field paths, so the `Code` and `Field` values are empty.

If certlint raises an unexpected exception, it is reported as a single `fatal` finding, `Exception: <class>: <message>`, truncated to at most 1,024 characters, and the worker continues to serve subsequent requests.

See [shared linter integration settings](pkimetal.md) for worker timeouts, restarts, and pkimetal's own findings.
