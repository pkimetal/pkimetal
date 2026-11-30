# x509lint integration

The [x509lint](https://github.com/kroeckx/x509lint) integration checks certificates against RFC 5280 and the CA/Browser Forum TLS Baseline Requirements. It only lints certificates and precertificates for TLS BR and EV Guidelines profiles (`tbr_*` and `tevg_*` certificate profiles, and ETSI TLS server certificate profiles); it is reported as not applicable to all other profiles, CRLs, and OCSP responses.

## Installation

x509lint is written in C and is compiled into pkimetal using cgo, linked against OpenSSL's `libcrypto`; no separate runtime is needed. The official pkimetal container includes it. When building pkimetal yourself, run `make`, which copies x509lint's C sources from the Go module cache into `linter/x509lint` before building.

## Configuration

x509lint is enabled by default with one goroutine. x509lint keeps the state of the certificate being linted in global variables, so `numGoroutines` must be `0` (disabled) or `1`; any other value prevents startup.

```yaml
linter:
  x509lint:
    numGoroutines: 1
```

The corresponding environment variable is `PKIMETAL_LINTER_X509LINT_NUMGOROUTINES`.

## Lint selection

x509lint applies different rules to root CA, subordinate CA, and subscriber certificates. pkimetal tells x509lint which type to check based on the profile: root profiles (`*_root*`) are checked as root CA certificates, subordinate and cross-certificate profiles (`*_subordinate*`, `*_cross*`) as subordinate CA certificates, and all other applicable profiles as subscriber certificates.

## Findings

x509lint's messages are reported as-is, with the severity given by x509lint's single-letter prefix: `I` (`info`), `W` (`warning`), or `E` (`error`). x509lint does not provide finding codes or field paths, so the `Code` and `Field` values are empty. If x509lint produces an unexpectedly short message, a `fatal` finding, `Result text unexpectedly short: '<text>'`, is reported.

See [shared linter integration settings](pkimetal.md) for request queueing, stuck-instance detection, and pkimetal's own findings.
