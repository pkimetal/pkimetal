# pkilint integration

The [pkilint](https://github.com/digicert/pkilint) integration lints certificates, precertificates, CRLs, and OCSP responses against RFC 5280 and RFC 6960, the CA/Browser Forum TLS Baseline Requirements, EV Guidelines, and S/MIME Baseline Requirements, and ETSI EN 319 412 and TS 119 495.

## Installation

The official pkimetal container includes pkilint and its Python runtime, and the finding description files described in [Findings](#findings).

For other installations, pkilint must be importable by `python3`. By default, pkimetal looks for a pkilint installation managed by pipx and uses its site-packages directory. If pkilint is installed elsewhere, configure `linter.pkilint.pythonDir` to the directory from which the worker's `python3` process can import the `pkilint` package. pkimetal refuses to start if pkilint is enabled and no directory can be determined.

To improve performance, each worker creates pkilint's validators and finding filters once, before signalling that it is ready, and reuses them for every request. Requests are not sent to a worker until it is ready.

## Configuration

pkilint is enabled by default with one worker process. Set `numProcesses` to zero to disable it, or to a larger positive value to run multiple workers.

```yaml
linter:
  pkilint:
    numProcesses: 1
    pythonDir: autodetect
```

The corresponding environment variables are `PKIMETAL_LINTER_PKILINT_NUMPROCESSES` and `PKIMETAL_LINTER_PKILINT_PYTHONDIR`.

## Lint selection

pkimetal's profile selects pkilint's validators and certificate type, so pkilint's own certificate-type detection is only used where a pkimetal profile does not map to a specific pkilint type:

Profiles | pkilint validation
--- | ---
ETSI certificate profiles (`etsi_*`) | ETSI EN 319 412 / TS 119 495 validation for the corresponding ETSI certificate type. For browser-facing profiles, pkilint's ETSI finding filters are applied; for non-browser profiles (`*nonbrowser*`), all findings are reported.
S/MIME leaf profiles (`sbr_leaf_*`) | S/MIME Baseline Requirements validation for the profile's validation level and generation.
TLS BR and EV Guidelines certificate profiles (`tbr_*`, `tevg_*`) | TLS server authentication validation for the corresponding certificate type, with pkilint's server authentication finding filters applied.
`rfc5280_crl`, `rfc5280_arl` | RFC 5280 CRL validation.
`tbr_crl`, `tbr_arl` | RFC 5280 CRL validation, plus the TLS Baseline Requirements' validity period and reason code checks.
OCSP response profiles | RFC 6960 OCSP response validation.
All other certificate profiles | RFC 5280 certificate validation.

## Findings

pkilint's findings are reported at all severities down to `debug`, with the severity that pkilint assigns. pkilint's node path (e.g. `certificate.tbsCertificate.extensions`) is reported in `Field`, and its finding code (e.g. `cabf.serverauth.dv.common_name_attribute_present`) in `Code`.

The `Finding` text is the description from pkilint's `finding_metadata.csv` files, where available. pkimetal loads every file whose name begins with `finding_metadata.csv` from its working directory at startup; the official container includes the S/MIME, server authentication, and ETSI metadata files. For codes with no description (or if no metadata files are present), the `Finding` text is the code itself.

pkimetal treats a severity that it does not recognize, or `meta`, as malformed worker output (see [shared linter integration settings](pkimetal.md#findings)).

If pkilint raises an exception (e.g. because the input cannot be decoded), it is reported as a single `fatal` finding, `Exception: <message>`, and the worker continues to serve subsequent requests. If the S/MIME validation level and generation cannot be determined, a single `error` finding, `Could not determine validation level and generation`, is reported.

See [shared linter integration settings](pkimetal.md) for worker timeouts, restarts, and pkimetal's own findings.
