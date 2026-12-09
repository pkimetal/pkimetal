# ctlint integration

The [ctlint](https://github.com/crtsh/ctlint) integration checks precertificates, and the embedded SCT lists in certificates, for compliance with browser Certificate Transparency (CT) policies. It runs in the pkimetal process, and does not lint CRLs or OCSP responses.

## Installation

ctlint is compiled into pkimetal; no separate runtime is needed. The CT log lists that ctlint uses (from Google, Apple, Mozilla, crt.sh, and the BIMI Group) are embedded in the [ctloglists](https://github.com/crtsh/ctloglists) Go module and loaded at startup; pkimetal refuses to start if they cannot be loaded. The log lists are therefore as current as the ctloglists version that pkimetal was built with: use a recent pkimetal release so that newly added, retired, or rejected logs are taken into account.

## Configuration

ctlint is enabled by default with one goroutine. Set `numGoroutines` to zero to disable it, or to a larger positive value to lint multiple certificates concurrently.

```yaml
linter:
  ctlint:
    numGoroutines: 1
```

The corresponding environment variable is `PKIMETAL_LINTER_CTLINT_NUMGOROUTINES`.

## Lint selection

- For precertificate profiles (`*_precertificate`), ctlint's precertificate checks are run.
- Merkle Tree Certificate profiles (`*_mtc` and `*_tbscertentry`) are not applicable, because MTCs do not use Certificate Transparency.
- For TLS server leaf certificate profiles (`tbr_leaf_*`, `tevg_leaf_*`, and ETSI TLS server leaf profiles), the embedded SCTs are checked against the CT policies for TLS server authentication certificates.
- For Mark Certificate profiles (`bimigroup_*`), the embedded SCTs are checked against the BIMI Group's CT policy.
- For other certificate profiles, ctlint's generic certificate checks are run.

## Findings

ctlint's messages are reported as-is, with the severity given by ctlint's single-letter prefix: `I` (`info`), `N` (`notice`), `W` (`warning`), `E` (`error`), `B` (`bug`), or `F` (`fatal`). If the certificate cannot be parsed, a single `fatal` finding, `Failed to parse certificate: <error>`, is reported.

## Metrics

When ctlint is enabled, pkimetal exposes the `pkimetal_loglist_oldest_timestamp_age_seconds` gauge on its monitoring server: the age, in seconds, of the oldest `log_list_timestamp` among the Google, Apple, and Mozilla log lists (which have a 70-day enforcement cut-off). Alert on this metric to detect when pkimetal needs to be upgraded to obtain fresher log lists.

See [shared linter integration settings](pkimetal.md) for request queueing, stuck-instance detection, and pkimetal's own findings.
