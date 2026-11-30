# ZLint integration

The [ZLint](https://github.com/zmap/zlint) integration lints certificates, precertificates, CRLs, and OCSP responses against RFC 5280 and other RFCs, the CA/Browser Forum TLS Baseline Requirements, EV Guidelines, S/MIME Baseline Requirements, and Code Signing Baseline Requirements, ETSI EN 319 412 and TS 119 495, and various root program policies. It runs in the pkimetal process.

## Installation

ZLint is compiled into pkimetal; no separate runtime is needed.

## Configuration

ZLint is enabled by default with one goroutine. Set `numGoroutines` to zero to disable it, or to a larger positive value to lint multiple artifacts concurrently.

```yaml
linter:
  zlint:
    numGoroutines: 1
```

The corresponding environment variable is `PKIMETAL_LINTER_ZLINT_NUMGOROUTINES`.

## Lint selection

ZLint decides for itself which of its lints apply to a given artifact (e.g. based on its extensions and validity period). pkimetal additionally adjusts ZLint's lint registry according to the profile, using the first matching row:

Profiles | Adjustment
--- | ---
TLS BR and EV Guidelines leaf profiles (`tbr_leaf_*`, `tevg_leaf_*`, and ETSI TLS server leaf profiles) | `w_ext_subject_key_identifier_missing_sub_cert` is excluded, because the TLS Baseline Requirements' "NOT RECOMMENDED" supersedes RFC 5280's "SHOULD be present" for the Subject Key Identifier extension in subscriber certificates.
Other TLS BR and EV Guidelines certificate profiles (e.g. `tbr_root_*`, `tbr_subordinate_*`) | `e_ext_name_constraints_not_critical` is excluded, because the TLS Baseline Requirements permit the Name Constraints extension to be non-critical, superseding RFC 5280's "MUST be critical".
`tbr_arl` | `e_crl_next_update_invalid` is configured to apply the nextUpdate rules for CRLs that do not cover subscriber certificates.
Profiles not based on CA/Browser Forum requirements (i.e. other than `tbr_*`, `tevg_*`, `sbr_*`, and `csbr_*`) | Lints whose source is the TLS Baseline Requirements, EV Guidelines, or S/MIME Baseline Requirements are excluded.
All other profiles | ZLint's full registry is used.

## Findings

Only lints whose result is `notice`, `warn`, `error`, or `fatal` are reported, with the corresponding pkimetal severity (`notice`, `warning`, `error`, or `fatal`). Lints that pass, do not apply, or are not yet effective are omitted. The lint's name (e.g. `e_sub_cert_aia_missing`) is reported in `Code`, and its description in `Finding`. ZLint does not provide field paths, so the `Field` value is empty.

If a CRL or OCSP response cannot be parsed, a single `fatal` finding, `Could not parse CRL: <error>` or `Could not parse OCSP Response: <error>`, is reported.

See [shared linter integration settings](pkimetal.md) for request queueing, stuck-instance detection, and pkimetal's own findings.
