# mtclint integration

The [mtclint](https://github.com/mtc-kit/mtclint) integration lints Merkle Tree Certificate `TBSCertificateLogEntry` objects against draft-ietf-plants-merkle-tree-certs and the Chrome Quantum-resistant Root Program policy. It runs in the pkimetal process. It only lints input for the MTC profiles (`*_mtc` and `*_tbscertentry`), and is reported as not applicable to all other profiles. See the [REST API documentation](../REST_API.md#merkle-tree-certificates) for how the MTC profiles are selected, and how other linters handle MTCs.

For `*_tbscertentry` profiles, the `TBSCertificateLogEntry` is linted. For `*_mtc` profiles, mtclint detects whether the certificate is standalone or landmark-relative, and lints it accordingly. pkimetal supplies mtclint with the current time (for time-dependent checks), but not with landmarks or a cosigner list, so a certificate with a cosignature from its issuing CA is detected as standalone, and a certificate with no cosignatures is detected as landmark-relative. If neither applies (e.g., the certificate only has GREASE cosignatures), a `notice` finding is reported and the certificate is linted as both. If the certificate (including its MTCProof) cannot be parsed, a single `error` finding is reported.

Many of mtclint's checks are still placeholders.

## Installation

mtclint is compiled into pkimetal; no separate runtime or data files are needed.

## Configuration

mtclint is enabled by default with one goroutine. Set `numGoroutines` to zero to disable it, or to a larger positive value to lint multiple entries concurrently.

```yaml
linter:
  mtclint:
    numGoroutines: 1
```

The corresponding environment variable is `PKIMETAL_LINTER_MTCLINT_NUMGOROUTINES`.

## Findings

mtclint's `Info`, `Notice`, `Warning`, and `Error` findings are reported as `info`, `notice`, `warning`, and `error`. Informational findings describe the input (e.g., which form of Merkle Tree Certificate was detected) rather than a problem with it. Each finding's description ends with the source document and section of the requirement, in square brackets.

See [shared linter integration settings](pkimetal.md) for request queueing, stuck-instance detection, and pkimetal's own findings.
