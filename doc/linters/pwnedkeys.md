# Pwnedkeys integration

The [Pwnedkeys](https://pwnedkeys.com) integration checks whether a certificate's public key is known to be compromised, i.e. its private key has been found "in the wild" and reported to the Pwnedkeys service. It does not lint CRLs or OCSP responses.

Because it calls an external API over the internet, Pwnedkeys is **disabled by default**.

## Requirements

No local installation is needed: the integration runs in the pkimetal process and queries the Pwnedkeys API at `https://v1.pwnedkeys.com/`. pkimetal must be able to make outbound HTTPS connections to that host (directly, or via the proxy given by the standard `HTTPS_PROXY` environment variable).

Only the SHA-256 fingerprint of the certificate's SubjectPublicKeyInfo is sent to the service; the certificate itself is not. Each request includes `User-Agent: pkimetal`.

## Configuration

Set `numGoroutines` to a positive integer to enable Pwnedkeys; this is the maximum number of concurrent API requests. The values shown are the defaults.

```yaml
linter:
  pwnedkeys:
    numGoroutines: 0
    httpTimeout: 5s
    apiErrorSeverity: bug
    rateLimitSeverity: notice
    timeoutSeverity: notice
```

Setting | Environment variable | Description
--- | --- | ---
`numGoroutines` | `PKIMETAL_LINTER_PWNEDKEYS_NUMGOROUTINES` | Number of concurrent API requests. `0` disables Pwnedkeys.
`httpTimeout` | `PKIMETAL_LINTER_PWNEDKEYS_HTTPTIMEOUT` | Time allowed for each API request, including reading the response.
`apiErrorSeverity` | `PKIMETAL_LINTER_PWNEDKEYS_APIERRORSEVERITY` | Severity reported when an API request fails or returns an unexpected response.
`rateLimitSeverity` | `PKIMETAL_LINTER_PWNEDKEYS_RATELIMITSEVERITY` | Severity reported when the API rate-limits pkimetal.
`timeoutSeverity` | `PKIMETAL_LINTER_PWNEDKEYS_TIMEOUTSEVERITY` | Severity reported when an API request times out.

The severity settings accept any of pkimetal's [severity levels](pkimetal.md#severity-levels). Choose them according to whether an unavailable, slow, or rate-limited Pwnedkeys service should block your workflow. Keep `httpTimeout` well below `server.requestTimeout`, so that a slow API does not cause the whole linting request to time out.

## Findings

Each request produces exactly one finding:

Severity | Finding | When
--- | --- | ---
`info` | `Public Key is not pwned` | The API returned HTTP 404.
`error` | `Public Key is pwned` | The API returned HTTP 200 with a compromise attestation (a CSR signed by the compromised key) whose signature verifies.
`rateLimitSeverity` | `API request was rate limited` | The API returned HTTP 429.
`rateLimitSeverity` | `API requests are currently rate limited` | A previous HTTP 429 response's `Retry-After` period has not yet elapsed, so no request was sent.
`timeoutSeverity` | `API request timed out` | The request exceeded `httpTimeout`.
`apiErrorSeverity` | `API request failed: HTTP <status>` | The API returned any other HTTP status.
`apiErrorSeverity` | *error description* | The request failed for another reason (e.g. a connection or TLS error), or an HTTP 200 response could not be read, did not contain a valid CSR, or its signature did not verify.

When the API returns HTTP 429 with a `Retry-After` header (in seconds, or as an HTTP date), pkimetal stops sending requests to the API until that time, and reports the rate-limit finding instead.

See [shared linter integration settings](pkimetal.md) for request queueing, stuck-instance detection, and pkimetal's own findings.
