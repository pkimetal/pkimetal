# Remote linters

Remote linters let you add your own linters to pkimetal without rebuilding it. A remote linter is an external HTTP(S) endpoint that pkimetal sends each certificate, CRL, or OCSP response to, in the format described below. pkimetal reports the endpoint's findings alongside those of its other linters.

## Configuration

Remote linters are declared in `config.yaml` (e.g. `/config/config.yaml`) under `linter.remoteLinters`. Several endpoints can be declared; each one is a separate linter, with its own name in the results and in the `/linters` list. Remote linters cannot be declared with environment variables.

```yaml
linter:
  remoteLinters:
    - name: mylinter                  # Required. The linter name shown in results; must be unique.
      url: http://mylinter:8000/lint  # Required. An http or https URL.
      numGoroutines: 1                # Optional, default 1. The number of concurrent requests; 0 disables the linter.
      timeout: 5s                     # Optional, default 5s (or half of linter.backendTimeout, if less). Must be less than linter.backendTimeout (default 30s).
      artifacts: [certificate]        # Optional, default [certificate]. Any of: certificate, crl, ocsp, mtc, tbscertentry.
      parsesMLDSAKeys: false          # Optional, default false. The endpoint can parse ML-DSA subject public keys.
      keyPolicyAgnostic: false        # Optional, default false. The endpoint does not check whether the subject public key algorithm is permitted.
      requiresRealKey: false          # Optional, default false. The endpoint checks the subject public key itself, so must not be sent a dummy key.
      errorSeverity: bug              # Optional, default bug. The severity reported when a request fails.
      timeoutSeverity: notice         # Optional, default notice. The severity reported when a request times out.
      version: 1.0.0                  # Optional. Shown in the /linters list.
      headers:                        # Optional. Extra HTTP headers sent with each request.
        Authorization: Bearer abc123
      tls:                            # Optional. Only for https URLs.
        caFile: /config/ca.pem        # Trust only the CA certificate(s) in this file, instead of the system roots.
        certFile: /config/client.pem  # A client certificate for mutual TLS. Requires keyFile.
        keyFile: /config/client.key   # The client certificate's private key. Requires certFile.
```

pkimetal refuses to start if a remote linter:

- has no `name` or `url`;
- has a `url` that is not an absolute `http` or `https` URL, or that contains credentials (e.g. `https://user:password@host/`; use `headers` instead);
- has a `name` that is `pkimetal` (which is reserved), or that is already used by another remote linter or a built-in linter;
- has an `artifacts` value or a severity that is not one of the listed values;
- has `requiresRealKey` set with the `tbscertentry` artifact (a `TBSCertificateLogEntry` contains only a hash of the subject public key);
- has a negative `numGoroutines` or `timeout`, or a `timeout` that is not less than `linter.backendTimeout`;
- has an invalid header name or value (e.g. a value containing a line break), or a `Host` header (which is taken from `url`);
- has `tls` set for an `http` URL, has only one of `certFile` and `keyFile` set, or has a TLS file that cannot be loaded.

An endpoint is only sent the artifact types listed in `artifacts`.

### Merkle Tree Certificates and subject public keys

For the Merkle Tree Certificate profiles (`*_mtc` and `*_tbscertentry`; see the [REST API documentation](../REST_API.md#merkle-tree-certificates)):

- With the `certificate` artifact, the endpoint is sent the certificate that the MTC or `TBSCertificateLogEntry` was converted to, as the `certificate` artifact.
- With the `mtc` artifact, the endpoint is sent the original MTC, as the `mtc` artifact; and with the `tbscertentry` artifact, the original `TBSCertificateLogEntry`, as the `tbscertentry` artifact. If the endpoint also declares `certificate`, it is sent the converted certificate instead of an MTC whose ML-DSA key it cannot parse (see `parsesMLDSAKeys`); otherwise, it is not applicable to such an MTC.

`parsesMLDSAKeys`, `keyPolicyAgnostic` and `requiresRealKey` control whether a converted certificate keeps an MTC's ML-DSA subject public key, or has a dummy key instead, and whether the endpoint is applicable when only a dummy key is available. For example, an endpoint that only checks keys for weaknesses, and can parse ML-DSA keys, should set all three to `true`. The defaults suit an endpoint that cannot parse ML-DSA keys and that does not check the key itself.

The defaults keep the behaviour of remote linters that were configured before these settings and artifact types were added.

The `url`, without its query string, is shown by the `/linters` endpoint and on pkimetal's web page; findings that report a failed request do not include it. Put API keys in `headers` rather than in the URL.

Header names are case-insensitive. The configuration loader lowercases them (e.g. `authorization`), which does not affect how they are sent.

## Request

For each artifact, pkimetal sends a `POST` request to the configured `url`, with `Content-Type: application/json` and `User-Agent: pkimetal`, plus any configured headers:

```json
{"b64input": "MIIF...", "profile": "tbr_leaf_tlsserver_ov", "artifact": "certificate"}
```

- `b64input`: the Base64-encoded DER of the artifact. Pre-issuance input (e.g. `/linttbscert`) is sent as a signed artifact with a dummy signature. For a Merkle Tree Certificate profile (`*_mtc` or `*_tbscertentry`), either the original MTC or `TBSCertificateLogEntry`, or the `certificate` that it was converted to, is sent (see [above](#merkle-tree-certificates-and-subject-public-keys)).
- `profile`: the name of the profile, as listed by the `/profiles` endpoint. `autodetect` is always resolved to a specific profile first.
- `artifact`: `certificate`, `crl`, `ocsp`, `mtc`, or `tbscertentry`.

`b64input` and `profile` have the same names and meanings as the parameters of pkimetal's own lint endpoints.

## Response

The endpoint responds with HTTP status 200 and a JSON array of findings, in the same format as pkimetal's own responses:

```json
[{"Finding": "Subject CN contains 'example'", "Severity": "warning", "Field": "tbsCertificate.subject.commonName", "Code": "subjectcn_example"}]
```

- `Finding` and `Severity` are required. `Field` and `Code` are optional. A `Linter` value may be included, but is replaced with the configured `name`.
- `Severity` must be one of `debug`, `info`, `notice`, `warning`, `error`, `bug`, or `fatal`. (`meta` is reserved for pkimetal.)
- An empty array (`[]`) means that there are no findings.

Severity levels are ranked for response filtering and are not normalized risk scores across linter engines. See [severity levels and integration differences](pkimetal.md#severity-levels).

[`doc/remote-openapi.yaml`](../remote-openapi.yaml) describes this request and response as an OpenAPI document.

## Failures

If a request does not succeed, pkimetal reports a single finding from that linter instead of the endpoint's findings:

- If the endpoint cannot be reached (e.g. the connection is refused, the TLS handshake fails, or connecting takes longer than `timeout` because a firewall drops packets): `API request failed: could not connect...`, with severity `errorSeverity`.
- If the endpoint accepts the request but does not answer within `timeout`: `API request timed out`, with severity `timeoutSeverity`.
- If the connection fails after the request was sent: `API request failed: <error>`, with severity `errorSeverity`.
- If the HTTP status is not 200: `API request failed: HTTP <status>`, with severity `errorSeverity`. Redirects are not followed, so configured headers are never sent to another URL.
- If the response is larger than 16 MiB, is not a JSON array, or contains a finding with no `Finding` or with an invalid `Severity`: `invalid API response: <reason>`, with severity `errorSeverity`. The whole response is rejected.

If pkimetal's own request is cancelled or reaches its deadline first, the call is abandoned and reported as `API request abandoned`, with severity `timeoutSeverity`; this is not counted as a failure of the endpoint.

Each failure is also logged as a warning (`Remote linter request failed`, with the linter's `name` and a `reason`), and counted in the `pkimetal_linter_remote_request_failures_total` metric, labelled by `linter_name` and `reason` (`connection`, `timeout`, `status`, `response`, or `request`), so that an unavailable endpoint can be noticed and alerted on. Request failures use configurable `errorSeverity`, which defaults to `bug`, matching pwnedkeys' default for API errors. Timeouts default to `notice`, as they do for pwnedkeys. Configure these levels according to whether an unavailable or slow remote check should block your workflow. While an endpoint is unavailable, each request to it still waits for up to `timeout` (or until a refused connection is reported), so keep `timeout` short.

## Example

[`examples/remote/subjectcn`](../../examples/remote/subjectcn/main.go) is a complete example endpoint in Go. It warns when a certificate's Subject CN contains "example".

```bash
go run ./examples/remote/subjectcn -listen :8000 &
mkdir -p config
cat > config/config.yaml <<'EOF'
linter:
  remoteLinters:
    - name: subjectcn
      url: http://host.docker.internal:8000/
EOF
docker run -p 8080:8080 --add-host=host.docker.internal:host-gateway \
  --mount type=bind,src="$PWD/config",dst=/config,readonly \
  ghcr.io/pkimetal/pkimetal
```
