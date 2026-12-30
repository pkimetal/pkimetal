# pkimetal: REST API Documentation

## OpenAPI

An [OpenAPI](https://swagger.io/specification/) definition for pkimetal is provided by [openapi.yaml](/doc/openapi.yaml) and rendered in HTML [here](https://pkimetal.github.io/pkimetal/openapi.html).

The API implemented by remote linter endpoints is defined in [remote-openapi.yaml](remote-openapi.yaml) and rendered in HTML [here](https://pkimetal.github.io/pkimetal/remote-openapi.html). See [Remote linters](linters/remote.md) for configuration and usage.

## POST parameters

The HTTP POST API endpoints all accept the following common parameters:

Name | Required? | Default Value | Description
--- | --- | --- | ---
b64input | Required | n/a | The Base64 or PEM-encoded input.
format | Optional | json, or as configured | The desired response format.
profile | Optional | autodetect | The name of the profile that the input is intended to match.
severity | Optional | meta | The minimum severity level of linter findings that should be included in the response.

Each API also supports a purpose-specific alternative name for `b64input`.

The response `format` must be one of the following options:

- html
- json
- text

Use the [profiles](#get-endpoints) GET endpoint to list the supported values for `profile`. The profile must be for the type of input that the endpoint accepts (e.g., a `_tbscertentry` profile for `/linttbscertentry`, or a CRL profile for `/lintcrl` and `/linttbscrl`); otherwise, the response contains a single fatal finding: "Profile not applicable to this endpoint".

The minimum `severity` must be one of the following options:

- meta
- debug
- info
- notice
- warning
- error
- bug
- fatal

The "meta" severity level includes informational "findings" added by pkimetal itself. The other severity levels are used for the findings of the various linters.

If the request is invalid (e.g., empty body, or unrecognised input, profile, or severity), the HTTP status is 200 and the response contains a single fatal finding from pkimetal that describes the problem. The exception is an unrecognised `format`, for which the HTTP status is 400 and the response body is empty.

If the request is not completed within the server's request timeout (`server.requestTimeout`, default 30s), the HTTP status is 503.

## POST endpoints

Endpoint | Description | Alternative name for b64input | PEM label
--- | --- | --- | ---
/lintcert | Lint a signed Certificate, Precertificate, or Merkle Tree Certificate | b64cert | `CERTIFICATE`
/linttbscert | Lint a to-be-signed Certificate or Precertificate | b64tbscert | `TBS CERTIFICATE` (or `CERTIFICATE`)
/linttbscertentry | Lint a Merkle Tree Certificate TBSCertificateLogEntry | b64tbscertentry | `TBS CERTIFICATE LOG ENTRY`
/lintcrl | Lint a signed CRL | b64crl | `X509 CRL`
/linttbscrl | Lint a to-be-signed CRL | b64tbscrl | `X509 CRL`
/lintocsp | Lint a signed OCSP Response | b64ocsp | `OCSP RESPONSE`
/linttbsocsp | Lint a to-be-signed OCSP Response | b64tbsocsp | `OCSP RESPONSE`

PEM input must use the label listed for the endpoint; input with any other label is rejected as unrecognised.

### Merkle Tree Certificates

Merkle Tree Certificates (MTCs; draft-ietf-plants-merkle-tree-certs) have their own profiles, which are variants of the TLS server leaf certificate profiles (`tbr_leaf_tlsserver_dv`, `tbr_leaf_tlsserver_ov`, `tbr_leaf_tlsserver_iv`, and `tevg_leaf_tlsserver_ev`), in the same way that the `*_precertificate` profiles are:

Profile suffix | Input | Endpoint
--- | --- | ---
`_mtc` | A standalone or landmark-relative Merkle Tree Certificate | `/lintcert`
`_tbscertentry` | A `TBSCertificateLogEntry` | `/linttbscertentry`

When the profile is autodetected, `/lintcert` selects the `_mtc` variant of the detected profile if the certificate's signature algorithm is `id-alg-mtcProof`, and `/linttbscertentry` always selects the `_tbscertentry` variant. MTCs are only usable under the Chrome Quantum-resistant Root Program policy, which requires a TLS Baseline Requirements policy OID; so if an MTC or `TBSCertificateLogEntry` does not match one of those base profiles, the `tbr_leaf_tlsserver_dv` variant is selected, so that the linters report the noncompliance. MTC profiles are not applicable to `/linttbscert`.

`/linttbscertentry` accepts a DER-encoded `TBSCertificateLogEntry`, in Base64 or PEM form, or as raw DER with `Content-Type: application/octet-stream`. The input must include the outer SEQUENCE tag and length; the `tbs_cert_entry_data` of an `MTCLogEntry` contains only the contents octets, so add the SEQUENCE header first.

For an MTC profile, each linter is sent one of the following versions of the input, or is not applicable:

- **The original MTC or `TBSCertificateLogEntry`**, for MTC-aware linters (currently [mtclint](linters/mtclint.md)).
- **A certificate converted from the input** by [tbsconv](https://github.com/mtc-kit/tbsconv), for all other linters, including [remote linters](linters/remote.md) (unless they declare the `mtc` or `tbscertentry` artifact). The converted certificate keeps the input's version, validity, subject, unique IDs and extensions. Its serial number, signature algorithm, issuer and signature are dummy values, so that these linters do not report the ways in which MTCs differ from other TLS server certificates. Findings about the dummy fields do not describe the input.

The converted certificate keeps an MTC's subject public key, except that an ML-DSA key is replaced by a dummy key for linters that cannot parse ML-DSA keys, and for linters that check whether the key algorithm is permitted (because the base TLS BR and EVG profiles do not permit ML-DSA keys). A `TBSCertificateLogEntry` contains only a hash of the subject public key, so its converted certificate always has a dummy key. So that key usage checks match the key type, the dummy key is an RSA key if the subject public key algorithm is `rsaEncryption` or `id-RSASSA-PSS`, or if the `keyUsage` extension asserts `keyEncipherment` or `dataEncipherment` (which only RSA keys support), and a P-384 key otherwise. An ML-DSA key is replaced by a dummy key chosen in the same way, as is any key that pkimetal cannot parse (see [Certificates that cannot be parsed](linters/pkimetal.md#certificates-that-cannot-be-parsed)).

Linters that only check the subject public key (badkeys, dwklint, paranoid, pwnedkeys, and rocacheck) are never sent a dummy key: they are not applicable to `_tbscertentry` profiles, nor to an input whose ML-DSA key they cannot parse. ctlint is not applicable to MTC profiles, because MTCs do not use Certificate Transparency. When a linter is not applicable because of the input's subject public key, its `Not used` finding gives the reason (e.g., `Applicable:false (cannot parse ML-DSA public keys)`).

### Subject public key algorithms

ML-DSA subject public keys are permitted by the MTC profiles (as required by the Chrome Quantum-resistant Root Program policy) and by the `rfc5280_*` certificate profiles, but not by any other profile. If a certificate's (or MTC's) subject public key algorithm is not permitted by the selected profile, pkimetal reports an `error` finding: `Subject public key algorithm <algorithm> is not permitted by profile <profile>`.

An `_mtc` profile can only be used for a certificate whose signature algorithm is `id-alg-mtcProof`; otherwise, the response contains a single fatal finding: "Unable to convert Merkle Tree Certificate".

## GET endpoints

Endpoint | Description
--- | ---
/linters | Return a JSON array that lists information about the available linters.
/profiles | Return a JSON array that lists information about the available input profiles.

### Web forms

Browse (i.e., send a GET request) to any of the POST endpoints.

## Health endpoints

`/livez` returns HTTP 503 when the most recently completed lint POST returned HTTP 5xx, when a lint POST timed out, or when an in-process linter is stuck. A subsequent completed request returning below 500 restores liveness; client errors (4xx) count as a healthy response. Linter findings do not affect liveness when returned with HTTP 200.

`/readyz` returns HTTP 503 when a request has recently timed out or when any enabled linter's request queue is more than 90% full. Configure the queue threshold with `server.readyzLinterQueueThresholdPerc` (an integer percentage from 0 to 100; default `90`). Each linter has its own queue, so readiness changes when any one queue exceeds the threshold.
