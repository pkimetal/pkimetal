package request

import (
	"bytes"
	"encoding/base64"
	"encoding/pem"
	"net/url"
	"testing"

	"github.com/pkimetal/pkimetal/linter"

	"github.com/mtc-kit/tbsconv"
	"github.com/zmap/zcrypto/x509"
)

func TestGetPOSTEndpoint(t *testing.T) {
	var ri RequestInfo
	if !ri.GetPOSTEndpoint("lintcert") || ri.endpoint != ENDPOINT_LINTCERT {
		t.Errorf("lintcert: got endpoint %d ok=%v", ri.endpoint, ri.endpoint == ENDPOINT_LINTCERT)
	}
	if ri.GetPOSTEndpoint("not-an-endpoint") {
		t.Error("expected false for an unknown endpoint")
	}
}

func TestGetInput_FormURLEncodedCertificate(t *testing.T) {
	der := testcaseDER(t, "tls_ov_certificate.crt")
	form := url.Values{}
	form.Set("b64input", base64.StdEncoding.EncodeToString(der))
	ctx := newPostCtx("application/x-www-form-urlencoded", []byte(form.Encode()))

	ri := RequestInfo{endpoint: ENDPOINT_LINTCERT}
	if err := ri.GetInput(ctx); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if ri.cert == nil {
		t.Fatal("expected a parsed certificate")
	}
}

func TestGetInput_FormEndpointSpecificKey(t *testing.T) {
	// The endpoint-specific "b64cert" key is accepted for the lintcert endpoint.
	der := testcaseDER(t, "tls_ov_certificate.crt")
	form := url.Values{}
	form.Set(INPUTSTRING_B64CERT, base64.StdEncoding.EncodeToString(der))
	ctx := newPostCtx("application/x-www-form-urlencoded", []byte(form.Encode()))

	ri := RequestInfo{endpoint: ENDPOINT_LINTCERT}
	if err := ri.GetInput(ctx); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if ri.cert == nil {
		t.Fatal("expected a parsed certificate")
	}
}

func TestGetInput_PkixCertificate(t *testing.T) {
	der := testcaseDER(t, "tls_ov_certificate.crt")
	ctx := newPostCtx("application/pkix-cert", der)

	ri := RequestInfo{endpoint: ENDPOINT_LINTCERT}
	if err := ri.GetInput(ctx); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if ri.cert == nil {
		t.Fatal("expected a parsed certificate")
	}
}

func TestGetInput_Errors(t *testing.T) {
	der := testcaseDER(t, "tls_ov_certificate.crt")

	cases := []struct {
		name        string
		endpoint    Endpoint
		contentType string
		body        []byte
	}{
		{"unsupported content type", ENDPOINT_LINTCERT, "text/plain", der},
		{"pkix-cert on wrong endpoint", ENDPOINT_LINTCRL, "application/pkix-cert", der},
		{"pkix-crl on wrong endpoint", ENDPOINT_LINTCERT, "application/pkix-crl", der},
		{"octet-stream on non-tbs endpoint", ENDPOINT_LINTCERT, "application/octet-stream", der},
		{"form without recognised input", ENDPOINT_LINTCERT, "application/x-www-form-urlencoded", []byte("foo=bar")},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ctx := newPostCtx(c.contentType, c.body)
			ri := RequestInfo{endpoint: c.endpoint}
			if err := ri.GetInput(ctx); err == nil {
				t.Error("expected an error, got nil")
			}
		})
	}
}

func TestGetInput_TBSCertLogEntry(t *testing.T) {
	cert, err := x509.ParseCertificate(testcaseDER(t, "tls_ov_certificate.crt"))
	if err != nil {
		t.Fatal(err)
	}
	entry, err := tbsconv.ToTBSCertificateLogEntry(cert.RawTBSCertificate)
	if err != nil {
		t.Fatal(err)
	}
	wantTBS, err := tbsconv.ToTBSCertificate(entry)
	if err != nil {
		t.Fatal(err)
	}

	form := url.Values{}
	form.Set(INPUTSTRING_B64TBSCERTENTRY, string(pem.EncodeToMemory(&pem.Block{Type: "TBS CERTIFICATE LOG ENTRY", Bytes: entry})))
	cases := []struct {
		name        string
		contentType string
		body        []byte
	}{
		{"form-encoded PEM", "application/x-www-form-urlencoded", []byte(form.Encode())},
		{"octet-stream DER", "application/octet-stream", entry},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ri := RequestInfo{endpoint: ENDPOINT_LINTTBSCERTENTRY}
			if err := ri.GetInput(newPostCtx(c.contentType, c.body)); err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if !bytes.Equal(ri.mtcInput, entry) {
				t.Error("expected the TBSCertificateLogEntry to be retained")
			}
			if ri.cert == nil || !bytes.Equal(ri.cert.RawTBSCertificate, wantTBS) {
				t.Error("expected a certificate containing the converted TBSCertificate")
			}
			if !ri.GetProfile("") || linter.AllProfiles[ri.profileId].Name != "tbr_leaf_tlsserver_ov_tbscertentry" {
				t.Errorf("got profile %q, want tbr_leaf_tlsserver_ov_tbscertentry", linter.AllProfiles[ri.profileId].Name)
			}
		})
	}

	// A TBSCertificate is not a TBSCertificateLogEntry.
	ri := RequestInfo{endpoint: ENDPOINT_LINTTBSCERTENTRY}
	if err := ri.GetInput(newPostCtx("application/octet-stream", cert.RawTBSCertificate)); err == nil {
		t.Error("expected an error for a TBSCertificate, got nil")
	}
}

func TestGetInput_TBSCertificatePEMLabels(t *testing.T) {
	cert, err := x509.ParseCertificate(testcaseDER(t, "tls_ov_certificate.crt"))
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		endpoint Endpoint
		label    string
		wantErr  bool
	}{
		{ENDPOINT_LINTTBSCERT, "TBS CERTIFICATE", false},
		{ENDPOINT_LINTTBSCERT, "CERTIFICATE", false},
		{ENDPOINT_LINTTBSCERT, "X509 CRL", true},
		{ENDPOINT_LINTCERT, "TBS CERTIFICATE", true},
	}
	for _, c := range cases {
		t.Run(c.label, func(t *testing.T) {
			der := cert.Raw
			if c.endpoint == ENDPOINT_LINTTBSCERT {
				der = cert.RawTBSCertificate
			}
			form := url.Values{}
			form.Set("b64input", string(pem.EncodeToMemory(&pem.Block{Type: c.label, Bytes: der})))
			ri := RequestInfo{endpoint: c.endpoint}
			err := ri.GetInput(newPostCtx("application/x-www-form-urlencoded", []byte(form.Encode())))
			if gotErr := err != nil; gotErr != c.wantErr {
				t.Fatalf("got error %v, want error: %t", err, c.wantErr)
			}
			if !c.wantErr && !bytes.Equal(ri.cert.RawTBSCertificate, cert.RawTBSCertificate) {
				t.Error("expected a certificate containing the TBSCertificate")
			}
		})
	}
}
