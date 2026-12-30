package request

import (
	"bytes"
	stdasn1 "encoding/asn1"
	"net/url"
	"testing"

	"github.com/pkimetal/pkimetal/linter"

	"github.com/mtc-kit/tbsconv"
	"github.com/zmap/zcrypto/x509"
	"golang.org/x/crypto/cryptobyte"
	cryptobyte_asn1 "golang.org/x/crypto/cryptobyte/asn1"
)

func TestGetProfile_Explicit(t *testing.T) {
	var ri RequestInfo
	if !ri.GetProfile("rfc5280_leaf") || ri.profileId != linter.RFC5280_LEAF {
		t.Errorf("rfc5280_leaf: got profileId %d", ri.profileId)
	}
	if ri.GetProfile("this_profile_does_not_exist") {
		t.Error("expected false for an unknown profile name")
	}
}

func TestGetProfile_OCSPResponseAutodetect(t *testing.T) {
	for _, ep := range []Endpoint{ENDPOINT_LINTOCSP, ENDPOINT_LINTTBSOCSP} {
		ri := RequestInfo{endpoint: ep}
		if !ri.GetProfile("") || ri.profileId != linter.RFC6960_OCSPRESPONSE {
			t.Errorf("endpoint %d: got profileId %d, want RFC6960_OCSPRESPONSE", ep, ri.profileId)
		}
	}
}

func TestProfileMatchesEndpoint(t *testing.T) {
	cases := []struct {
		endpoint Endpoint
		profile  string
		want     bool
	}{
		{ENDPOINT_LINTCERT, "rfc5280_leaf", true},
		{ENDPOINT_LINTTBSCERT, "tbr_leaf_tlsserver_dv", true},
		{ENDPOINT_LINTCERT, "rfc5280_crl", false},
		{ENDPOINT_LINTTBSCERT, "rfc6960_ocspresponse", false},
		{ENDPOINT_LINTCRL, "rfc5280_crl", true},
		{ENDPOINT_LINTTBSCRL, "tbr_arl", true},
		{ENDPOINT_LINTCRL, "rfc5280_leaf", false},
		{ENDPOINT_LINTTBSCRL, "rfc5280_leaf", false},
		{ENDPOINT_LINTTBSCRL, "rfc6960_ocspresponse", false},
		{ENDPOINT_LINTOCSP, "rfc6960_ocspresponse", true},
		{ENDPOINT_LINTTBSOCSP, "rfc5280_crl", false},
		{ENDPOINT_LINTOCSP, "rfc5280_root", false},
		{ENDPOINT_LINTCERT, "tbr_leaf_tlsserver_dv_mtc", true},
		{ENDPOINT_LINTCERT, "tbr_leaf_tlsserver_dv_tbscertentry", false},
		{ENDPOINT_LINTTBSCERT, "tbr_leaf_tlsserver_dv_mtc", false},
		{ENDPOINT_LINTTBSCERT, "tbr_leaf_tlsserver_dv_tbscertentry", false},
		{ENDPOINT_LINTTBSCERTENTRY, "tbr_leaf_tlsserver_dv_tbscertentry", true},
		{ENDPOINT_LINTTBSCERTENTRY, "tbr_leaf_tlsserver_dv", false},
		{ENDPOINT_LINTTBSCERTENTRY, "tbr_leaf_tlsserver_dv_mtc", false},
	}
	for _, c := range cases {
		ri := RequestInfo{endpoint: c.endpoint}
		if !ri.GetProfile(c.profile) {
			t.Fatalf("%s: GetProfile returned false", c.profile)
		}
		if got := ri.ProfileMatchesEndpoint(); got != c.want {
			t.Errorf("endpoint %d, profile %s: got %v, want %v", c.endpoint, c.profile, got, c.want)
		}
	}
}

// Regression test for https://github.com/pkimetal/pkimetal/issues/2057.
func TestProfileMatchesEndpoint_TBSCRLWithCertificateProfile(t *testing.T) {
	form := url.Values{}
	form.Set("b64input", "MIGJAgEBMAoGCCqGSM49BAMCMBIxEDAOBgNVBAMMB1Rlc3QgQ0EXDTI2MTAxNjAwMDAwMFoXDTI2MTAyMzAwMDAwMFowFTATAgISNBcNMjYxMDE2MDAwMDAwWqAvMC0wCgYDVR0UBAMCAQEwHwYDVR0jBBgwFoAUJFxUjU16tdpwXm84Ol0wQ5oJ20U=")
	ctx := newPostCtx("application/x-www-form-urlencoded", []byte(form.Encode()))

	ri := RequestInfo{endpoint: ENDPOINT_LINTTBSCRL}
	if err := ri.GetInput(ctx); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !ri.GetProfile("rfc5280_leaf") {
		t.Fatal("GetProfile returned false")
	}
	if ri.ProfileMatchesEndpoint() {
		t.Error("a certificate profile must not be accepted for a TBSCertList")
	}
}

func TestGetProfile_CRLAutodetectDefault(t *testing.T) {
	// An unparseable CRL falls back to the RFC5280 CRL profile.
	ri := RequestInfo{endpoint: ENDPOINT_LINTCRL, decodedInput: []byte("not a CRL")}
	if !ri.GetProfile("") || ri.profileId != linter.RFC5280_CRL {
		t.Errorf("got profileId %d, want RFC5280_CRL", ri.profileId)
	}
}

// certificateFixtures maps each certificate fixture to its expected auto-detected
// profile and whether it is a precertificate (i.e. carries the CT precertificate
// poison extension).
var certificateFixtures = []struct {
	file    string
	profile string
	precert bool
}{
	{"tls_ov_certificate.crt", "tbr_leaf_tlsserver_ov", false},
	{"tls_ov_precertificate.crt", "tbr_leaf_tlsserver_ov_precertificate", true},
	{"codesigning_ev.crt", "csbr_leaf_codesigning_ev", false},
	{"codesigning_ov.crt", "csbr_leaf_codesigning_ov", false},
	{"docsigning.crt", "rfc5280_leaf_documentsigning", false},
	{"pdf_signing.crt", "rfc5280_leaf_smime", false},
	{"qwac-l_certificate.crt", "etsi_leaf_tlsserver_qevcpweidas", false},
	{"qwac-l_precertificate.crt", "etsi_leaf_tlsserver_qevcpweidas_precertificate", true},
	{"smime_sv.crt", "sbr_leaf_smime_sv_multipurpose", false},
	{"cmc_certificate.crt", "bimigroup_leaf_commonmark", false},
	{"cmc_precertificate.crt", "bimigroup_leaf_commonmark_precertificate", true},
	{"vmc_certificate.crt", "bimigroup_leaf_verifiedmark", false},
	{"vmc_precertificate.crt", "bimigroup_leaf_verifiedmark_precertificate", true},
}

func TestGetProfile_CertificateAutodetect(t *testing.T) {
	for _, tc := range certificateFixtures {
		t.Run(tc.file, func(t *testing.T) {
			der := testcaseDER(t, tc.file)
			cert, err := x509.ParseCertificate(der)
			if err != nil {
				t.Fatalf("parsing %s: %v", tc.file, err)
			}
			ri := RequestInfo{endpoint: ENDPOINT_LINTCERT, decodedInput: der, cert: cert}
			if !ri.GetProfile("") {
				t.Fatal("GetProfile returned false")
			}

			// Autodetection must always resolve to a concrete profile.
			if ri.profileId == linter.AUTODETECT || ri.profileId < 0 {
				t.Fatalf("autodetection did not resolve: profileId=%d", ri.profileId)
			}
			profile, ok := linter.AllProfiles[ri.profileId]
			if !ok {
				t.Fatalf("resolved to an unknown profile id %d", ri.profileId)
			}
			if profile.Name != tc.profile {
				t.Errorf("got profile %q, want %q", profile.Name, tc.profile)
			}

			// The poison-extension detection must agree with the expected profile.
			if got := hasPoisonExtension(cert); got != tc.precert {
				t.Errorf("poison extension presence = %v, want %v", got, tc.precert)
			}
		})
	}
}

func hasPoisonExtension(cert *x509.Certificate) bool {
	for _, e := range cert.Extensions {
		if e.Id.Equal(oidExtension_PrecertificatePoison) {
			return true
		}
	}
	return false
}

// makeMTC returns a Merkle Tree Certificate with the contents of the specified certificate, except for the signature algorithm and signature value.
func makeMTC(t *testing.T, der []byte) []byte {
	t.Helper()
	var cert, tbs, version, serial, sigAlg cryptobyte.String
	input := cryptobyte.String(der)
	if !input.ReadASN1(&cert, cryptobyte_asn1.SEQUENCE) || !cert.ReadASN1(&tbs, cryptobyte_asn1.SEQUENCE) ||
		!tbs.ReadASN1Element(&version, cryptobyte_asn1.Tag(0).Constructed().ContextSpecific()) ||
		!tbs.ReadASN1Element(&serial, cryptobyte_asn1.INTEGER) || !tbs.ReadASN1Element(&sigAlg, cryptobyte_asn1.SEQUENCE) {
		t.Fatal("failed to parse certificate")
	}
	addMTCProofAlgorithm := func(b *cryptobyte.Builder) {
		b.AddASN1(cryptobyte_asn1.SEQUENCE, func(b *cryptobyte.Builder) {
			b.AddASN1ObjectIdentifier(stdasn1.ObjectIdentifier(oidAlgorithm_mtcProof))
		})
	}
	var b cryptobyte.Builder
	b.AddASN1(cryptobyte_asn1.SEQUENCE, func(b *cryptobyte.Builder) {
		b.AddASN1(cryptobyte_asn1.SEQUENCE, func(b *cryptobyte.Builder) {
			b.AddBytes(version)
			b.AddBytes(serial)
			addMTCProofAlgorithm(b)
			b.AddBytes(tbs)
		})
		addMTCProofAlgorithm(b)
		b.AddASN1BitString(emptyMTCProof())
	})
	return b.BytesOrPanic()
}

// emptyMTCProof returns a structurally valid MTCProof for the subtree [0, 1), with no extensions, an empty inclusion proof and no signatures.
func emptyMTCProof() []byte {
	var p cryptobyte.Builder
	p.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {}) // extensions
	p.AddUint48(0)                                            // start
	p.AddUint48(1)                                            // end
	p.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {}) // inclusion_proof
	p.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) {}) // signatures
	return p.BytesOrPanic()
}

func TestMTCCertificate_AutodetectAndConvert(t *testing.T) {
	mtc := makeMTC(t, testcaseDER(t, "tls_ov_certificate.crt"))
	original, err := x509.ParseCertificate(mtc)
	if err != nil {
		t.Fatal(err)
	}

	// An MTC is autodetected as the MTC variant of the base profile, and is converted.
	ri := RequestInfo{endpoint: ENDPOINT_LINTCERT, decodedInput: mtc, cert: original}
	if !ri.GetProfile("") || linter.AllProfiles[ri.profileId].Name != "tbr_leaf_tlsserver_ov_mtc" {
		t.Fatalf("got profile %q, want tbr_leaf_tlsserver_ov_mtc", linter.AllProfiles[ri.profileId].Name)
	}
	if err = ri.convertMTCCertificate(); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	wantTBS, err := tbsconv.MTCToLintableTBSCertificate(mtc, false)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(ri.mtcInput, mtc) || ri.mtcCert != original {
		t.Error("expected the original MTC to be retained")
	}
	if !bytes.Equal(ri.cert.RawTBSCertificate, wantTBS) || !bytes.Equal(ri.decodedInput, ri.cert.Raw) {
		t.Error("expected a certificate containing the converted TBSCertificate")
	}
	if !bytes.Equal(ri.cert.RawSubjectPublicKeyInfo, original.RawSubjectPublicKeyInfo) {
		t.Error("expected the MTC's subject public key to be kept")
	}

	// A classic certificate cannot be linted with an MTC profile.
	der := testcaseDER(t, "tls_ov_certificate.crt")
	classic, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	ri = RequestInfo{endpoint: ENDPOINT_LINTCERT, decodedInput: der, cert: classic}
	if !ri.GetProfile("tbr_leaf_tlsserver_ov_mtc") {
		t.Fatal("GetProfile returned false")
	}
	if err = ri.convertMTCCertificate(); err == nil {
		t.Error("expected an error for a classic certificate with an MTC profile")
	}

	// An MTC is not converted if a non-MTC profile is selected.
	ri = RequestInfo{endpoint: ENDPOINT_LINTCERT, decodedInput: mtc, cert: original}
	if !ri.GetProfile("tbr_leaf_tlsserver_ov") {
		t.Fatal("GetProfile returned false")
	}
	if err = ri.convertMTCCertificate(); err != nil || ri.mtcInput != nil || ri.cert != original {
		t.Errorf("expected no conversion, got err=%v", err)
	}
}

func TestMTC_AutodetectFallsBackToDV(t *testing.T) {
	// docsigning.crt has no TLS BR policy OID, so its base profile has no MTC variants.
	der := testcaseDER(t, "docsigning.crt")
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}

	mtc := makeMTC(t, der)
	mtcCert, err := x509.ParseCertificate(mtc)
	if err != nil {
		t.Fatal(err)
	}
	ri := RequestInfo{endpoint: ENDPOINT_LINTCERT, decodedInput: mtc, cert: mtcCert}
	if !ri.GetProfile("") || linter.AllProfiles[ri.profileId].Name != "tbr_leaf_tlsserver_dv_mtc" {
		t.Errorf("/lintcert: got profile %q, want tbr_leaf_tlsserver_dv_mtc", linter.AllProfiles[ri.profileId].Name)
	}

	entry := makeLogEntry(t, der)
	ri = RequestInfo{endpoint: ENDPOINT_LINTTBSCERTENTRY}
	if err = ri.GetInput(newPostCtx("application/octet-stream", entry)); err != nil {
		t.Fatal(err)
	}
	if !ri.GetProfile("") || linter.AllProfiles[ri.profileId].Name != "tbr_leaf_tlsserver_dv_tbscertentry" || !ri.ProfileMatchesEndpoint() {
		t.Errorf("/linttbscertentry: got profile %q, want tbr_leaf_tlsserver_dv_tbscertentry", linter.AllProfiles[ri.profileId].Name)
	}

	// A classic certificate is unaffected.
	ri = RequestInfo{endpoint: ENDPOINT_LINTCERT, decodedInput: der, cert: cert}
	if !ri.GetProfile("") || linter.AllProfiles[ri.profileId].Name != "rfc5280_leaf_documentsigning" {
		t.Errorf("classic: got profile %q, want rfc5280_leaf_documentsigning", linter.AllProfiles[ri.profileId].Name)
	}
}
