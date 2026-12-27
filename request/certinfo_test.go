package request

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	stdx509 "crypto/x509"
	stdpkix "crypto/x509/pkix"
	stdasn1 "encoding/asn1"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pkimetal/pkimetal/linter"

	"github.com/zmap/zcrypto/encoding/asn1"
	"github.com/zmap/zcrypto/x509"
	"golang.org/x/crypto/cryptobyte"
	cryptobyte_asn1 "golang.org/x/crypto/cryptobyte/asn1"
)

// createCertificate returns a DER certificate created from the template, signed by the parent (or self-signed, if parent is nil).
func createCertificate(t *testing.T, template *stdx509.Certificate, parent *stdx509.Certificate, parentKey *ecdsa.PrivateKey) ([]byte, *stdx509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if template.SerialNumber == nil {
		template.SerialNumber = big.NewInt(1)
	}
	template.NotBefore, template.NotAfter = time.Now(), time.Now().Add(time.Hour)
	if parent == nil {
		parent, parentKey = template, key
	}
	der, err := stdx509.CreateCertificate(rand.Reader, template, parent, &key.PublicKey, parentKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := stdx509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return der, cert, key
}

// testHierarchy returns a root, a subordinate CA (with the specified EKUs) and a leaf (with the specified EKUs).
func testHierarchy(t *testing.T, subordinateEKUs, leafEKUs []stdasn1.ObjectIdentifier) (root, subordinate, leaf []byte) {
	t.Helper()
	ca := func(cn string, ekus []stdasn1.ObjectIdentifier) *stdx509.Certificate {
		return &stdx509.Certificate{
			Subject:               stdpkix.Name{CommonName: cn, Organization: []string{"Example"}},
			BasicConstraintsValid: true,
			IsCA:                  true,
			KeyUsage:              stdx509.KeyUsageCertSign,
			SubjectKeyId:          []byte(cn),
			UnknownExtKeyUsage:    ekus,
		}
	}
	root, rootCert, rootKey := createCertificate(t, ca("Root", nil), nil, nil)
	subordinate, subordinateCert, subordinateKey := createCertificate(t, ca("Subordinate", subordinateEKUs), rootCert, rootKey)
	leaf, _, _ = createCertificate(t, &stdx509.Certificate{
		Subject:            stdpkix.Name{CommonName: "Leaf", ExtraNames: []stdpkix.AttributeTypeAndValue{{Type: stdasn1.ObjectIdentifier(oidAttribute_givenName), Value: "Given"}}},
		UnknownExtKeyUsage: leafEKUs,
		Policies:           []stdx509.OID{mustOID(t, "1.2.3.4"), mustOID(t, "2.5.29.32.0")},
	}, subordinateCert, subordinateKey)
	return
}

func mustOID(t *testing.T, s string) stdx509.OID {
	t.Helper()
	oid, err := stdx509.ParseOID(s)
	if err != nil {
		t.Fatal(err)
	}
	return oid
}

// testCertificates returns every certificate fixture in ../testcases, plus a generated hierarchy.
func testCertificates(t *testing.T) map[string][]byte {
	t.Helper()
	certs := make(map[string][]byte)
	files, err := filepath.Glob(filepath.Join("..", "testcases", "*.c[er][rt]"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no certificate fixtures found: %v", err)
	}
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if block, _ := pem.Decode(data); block != nil {
			data = block.Bytes
		}
		certs[filepath.Base(f)] = data
	}
	certs["generated root"], certs["generated subordinate"], certs["generated leaf"] = testHierarchy(t,
		[]stdasn1.ObjectIdentifier{stdasn1.ObjectIdentifier(oidEKU_ServerAuth)},
		[]stdasn1.ObjectIdentifier{stdasn1.ObjectIdentifier(oidEKU_ServerAuth), stdasn1.ObjectIdentifier(oidEKU_MicrosoftDocumentSigning)})

	// Certificates that zcrypto parses, but with extensions that need careful handling.
	ext := func(oid asn1.ObjectIdentifier, value ...byte) stdpkix.Extension {
		return stdpkix.Extension{Id: stdasn1.ObjectIdentifier(oid), Value: value}
	}
	for name, exts := range map[string][]stdpkix.Extension{
		"duplicate extensions": {
			ext(oidExtension_ExtKeyUsage, 0x30, 0x0a, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02), // clientAuth
			ext(oidExtension_ExtKeyUsage, 0x30, 0x0a, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01), // serverAuth
			ext(oidExtension_BasicConstraints, 0x30, 0x00),                                                        // cA FALSE
			ext(oidExtension_BasicConstraints, 0x30, 0x03, 0x01, 0x01, 0xff),                                      // cA TRUE
			ext(oidExtension_CertificatePolicies, 0x30, 0x07, 0x30, 0x05, 0x06, 0x03, 0x2a, 0x03, 0x04),           // 1.2.3.4
			ext(oidExtension_CertificatePolicies, 0x30, 0x07, 0x30, 0x05, 0x06, 0x03, 0x2a, 0x03, 0x05),           // 1.2.3.5
			ext(oidExtension_SubjectKeyIdentifier, 0x04, 0x01, 0x01),
			ext(oidExtension_SubjectKeyIdentifier, 0x04, 0x01, 0x02),
			ext(oidExtension_AuthorityKeyIdentifier, 0x30, 0x03, 0x80, 0x01, 0x01),
			ext(oidExtension_AuthorityKeyIdentifier, 0x30, 0x00),
		},
		"non-DER cA BOOLEAN":          {ext(oidExtension_BasicConstraints, 0x30, 0x03, 0x01, 0x01, 0x01)},
		"non-DER pathLenConstraint":   {ext(oidExtension_BasicConstraints, 0x30, 0x07, 0x01, 0x01, 0xff, 0x02, 0x02, 0x00, 0x01)},
		"basicConstraints with no cA": {ext(oidExtension_BasicConstraints, 0x30, 0x03, 0x02, 0x01, 0x00)},
	} {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		template := &stdx509.Certificate{SerialNumber: big.NewInt(1), Subject: stdpkix.Name{CommonName: name}, NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour), ExtraExtensions: exts}
		if certs[name], err = stdx509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key); err != nil {
			t.Fatal(err)
		}
	}
	return certs
}

// The fields that parseCertInfo extracts must match those that zcrypto extracts from valid certificates.
func TestParseCertInfo_MatchesZcrypto(t *testing.T) {
	for name, der := range testCertificates(t) {
		t.Run(name, func(t *testing.T) {
			cert, err := x509.ParseCertificate(der)
			if err != nil {
				t.Fatal(err)
			}
			c, err := parseCertInfo(der)
			if err != nil {
				t.Fatal(err)
			}

			if c.version != cert.Version || !c.signatureAlgorithm.Equal(cert.SignatureAlgorithmOID) {
				t.Errorf("version/signatureAlgorithm: got %d/%v, want %d/%v", c.version, c.signatureAlgorithm, cert.Version, cert.SignatureAlgorithmOID)
			}
			if !bytes.Equal(c.rawIssuer, cert.RawIssuer) || !bytes.Equal(c.rawSubject, cert.RawSubject) {
				t.Error("issuer/subject mismatch")
			}
			if len(c.subject) != len(cert.Subject.Names) {
				t.Fatalf("got %d subject attributes, want %d", len(c.subject), len(cert.Subject.Names))
			}
			for i, a := range cert.Subject.Names {
				if s, isString := a.Value.(string); !c.subject[i].oid.Equal(a.Type) || (isString && c.subject[i].value != s) {
					t.Errorf("subject attribute %d: got %v=%q, want %v=%v", i, c.subject[i].oid, c.subject[i].value, a.Type, a.Value)
				}
			}
			if len(c.extensions) != len(cert.Extensions) {
				t.Fatalf("got %d extensions, want %d", len(c.extensions), len(cert.Extensions))
			}
			for i, e := range cert.Extensions {
				if !c.extensions[i].Id.Equal(e.Id) || c.extensions[i].Critical != e.Critical || !bytes.Equal(c.extensions[i].Value, e.Value) {
					t.Errorf("extension %d (%v) mismatch", i, e.Id)
				}
			}
			if c.basicConstraintsValid != cert.BasicConstraintsValid || c.isCA != cert.IsCA {
				t.Errorf("basicConstraints: got %v/%v, want %v/%v", c.basicConstraintsValid, c.isCA, cert.BasicConstraintsValid, cert.IsCA)
			}
			if !slices.EqualFunc(c.policies, cert.PolicyIdentifiers, asn1.ObjectIdentifier.Equal) {
				t.Errorf("policies: got %v, want %v", c.policies, cert.PolicyIdentifiers)
			}
			if !bytes.Equal(c.subjectKeyId, cert.SubjectKeyId) || !bytes.Equal(c.authorityKeyId, cert.AuthorityKeyId) {
				t.Error("key identifier mismatch")
			}
			// zcrypto splits the EKUs into known and unknown lists, so compare the unknown ones and the total.
			if len(c.extKeyUsages) != len(cert.ExtKeyUsage)+len(cert.UnknownExtKeyUsage) {
				t.Errorf("got %d EKUs, want %d", len(c.extKeyUsages), len(cert.ExtKeyUsage)+len(cert.UnknownExtKeyUsage))
			}
			for _, u := range cert.UnknownExtKeyUsage {
				if !slices.ContainsFunc(c.extKeyUsages, u.Equal) {
					t.Errorf("missing EKU %v", u)
				}
			}
		})
	}
}

func TestParseCertInfo_RejectsNonCertificates(t *testing.T) {
	der := testcaseDER(t, "tls_ov_certificate.crt")
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	for name, input := range map[string][]byte{
		"empty":           nil,
		"not DER":         []byte("not a certificate"),
		"trailing data":   append(slices.Clone(der), 0),
		"truncated":       der[:len(der)-1],
		"TBSCertificate":  cert.RawTBSCertificate,
		"bare public key": cert.RawSubjectPublicKeyInfo,
	} {
		if _, err := parseCertInfo(input); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

// mldsa44SPKIWithKeyLength returns a DER ML-DSA-44 SubjectPublicKeyInfo with a dummy key of the specified length (1312 is valid).
func mldsa44SPKIWithKeyLength(n int) []byte {
	var b cryptobyte.Builder
	b.AddASN1(cryptobyte_asn1.SEQUENCE, func(b *cryptobyte.Builder) {
		b.AddASN1(cryptobyte_asn1.SEQUENCE, func(b *cryptobyte.Builder) {
			b.AddASN1ObjectIdentifier(stdasn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 17})
		})
		b.AddASN1BitString(make([]byte, n))
	})
	return b.BytesOrPanic()
}

// withNULLParameters returns a copy of a DER SubjectPublicKeyInfo whose AlgorithmIdentifier has NULL parameters.
func withNULLParameters(t *testing.T, spki []byte) []byte {
	t.Helper()
	input := cryptobyte.String(spki)
	var body, algorithm, key cryptobyte.String
	var oid stdasn1.ObjectIdentifier
	if !input.ReadASN1(&body, cryptobyte_asn1.SEQUENCE) || !body.ReadASN1(&algorithm, cryptobyte_asn1.SEQUENCE) ||
		!algorithm.ReadASN1ObjectIdentifier(&oid) || !body.ReadASN1Element(&key, cryptobyte_asn1.BIT_STRING) {
		t.Fatal("failed to parse SubjectPublicKeyInfo")
	}
	var b cryptobyte.Builder
	b.AddASN1(cryptobyte_asn1.SEQUENCE, func(b *cryptobyte.Builder) {
		b.AddASN1(cryptobyte_asn1.SEQUENCE, func(b *cryptobyte.Builder) {
			b.AddASN1ObjectIdentifier(oid)
			b.AddASN1NULL()
		})
		b.AddBytes(key)
	})
	return b.BytesOrPanic()
}

// certificateWithInvalidSAN returns a self-signed certificate that zcrypto cannot parse, because its SAN contains a 3-octet IP address.
func certificateWithInvalidSAN(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &stdx509.Certificate{
		SerialNumber: big.NewInt(1), Subject: stdpkix.Name{CommonName: "Invalid SAN"}, NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour),
		ExtraExtensions: []stdpkix.Extension{{Id: stdasn1.ObjectIdentifier{2, 5, 29, 17}, Value: []byte{0x30, 0x05, 0x87, 0x03, 0x01, 0x02, 0x03}}},
	}
	der, err := stdx509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// Regression test for https://github.com/pkimetal/pkimetal/issues/2264.
func TestGetInput_UnparseableCertificate(t *testing.T) {
	valid := testcaseDER(t, "tls_ov_certificate.crt")
	validCert, err := x509.ParseCertificate(valid)
	if err != nil {
		t.Fatal(err)
	}
	mldsa44 := mldsa44SPKIWithKeyLength(1312)
	for _, tc := range []struct {
		name        string
		der         []byte
		wantFailure linter.CertParseFailure
		wantError   string
		wantProfile string
	}{
		{"ML-DSA-44 key too short", withSPKI(t, valid, mldsa44SPKIWithKeyLength(1311)), linter.PARSE_KEY_ONLY, "x509: failed to unmarshal MLDSA44 public key", "tbr_leaf_tlsserver_ov"},
		{"ML-DSA-44 key too long", withSPKI(t, valid, mldsa44SPKIWithKeyLength(1313)), linter.PARSE_KEY_ONLY, "x509: failed to unmarshal MLDSA44 public key", "tbr_leaf_tlsserver_ov"},
		{"ML-DSA-65 key under the ML-DSA-44 OID", withSPKI(t, valid, mldsa44SPKIWithKeyLength(1952)), linter.PARSE_KEY_ONLY, "x509: failed to unmarshal MLDSA44 public key", "tbr_leaf_tlsserver_ov"},
		{"ML-DSA-44 key with NULL parameters", withSPKI(t, valid, withNULLParameters(t, mldsa44)), linter.PARSE_KEY_ONLY, "x509: invalid MLDSA44 public key parameters", "tbr_leaf_tlsserver_ov"},
		{"invalid SAN", certificateWithInvalidSAN(t), linter.PARSE_OTHER, "x509: certificate contained IP address of length 3", "rfc5280_leaf"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ri := RequestInfo{endpoint: ENDPOINT_LINTCERT}
			if err := ri.GetInput(newPostCtx("application/pkix-cert", tc.der)); err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if ri.cert != nil || ri.parseFailure != tc.wantFailure || ri.parseError == nil || ri.parseError.Error() != tc.wantError {
				t.Fatalf("got cert=%v, failure=%d, error=%v; want failure=%d, error=%q", ri.cert != nil, ri.parseFailure, ri.parseError, tc.wantFailure, tc.wantError)
			}
			if !bytes.Equal(ri.decodedInput, tc.der) {
				t.Error("the original input must be kept")
			}
			if findings := ri.parseErrorFindings(); len(findings) != 1 || findings[0].Severity != linter.SEVERITY_ERROR || findings[0].Finding != "Unable to parse certificate: "+tc.wantError {
				t.Errorf("got findings %+v", findings)
			}
			if !ri.GetProfile("") || linter.AllProfiles[ri.profileId].Name != tc.wantProfile {
				t.Errorf("got profile %q, want %q", linter.AllProfiles[ri.profileId].Name, tc.wantProfile)
			}

			if tc.wantFailure != linter.PARSE_KEY_ONLY {
				if ri.dummyKeyCert != nil || ri.dummyKeyInput != nil {
					t.Error("expected no dummy-key certificate")
				}
				return
			}
			// Only the subject public key (and the subjectKeyIdentifier computed from it) is replaced.
			if ri.dummyKeyCert == nil || !bytes.Equal(ri.dummyKeyCert.Raw, ri.dummyKeyInput) {
				t.Fatal("expected a parsed dummy-key certificate")
			}
			if !bytes.Equal(ri.dummyKeyCert.RawSubject, validCert.RawSubject) || !bytes.Equal(ri.dummyKeyCert.RawIssuer, validCert.RawIssuer) ||
				ri.dummyKeyCert.SerialNumber.Cmp(validCert.SerialNumber) != 0 || !bytes.Equal(ri.dummyKeyCert.Signature, validCert.Signature) {
				t.Error("expected the other fields to be kept")
			}
			if ri.inputMLDSAAlgorithmName() != "ML-DSA-44" {
				t.Errorf("got key algorithm %q, want ML-DSA-44", ri.inputMLDSAAlgorithmName())
			}
		})
	}

	// Input that is not a certificate is still unrecognised.
	ri := RequestInfo{endpoint: ENDPOINT_LINTCERT}
	if err := ri.GetInput(newPostCtx("application/pkix-cert", []byte("not a certificate"))); err == nil {
		t.Error("expected an error for input that is not a certificate")
	}
}

func TestSelectInput_UnparseableCertificate(t *testing.T) {
	valid := testcaseDER(t, "tls_ov_certificate.crt")
	var (
		rawInput         = &linter.Linter{}
		rawKeyChecker    = &linter.Linter{KeyPolicyAgnostic: true, RequiresRealKey: true}
		parsedCert       = &linter.Linter{UsesParsedCert: true}
		parsedKeyChecker = &linter.Linter{UsesParsedCert: true, KeyPolicyAgnostic: true, RequiresRealKey: true}
	)
	for _, tc := range []struct {
		name string
		der  []byte
		want map[*linter.Linter]linter.InputVariant
	}{
		{"key only", withSPKI(t, valid, withNULLParameters(t, mldsa44SPKIWithKeyLength(1312))), map[*linter.Linter]linter.InputVariant{
			rawInput: linter.INPUT_ORIGINAL, rawKeyChecker: linter.INPUT_ORIGINAL, parsedCert: linter.INPUT_DUMMYKEY, parsedKeyChecker: linter.INPUT_NONE,
		}},
		{"other", certificateWithInvalidSAN(t), map[*linter.Linter]linter.InputVariant{
			rawInput: linter.INPUT_ORIGINAL, rawKeyChecker: linter.INPUT_ORIGINAL, parsedCert: linter.INPUT_NONE, parsedKeyChecker: linter.INPUT_NONE,
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ri := RequestInfo{endpoint: ENDPOINT_LINTCERT}
			if err := ri.GetInput(newPostCtx("application/pkix-cert", tc.der)); err != nil {
				t.Fatal(err)
			}
			if !ri.GetProfile("rfc5280_leaf") {
				t.Fatal("GetProfile returned false")
			}
			in := linter.RequestInput{ProfileId: ri.profileId, ParseFailure: ri.parseFailure}
			variants := ri.inputVariants(linter.LintingRequest{DecodedInput: ri.decodedInput, Cert: ri.cert})
			for l, want := range tc.want {
				variant, reason := selectInput(l, in, variants)
				if variant != want {
					t.Errorf("%+v: got variant %d, want %d", *l, variant, want)
				}
				switch variant {
				case linter.INPUT_NONE:
					if reason != linter.CertificateNotParsed {
						t.Errorf("%+v: got reason %q", *l, reason)
					}
				case linter.INPUT_ORIGINAL:
					if req := variants[variant]; req.Cert != nil || !bytes.Equal(req.DecodedInput, tc.der) {
						t.Errorf("%+v: expected the original input", *l)
					}
				case linter.INPUT_DUMMYKEY:
					if req := variants[variant]; req.Cert != ri.dummyKeyCert || !bytes.Equal(req.DecodedInput, ri.dummyKeyInput) {
						t.Errorf("%+v: expected the dummy-key certificate", *l)
					}
				}
			}
		})
	}

	// A linter that reads the zcrypto-parsed certificate is never sent a request without one.
	in := linter.RequestInput{ProfileId: linter.RFC5280_LEAF}
	variants := map[linter.InputVariant]linter.LintingRequest{linter.INPUT_ORIGINAL: {}}
	if variant, reason := selectInput(parsedCert, in, variants); variant != linter.INPUT_NONE || reason != linter.CertificateNotParsed {
		t.Errorf("got variant %d (%q), want INPUT_NONE", variant, reason)
	}

	// CRLs and OCSP responses never have a zcrypto-parsed certificate, but are still sent to such a linter (e.g. zlint).
	for _, profileId := range []linter.ProfileId{linter.RFC5280_CRL, linter.RFC6960_OCSPRESPONSE} {
		if variant, reason := selectInput(parsedCert, linter.RequestInput{ProfileId: profileId}, variants); variant != linter.INPUT_ORIGINAL {
			t.Errorf("profile %d: got variant %d (%q), want INPUT_ORIGINAL", profileId, variant, reason)
		}
	}
}

func TestGetProfile_GeneratedHierarchy(t *testing.T) {
	precertSigning := []stdasn1.ObjectIdentifier{stdasn1.ObjectIdentifier(oidEKU_PrecertificateSigning)}
	root, subordinate, leaf := testHierarchy(t, precertSigning, []stdasn1.ObjectIdentifier{stdasn1.ObjectIdentifier(oidEKU_MicrosoftDocumentSigning)})
	malformedRoot := withSPKI(t, root, mldsa44SPKIWithKeyLength(1311))

	for _, tc := range []struct {
		name    string
		der     []byte
		profile string
	}{
		{"root", root, "rfc5280_root"},
		{"root with malformed key", malformedRoot, "rfc5280_root"},
		{"subordinate with Precertificate Signing EKU", subordinate, "tbr_subordinate_precertsigning"},
		{"leaf with Microsoft Document Signing EKU", leaf, "rfc5280_leaf_documentsigning"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cert, _ := x509.ParseCertificate(tc.der) // nil if zcrypto cannot parse the certificate.
			if (cert == nil) != strings.Contains(tc.name, "malformed") {
				t.Fatalf("unexpected zcrypto parse result")
			}
			ri := RequestInfo{endpoint: ENDPOINT_LINTCERT, decodedInput: tc.der, cert: cert}
			if !ri.GetProfile("") || linter.AllProfiles[ri.profileId].Name != tc.profile {
				t.Errorf("got profile %q, want %q", linter.AllProfiles[ri.profileId].Name, tc.profile)
			}
		})
	}
}

// rsaSPKIWithNegativeModulus returns a DER rsaEncryption SubjectPublicKeyInfo whose modulus is -1, which zcrypto rejects.
func rsaSPKIWithNegativeModulus() []byte {
	return []byte{0x30, 0x1a, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00, 0x03, 0x09, 0x00, 0x30, 0x06, 0x02, 0x01, 0xff, 0x02, 0x01, 0x03}
}

func TestUnparseableMTC(t *testing.T) {
	valid := testcaseDER(t, "tls_ov_certificate.crt")
	// Linters with the same capabilities as mtclint, pkilint, badkeys, zlint and rocacheck.
	var (
		nativeMTC        = &linter.Linter{Name: "mtclint", NativeMTCForms: linter.MTCFORM_CERTIFICATE | linter.MTCFORM_TBSCERTENTRY, NoConvertedMTCs: true, ParsesMLDSAKeys: true}
		rawInput         = &linter.Linter{Name: "pkilint"}
		rawKeyChecker    = &linter.Linter{Name: "badkeys", ParsesMLDSAKeys: true, KeyPolicyAgnostic: true, RequiresRealKey: true}
		parsedCert       = &linter.Linter{Name: "zlint", UsesParsedCert: true}
		parsedKeyChecker = &linter.Linter{Name: "rocacheck", UsesParsedCert: true, KeyPolicyAgnostic: true, RequiresRealKey: true}
	)
	type want map[*linter.Linter]linter.InputVariant
	for _, tc := range []struct {
		name        string
		endpoint    Endpoint
		input       []byte
		wantProfile string
		wantFailure linter.CertParseFailure
		wantError   string
		want        want
	}{
		{"MTC with ML-DSA-44 key too short", ENDPOINT_LINTCERT, makeMTC(t, withSPKI(t, valid, mldsa44SPKIWithKeyLength(1311))),
			"tbr_leaf_tlsserver_ov_mtc", linter.PARSE_KEY_ONLY, "x509: failed to unmarshal MLDSA44 public key",
			want{nativeMTC: linter.INPUT_ORIGINAL, rawInput: linter.INPUT_DUMMYKEY, rawKeyChecker: linter.INPUT_REALKEY, parsedCert: linter.INPUT_DUMMYKEY, parsedKeyChecker: linter.INPUT_NONE}},
		{"MTC with ML-DSA-44 key with NULL parameters", ENDPOINT_LINTCERT, makeMTC(t, withSPKI(t, valid, withNULLParameters(t, mldsa44SPKIWithKeyLength(1312)))),
			"tbr_leaf_tlsserver_ov_mtc", linter.PARSE_KEY_ONLY, "x509: invalid MLDSA44 public key parameters",
			want{nativeMTC: linter.INPUT_ORIGINAL, rawInput: linter.INPUT_DUMMYKEY, rawKeyChecker: linter.INPUT_REALKEY, parsedCert: linter.INPUT_DUMMYKEY, parsedKeyChecker: linter.INPUT_NONE}},
		{"MTC with malformed RSA key", ENDPOINT_LINTCERT, makeMTC(t, withSPKI(t, valid, rsaSPKIWithNegativeModulus())),
			"tbr_leaf_tlsserver_ov_mtc", linter.PARSE_KEY_ONLY, "x509: RSA modulus is not a positive number",
			want{nativeMTC: linter.INPUT_ORIGINAL, rawInput: linter.INPUT_REALKEY, rawKeyChecker: linter.INPUT_REALKEY, parsedCert: linter.INPUT_DUMMYKEY, parsedKeyChecker: linter.INPUT_NONE}},
		{"MTC with invalid SAN", ENDPOINT_LINTCERT, makeMTC(t, certificateWithInvalidSAN(t)),
			"tbr_leaf_tlsserver_dv_mtc", linter.PARSE_OTHER, "x509: certificate contained IP address of length 3",
			want{nativeMTC: linter.INPUT_ORIGINAL, rawInput: linter.INPUT_REALKEY, rawKeyChecker: linter.INPUT_REALKEY, parsedCert: linter.INPUT_NONE, parsedKeyChecker: linter.INPUT_NONE}},
		{"TBSCertificateLogEntry with invalid SAN", ENDPOINT_LINTTBSCERTENTRY, makeLogEntry(t, certificateWithInvalidSAN(t)),
			"tbr_leaf_tlsserver_dv_tbscertentry", linter.PARSE_OTHER, "x509: certificate contained IP address of length 3",
			want{nativeMTC: linter.INPUT_ORIGINAL, rawInput: linter.INPUT_DUMMYKEY, rawKeyChecker: linter.INPUT_NONE, parsedCert: linter.INPUT_NONE, parsedKeyChecker: linter.INPUT_NONE}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			contentType := "application/pkix-cert"
			if tc.endpoint == ENDPOINT_LINTTBSCERTENTRY {
				contentType = "application/octet-stream"
			}
			ri := RequestInfo{endpoint: tc.endpoint}
			if err := ri.GetInput(newPostCtx(contentType, tc.input)); err != nil {
				t.Fatalf("GetInput: %v", err)
			}
			if !ri.GetProfile("") || linter.AllProfiles[ri.profileId].Name != tc.wantProfile {
				t.Fatalf("got profile %q, want %q", linter.AllProfiles[ri.profileId].Name, tc.wantProfile)
			}
			if err := ri.convertMTCCertificate(); err != nil {
				t.Fatalf("convertMTCCertificate: %v", err)
			}
			if ri.parseFailure != tc.wantFailure || ri.parseError == nil || ri.parseError.Error() != tc.wantError {
				t.Fatalf("got failure=%d, error=%v; want failure=%d, error=%q", ri.parseFailure, ri.parseError, tc.wantFailure, tc.wantError)
			}

			in := linter.RequestInput{ProfileId: ri.profileId, MTCForm: ri.mtcForm, KeyIsMLDSA: ri.inputMLDSAAlgorithmName() != "", ParseFailure: ri.parseFailure}
			variants := ri.inputVariants(linter.LintingRequest{DecodedInput: ri.decodedInput, Cert: ri.cert, ProfileId: ri.profileId})
			for l, wantVariant := range tc.want {
				variant, _ := selectInput(l, in, variants)
				if variant != wantVariant {
					t.Errorf("%s: got variant %d, want %d", l.Name, variant, wantVariant)
					continue
				} else if variant == linter.INPUT_NONE {
					continue
				}
				req := variants[variant]
				// Only the native MTC linter is sent the input as submitted.
				if isOriginal := bytes.Equal(req.DecodedInput, tc.input); isOriginal != (variant == linter.INPUT_ORIGINAL) {
					t.Errorf("%s: sent the original input = %t", l.Name, isOriginal)
				}
				if l.UsesParsedCert {
					// A zcrypto-parsed certificate is sent, which is the converted certificate with a dummy key (not GetInput's dummy-key copy of the MTC itself).
					if req.Cert == nil || !bytes.Equal(req.Cert.Raw, req.DecodedInput) {
						t.Fatalf("%s: expected a zcrypto-parsed certificate", l.Name)
					}
					if req.Cert.SignatureAlgorithmOID.Equal(oidAlgorithm_mtcProof) || mldsaAlgorithmName(req.Cert.RawSubjectPublicKeyInfo) != "" {
						t.Errorf("%s: expected the converted certificate with a dummy key", l.Name)
					}
				}
			}
		})
	}
}

func TestInputDescriptions(t *testing.T) {
	valid := testcaseDER(t, "tls_ov_certificate.crt")
	validCert, err := x509.ParseCertificate(valid)
	if err != nil {
		t.Fatal(err)
	}
	var (
		nativeMTC     = &linter.Linter{Name: "mtclint", NativeMTCForms: linter.MTCFORM_CERTIFICATE | linter.MTCFORM_TBSCERTENTRY, NoConvertedMTCs: true, ParsesMLDSAKeys: true}
		rawInput      = &linter.Linter{Name: "pkilint"}
		rawKeyChecker = &linter.Linter{Name: "badkeys", ParsesMLDSAKeys: true, KeyPolicyAgnostic: true, RequiresRealKey: true}
		parsedCert    = &linter.Linter{Name: "zlint", UsesParsedCert: true}
	)
	const (
		submitted       = "as submitted"
		dummyKey        = "as submitted, with a dummy key"
		fromMTC         = "converted from Merkle Tree Certificate"
		fromMTCDummyKey = "converted from Merkle Tree Certificate, with a dummy key"
	)
	for _, tc := range []struct {
		name     string
		endpoint Endpoint
		input    []byte
		want     map[*linter.Linter]string
	}{
		{"certificate", ENDPOINT_LINTCERT, valid, map[*linter.Linter]string{rawInput: submitted, parsedCert: submitted}},
		{"TBSCertificate", ENDPOINT_LINTTBSCERT, validCert.RawTBSCertificate, map[*linter.Linter]string{rawInput: "as submitted, with a dummy signature", parsedCert: "as submitted, with a dummy signature"}},
		{"certificate with malformed key", ENDPOINT_LINTCERT, withSPKI(t, valid, rsaSPKIWithNegativeModulus()), map[*linter.Linter]string{rawInput: submitted, parsedCert: dummyKey}},
		{"MTC", ENDPOINT_LINTCERT, makeMTC(t, valid), map[*linter.Linter]string{nativeMTC: submitted, rawInput: fromMTC, parsedCert: fromMTC}},
		{"MTC with ML-DSA key", ENDPOINT_LINTCERT, makeMTC(t, withSPKI(t, valid, mldsa44SPKI())), map[*linter.Linter]string{nativeMTC: submitted, rawInput: fromMTCDummyKey, rawKeyChecker: fromMTC, parsedCert: fromMTCDummyKey}},
		{"MTC with malformed ML-DSA key", ENDPOINT_LINTCERT, makeMTC(t, withSPKI(t, valid, mldsa44SPKIWithKeyLength(1311))), map[*linter.Linter]string{nativeMTC: submitted, rawInput: fromMTCDummyKey, rawKeyChecker: fromMTC, parsedCert: fromMTCDummyKey}},
		{"MTC with malformed RSA key", ENDPOINT_LINTCERT, makeMTC(t, withSPKI(t, valid, rsaSPKIWithNegativeModulus())), map[*linter.Linter]string{nativeMTC: submitted, rawInput: fromMTC, parsedCert: fromMTCDummyKey}},
		{"TBSCertificateLogEntry", ENDPOINT_LINTTBSCERTENTRY, makeLogEntry(t, valid), map[*linter.Linter]string{nativeMTC: submitted, rawInput: "converted from TBSCertificateLogEntry, with a dummy key"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			contentType := "application/pkix-cert"
			if tc.endpoint != ENDPOINT_LINTCERT {
				contentType = "application/octet-stream"
			}
			ri := RequestInfo{endpoint: tc.endpoint}
			if err := ri.GetInput(newPostCtx(contentType, tc.input)); err != nil {
				t.Fatal(err)
			}
			if !ri.GetProfile("") {
				t.Fatal("GetProfile returned false")
			}
			if err := ri.convertMTCCertificate(); err != nil {
				t.Fatal(err)
			}
			in := linter.RequestInput{ProfileId: ri.profileId, MTCForm: ri.mtcForm, KeyIsMLDSA: ri.inputMLDSAAlgorithmName() != "", ParseFailure: ri.parseFailure}
			variants := ri.inputVariants(linter.LintingRequest{DecodedInput: ri.decodedInput, Cert: ri.cert, ProfileId: ri.profileId})
			for l, want := range tc.want {
				variant, reason := selectInput(l, in, variants)
				if variant == linter.INPUT_NONE {
					t.Errorf("%s: not applicable (%s)", l.Name, reason)
				} else if got := variants[variant].InputDescription; got != want {
					t.Errorf("%s: got %q, want %q", l.Name, got, want)
				}
			}
		})
	}
}
