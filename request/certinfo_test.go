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
	"errors"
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

// Regression test for https://github.com/pkimetal/pkimetal/issues/2264.
func TestGetInput_MalformedSubjectPublicKey(t *testing.T) {
	valid := testcaseDER(t, "tls_ov_certificate.crt")
	malformed := withSPKI(t, valid, mldsa44SPKIWithKeyLength(1311))

	ri := RequestInfo{endpoint: ENDPOINT_LINTCERT}
	err := ri.GetInput(newPostCtx("application/pkix-cert", malformed))
	if want := "Unable to parse certificate: x509: failed to unmarshal MLDSA44 public key"; err == nil || inputErrorMessage(err) != want {
		t.Errorf("got %v (%q), want %q", err, inputErrorMessage(err), want)
	}

	// Input that is not a certificate is still unrecognised.
	ri = RequestInfo{endpoint: ENDPOINT_LINTCERT}
	err = ri.GetInput(newPostCtx("application/pkix-cert", []byte("not a certificate")))
	var cpe *certificateParseError
	if err == nil || errors.As(err, &cpe) || inputErrorMessage(err) != "Unrecognised input" {
		t.Errorf("got %v (%q), want Unrecognised input", err, inputErrorMessage(err))
	}

	// Autodetection does not depend on zcrypto being able to parse the certificate.
	ri = RequestInfo{endpoint: ENDPOINT_LINTCERT, decodedInput: malformed}
	if !ri.GetProfile("") || linter.AllProfiles[ri.profileId].Name != "tbr_leaf_tlsserver_ov" {
		t.Errorf("got profile %q, want tbr_leaf_tlsserver_ov", linter.AllProfiles[ri.profileId].Name)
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
