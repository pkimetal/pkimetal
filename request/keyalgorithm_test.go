package request

import (
	"bytes"
	stdasn1 "encoding/asn1"
	"slices"
	"testing"

	"github.com/pkimetal/pkimetal/linter"

	"github.com/mtc-kit/tbsconv"
	"github.com/zmap/zcrypto/x509"
	"golang.org/x/crypto/cryptobyte"
	cryptobyte_asn1 "golang.org/x/crypto/cryptobyte/asn1"
)

// mldsa44SPKI returns a DER ML-DSA-44 SubjectPublicKeyInfo with a dummy key.
func mldsa44SPKI() []byte {
	var b cryptobyte.Builder
	b.AddASN1(cryptobyte_asn1.SEQUENCE, func(b *cryptobyte.Builder) {
		b.AddASN1(cryptobyte_asn1.SEQUENCE, func(b *cryptobyte.Builder) {
			b.AddASN1ObjectIdentifier(stdasn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 17})
		})
		b.AddASN1BitString(make([]byte, 1312))
	})
	return b.BytesOrPanic()
}

// withSPKI returns a copy of a certificate with its subjectPublicKeyInfo replaced (and an invalid signature).
func withSPKI(t *testing.T, der, spki []byte) []byte {
	t.Helper()
	var cert, tbs, sigAlg, sig, version, serial, tbsSigAlg, issuer, validity, subject cryptobyte.String
	input := cryptobyte.String(der)
	if !input.ReadASN1(&cert, cryptobyte_asn1.SEQUENCE) || !cert.ReadASN1(&tbs, cryptobyte_asn1.SEQUENCE) ||
		!cert.ReadASN1Element(&sigAlg, cryptobyte_asn1.SEQUENCE) || !cert.ReadASN1Element(&sig, cryptobyte_asn1.BIT_STRING) ||
		!tbs.ReadASN1Element(&version, cryptobyte_asn1.Tag(0).Constructed().ContextSpecific()) ||
		!tbs.ReadASN1Element(&serial, cryptobyte_asn1.INTEGER) || !tbs.ReadASN1Element(&tbsSigAlg, cryptobyte_asn1.SEQUENCE) ||
		!tbs.ReadASN1Element(&issuer, cryptobyte_asn1.SEQUENCE) || !tbs.ReadASN1Element(&validity, cryptobyte_asn1.SEQUENCE) ||
		!tbs.ReadASN1Element(&subject, cryptobyte_asn1.SEQUENCE) || !tbs.SkipASN1(cryptobyte_asn1.SEQUENCE) {
		t.Fatal("failed to parse certificate")
	}
	var b cryptobyte.Builder
	b.AddASN1(cryptobyte_asn1.SEQUENCE, func(b *cryptobyte.Builder) {
		b.AddASN1(cryptobyte_asn1.SEQUENCE, func(b *cryptobyte.Builder) {
			for _, f := range [][]byte{version, serial, tbsSigAlg, issuer, validity, subject, spki, tbs} {
				b.AddBytes(f)
			}
		})
		b.AddBytes(sigAlg)
		b.AddBytes(sig)
	})
	return b.BytesOrPanic()
}

func TestConvertMTCCertificate_KeepsMLDSAKeyInRealKeyVersion(t *testing.T) {
	spki := mldsa44SPKI()
	mtc := makeMTC(t, withSPKI(t, testcaseDER(t, "tls_ov_certificate.crt"), spki))
	cert, err := x509.ParseCertificate(mtc)
	if err != nil {
		t.Fatal(err)
	}
	ri := RequestInfo{endpoint: ENDPOINT_LINTCERT, decodedInput: mtc, cert: cert}
	if !ri.GetProfile("") || !slices.Contains(linter.MtcCertificateProfileIDs, ri.profileId) {
		t.Fatalf("got profile %q, want an MTC profile", linter.AllProfiles[ri.profileId].Name)
	}
	if err = ri.convertMTCCertificate(); err != nil {
		t.Fatal(err)
	}
	if got := ri.inputMLDSAAlgorithmName(); got != "ML-DSA-44" {
		t.Errorf("got key algorithm %q, want ML-DSA-44", got)
	}
	if bytes.Equal(ri.cert.RawSubjectPublicKeyInfo, spki) {
		t.Error("expected a dummy key in the dummy-key version")
	}
	if ri.realKeyCert == nil || !bytes.Equal(ri.realKeyCert.RawSubjectPublicKeyInfo, spki) {
		t.Error("expected the ML-DSA key in the real-key version")
	}

	// An MTC with a classic key needs no separate real-key version.
	mtc = makeMTC(t, testcaseDER(t, "tls_ov_certificate.crt"))
	if cert, err = x509.ParseCertificate(mtc); err != nil {
		t.Fatal(err)
	}
	ri = RequestInfo{endpoint: ENDPOINT_LINTCERT, decodedInput: mtc, cert: cert}
	if !ri.GetProfile("") || ri.convertMTCCertificate() != nil || ri.realKeyInput != nil || ri.inputMLDSAAlgorithmName() != "" {
		t.Error("expected no real-key version and no ML-DSA key")
	}
}

func TestLogEntryMLDSAAlgorithmName(t *testing.T) {
	der := withSPKI(t, testcaseDER(t, "tls_ov_certificate.crt"), mldsa44SPKI())
	var cert, tbs cryptobyte.String
	input := cryptobyte.String(der)
	if !input.ReadASN1(&cert, cryptobyte_asn1.SEQUENCE) || !cert.ReadASN1Element(&tbs, cryptobyte_asn1.SEQUENCE) {
		t.Fatal("failed to parse certificate")
	}
	entry, err := tbsconv.ToTBSCertificateLogEntry(tbs)
	if err != nil {
		t.Fatal(err)
	}
	if got := logEntryMLDSAAlgorithmName(entry); got != "ML-DSA-44" {
		t.Errorf("got %q, want ML-DSA-44", got)
	}
	classic, err := x509.ParseCertificate(testcaseDER(t, "tls_ov_certificate.crt"))
	if err != nil {
		t.Fatal(err)
	}
	if entry, err = tbsconv.ToTBSCertificateLogEntry(classic.RawTBSCertificate); err != nil {
		t.Fatal(err)
	}
	if got := logEntryMLDSAAlgorithmName(entry); got != "" {
		t.Errorf("got %q for a classic key, want \"\"", got)
	}
}

func TestKeyAlgorithmFindings(t *testing.T) {
	if got := keyAlgorithmFindings(linter.TBR_LEAF_TLSSERVER_DV, "ML-DSA-44"); len(got) != 1 || got[0].Severity != linter.SEVERITY_ERROR || got[0].LinterName != linter.PKIMETAL_NAME {
		t.Errorf("TLS BR profile with an ML-DSA key: got %+v, want one pkimetal error", got)
	}
	for _, c := range []struct {
		id        linter.ProfileId
		algorithm string
	}{{linter.RFC5280_LEAF, "ML-DSA-44"}, {linter.TBR_LEAF_TLSSERVER_DV_MTC, "ML-DSA-65"}, {linter.TBR_LEAF_TLSSERVER_DV, ""}} {
		if got := keyAlgorithmFindings(c.id, c.algorithm); len(got) != 0 {
			t.Errorf("%s with %q: got %+v, want no findings", linter.AllProfiles[c.id].Name, c.algorithm, got)
		}
	}
}
