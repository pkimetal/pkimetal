package mtclint

import (
	"encoding/asn1"
	"strings"
	"testing"
	"time"

	"github.com/pkimetal/pkimetal/linter"

	"github.com/mtc-kit/mtclint"
	"golang.org/x/crypto/cryptobyte"
	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"
)

func TestConvertFindings_Severity(t *testing.T) {
	cases := map[mtclint.Severity]linter.SeverityLevel{
		mtclint.Info:         linter.SEVERITY_INFO,
		mtclint.Notice:       linter.SEVERITY_NOTICE,
		mtclint.Warning:      linter.SEVERITY_WARNING,
		mtclint.Error:        linter.SEVERITY_ERROR,
		mtclint.Severity(99): linter.SEVERITY_FATAL,
	}
	for in, want := range cases {
		got := convertFindings([]mtclint.Finding{{Severity: in, Source: mtclint.SourceMTC, Section: "Log Entries", Message: "m"}})
		if len(got) != 1 || got[0].Severity != want {
			t.Errorf("severity %d: got %+v, want severity %d", in, got, want)
		}
	}
}

func TestConvertFindings_Reference(t *testing.T) {
	got := convertFindings([]mtclint.Finding{
		{Severity: mtclint.Error, Source: mtclint.SourceMTC, Section: "Log Entries", Message: "a"},
		{Severity: mtclint.Info, Message: "b"},
	})
	if got[0].Finding != "a [draft-ietf-plants-merkle-tree-certs, Log Entries]" || got[1].Finding != "b" {
		t.Errorf("got %q and %q", got[0].Finding, got[1].Finding)
	}
}

// caID is the binary trust anchor ID 32473.1.
var caID = []byte{0x81, 0xfd, 0x59, 0x01}

// makeMTC returns a minimal Merkle Tree Certificate, issued by the CA with trust anchor ID caID, whose MTCProof has the given cosigner IDs.  If proof is not nil, it is used as the signatureValue instead.
func makeMTC(cosignerIDs [][]byte, proof []byte) []byte {
	if proof == nil {
		var p cryptobyte.Builder
		p.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {}) // extensions
		p.AddUint48(0)                                            // start
		p.AddUint48(1)                                            // end
		p.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {}) // inclusion_proof
		p.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) {
			for _, id := range cosignerIDs {
				b.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(id) })
				b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes([]byte{1}) })
			}
		})
		proof = p.BytesOrPanic()
	}
	mtcProof := func(b *cryptobyte.Builder) {
		b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
			b.AddASN1ObjectIdentifier(asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 6, 67})
		})
	}
	emptySequence := func(b *cryptobyte.Builder) { b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {}) }
	var b cryptobyte.Builder
	b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
		b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
			b.AddASN1Uint64(0) // serialNumber
			mtcProof(b)
			b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) { // issuer
				b.AddASN1(cbasn1.SET, func(b *cryptobyte.Builder) {
					b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
						b.AddASN1ObjectIdentifier(asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 25, 3})
						b.AddASN1(cbasn1.Tag(13), func(b *cryptobyte.Builder) { b.AddBytes(caID) })
					})
				})
			})
			emptySequence(b) // validity
			emptySequence(b) // subject
			emptySequence(b) // subjectPublicKeyInfo
		})
		mtcProof(b)
		b.AddASN1BitString(proof)
	})
	return b.BytesOrPanic()
}

func TestLintCertificate(t *testing.T) {
	const undetermined = "Unable to determine whether the Merkle Tree Certificate is standalone or landmark-relative"
	cases := []struct {
		name         string
		der          []byte
		wantNotice   bool
		wantParseErr bool
	}{
		{"standalone", makeMTC([][]byte{caID, {0x01}}, nil), false, false},
		{"landmark-relative", makeMTC(nil, nil), false, false},
		{"GREASE cosignatures only", makeMTC([][]byte{{0x01}}, nil), true, false},
		{"malformed MTCProof", makeMTC(nil, []byte{0}), false, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			results := lintCertificate(c.der, &mtclint.Context{Now: time.Now()})
			gotNotice := len(results) > 0 && results[0].Severity == linter.SEVERITY_NOTICE && strings.HasPrefix(results[0].Finding, undetermined)
			gotParseErr := len(results) == 1 && results[0].Severity == linter.SEVERITY_ERROR && strings.HasPrefix(results[0].Finding, "Unable to parse Merkle Tree Certificate: ")
			if gotNotice != c.wantNotice || gotParseErr != c.wantParseErr {
				t.Errorf("got %+v", results)
			}
		})
	}
}
