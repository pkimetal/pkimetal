package request

import (
	"crypto"
	stdasn1 "encoding/asn1"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"

	"github.com/mtc-kit/tbsconv"
	"github.com/valyala/fasthttp"
	"golang.org/x/crypto/cryptobyte"
	cryptobyte_asn1 "golang.org/x/crypto/cryptobyte/asn1"
)

// testcaseDER reads a PEM-encoded certificate fixture from ../testcases and
// returns its DER bytes.
func testcaseDER(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "testcases", name))
	if err != nil {
		t.Fatalf("reading %s: %v", name, err)
	}
	block, _ := pem.Decode(data)
	if block == nil {
		t.Fatalf("%s: not PEM-encoded", name)
	}
	return block.Bytes
}

// newPostCtx builds a POST *fasthttp.RequestCtx with the given content type and
// body.
func newPostCtx(contentType string, body []byte) *fasthttp.RequestCtx {
	ctx := &fasthttp.RequestCtx{}
	ctx.Request.Header.SetMethod(fasthttp.MethodPost)
	if contentType != "" {
		ctx.Request.Header.SetContentType(contentType)
	}
	ctx.Request.SetBody(body)
	return ctx
}

// testTrustAnchorID is the trust anchor ID of testCAIDName. It is built on the
// private enterprise number reserved for documentation by RFC 5612.
const testTrustAnchorID = "32473.1"

// testCAIDName is the CA ID name for testTrustAnchorID, in RFC 4514 syntax
// 1.3.6.1.5.5.7.25.3=#0d0481fd5901.
var testCAIDName = []byte{0x30, 0x14, 0x31, 0x12, 0x30, 0x10, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x19, 0x03, 0x0d, 0x04, 0x81, 0xfd, 0x59, 0x01}

// makeLogEntry returns the TBSCertificateLogEntry that the Merkle Tree CA with
// trust anchor ID testTrustAnchorID would log for the contents of a v3
// certificate: its TBSCertificate, with id-alg-mtcProof as the signature
// algorithm and testCAIDName as the issuer, as the CA's issuance software would
// build it.
func makeLogEntry(t *testing.T, der []byte) []byte {
	t.Helper()
	var cert, tbs, version, serial cryptobyte.String
	input := cryptobyte.String(der)
	if !input.ReadASN1(&cert, cryptobyte_asn1.SEQUENCE) || !cert.ReadASN1(&tbs, cryptobyte_asn1.SEQUENCE) ||
		!tbs.ReadASN1Element(&version, cryptobyte_asn1.Tag(0).Constructed().ContextSpecific()) ||
		!tbs.ReadASN1Element(&serial, cryptobyte_asn1.INTEGER) || !tbs.SkipASN1(cryptobyte_asn1.SEQUENCE) ||
		!tbs.SkipASN1(cryptobyte_asn1.SEQUENCE) {
		t.Fatal("failed to parse certificate")
	}
	var b cryptobyte.Builder
	b.AddASN1(cryptobyte_asn1.SEQUENCE, func(b *cryptobyte.Builder) {
		b.AddBytes(version)
		b.AddBytes(serial)
		b.AddASN1(cryptobyte_asn1.SEQUENCE, func(b *cryptobyte.Builder) {
			b.AddASN1ObjectIdentifier(stdasn1.ObjectIdentifier(oidAlgorithm_mtcProof))
		})
		b.AddBytes(testCAIDName)
		b.AddBytes(tbs) // validity onwards.
	})
	entry, err := tbsconv.TBSCertificateToLoggableTBSCertificateLogEntry(b.BytesOrPanic(), testTrustAnchorID, crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	return entry
}
