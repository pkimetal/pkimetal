package request

import (
	"cmp"
	"encoding/pem"
	"fmt"
	"math/big"
	"slices"

	"github.com/pkimetal/pkimetal/linter"
	"github.com/pkimetal/pkimetal/utils"

	"github.com/mtc-kit/tbsconv"
	"github.com/zmap/zcrypto/encoding/asn1"
	"github.com/zmap/zcrypto/x509"
	"github.com/zmap/zcrypto/x509/pkix"
	"golang.org/x/crypto/cryptobyte"
	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"
)

type tbsCertificatePartial struct {
	Version            int `asn1:"optional,explicit,default:0,tag:0"`
	SerialNumber       *big.Int
	SignatureAlgorithm pkix.AlgorithmIdentifier
}

func (ri *RequestInfo) parseCertificateInput() (cert *x509.Certificate, err error) {
	// Decode the PEM or Base64 certificate input.
	pemTypes := []string{"CERTIFICATE"}
	switch ri.endpoint {
	case ENDPOINT_LINTTBSCERT:
		pemTypes = []string{"TBS CERTIFICATE", "CERTIFICATE"} // "CERTIFICATE" is also accepted, for backward compatibility.
	case ENDPOINT_LINTTBSCERTENTRY:
		pemTypes = []string{"TBS CERTIFICATE LOG ENTRY"}
	}
	if ri.b64Input == nil {
		err = fmt.Errorf("no certificate provided")
		return
	} else if ri.decodedInput, err = utils.DecodePEMOrBase64(ri.b64Input, pemTypes...); err != nil {
		return
	}

	// Process the input based on the endpoint.
	switch ri.endpoint {
	case ENDPOINT_LINTTBSCERTENTRY:
		// Retain the TBSCertificateLogEntry for the linters that natively support MTCs, and convert it to a TBSCertificate for the other linters.
		ri.mtcForm, ri.mtcInput = linter.MTCFORM_TBSCERTENTRY, ri.decodedInput
		if ri.decodedInput, err = tbsconv.TBSCertificateLogEntryToLintableTBSCertificate(ri.mtcInput); err != nil {
			return
		}
		fallthrough
	case ENDPOINT_LINTTBSCERT:
		if err = ri.makeDummyCertificate(); err != nil {
			return
		}
	case ENDPOINT_LINTCERT:
	default:
		err = fmt.Errorf("invalid endpoint for certificate input")
		return
	}

	// Update the Base64 input field from the processed input, which will ensure that PEM encapsulation boundaries are present.
	ri.b64Input = pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: ri.decodedInput,
	})

	// Check that the input is a certificate before attempting to fully parse it.  If zcrypto cannot parse it, linting continues without a zcrypto-parsed certificate.
	if ri.certInfo, err = parseCertInfo(ri.decodedInput); err != nil {
		return
	} else if cert, err = parseCertificate(ri.decodedInput); err != nil {
		ri.parseError, err = err, nil
		ri.makeDummyKeyCertificate()
	}
	return
}

// makeDummyKeyCertificate determines whether zcrypto could not parse the certificate only because of its subject public key, by parsing a copy in which the key is replaced by a dummy key and every other field (including the signature) is kept.  If so, that copy is retained for the linters that need a zcrypto-parsed certificate.
func (ri *RequestInfo) makeDummyKeyCertificate() {
	ri.parseFailure = linter.PARSE_OTHER
	tbs, err := tbsconv.TBSCertificateToDummyKeyTBSCertificate(ri.certInfo.rawTBSCertificate)
	if err != nil {
		return
	}
	var b cryptobyte.Builder
	b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
		b.AddBytes(tbs)
		b.AddBytes(ri.certInfo.rawSignature)
	})
	der, err := b.Bytes()
	if err != nil {
		return
	}
	cert, err := parseCertificate(der)
	if err != nil {
		return
	}
	ri.parseFailure, ri.dummyKeyInput, ri.dummyKeyCert = linter.PARSE_KEY_ONLY, der, cert
}

// parseErrorFindings returns an error finding if zcrypto could not parse the certificate input.
func (ri *RequestInfo) parseErrorFindings() []linter.LintingResult {
	if ri.parseError == nil {
		return nil
	}
	return []linter.LintingResult{{
		LinterName: linter.PKIMETAL_NAME,
		Severity:   linter.SEVERITY_ERROR,
		Finding:    "Unable to parse certificate: " + ri.parseError.Error(),
	}}
}

func (ri *RequestInfo) makeDummyCertificate() (err error) {
	ri.decodedInput, err = dummySignTBSCertificate(ri.decodedInput)
	return err
}

// dummySignTBSCertificate wraps a TBSCertificate in a dummy signature.
func dummySignTBSCertificate(tbsCertificate []byte) ([]byte, error) {
	// Decode enough of the TBSCertificate to discover the signature algorithm.
	var tbs tbsCertificatePartial
	if _, err := asn1.Unmarshal(tbsCertificate, &tbs); err != nil {
		return nil, err
	}
	return dummySign(tbsCertificate, tbs.SignatureAlgorithm)
}

// parseCertificate parses a certificate, recovering from any panics that may occur during parsing.
func parseCertificate(der []byte) (cert *x509.Certificate, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("Recovered from panic while parsing certificate: %v", r)
		}
	}()
	return x509.ParseCertificate(der)
}

// mtcB64Input returns the original MTC or TBSCertificateLogEntry in PEM form.
func (ri *RequestInfo) mtcB64Input() string {
	pemType := "CERTIFICATE"
	if ri.mtcForm == linter.MTCFORM_TBSCERTENTRY {
		pemType = "TBS CERTIFICATE LOG ENTRY"
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: pemType, Bytes: ri.mtcInput}))
}

// convertMTCCertificate converts a Merkle Tree Certificate to a dummy-signed certificate, if an MTC profile is selected for /lintcert, so that the linters that do not natively support MTCs are not affected by the MTC-specific issuer, serial number, signature algorithm and signature (and, for an ML-DSA key, subject public key).  For an ML-DSA key, a second certificate that keeps the key is also produced, for the linters that can use it.
//
// If zcrypto cannot parse the converted certificate, the converted versions are still kept for the linters that parse the input themselves, and (as for a classic certificate) a version with a dummy key is produced if that is enough for zcrypto to parse it.
func (ri *RequestInfo) convertMTCCertificate() error {
	if ri.endpoint != ENDPOINT_LINTCERT || !slices.Contains(linter.MtcCertificateProfileIDs, ri.profileId) {
		return nil
	}

	c, err := ri.getCertInfo()
	if err != nil {
		return err
	}
	isMLDSA := mldsaAlgorithmName(c.rawSubjectPublicKey) != ""

	// The versions of the MTC itself that GetInput produced are replaced by versions of the converted certificate.
	ri.mtcForm, ri.mtcInput, ri.mtcCert = linter.MTCFORM_CERTIFICATE, ri.decodedInput, ri.cert
	ri.parseFailure, ri.dummyKeyInput, ri.dummyKeyCert = linter.PARSE_OK, nil, nil

	var parseErr, realKeyParseErr error
	if ri.decodedInput, ri.cert, parseErr, err = convertMTC(ri.mtcInput, false, false); err != nil {
		return err
	}
	ri.b64Input = pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: ri.decodedInput,
	})
	realKeyParseErr = parseErr // For a classic key, that version keeps the real key.
	if isMLDSA {
		if ri.realKeyInput, ri.realKeyCert, realKeyParseErr, err = convertMTC(ri.mtcInput, true, false); err != nil {
			return err
		}
	}

	// Determine whether zcrypto could not parse the converted certificate only because of its subject public key.
	switch {
	case realKeyParseErr == nil:
	case isMLDSA && parseErr == nil: // The ML-DSA key has already been replaced by a dummy key.
		ri.parseFailure = linter.PARSE_KEY_ONLY
	default:
		ri.parseFailure = linter.PARSE_OTHER
		if !isMLDSA {
			if der, cert, dummyKeyParseErr, err := convertMTC(ri.mtcInput, false, true); err == nil && dummyKeyParseErr == nil {
				ri.parseFailure, ri.dummyKeyInput, ri.dummyKeyCert = linter.PARSE_KEY_ONLY, der, cert
			}
		}
	}

	// zcrypto's error for the MTC as submitted is reported, if there is one.
	if ri.parseError == nil {
		ri.parseError = cmp.Or(realKeyParseErr, parseErr)
	}
	return nil
}

// convertMTC converts an MTC to a dummy-signed certificate, optionally with a dummy subject public key, and parses it.  err reports a failure to convert the MTC; parseErr reports that zcrypto could not parse the result.
func convertMTC(mtc []byte, preservePQCKeys, dummyKey bool) (der []byte, cert *x509.Certificate, parseErr, err error) {
	var tbs []byte
	if tbs, err = tbsconv.MTCToLintableTBSCertificate(mtc, preservePQCKeys); err != nil {
		return
	} else if dummyKey {
		if tbs, err = tbsconv.TBSCertificateToDummyKeyTBSCertificate(tbs); err != nil {
			return
		}
	}
	if der, err = dummySignTBSCertificate(tbs); err != nil {
		return
	}
	cert, parseErr = parseCertificate(der)
	return
}
