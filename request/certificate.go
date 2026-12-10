package request

import (
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"slices"

	"github.com/pkimetal/pkimetal/linter"
	"github.com/pkimetal/pkimetal/utils"

	"github.com/mtc-kit/tbsconv"
	"github.com/zmap/zcrypto/encoding/asn1"
	"github.com/zmap/zcrypto/x509"
	"github.com/zmap/zcrypto/x509/pkix"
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

	// Check that the input is a certificate before attempting to fully parse it.
	if _, err = parseCertInfo(ri.decodedInput); err != nil {
		return
	} else if cert, err = parseCertificate(ri.decodedInput); err != nil {
		err = &certificateParseError{err: err}
	}
	return
}

// certificateParseError reports that the input has the structure of a certificate, but zcrypto could not parse it.
type certificateParseError struct {
	err error
}

func (e *certificateParseError) Error() string { return e.err.Error() }
func (e *certificateParseError) Unwrap() error { return e.err }

// inputErrorMessage returns the finding to report for an error from GetInput.
func inputErrorMessage(err error) string {
	if cpe := (*certificateParseError)(nil); errors.As(err, &cpe) {
		return "Unable to parse certificate: " + cpe.Error()
	}
	return "Unrecognised input"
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
func (ri *RequestInfo) convertMTCCertificate() (err error) {
	if ri.endpoint != ENDPOINT_LINTCERT || !slices.Contains(linter.MtcCertificateProfileIDs, ri.profileId) {
		return nil
	}

	ri.mtcForm, ri.mtcInput, ri.mtcCert = linter.MTCFORM_CERTIFICATE, ri.decodedInput, ri.cert
	if ri.decodedInput, ri.cert, err = convertMTC(ri.mtcInput, false); err != nil {
		return err
	}
	ri.b64Input = pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: ri.decodedInput,
	})
	if mldsaAlgorithmName(ri.mtcCert.RawSubjectPublicKeyInfo) != "" {
		ri.realKeyInput, ri.realKeyCert, err = convertMTC(ri.mtcInput, true)
	}
	return err
}

func convertMTC(mtc []byte, preservePQCKeys bool) (der []byte, cert *x509.Certificate, err error) {
	if der, err = tbsconv.MTCToLintableTBSCertificate(mtc, preservePQCKeys); err != nil {
		return
	} else if der, err = dummySignTBSCertificate(der); err != nil {
		return
	}
	cert, err = parseCertificate(der)
	return
}
