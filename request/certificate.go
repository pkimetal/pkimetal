package request

import (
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
		ri.mtcInput = ri.decodedInput
		if ri.decodedInput, err = tbsconv.ToTBSCertificate(ri.mtcInput); err != nil {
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

	// Parse the certificate, recovering from any panics that may occur during parsing.
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("Recovered from panic while parsing certificate: %v", r)
		}
	}()
	cert, err = x509.ParseCertificate(ri.decodedInput)
	return
}

func (ri *RequestInfo) makeDummyCertificate() error {
	// Decode enough of the TBSCertificate to discover the signature algorithm.
	var tbs tbsCertificatePartial
	var err error
	if _, err = asn1.Unmarshal(ri.decodedInput, &tbs); err != nil {
		return err
	}

	// Wrap the TBSCertificate in a dummy signature.
	ri.decodedInput, err = dummySign(ri.decodedInput, tbs.SignatureAlgorithm)
	return err
}

// mtcB64Input returns the original MTC or TBSCertificateLogEntry in PEM form.
func (ri *RequestInfo) mtcB64Input() string {
	pemType := "CERTIFICATE"
	if ri.endpoint == ENDPOINT_LINTTBSCERTENTRY {
		pemType = "TBS CERTIFICATE LOG ENTRY"
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: pemType, Bytes: ri.mtcInput}))
}

// convertMTCCertificate converts a Merkle Tree Certificate to a dummy-signed certificate, if an MTC profile is selected for /lintcert, so that the linters that do not natively support MTCs are not affected by the MTC-specific issuer, serial number, signature algorithm and signature (and, for ML-DSA, subject public key).
func (ri *RequestInfo) convertMTCCertificate() (err error) {
	if ri.endpoint != ENDPOINT_LINTCERT || !slices.Contains(linter.MtcCertificateProfileIDs, ri.profileId) {
		return nil
	}

	ri.mtcInput, ri.mtcCert = ri.decodedInput, ri.cert
	if ri.decodedInput, err = tbsconv.FromMTC(ri.mtcInput); err != nil {
		return err
	} else if err = ri.makeDummyCertificate(); err != nil {
		return err
	}
	ri.b64Input = pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: ri.decodedInput,
	})

	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("Recovered from panic while parsing certificate: %v", r)
		}
	}()
	ri.cert, err = x509.ParseCertificate(ri.decodedInput)
	return err
}
