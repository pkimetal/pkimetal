package request

import (
	stdasn1 "encoding/asn1"
	"fmt"

	"github.com/pkimetal/pkimetal/linter"

	"golang.org/x/crypto/cryptobyte"
	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"
)

var mldsaAlgorithms = []struct {
	oid  stdasn1.ObjectIdentifier
	name string
}{
	{stdasn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 17}, "ML-DSA-44"},
	{stdasn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 18}, "ML-DSA-65"},
	{stdasn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 19}, "ML-DSA-87"},
}

// mldsaAlgorithmName returns the name of the ML-DSA algorithm identified by a DER SubjectPublicKeyInfo, or "" if it is not ML-DSA.
func mldsaAlgorithmName(spki []byte) string {
	input := cryptobyte.String(spki)
	var body, algorithm cryptobyte.String
	if !input.ReadASN1(&body, cbasn1.SEQUENCE) || !body.ReadASN1(&algorithm, cbasn1.SEQUENCE) {
		return ""
	}
	return mldsaAlgorithmIdentifierName(algorithm)
}

// mldsaAlgorithmIdentifierName returns the name of the ML-DSA algorithm identified by the contents of a DER AlgorithmIdentifier, or "" if it is not ML-DSA.
func mldsaAlgorithmIdentifierName(algorithm cryptobyte.String) string {
	var oid stdasn1.ObjectIdentifier
	if !algorithm.ReadASN1ObjectIdentifier(&oid) {
		return ""
	}
	for _, a := range mldsaAlgorithms {
		if oid.Equal(a.oid) {
			return a.name
		}
	}
	return ""
}

// logEntryMLDSAAlgorithmName returns the name of the ML-DSA algorithm identified by a DER TBSCertificateLogEntry's subjectPublicKeyAlgorithm, or "" if it is not ML-DSA.
func logEntryMLDSAAlgorithmName(entry []byte) string {
	input := cryptobyte.String(entry)
	var body, algorithm cryptobyte.String
	if !input.ReadASN1(&body, cbasn1.SEQUENCE) ||
		!body.SkipOptionalASN1(cbasn1.Tag(0).Constructed().ContextSpecific()) || // version
		!body.SkipASN1(cbasn1.SEQUENCE) || // issuer
		!body.SkipASN1(cbasn1.SEQUENCE) || // validity
		!body.SkipASN1(cbasn1.SEQUENCE) || // subject
		!body.ReadASN1(&algorithm, cbasn1.SEQUENCE) { // subjectPublicKeyAlgorithm
		return ""
	}
	return mldsaAlgorithmIdentifierName(algorithm)
}

// inputMLDSAAlgorithmName returns the name of the input's ML-DSA subject public key algorithm, or "" if the input does not have one.
func (ri *RequestInfo) inputMLDSAAlgorithmName() string {
	switch {
	case ri.mtcForm == linter.MTCFORM_TBSCERTENTRY:
		return logEntryMLDSAAlgorithmName(ri.mtcInput)
	case ri.certInfo != nil: // The input as submitted, even if it is an MTC that has since been converted (perhaps with a dummy key).
		return mldsaAlgorithmName(ri.certInfo.rawSubjectPublicKey)
	case ri.mtcCert != nil:
		return mldsaAlgorithmName(ri.mtcCert.RawSubjectPublicKeyInfo)
	case ri.cert != nil:
		return mldsaAlgorithmName(ri.cert.RawSubjectPublicKeyInfo)
	}
	return ""
}

// keyAlgorithmFindings returns an error finding if the profile does not permit the input's ML-DSA subject public key algorithm (if any).
func keyAlgorithmFindings(profileId linter.ProfileId, mldsaAlgorithm string) []linter.LintingResult {
	if profile := linter.AllProfiles[profileId]; mldsaAlgorithm != "" && !profile.MLDSAKeysPermitted {
		return []linter.LintingResult{{
			LinterName: linter.PKIMETAL_NAME,
			Severity:   linter.SEVERITY_ERROR,
			Finding:    fmt.Sprintf("Subject public key algorithm %s is not permitted by profile %s", mldsaAlgorithm, profile.Name),
		}}
	}
	return nil
}
