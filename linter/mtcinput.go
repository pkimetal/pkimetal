package linter

import "slices"

// MTCForm identifies the Merkle Tree Certificate (MTC) input forms.
type MTCForm uint8

const (
	MTCFORM_CERTIFICATE  MTCForm = 1 << iota // A standalone or landmark-relative Merkle Tree Certificate.
	MTCFORM_TBSCERTENTRY                     // A TBSCertificateLogEntry.
)

// InputVariant identifies which version of a linting request's input a linter is sent.
type InputVariant int

const (
	INPUT_NONE     InputVariant = iota // The linter is not applicable.
	INPUT_ORIGINAL                     // The input as submitted (after dummy-signing, for to-be-signed input).
	INPUT_REALKEY                      // The certificate converted from an MTC, with the MTC's subject public key.
	INPUT_DUMMYKEY                     // The certificate converted from an MTC or TBSCertificateLogEntry, with a dummy subject public key if the input's key is ML-DSA (or for a TBSCertificateLogEntry, which has no key).
)

// CertParseFailure identifies whether, and why, zcrypto could not parse a certificate input.
type CertParseFailure int

const (
	PARSE_OK       CertParseFailure = iota // zcrypto parsed the certificate (or the input is not a certificate).
	PARSE_KEY_ONLY                         // zcrypto could not parse the subject public key, but could parse the certificate with a dummy key.
	PARSE_OTHER                            // zcrypto could not parse the certificate, even with a dummy key.
)

// RequestInput describes a linting request's input, for selecting the version of the input that each linter is sent.
type RequestInput struct {
	ProfileId    ProfileId
	MTCForm      MTCForm // 0 for a classic certificate, CRL or OCSP response.
	KeyIsMLDSA   bool    // The input's subject public key algorithm is ML-DSA.
	ParseFailure CertParseFailure
}

// SupportsProfile reports whether the linter applies to the profile, regardless of the input.
func (l *Linter) SupportsProfile(id ProfileId) bool {
	if slices.Contains(l.Unsupported, id) {
		return false
	}
	// A TBSCertificateLogEntry contains only a hash of the subject public key.
	return !l.RequiresRealKey || !slices.Contains(MtcTBSCertEntryProfileIDs, id)
}

// CertificateNotParsed is the reason that a linter that reads the zcrypto-parsed certificate is not applicable.
const CertificateNotParsed = "certificate could not be parsed"

// SelectInput determines which version of the input the linter is sent, for a profile that the linter supports.  If the linter is not applicable, the reason is returned.
func (l *Linter) SelectInput(in RequestInput) (InputVariant, string) {
	const cannotParse = "cannot parse ML-DSA public keys"
	canParseKey := !in.KeyIsMLDSA || l.ParsesMLDSAKeys

	// A linter that reads the zcrypto-parsed certificate can only be sent the dummy-key version of a certificate whose key zcrypto could not parse, and nothing if zcrypto could not parse anything else.  The other linters are sent the original input.
	if in.ParseFailure != PARSE_OK && l.UsesParsedCert {
		if in.ParseFailure == PARSE_KEY_ONLY && !l.RequiresRealKey {
			return INPUT_DUMMYKEY, ""
		}
		return INPUT_NONE, CertificateNotParsed
	}

	switch in.MTCForm {
	case 0:
		if !canParseKey && l.RequiresRealKey {
			return INPUT_NONE, cannotParse
		}
		return INPUT_ORIGINAL, ""

	case MTCFORM_TBSCERTENTRY:
		if l.NativeMTCForms&MTCFORM_TBSCERTENTRY != 0 {
			return INPUT_ORIGINAL, ""
		} else if l.NoConvertedMTCs {
			return INPUT_NONE, "cannot lint a TBSCertificateLogEntry"
		}
		return INPUT_DUMMYKEY, ""

	default: // MTCFORM_CERTIFICATE.
		if l.NativeMTCForms&MTCFORM_CERTIFICATE != 0 && canParseKey {
			return INPUT_ORIGINAL, ""
		} else if l.NoConvertedMTCs {
			return INPUT_NONE, cannotParse
		} else if canParseKey && (!in.KeyIsMLDSA || l.KeyPolicyAgnostic || AllProfiles[MtcBaseProfile[in.ProfileId]].MLDSAKeysPermitted) {
			return INPUT_REALKEY, ""
		} else if l.RequiresRealKey {
			if !canParseKey {
				return INPUT_NONE, cannotParse
			}
			return INPUT_NONE, "ML-DSA public keys are not permitted by the base profile"
		}
		return INPUT_DUMMYKEY, ""
	}
}
