package request

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"slices"

	"github.com/pkimetal/pkimetal/linter"

	"github.com/crtsh/ccadb_data"
	"github.com/zmap/zcrypto/encoding/asn1"
	"github.com/zmap/zcrypto/x509"
	"github.com/zmap/zcrypto/x509/pkix"
)

var (
	// Extended Key Usage OIDs.
	oidEKU_Any                                    asn1.ObjectIdentifier = asn1.ObjectIdentifier{2, 5, 29, 37, 0}
	oidEKU_ServerAuth                             asn1.ObjectIdentifier = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 1}
	oidEKU_ClientAuth                             asn1.ObjectIdentifier = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 2}
	oidEKU_CodeSigning                            asn1.ObjectIdentifier = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 3}
	oidEKU_EmailProtection                        asn1.ObjectIdentifier = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 4}
	oidEKU_TimeStamping                           asn1.ObjectIdentifier = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 8}
	oidEKU_OCSPSigning                            asn1.ObjectIdentifier = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 9}
	oidEKU_MicrosoftServerGatedCrypto             asn1.ObjectIdentifier = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 10, 3, 3}
	oidEKU_NetscapeServerGatedCrypto              asn1.ObjectIdentifier = asn1.ObjectIdentifier{2, 16, 840, 1, 113730, 4, 1}
	oidEKU_MicrosoftKernelModeCodeSigning         asn1.ObjectIdentifier = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 61, 1, 1}
	oidEKU_DocumentSigning                        asn1.ObjectIdentifier = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 36}
	oidEKU_PrecertificateSigning                  asn1.ObjectIdentifier = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11129, 2, 4, 4}
	oidEKU_MicrosoftDocumentSigning               asn1.ObjectIdentifier = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 10, 3, 12}
	oidEKU_MicrosoftCommercialCodeSigning         asn1.ObjectIdentifier = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 2, 1, 22}
	oidEKU_AdobeAuthenticDocumentsTrust           asn1.ObjectIdentifier = asn1.ObjectIdentifier{1, 2, 840, 113583, 1, 1, 5}
	oidEKU_BrandIndicatorforMessageIdentification asn1.ObjectIdentifier = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 31}

	// Additional Extension OIDs.
	oidExtension_AuthorityKeyIdentifier asn1.ObjectIdentifier = asn1.ObjectIdentifier{2, 5, 29, 35}
	oidExtension_PrecertificatePoison   asn1.ObjectIdentifier = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11129, 2, 4, 3}
	oidExtension_QCStatements           asn1.ObjectIdentifier = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 3}

	// Signature Algorithm OIDs.
	oidAlgorithm_mtcProof asn1.ObjectIdentifier = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 6, 67}

	// CABForum Certificate Policy OIDs.
	oidPolicy_TLSServer_TBR_DV          asn1.ObjectIdentifier = asn1.ObjectIdentifier{2, 23, 140, 1, 2, 1}
	oidPolicy_TLSServer_TBR_OV          asn1.ObjectIdentifier = asn1.ObjectIdentifier{2, 23, 140, 1, 2, 2}
	oidPolicy_TLSServer_TBR_IV          asn1.ObjectIdentifier = asn1.ObjectIdentifier{2, 23, 140, 1, 2, 3}
	oidPolicy_TLSServer_TEVG_EV         asn1.ObjectIdentifier = asn1.ObjectIdentifier{2, 23, 140, 1, 1}
	oidPolicy_SMIME_SBR_arc             asn1.ObjectIdentifier = asn1.ObjectIdentifier{2, 23, 140, 1, 5}
	oidPolicy_SMIME_SBR_MV_LEGACY       asn1.ObjectIdentifier = asn1.ObjectIdentifier{2, 23, 140, 1, 5, 1, 1}
	oidPolicy_SMIME_SBR_MV_MULTIPURPOSE asn1.ObjectIdentifier = asn1.ObjectIdentifier{2, 23, 140, 1, 5, 1, 2}
	oidPolicy_SMIME_SBR_MV_STRICT       asn1.ObjectIdentifier = asn1.ObjectIdentifier{2, 23, 140, 1, 5, 1, 3}
	oidPolicy_SMIME_SBR_OV_LEGACY       asn1.ObjectIdentifier = asn1.ObjectIdentifier{2, 23, 140, 1, 5, 2, 1}
	oidPolicy_SMIME_SBR_OV_MULTIPURPOSE asn1.ObjectIdentifier = asn1.ObjectIdentifier{2, 23, 140, 1, 5, 2, 2}
	oidPolicy_SMIME_SBR_OV_STRICT       asn1.ObjectIdentifier = asn1.ObjectIdentifier{2, 23, 140, 1, 5, 2, 3}
	oidPolicy_SMIME_SBR_SV_LEGACY       asn1.ObjectIdentifier = asn1.ObjectIdentifier{2, 23, 140, 1, 5, 3, 1}
	oidPolicy_SMIME_SBR_SV_MULTIPURPOSE asn1.ObjectIdentifier = asn1.ObjectIdentifier{2, 23, 140, 1, 5, 3, 2}
	oidPolicy_SMIME_SBR_SV_STRICT       asn1.ObjectIdentifier = asn1.ObjectIdentifier{2, 23, 140, 1, 5, 3, 3}
	oidPolicy_SMIME_SBR_IV_LEGACY       asn1.ObjectIdentifier = asn1.ObjectIdentifier{2, 23, 140, 1, 5, 4, 1}
	oidPolicy_SMIME_SBR_IV_MULTIPURPOSE asn1.ObjectIdentifier = asn1.ObjectIdentifier{2, 23, 140, 1, 5, 4, 2}
	oidPolicy_SMIME_SBR_IV_STRICT       asn1.ObjectIdentifier = asn1.ObjectIdentifier{2, 23, 140, 1, 5, 4, 3}
	oidPolicy_CodeSigning_CSBR_OV       asn1.ObjectIdentifier = asn1.ObjectIdentifier{2, 23, 140, 1, 4, 1}
	oidPolicy_CodeSigning_CSBR_EV       asn1.ObjectIdentifier = asn1.ObjectIdentifier{2, 23, 140, 1, 3}
	oidPolicy_TimeStamping_CSBR         asn1.ObjectIdentifier = asn1.ObjectIdentifier{2, 23, 140, 1, 4, 2}

	// Distinguished Name Attribute OIDs.
	oidAttribute_surname                 asn1.ObjectIdentifier = asn1.ObjectIdentifier{2, 5, 4, 4}
	oidAttribute_organizationName        asn1.ObjectIdentifier = asn1.ObjectIdentifier{2, 5, 4, 10}
	oidAttribute_givenName               asn1.ObjectIdentifier = asn1.ObjectIdentifier{2, 5, 4, 42}
	oidAttribute_pseudonym               asn1.ObjectIdentifier = asn1.ObjectIdentifier{2, 5, 4, 65}
	oidAttribute_jurisdictionCountryName asn1.ObjectIdentifier = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 60, 2, 1, 3}
	oidAttribute_markType                asn1.ObjectIdentifier = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 53087, 1, 13}

	// QCStatement OIDs.
	oidQCStatement_etsiQcsQcCompliance    asn1.ObjectIdentifier = asn1.ObjectIdentifier{0, 4, 0, 1862, 1, 1}
	oidQCStatement_etsiQcsQcCClegislation asn1.ObjectIdentifier = asn1.ObjectIdentifier{0, 4, 0, 1862, 1, 7}
	oidQCStatement_etsiPsd2QcStatement    asn1.ObjectIdentifier = asn1.ObjectIdentifier{0, 4, 0, 19495, 2}
)

type authorityKeyIdentifier struct {
	KeyIdentifier []byte `asn1:"optional,tag:0"`
}

type qcStatement struct {
	StatementId asn1.ObjectIdentifier
}

func getBase64AKI(exts []pkix.Extension) string {
	for _, ext := range exts {
		if ext.Id.Equal(oidExtension_AuthorityKeyIdentifier) {
			var aki authorityKeyIdentifier
			if _, err := asn1.Unmarshal(ext.Value, &aki); err == nil {
				return base64.StdEncoding.EncodeToString(aki.KeyIdentifier)
			}
			break
		}
	}
	return ""
}

func getQualifiedStatementInfo(extensions []pkix.Extension) (bool, bool, bool) {
	var isQualified, isEidasQualified, isPSD2, hasQcCClegislation bool

	for _, e := range extensions {
		if e.Id.Equal(oidExtension_QCStatements) {
			var qcStatements []qcStatement
			if rest, err := asn1.Unmarshal(e.Value, &qcStatements); err == nil && len(rest) == 0 {
				for _, s := range qcStatements {
					if s.StatementId.Equal(oidQCStatement_etsiQcsQcCompliance) {
						isQualified = true
					} else if s.StatementId.Equal(oidQCStatement_etsiQcsQcCClegislation) {
						hasQcCClegislation = true
					} else if s.StatementId.Equal(oidQCStatement_etsiPsd2QcStatement) {
						isPSD2 = true
					}
				}
			}
			if isQualified && !hasQcCClegislation {
				isEidasQualified = true
			}
			break
		}
	}

	return isQualified, isEidasQualified, isPSD2
}

func hasAnyNaturalPersonAttribute(subject []nameAttribute) bool {
	for _, name := range subject {
		if name.oid.Equal(oidAttribute_givenName) || name.oid.Equal(oidAttribute_surname) || name.oid.Equal(oidAttribute_pseudonym) {
			return true
		}
	}
	return false
}

func hasOrganizationNameAttribute(subject []nameAttribute) bool {
	for _, name := range subject {
		if name.oid.Equal(oidAttribute_organizationName) {
			return true
		}
	}
	return false
}

func hasJurisdictionCountryNameAttribute(subject []nameAttribute) bool {
	for _, name := range subject {
		if name.oid.Equal(oidAttribute_jurisdictionCountryName) {
			return true
		}
	}
	return false
}

func hasBIMIMarkTypeAttribute(subject []nameAttribute) (bool, bool) {
	for _, name := range subject {
		if name.oid.Equal(oidAttribute_markType) {
			switch name.value {
			case "Registered Mark", "Government Mark":
				return true, true
			case "Prior Use Mark", "Modified Registered Mark":
				return true, false
			}
		}
	}
	return false, false
}

// isRootCertificate reports whether a certificate is self-signed.  cert is nil if zcrypto could not parse the certificate, in which case the self-signature cannot be checked.
func isRootCertificate(c *certInfo, cert *x509.Certificate) bool {
	if c.version >= 3 && (!c.basicConstraintsValid || !c.isCA) {
		return false
	} else if cert != nil && cert.CheckSignatureFrom(cert) == nil {
		return true
	} else if cert != nil && !hasUnsupportedSignatureAlgorithm(cert) {
		return false
	} else if !bytes.Equal(c.rawSubject, c.rawIssuer) {
		return false
	} else if c.version >= 3 && len(c.authorityKeyId) > 0 && len(c.subjectKeyId) > 0 && !bytes.Equal(c.authorityKeyId, c.subjectKeyId) {
		return false
	} else {
		return true
	}
}

type ekuSummary struct {
	anyOrNone, serverAuth, clientAuth, emailProtection, codeSigning, timeStamping, ocspSigning, bimi, documentSigning, precertificateSigning bool
}

func summarizeEKUs(ekus []asn1.ObjectIdentifier) ekuSummary {
	s := ekuSummary{anyOrNone: len(ekus) == 0}
	for _, eku := range ekus {
		switch {
		case eku.Equal(oidEKU_Any):
			s.anyOrNone = true
		case eku.Equal(oidEKU_ServerAuth), eku.Equal(oidEKU_MicrosoftServerGatedCrypto), eku.Equal(oidEKU_NetscapeServerGatedCrypto):
			s.serverAuth = true
		case eku.Equal(oidEKU_ClientAuth):
			s.clientAuth = true
		case eku.Equal(oidEKU_EmailProtection):
			s.emailProtection = true
		case eku.Equal(oidEKU_CodeSigning), eku.Equal(oidEKU_MicrosoftKernelModeCodeSigning), eku.Equal(oidEKU_MicrosoftCommercialCodeSigning):
			s.codeSigning = true
		case eku.Equal(oidEKU_TimeStamping):
			s.timeStamping = true
		case eku.Equal(oidEKU_OCSPSigning):
			s.ocspSigning = true
		case eku.Equal(oidEKU_BrandIndicatorforMessageIdentification):
			s.bimi = true
		case eku.Equal(oidEKU_DocumentSigning), eku.Equal(oidEKU_MicrosoftDocumentSigning), eku.Equal(oidEKU_AdobeAuthenticDocumentsTrust):
			s.documentSigning = true
		case eku.Equal(oidEKU_PrecertificateSigning):
			s.precertificateSigning = true
		}
	}
	return s
}

func hasUnsupportedSignatureAlgorithm(cert *x509.Certificate) bool {
	switch cert.SignatureAlgorithm {
	case x509.MD2WithRSA, x509.MD5WithRSA, x509.SHA1WithRSA, x509.DSAWithSHA1, x509.DSAWithSHA256, x509.ECDSAWithSHA1:
		return true
	default:
		return false
	}
}

func (ri *RequestInfo) GetProfile(profileName string) bool {
	// Determine the Profile ID (default = auto-detect).
	if profileName == "" {
		ri.profileId = linter.AUTODETECT
	} else {
		ri.profileId = -1
		for id, profile := range linter.AllProfiles {
			if profile.Name == profileName {
				ri.profileId = id
				break
			}
		}
		if ri.profileId == -1 {
			return false
		}
	}

	// Perform profile autodetection, if necessary.
	if ri.profileId == linter.AUTODETECT {
		switch ri.endpoint {
		case ENDPOINT_LINTCRL, ENDPOINT_LINTTBSCRL:
			ri.profileId = ri.detectCRLProfile()
		case ENDPOINT_LINTOCSP, ENDPOINT_LINTTBSOCSP:
			ri.profileId = linter.RFC6960_OCSPRESPONSE
		case ENDPOINT_LINTCERT, ENDPOINT_LINTTBSCERT, ENDPOINT_LINTTBSCERTENTRY:
			c := ri.certInfo
			var err error
			if c == nil {
				c, err = parseCertInfo(ri.decodedInput)
			}
			if err != nil { // Unreachable via GetInput, which has already checked that the input is a certificate.
				ri.profileId = linter.RFC5280_LEAF
				break
			} else if isRootCertificate(c, ri.cert) {
				ri.profileId = ri.detectRootCertificateProfile()
			} else if c.basicConstraintsValid && c.isCA {
				ri.profileId = detectSubordinateCertificateProfile(c)
			} else {
				ri.profileId = detectLeafCertificateProfile(c)
			}

			// Select the MTC variant of the detected profile, if the input is an MTC.  MTCs are only usable under the CQRP, which requires a TLS BR policy OID, so if the detected profile has no MTC variant, fall back to DV (the policy that the CQRP says MTCs SHOULD assert) so that the linters report the noncompliance.
			isMTC := ri.endpoint == ENDPOINT_LINTTBSCERTENTRY || (ri.endpoint == ENDPOINT_LINTCERT && c.signatureAlgorithm.Equal(oidAlgorithm_mtcProof))
			if isMTC {
				v, ok := linter.MtcVariants[ri.profileId]
				if !ok {
					v = linter.MtcVariants[linter.TBR_LEAF_TLSSERVER_DV]
				}
				if ri.endpoint == ENDPOINT_LINTTBSCERTENTRY {
					ri.profileId = v.TBSCertEntry
				} else {
					ri.profileId = v.Certificate
				}
			}
		}
	}

	return true
}

// ProfileMatchesEndpoint reports whether the profile is for the type of input (certificate, MTC, TBSCertificateLogEntry, CRL, or OCSP response) that the endpoint accepts.
func (ri *RequestInfo) ProfileMatchesEndpoint() bool {
	return endpointAcceptsProfile(ri.endpoint, ri.profileId)
}

func endpointAcceptsProfile(endpoint Endpoint, profileId linter.ProfileId) bool {
	switch endpoint {
	case ENDPOINT_LINTCRL, ENDPOINT_LINTTBSCRL:
		return slices.Contains(linter.CrlProfileIDs, profileId)
	case ENDPOINT_LINTOCSP, ENDPOINT_LINTTBSOCSP:
		return slices.Contains(linter.OcspResponseProfileIDs, profileId)
	case ENDPOINT_LINTTBSCERTENTRY:
		return slices.Contains(linter.MtcTBSCertEntryProfileIDs, profileId)
	case ENDPOINT_LINTTBSCERT: // An MTC's proof is in its signature, so MTC profiles are not applicable to TBSCertificates.
		return !slices.Contains(linter.NonCertificateProfileIDs, profileId) && !slices.Contains(linter.MtcProfileIDs, profileId)
	default:
		return !slices.Contains(linter.NonCertificateProfileIDs, profileId) && !slices.Contains(linter.MtcTBSCertEntryProfileIDs, profileId)
	}
}

func (ri *RequestInfo) detectCRLProfile() linter.ProfileId {
	// Use the Key Identifier from the CRL's AKI extension to lookup the issuer's capabilities in the CCADB data.
	if rl, err := x509.ParseRevocationList(ri.decodedInput); err == nil {
		if keyIdentifier := getBase64AKI(rl.Extensions); keyIdentifier != "" {
			if ic := ccadb_data.GetIssuerCapabilitiesByKeyIdentifier(keyIdentifier); ic != nil {
				// Infer the CRL profile based on the issuer's capabilities and CCADB record type.
				if ic.CertificateRecordType == ccadb_data.CCADB_RECORD_ROOT {
					if ic.TlsCapable {
						return linter.TBR_ARL
					} else {
						return linter.RFC5280_ARL
					}
				} else {
					if ic.TlsCapable {
						return linter.TBR_CRL
					} else {
						return linter.RFC5280_CRL
					}
				}
			}
		}
	}

	return linter.RFC5280_CRL
}

func (ri *RequestInfo) detectRootCertificateProfile() linter.ProfileId {
	// Look for this root certificate's capabilities in the CCADB CSV data.
	if ic := ccadb_data.GetCACertCapabilitiesBySHA256(sha256.Sum256(ri.decodedInput)); ic != nil {
		if ic.TlsEvCapable {
			return linter.TEVG_ROOT_TLSSERVER
		} else if ic.TlsCapable {
			return linter.TBR_ROOT_TLSSERVER
		} else if ic.SmimeCapable {
			return linter.SBR_ROOT_SMIME
		} else if ic.CodeSigningCapable {
			return linter.CSBR_ROOT_CODESIGNING
		} else if ic.HasVMCAudit {
			return linter.BIMIGROUP_ROOT_BIMI
		}
	}

	// Root certificates typically don't contain EKUs or Certificate Policies, so assume the RFC5280 profile.
	return linter.RFC5280_ROOT
}

func detectSubordinateCertificateProfile(c *certInfo) linter.ProfileId {
	eku := summarizeEKUs(c.extKeyUsages)

	// CT is intended for the WebPKI, so the Precertificate Signing EKU implies TLS BR scope.
	if eku.precertificateSigning {
		return linter.TBR_SUBORDINATE_PRECERTSIGNING
	}

	// Determine the subordinate certificate profile based on CABForum certificate policy OIDs.
	for _, p := range c.policies {
		if p.Equal(oidPolicy_TLSServer_TBR_DV) || p.Equal(oidPolicy_TLSServer_TBR_OV) || p.Equal(oidPolicy_TLSServer_TBR_IV) {
			return linter.TBR_SUBORDINATE_TLSSERVER
		} else if p.Equal(oidPolicy_TLSServer_TEVG_EV) {
			return linter.TEVG_SUBORDINATE_TLSSERVER
		} else if len(p) >= 5 && p[0:5].Equal(oidPolicy_SMIME_SBR_arc) {
			return linter.SBR_SUBORDINATE_SMIME
		} else if p.Equal(oidPolicy_CodeSigning_CSBR_OV) || p.Equal(oidPolicy_CodeSigning_CSBR_EV) {
			return linter.CSBR_SUBORDINATE_CODESIGNING
		} else if p.Equal(oidPolicy_TimeStamping_CSBR) {
			return linter.CSBR_SUBORDINATE_TIMESTAMPING
		}
	}

	// Use the Key Identifier from the certificate's AKI extension to lookup the issuer's capabilities in the CCADB data.
	if keyIdentifier := getBase64AKI(c.extensions); keyIdentifier != "" {
		if ic := ccadb_data.GetIssuerCapabilitiesByKeyIdentifier(keyIdentifier); ic != nil {
			// Determine the subordinate certificate profile based on the issuer's capabilities and the certificate's EKUs.
			if eku.serverAuth || eku.anyOrNone {
				if ic.TlsEvCapable {
					return linter.TEVG_SUBORDINATE_TLSSERVER
				} else if ic.TlsCapable {
					return linter.TBR_SUBORDINATE_TLSSERVER
				}
			}
			if (eku.emailProtection || eku.anyOrNone) && ic.SmimeCapable {
				return linter.SBR_SUBORDINATE_SMIME
			}
			if (eku.codeSigning || eku.anyOrNone) && ic.CodeSigningCapable {
				return linter.CSBR_SUBORDINATE_CODESIGNING
			}
			if eku.timeStamping { // The CCADB CSV data doesn't reveal timestamping capability, but the Timestamping EKU OID combined with presence in the CCADB is a strong indicator of CSBR scope.
				return linter.CSBR_SUBORDINATE_TIMESTAMPING
			}
			if eku.bimi {
				return linter.BIMIGROUP_SUBORDINATE_BIMI
			}
		}
	}

	return linter.RFC5280_SUBORDINATE
}

func detectLeafCertificateProfile(c *certInfo) linter.ProfileId {
	// Determine if the certificate is a Precertificate.
	isPrecertificate := false
	for _, e := range c.extensions {
		if e.Id.Equal(oidExtension_PrecertificatePoison) {
			isPrecertificate = true
			break
		}
	}

	// Determine if the certificate has ETSI profile characteristics.
	isQualified, isEidasQualified, isPSD2 := getQualifiedStatementInfo(c.extensions)

	// Detect leaf profiles based on CABForum certificate policy OIDs.
	for _, p := range c.policies {
		// Handle TLS BR and related ETSI TLS leaf profiles.
		if isPrecertificate {
			if p.Equal(oidPolicy_TLSServer_TBR_DV) {
				return linter.TBR_LEAF_TLSSERVER_DV_PRECERTIFICATE
			} else if p.Equal(oidPolicy_TLSServer_TBR_OV) {
				if isEidasQualified {
					return linter.ETSI_LEAF_TLSSERVER_QNCPWOVEIDAS_PRECERTIFICATE
				} else if isQualified {
					return linter.ETSI_LEAF_TLSSERVER_QNCPWOVNONEIDAS_PRECERTIFICATE
				} else {
					return linter.TBR_LEAF_TLSSERVER_OV_PRECERTIFICATE
				}
			} else if p.Equal(oidPolicy_TLSServer_TBR_IV) {
				if isEidasQualified {
					return linter.ETSI_LEAF_TLSSERVER_QNCPWIVEIDAS_PRECERTIFICATE
				} else if isQualified {
					return linter.ETSI_LEAF_TLSSERVER_QNCPWIVNONEIDAS_PRECERTIFICATE
				} else {
					return linter.TBR_LEAF_TLSSERVER_IV_PRECERTIFICATE
				}
			} else if p.Equal(oidPolicy_TLSServer_TEVG_EV) {
				if isPSD2 {
					return linter.ETSI_LEAF_TLSSERVER_QEVCPWPSD2EIDAS_PRECERTIFICATE
				} else if isEidasQualified {
					return linter.ETSI_LEAF_TLSSERVER_QEVCPWEIDAS_PRECERTIFICATE
				} else if isQualified {
					return linter.ETSI_LEAF_TLSSERVER_QEVCPWNONEIDAS_PRECERTIFICATE
				} else {
					return linter.TEVG_LEAF_TLSSERVER_EV_PRECERTIFICATE
				}
			}
		} else {
			if p.Equal(oidPolicy_TLSServer_TBR_DV) {
				return linter.TBR_LEAF_TLSSERVER_DV
			} else if p.Equal(oidPolicy_TLSServer_TBR_OV) {
				if isEidasQualified {
					return linter.ETSI_LEAF_TLSSERVER_QNCPWOVEIDAS
				} else if isQualified {
					return linter.ETSI_LEAF_TLSSERVER_QNCPWOVNONEIDAS
				} else {
					return linter.TBR_LEAF_TLSSERVER_OV
				}
			} else if p.Equal(oidPolicy_TLSServer_TBR_IV) {
				if isEidasQualified {
					return linter.ETSI_LEAF_TLSSERVER_QNCPWIVEIDAS
				} else if isQualified {
					return linter.ETSI_LEAF_TLSSERVER_QNCPWIVNONEIDAS
				} else {
					return linter.TBR_LEAF_TLSSERVER_IV
				}
			} else if p.Equal(oidPolicy_TLSServer_TEVG_EV) {
				if isPSD2 {
					return linter.ETSI_LEAF_TLSSERVER_QEVCPWPSD2EIDAS
				} else if isEidasQualified {
					return linter.ETSI_LEAF_TLSSERVER_QEVCPWEIDAS
				} else if isQualified {
					return linter.ETSI_LEAF_TLSSERVER_QEVCPWNONEIDAS
				} else {
					return linter.TEVG_LEAF_TLSSERVER_EV
				}
			}
		}

		// Handle S/MIME BR leaf profiles.
		if len(p) >= 5 && p[0:5].Equal(oidPolicy_SMIME_SBR_arc) {
			if p.Equal(oidPolicy_SMIME_SBR_MV_LEGACY) { // Mailbox Validated.
				return linter.SBR_LEAF_SMIME_MV_LEGACY
			} else if p.Equal(oidPolicy_SMIME_SBR_MV_MULTIPURPOSE) {
				return linter.SBR_LEAF_SMIME_MV_MULTIPURPOSE
			} else if p.Equal(oidPolicy_SMIME_SBR_MV_STRICT) {
				return linter.SBR_LEAF_SMIME_MV_STRICT
			} else if p.Equal(oidPolicy_SMIME_SBR_OV_LEGACY) { // Organization Validated.
				return linter.SBR_LEAF_SMIME_OV_LEGACY
			} else if p.Equal(oidPolicy_SMIME_SBR_OV_MULTIPURPOSE) {
				return linter.SBR_LEAF_SMIME_OV_MULTIPURPOSE
			} else if p.Equal(oidPolicy_SMIME_SBR_OV_STRICT) {
				return linter.SBR_LEAF_SMIME_OV_STRICT
			} else if p.Equal(oidPolicy_SMIME_SBR_SV_LEGACY) { // Sponsor Validated.
				return linter.SBR_LEAF_SMIME_SV_LEGACY
			} else if p.Equal(oidPolicy_SMIME_SBR_SV_MULTIPURPOSE) {
				return linter.SBR_LEAF_SMIME_SV_MULTIPURPOSE
			} else if p.Equal(oidPolicy_SMIME_SBR_SV_STRICT) {
				return linter.SBR_LEAF_SMIME_SV_STRICT
			} else if p.Equal(oidPolicy_SMIME_SBR_IV_LEGACY) { // Individual Validated.
				return linter.SBR_LEAF_SMIME_IV_LEGACY
			} else if p.Equal(oidPolicy_SMIME_SBR_IV_MULTIPURPOSE) {
				return linter.SBR_LEAF_SMIME_IV_MULTIPURPOSE
			} else if p.Equal(oidPolicy_SMIME_SBR_IV_STRICT) {
				return linter.SBR_LEAF_SMIME_IV_STRICT
			}
		}

		// Handle Code Signing BR leaf profiles.
		if p.Equal(oidPolicy_CodeSigning_CSBR_OV) {
			return linter.CSBR_LEAF_CODESIGNING_OV
		} else if p.Equal(oidPolicy_CodeSigning_CSBR_EV) {
			return linter.CSBR_LEAF_CODESIGNING_EV
		} else if p.Equal(oidPolicy_TimeStamping_CSBR) {
			return linter.CSBR_LEAF_TIMESTAMPING
		}
	}

	// Look for common EKUs in the certificate.
	eku := summarizeEKUs(c.extKeyUsages)

	// Handle non-CABForum ETSI TLS leaf profiles.
	isNaturalPerson := hasAnyNaturalPersonAttribute(c.subject)
	if eku.serverAuth {
		if isNaturalPerson {
			if isPrecertificate {
				if isEidasQualified {
					return linter.ETSI_LEAF_TLSSERVER_QNCPWGENNATURALPERSONEIDAS_PRECERTIFICATE
				} else if isQualified {
					return linter.ETSI_LEAF_TLSSERVER_QNCPWGENNATURALPERSONNONEIDAS_PRECERTIFICATE
				}
			} else {
				if isEidasQualified {
					return linter.ETSI_LEAF_TLSSERVER_QNCPWGENNATURALPERSONEIDAS
				} else if isQualified {
					return linter.ETSI_LEAF_TLSSERVER_QNCPWGENNATURALPERSONNONEIDAS
				}
			}
		} else {
			if isPrecertificate {
				if isEidasQualified {
					return linter.ETSI_LEAF_TLSSERVER_QNCPWGENLEGALPERSONEIDAS_PRECERTIFICATE
				} else if isQualified {
					return linter.ETSI_LEAF_TLSSERVER_QNCPWGENLEGALPERSONNONEIDAS_PRECERTIFICATE
				}
			} else {
				if isEidasQualified {
					return linter.ETSI_LEAF_TLSSERVER_QNCPWGENLEGALPERSONEIDAS
				} else if isQualified {
					return linter.ETSI_LEAF_TLSSERVER_QNCPWGENLEGALPERSONNONEIDAS
				}
			}
		}
	}

	// Use the Key Identifier in the certificate's AKI extension to lookup the issuer's capabilities in the CCADB data.
	// This is useful to determine TLS BR and EVCS scope, since older versions of those documents did not require CABForum policy OIDs.
	if keyIdentifier := getBase64AKI(c.extensions); keyIdentifier != "" {
		if ic := ccadb_data.GetIssuerCapabilitiesByKeyIdentifier(keyIdentifier); ic != nil {
			// Determine the leaf certificate profile based on the issuer's capabilities and the certificate's EKUs.
			if eku.serverAuth || eku.anyOrNone {
				if ic.TlsEvCapable {
					if isPrecertificate {
						return linter.TEVG_LEAF_TLSSERVER_EV_PRECERTIFICATE
					} else {
						return linter.TEVG_LEAF_TLSSERVER_EV
					}
				} else if ic.TlsCapable {
					if isNaturalPerson {
						if isPrecertificate {
							return linter.TBR_LEAF_TLSSERVER_IV_PRECERTIFICATE
						} else {
							return linter.TBR_LEAF_TLSSERVER_IV
						}
					} else if hasOrganizationNameAttribute(c.subject) {
						if isPrecertificate {
							return linter.TBR_LEAF_TLSSERVER_OV_PRECERTIFICATE
						} else {
							return linter.TBR_LEAF_TLSSERVER_OV
						}
					} else {
						if isPrecertificate {
							return linter.TBR_LEAF_TLSSERVER_DV_PRECERTIFICATE
						} else {
							return linter.TBR_LEAF_TLSSERVER_DV
						}
					}
				}
			}
			if eku.ocspSigning && ic.TlsCapable {
				return linter.TBR_LEAF_OCSPSIGNING
			}
			if (eku.codeSigning || eku.anyOrNone) && ic.CodeSigningCapable {
				if hasJurisdictionCountryNameAttribute(c.subject) {
					return linter.CSBR_LEAF_CODESIGNING_EV
				} else if hasOrganizationNameAttribute(c.subject) {
					return linter.CSBR_LEAF_CODESIGNING_OV
				}
			}
			if eku.timeStamping { // The CCADB CSV data doesn't reveal timestamping capability, but the Timestamping EKU OID combined with the issuer's presence in the CCADB is a strong indicator of CSBR scope.
				return linter.CSBR_LEAF_TIMESTAMPING
			}
			if eku.bimi {
				if isMarkCertificate, isVerifiedMarkCertificate := hasBIMIMarkTypeAttribute(c.subject); isMarkCertificate {
					if isVerifiedMarkCertificate {
						if isPrecertificate {
							return linter.BIMIGROUP_LEAF_VERIFIEDMARK_PRECERTIFICATE
						} else {
							return linter.BIMIGROUP_LEAF_VERIFIEDMARK
						}
					} else {
						if isPrecertificate {
							return linter.BIMIGROUP_LEAF_COMMONMARK_PRECERTIFICATE
						} else {
							return linter.BIMIGROUP_LEAF_COMMONMARK
						}
					}
				}
			}
		}
	}

	// Use the certificate's EKUs to determine RFC5280 leaf profiles.
	if eku.serverAuth {
		return linter.RFC5280_LEAF_TLSSERVER
	} else if eku.emailProtection {
		return linter.RFC5280_LEAF_SMIME
	} else if eku.codeSigning {
		return linter.RFC5280_LEAF_CODESIGNING
	} else if eku.timeStamping {
		return linter.RFC5280_LEAF_TIMESTAMPING
	} else if eku.ocspSigning {
		return linter.RFC5280_LEAF_OCSPSIGNING
	}

	// Detect Document Signing leaf profiles.
	if eku.documentSigning {
		return linter.RFC5280_LEAF_DOCUMENTSIGNING
	}

	// Detect "Client Authentication only" last, since this EKU is often combined with other EKUs.
	if eku.clientAuth {
		return linter.RFC5280_LEAF_TLSCLIENT
	}

	return linter.RFC5280_LEAF
}
