package request

import (
	stdasn1 "encoding/asn1"
	"errors"
	"unicode/utf16"

	"github.com/zmap/zcrypto/encoding/asn1"
	"github.com/zmap/zcrypto/x509/pkix"
	"golang.org/x/crypto/cryptobyte"
	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"
)

var (
	oidExtension_SubjectKeyIdentifier asn1.ObjectIdentifier = asn1.ObjectIdentifier{2, 5, 29, 14}
	oidExtension_BasicConstraints     asn1.ObjectIdentifier = asn1.ObjectIdentifier{2, 5, 29, 19}
	oidExtension_CertificatePolicies  asn1.ObjectIdentifier = asn1.ObjectIdentifier{2, 5, 29, 32}
	oidExtension_ExtKeyUsage          asn1.ObjectIdentifier = asn1.ObjectIdentifier{2, 5, 29, 37}
)

// ASN.1 string tags that cryptobyte/asn1 does not define.
const (
	tagNumericString = cbasn1.Tag(18)
	tagVisibleString = cbasn1.Tag(26)
	tagBMPString     = cbasn1.Tag(30)
)

// certInfo holds the parts of a certificate that profile autodetection uses, and the raw fields needed to replace its subject public key.
type certInfo struct {
	rawTBSCertificate     []byte
	rawSignature          []byte                // The signatureAlgorithm and signatureValue fields of the Certificate.
	rawSubjectPublicKey   []byte                // The subjectPublicKeyInfo.
	version               int                   // 1, 2 or 3.
	signatureAlgorithm    asn1.ObjectIdentifier // From the TBSCertificate.
	rawIssuer             []byte
	rawSubject            []byte
	subject               []nameAttribute
	extensions            []pkix.Extension
	basicConstraintsValid bool
	isCA                  bool
	extKeyUsages          []asn1.ObjectIdentifier
	policies              []asn1.ObjectIdentifier
	subjectKeyId          []byte
	authorityKeyId        []byte
}

type nameAttribute struct {
	oid   asn1.ObjectIdentifier
	value string // Empty if the value is not a string.
}

// getCertInfo returns the parts of the certificate input that are parsed without zcrypto, parsing them if GetInput has not already done so.
func (ri *RequestInfo) getCertInfo() (*certInfo, error) {
	if ri.certInfo == nil {
		c, err := parseCertInfo(ri.decodedInput)
		if err != nil {
			return nil, err
		}
		ri.certInfo = c
	}
	return ri.certInfo, nil
}

// parseCertInfo parses the parts of a DER certificate that profile autodetection uses.  Only the Certificate and TBSCertificate structure (up to and including the subjectPublicKeyInfo) must be well-formed; the subject public key itself is not parsed, and any other field, name attribute or extension that cannot be parsed is treated as absent.  This allows autodetection to work for certificates that zcrypto cannot parse, and it determines whether the input is a certificate at all.
func parseCertInfo(der []byte) (*certInfo, error) {
	input := cryptobyte.String(der)
	var cert, rawTBS, tbs cryptobyte.String
	if !input.ReadASN1(&cert, cbasn1.SEQUENCE) || !input.Empty() ||
		!cert.ReadASN1Element(&rawTBS, cbasn1.SEQUENCE) {
		return nil, errors.New("not a Certificate")
	}
	rawSignature := cert
	if !cert.SkipASN1(cbasn1.SEQUENCE) || // signatureAlgorithm
		!cert.SkipASN1(cbasn1.BIT_STRING) || // signatureValue
		!cert.Empty() {
		return nil, errors.New("not a Certificate")
	}

	c := certInfo{rawTBSCertificate: rawTBS, rawSignature: rawSignature, version: 1}
	tbs = rawTBS
	if !tbs.ReadASN1(&tbs, cbasn1.SEQUENCE) {
		return nil, errors.New("not a TBSCertificate")
	}
	var version, sigAlg cryptobyte.String
	var hasVersion bool
	if !tbs.ReadOptionalASN1(&version, &hasVersion, cbasn1.Tag(0).Constructed().ContextSpecific()) ||
		!tbs.SkipASN1(cbasn1.INTEGER) || // serialNumber
		!tbs.ReadASN1(&sigAlg, cbasn1.SEQUENCE) ||
		!tbs.ReadASN1Element((*cryptobyte.String)(&c.rawIssuer), cbasn1.SEQUENCE) ||
		!tbs.SkipASN1(cbasn1.SEQUENCE) || // validity
		!tbs.ReadASN1Element((*cryptobyte.String)(&c.rawSubject), cbasn1.SEQUENCE) ||
		!tbs.ReadASN1Element((*cryptobyte.String)(&c.rawSubjectPublicKey), cbasn1.SEQUENCE) {
		return nil, errors.New("not a TBSCertificate")
	}

	if hasVersion {
		var v int64
		if version.ReadASN1Integer(&v) && v >= 0 && v <= 2 {
			c.version = int(v) + 1
		} else {
			c.version = 3 // Assume the most common version if the version field is malformed.
		}
	}

	var oid stdasn1.ObjectIdentifier
	if sigAlg.ReadASN1ObjectIdentifier(&oid) {
		c.signatureAlgorithm = asn1.ObjectIdentifier(oid)
	}

	c.subject = parseNameAttributes(c.rawSubject)

	// Skip issuerUniqueID and subjectUniqueID, then read the extensions.
	var exts, seq cryptobyte.String
	var hasExts bool
	if tbs.SkipOptionalASN1(cbasn1.Tag(1).ContextSpecific()) && tbs.SkipOptionalASN1(cbasn1.Tag(2).ContextSpecific()) &&
		tbs.ReadOptionalASN1(&exts, &hasExts, cbasn1.Tag(3).Constructed().ContextSpecific()) && hasExts &&
		exts.ReadASN1(&seq, cbasn1.SEQUENCE) {
		for !seq.Empty() {
			var ext cryptobyte.String
			if !seq.ReadASN1(&ext, cbasn1.SEQUENCE) {
				break
			}
			var e pkix.Extension
			if !ext.ReadASN1ObjectIdentifier(&oid) {
				continue
			}
			e.Id = asn1.ObjectIdentifier(oid)
			if ext.PeekASN1Tag(cbasn1.BOOLEAN) && !readLenientBoolean(&ext, &e.Critical) {
				continue
			}
			if !ext.ReadASN1((*cryptobyte.String)(&e.Value), cbasn1.OCTET_STRING) {
				continue
			}
			c.extensions = append(c.extensions, e)
		}
	}
	c.interpretExtensions()

	return &c, nil
}

// interpretExtensions decodes the extensions that profile autodetection uses, matching zcrypto's handling of duplicate extensions: the EKUs in all Extended Key Usage extensions are combined, and the last parseable occurrence of each other extension is used.  Data after an extension's value is ignored.
func (c *certInfo) interpretExtensions() {
	for _, e := range c.extensions {
		value := cryptobyte.String(e.Value)
		var seq cryptobyte.String
		switch {
		case e.Id.Equal(oidExtension_BasicConstraints):
			// As in zcrypto, the cA BOOLEAN and pathLenConstraint INTEGER must be DER-encoded for the extension to be valid.
			var isCA bool
			var pathLen int64
			if value.ReadASN1(&seq, cbasn1.SEQUENCE) &&
				(!seq.PeekASN1Tag(cbasn1.BOOLEAN) || seq.ReadASN1Boolean(&isCA)) &&
				(!seq.PeekASN1Tag(cbasn1.INTEGER) || seq.ReadASN1Integer(&pathLen)) {
				c.basicConstraintsValid, c.isCA = true, isCA
			}
		case e.Id.Equal(oidExtension_ExtKeyUsage):
			if value.ReadASN1(&seq, cbasn1.SEQUENCE) {
				c.extKeyUsages = append(c.extKeyUsages, readOIDs(seq, false)...)
			}
		case e.Id.Equal(oidExtension_CertificatePolicies):
			if value.ReadASN1(&seq, cbasn1.SEQUENCE) {
				c.policies = readOIDs(seq, true)
			}
		case e.Id.Equal(oidExtension_SubjectKeyIdentifier):
			if value.ReadASN1(&seq, cbasn1.OCTET_STRING) {
				c.subjectKeyId = seq
			}
		case e.Id.Equal(oidExtension_AuthorityKeyIdentifier):
			var keyIdentifier cryptobyte.String
			if value.ReadASN1(&seq, cbasn1.SEQUENCE) && seq.ReadOptionalASN1(&keyIdentifier, nil, cbasn1.Tag(0).ContextSpecific()) {
				c.authorityKeyId = keyIdentifier
			}
		}
	}
}

// readOIDs reads the OIDs from the contents of a SEQUENCE OF OBJECT IDENTIFIER or, if inSequence is true, from the first field of each element of a SEQUENCE OF SEQUENCE.  Elements that are not OIDs are skipped.
func readOIDs(seq cryptobyte.String, inSequence bool) []asn1.ObjectIdentifier {
	var oids []asn1.ObjectIdentifier
	for !seq.Empty() {
		var element, fields cryptobyte.String
		var tag cbasn1.Tag
		if !seq.ReadAnyASN1Element(&element, &tag) {
			break
		}
		if inSequence {
			if !element.ReadASN1(&fields, cbasn1.SEQUENCE) {
				continue
			}
			element = fields
		}
		var oid stdasn1.ObjectIdentifier
		if element.ReadASN1ObjectIdentifier(&oid) {
			oids = append(oids, asn1.ObjectIdentifier(oid))
		}
	}
	return oids
}

// readLenientBoolean reads a BOOLEAN, accepting any non-zero value as TRUE.
func readLenientBoolean(s *cryptobyte.String, out *bool) bool {
	var b cryptobyte.String
	if !s.ReadASN1(&b, cbasn1.BOOLEAN) || len(b) != 1 {
		return false
	}
	*out = b[0] != 0
	return true
}

// parseNameAttributes returns the attributes in a DER Name, skipping any that cannot be parsed.
func parseNameAttributes(name []byte) []nameAttribute {
	var attributes []nameAttribute
	input := cryptobyte.String(name)
	var rdns cryptobyte.String
	if !input.ReadASN1(&rdns, cbasn1.SEQUENCE) {
		return nil
	}
	for !rdns.Empty() {
		var rdn cryptobyte.String
		if !rdns.ReadASN1(&rdn, cbasn1.SET) {
			break
		}
		for !rdn.Empty() {
			var atv, value cryptobyte.String
			var tag cbasn1.Tag
			var oid stdasn1.ObjectIdentifier
			if !rdn.ReadASN1(&atv, cbasn1.SEQUENCE) {
				break
			} else if !atv.ReadASN1ObjectIdentifier(&oid) {
				continue
			}
			attribute := nameAttribute{oid: asn1.ObjectIdentifier(oid)}
			if atv.ReadAnyASN1(&value, &tag) {
				attribute.value = decodeDirectoryString(tag, value)
			}
			attributes = append(attributes, attribute)
		}
	}
	return attributes
}

// decodeDirectoryString decodes the contents of an ASN.1 string, or returns "" if the tag is not a string type.
func decodeDirectoryString(tag cbasn1.Tag, value []byte) string {
	switch tag {
	case cbasn1.UTF8String, cbasn1.PrintableString, cbasn1.IA5String, cbasn1.T61String, tagNumericString, tagVisibleString:
		return string(value)
	case tagBMPString:
		if len(value)%2 == 0 {
			u := make([]uint16, len(value)/2)
			for i := range u {
				u[i] = uint16(value[2*i])<<8 | uint16(value[2*i+1])
			}
			return string(utf16.Decode(u))
		}
	}
	return ""
}
