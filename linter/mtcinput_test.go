package linter

import "testing"

func TestSupportsProfile(t *testing.T) {
	keyChecker := &Linter{RequiresRealKey: true}
	if !keyChecker.SupportsProfile(TBR_LEAF_TLSSERVER_DV_MTC) || keyChecker.SupportsProfile(TBR_LEAF_TLSSERVER_DV_TBSCERTENTRY) {
		t.Error("a linter that requires the real key must support MTC profiles but not TBSCertificateLogEntry profiles")
	}
	if (&Linter{Unsupported: []ProfileId{RFC5280_LEAF}}).SupportsProfile(RFC5280_LEAF) {
		t.Error("Unsupported must be respected")
	}
}

func TestSelectInput(t *testing.T) {
	var (
		classicLinter    = &Linter{}
		mldsaPolicyAware = &Linter{ParsesMLDSAKeys: true}
		mldsaKeyChecker  = &Linter{ParsesMLDSAKeys: true, KeyPolicyAgnostic: true, RequiresRealKey: true}
		keyChecker       = &Linter{KeyPolicyAgnostic: true, RequiresRealKey: true}
		mldsaRealKey     = &Linter{ParsesMLDSAKeys: true, RequiresRealKey: true}
		nativeMTC        = &Linter{NativeMTCForms: MTCFORM_CERTIFICATE | MTCFORM_TBSCERTENTRY}
		nativeMTCOnly    = &Linter{NativeMTCForms: MTCFORM_CERTIFICATE, NoConvertedMTCs: true}
		nativeMLDSA      = &Linter{NativeMTCForms: MTCFORM_CERTIFICATE, ParsesMLDSAKeys: true}
		parsedCert       = &Linter{UsesParsedCert: true}
		parsedKeyChecker = &Linter{UsesParsedCert: true, KeyPolicyAgnostic: true, RequiresRealKey: true}
	)
	const cannotParse, notPermitted = "cannot parse ML-DSA public keys", "ML-DSA public keys are not permitted by the base profile"
	mtc := func(mldsa bool) RequestInput {
		return RequestInput{ProfileId: TBR_LEAF_TLSSERVER_DV_MTC, MTCForm: MTCFORM_CERTIFICATE, KeyIsMLDSA: mldsa}
	}
	entry := RequestInput{ProfileId: TBR_LEAF_TLSSERVER_DV_TBSCERTENTRY, MTCForm: MTCFORM_TBSCERTENTRY, KeyIsMLDSA: true}
	classic := func(mldsa bool) RequestInput {
		return RequestInput{ProfileId: RFC5280_LEAF, KeyIsMLDSA: mldsa}
	}
	unparsed := func(failure CertParseFailure, mldsa bool) RequestInput {
		return RequestInput{ProfileId: RFC5280_LEAF, KeyIsMLDSA: mldsa, ParseFailure: failure}
	}

	cases := []struct {
		name       string
		l          *Linter
		in         RequestInput
		want       InputVariant
		wantReason string
	}{
		{"classic linter, MTC, classic key", classicLinter, mtc(false), INPUT_REALKEY, ""},
		{"classic linter, MTC, ML-DSA key", classicLinter, mtc(true), INPUT_DUMMYKEY, ""},
		{"policy-aware ML-DSA linter, MTC, ML-DSA key", mldsaPolicyAware, mtc(true), INPUT_DUMMYKEY, ""},
		{"ML-DSA key checker, MTC, ML-DSA key", mldsaKeyChecker, mtc(true), INPUT_REALKEY, ""},
		{"key checker, MTC, classic key", keyChecker, mtc(false), INPUT_REALKEY, ""},
		{"key checker, MTC, ML-DSA key", keyChecker, mtc(true), INPUT_NONE, cannotParse},
		{"policy-aware real-key linter, MTC, ML-DSA key", mldsaRealKey, mtc(true), INPUT_NONE, notPermitted},
		{"native MTC linter, MTC, classic key", nativeMTC, mtc(false), INPUT_ORIGINAL, ""},
		{"native MTC linter, MTC, ML-DSA key", nativeMTC, mtc(true), INPUT_DUMMYKEY, ""},
		{"native-only MTC linter, MTC, ML-DSA key", nativeMTCOnly, mtc(true), INPUT_NONE, cannotParse},
		{"native ML-DSA MTC linter, MTC, ML-DSA key", nativeMLDSA, mtc(true), INPUT_ORIGINAL, ""},
		{"classic linter, entry", classicLinter, entry, INPUT_DUMMYKEY, ""},
		{"native MTC linter, entry", nativeMTC, entry, INPUT_ORIGINAL, ""},
		{"native-only MTC linter, entry", nativeMTCOnly, entry, INPUT_NONE, "cannot lint a TBSCertificateLogEntry"},
		{"classic linter, classic certificate, ML-DSA key", classicLinter, classic(true), INPUT_ORIGINAL, ""},
		{"key checker, classic certificate, classic key", keyChecker, classic(false), INPUT_ORIGINAL, ""},
		{"key checker, classic certificate, ML-DSA key", keyChecker, classic(true), INPUT_NONE, cannotParse},
		{"classic linter, unparseable key", classicLinter, unparsed(PARSE_KEY_ONLY, true), INPUT_ORIGINAL, ""},
		{"key checker, unparseable classic key", keyChecker, unparsed(PARSE_KEY_ONLY, false), INPUT_ORIGINAL, ""},
		{"key checker, unparseable ML-DSA key", keyChecker, unparsed(PARSE_KEY_ONLY, true), INPUT_NONE, cannotParse},
		{"ML-DSA key checker, unparseable ML-DSA key", mldsaKeyChecker, unparsed(PARSE_KEY_ONLY, true), INPUT_ORIGINAL, ""},
		{"parsed-certificate linter, unparseable key", parsedCert, unparsed(PARSE_KEY_ONLY, true), INPUT_DUMMYKEY, ""},
		{"parsed-certificate key checker, unparseable key", parsedKeyChecker, unparsed(PARSE_KEY_ONLY, false), INPUT_NONE, CertificateNotParsed},
		{"classic linter, unparseable certificate", classicLinter, unparsed(PARSE_OTHER, false), INPUT_ORIGINAL, ""},
		{"parsed-certificate linter, unparseable certificate", parsedCert, unparsed(PARSE_OTHER, false), INPUT_NONE, CertificateNotParsed},
		{"parsed-certificate linter, parseable certificate", parsedCert, classic(false), INPUT_ORIGINAL, ""},
	}
	for _, c := range cases {
		if got, reason := c.l.SelectInput(c.in); got != c.want || reason != c.wantReason {
			t.Errorf("%s: got (%d, %q), want (%d, %q)", c.name, got, reason, c.want, c.wantReason)
		}
	}

	// If the base profile permitted ML-DSA keys, a policy-aware linter that parses them would be sent the real key.
	base := AllProfiles[TBR_LEAF_TLSSERVER_DV]
	defer func() { AllProfiles[TBR_LEAF_TLSSERVER_DV] = base }()
	permitted := base
	permitted.MLDSAKeysPermitted = true
	AllProfiles[TBR_LEAF_TLSSERVER_DV] = permitted
	if got, _ := mldsaPolicyAware.SelectInput(mtc(true)); got != INPUT_REALKEY {
		t.Errorf("base profile permits ML-DSA: got %d, want INPUT_REALKEY", got)
	}
}

func TestMLDSAKeysPermitted(t *testing.T) {
	for id, want := range map[ProfileId]bool{
		RFC5280_LEAF:                       true,
		RFC5280_CRL:                        false,
		TBR_LEAF_TLSSERVER_DV:              false,
		TBR_LEAF_TLSSERVER_DV_MTC:          true,
		TBR_LEAF_TLSSERVER_DV_TBSCERTENTRY: true,
		TEVG_LEAF_TLSSERVER_EV:             false,
	} {
		if got := AllProfiles[id].MLDSAKeysPermitted; got != want {
			t.Errorf("%s: MLDSAKeysPermitted = %t, want %t", AllProfiles[id].Name, got, want)
		}
	}
}
