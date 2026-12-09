package mtclint

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/pkimetal/pkimetal/config"
	"github.com/pkimetal/pkimetal/linter"

	"github.com/mtc-kit/mtclint"
)

type Mtclint struct{}

func init() {
	// Register mtclint.
	(&linter.Linter{
		Name:              "mtclint",
		Version:           linter.GetPackageVersion("github.com/mtc-kit/mtclint"),
		Url:               "https://github.com/mtc-kit/mtclint",
		Unsupported:       linter.NonMtcProfileIDs,
		NativeMTCForms:    linter.MTCFORM_CERTIFICATE | linter.MTCFORM_TBSCERTENTRY,
		NoConvertedMTCs:   true,
		ParsesMLDSAKeys:   true,
		KeyPolicyAgnostic: false,
		RequiresRealKey:   false,
		NumInstances:      config.Config.Linter.Mtclint.NumGoroutines,
		Interface:         func() linter.LinterInterface { return &Mtclint{} },
	}).Register()
}

func (l *Mtclint) StartInstance() (useHandleRequest bool, directory, cmd string, args []string) {
	return true, "", "", nil // mtclint is run in Goroutine(s) in the pkimetal process, so there are no "external" instances.
}

func (l *Mtclint) StopInstance(lin *linter.LinterInstance) {
}

func (l *Mtclint) HandleRequest(ctx context.Context, lin *linter.LinterInstance, lreq *linter.LintingRequest) []linter.LintingResult {
	if slices.Contains(linter.MtcTBSCertEntryProfileIDs, lreq.ProfileId) {
		return convertFindings(mtclint.LintTBSCertificateLogEntry(lreq.DecodedInput, nil))
	}
	return lintCertificate(lreq.DecodedInput)
}

// lintCertificate lints a Merkle Tree Certificate, according to whether it is standalone or landmark-relative.
func lintCertificate(der []byte) []linter.LintingResult {
	certType, err := mtclint.DetectCertificateType(der, nil)
	if err != nil {
		return []linter.LintingResult{{Severity: linter.SEVERITY_ERROR, Finding: "Unable to parse Merkle Tree Certificate: " + err.Error()}}
	}

	switch certType {
	case mtclint.Standalone:
		return convertFindings(mtclint.LintStandalone(der, nil))
	case mtclint.LandmarkRelative:
		return convertFindings(mtclint.LintLandmarkRelative(der, nil))
	default:
		// Lint as both types, omitting the duplicate findings from the checks that are common to both.
		findings := mtclint.LintStandalone(der, nil)
		for _, f := range mtclint.LintLandmarkRelative(der, nil) {
			if !slices.Contains(findings, f) {
				findings = append(findings, f)
			}
		}
		return append([]linter.LintingResult{{
			Severity: linter.SEVERITY_NOTICE,
			Finding:  "Unable to determine whether the Merkle Tree Certificate is standalone or landmark-relative, so it was linted as both",
		}}, convertFindings(findings)...)
	}
}

func convertFindings(findings []mtclint.Finding) []linter.LintingResult {
	lresults := make([]linter.LintingResult, 0, len(findings))
	for _, f := range findings {
		lres := linter.LintingResult{Finding: f.Message}
		if ref := strings.Trim(string(f.Source)+", "+f.Section, ", "); ref != "" {
			lres.Finding += " [" + ref + "]"
		}
		switch f.Severity {
		case mtclint.Info:
			lres.Severity = linter.SEVERITY_INFO
		case mtclint.Notice:
			lres.Severity = linter.SEVERITY_NOTICE
		case mtclint.Warning:
			lres.Severity = linter.SEVERITY_WARNING
		case mtclint.Error:
			lres.Severity = linter.SEVERITY_ERROR
		default:
			lres.Severity = linter.SEVERITY_FATAL
			lres.Finding = fmt.Sprintf("Unexpected severity %d: %s", f.Severity, lres.Finding)
		}
		lresults = append(lresults, lres)
	}
	return lresults
}

func (l *Mtclint) ProcessResult(lresult linter.LintingResult) linter.LintingResult {
	return lresult
}
