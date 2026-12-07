package mtclint

import (
	"context"
	"fmt"
	"slices"

	"github.com/pkimetal/pkimetal/config"
	"github.com/pkimetal/pkimetal/linter"

	"github.com/mtc-kit/mtclint"
)

type Mtclint struct{}

func init() {
	// Register mtclint.
	(&linter.Linter{
		Name:         "mtclint",
		Version:      linter.GetPackageVersion("github.com/mtc-kit/mtclint"),
		Url:          "https://github.com/mtc-kit/mtclint",
		Unsupported:  linter.NonMtcProfileIDs,
		NativeMTC:    true,
		NumInstances: config.Config.Linter.Mtclint.NumGoroutines,
		Interface:    func() linter.LinterInterface { return &Mtclint{} },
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
	// TODO: Call mtclint's autodetecting entry point, once available, so that landmark-relative certificates are linted with LintLandmarkRelative.
	return convertFindings(mtclint.LintStandalone(lreq.DecodedInput, nil))
}

func convertFindings(findings []mtclint.Finding) []linter.LintingResult {
	lresults := make([]linter.LintingResult, 0, len(findings))
	for _, f := range findings {
		lres := linter.LintingResult{
			Finding: fmt.Sprintf("%s [%s, %s]", f.Message, f.Source, f.Section),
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
