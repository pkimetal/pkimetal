package mtclint

import (
	"testing"

	"github.com/pkimetal/pkimetal/linter"

	"github.com/mtc-kit/mtclint"
)

func TestConvertFindings_Severity(t *testing.T) {
	cases := map[mtclint.Severity]linter.SeverityLevel{
		mtclint.Info:         linter.SEVERITY_INFO,
		mtclint.Notice:       linter.SEVERITY_NOTICE,
		mtclint.Warning:      linter.SEVERITY_WARNING,
		mtclint.Error:        linter.SEVERITY_ERROR,
		mtclint.Severity(99): linter.SEVERITY_FATAL,
	}
	for in, want := range cases {
		got := convertFindings([]mtclint.Finding{{Severity: in, Source: mtclint.SourceMTC, Section: "Log Entries", Message: "m"}})
		if len(got) != 1 || got[0].Severity != want {
			t.Errorf("severity %d: got %+v, want severity %d", in, got, want)
		}
	}
}
