package linter

import (
	"os"
	"path/filepath"
	"regexp"
	"testing"
)

// Every linter whose handler reads LintingRequest.Cert must declare UsesParsedCert, so that it is never sent a request without a zcrypto-parsed certificate; and no other linter should declare it, so that it is not needlessly skipped.
func TestUsesParsedCertMatchesHandlers(t *testing.T) {
	handlers, err := filepath.Glob(filepath.Join("*", "handler.go"))
	if err != nil || len(handlers) == 0 {
		t.Fatalf("no linter handlers found: %v", err)
	}
	readsCert := regexp.MustCompile(`\b(lreq|request)\.Cert\b`)
	declares := regexp.MustCompile(`UsesParsedCert:\s*true`)
	for _, handler := range handlers {
		source, err := os.ReadFile(handler)
		if err != nil {
			t.Fatal(err)
		}
		if reads, declared := readsCert.Match(source), declares.Match(source); reads != declared {
			t.Errorf("%s: reads LintingRequest.Cert = %t, but UsesParsedCert = %t", handler, reads, declared)
		}
	}
}
