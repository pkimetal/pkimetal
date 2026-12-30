package request

import (
	"context"
	"encoding/pem"
	"fmt"
	"html"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/pkimetal/pkimetal/config"
	"github.com/pkimetal/pkimetal/health"
	"github.com/pkimetal/pkimetal/linter"
	"github.com/pkimetal/pkimetal/logger"
	"github.com/pkimetal/pkimetal/utils"

	json "github.com/goccy/go-json"
	"github.com/valyala/fasthttp"
	"github.com/zmap/zcrypto/x509"

	"go.uber.org/zap"
)

type RequestInfo struct {
	endpoint        Endpoint
	profileId       linter.ProfileId
	minimumSeverity linter.SeverityLevel
	// Input(s), in various original/processed forms.
	b64Input     []byte // PEM or base64-encoded string.
	decodedInput []byte
	cert         *x509.Certificate
	// The original Merkle Tree Certificate or TBSCertificateLogEntry, if any; the fields above then hold the certificate that it was converted to (with a dummy key, if the input's key is ML-DSA).
	mtcForm  linter.MTCForm
	mtcInput []byte
	mtcCert  *x509.Certificate
	// The certificate converted from an MTC with an ML-DSA key, keeping that key.
	realKeyInput []byte
	realKeyCert  *x509.Certificate
	// The parts of a certificate input that are parsed without zcrypto.
	certInfo *certInfo
	// If zcrypto could not parse the certificate input: its error, whether a dummy key fixed it, and if so, the certificate with the dummy key.
	parseError    error
	parseFailure  linter.CertParseFailure
	dummyKeyInput []byte
	dummyKeyCert  *x509.Certificate
}

type LintResult struct {
	Linter   string
	Finding  string
	Field    string `json:"Field,omitempty"`
	Code     string `json:"Code,omitempty"`
	Severity string
}

func getResponseFormat(fhctx *fasthttp.RequestCtx) config.ResponseFormat {
	if f := paramS(fhctx, "format"); f != "" {
		return config.ParseResponseFormat(f)
	} else {
		switch utils.B2S(fhctx.Request.Header.Peek("Accept")) {
		case "text/html":
			return config.RESPONSEFORMAT_HTML
		case "application/json":
			return config.RESPONSEFORMAT_JSON
		case "text/plain":
			return config.RESPONSEFORMAT_TEXT
		}
	}

	return config.DefaultResponseFormat
}

func POST(fhctx *fasthttp.RequestCtx, path string) int {
	status := fasthttp.StatusBadRequest

	ctxWithDeadline, cancel := context.WithDeadline(context.Background(), fhctx.Time().Add(time.Duration(config.Config.Server.RequestTimeout)))
	defer cancel()

	doneChan := make(chan int, 1)
	go func() {
		var ri RequestInfo
		var err error
		var ok bool
		var responseFormat config.ResponseFormat
		var errorMessage string
		var lrespFiltered []LintResult
		if !ri.GetPOSTEndpoint(path) {
			status = fasthttp.StatusNotFound
			logger.SetDetails(fhctx, zap.InfoLevel, "Invalid endpoint", nil, nil)
		} else if responseFormat = getResponseFormat(fhctx); responseFormat == -1 {
			errorMessage = "Unrecognised response format"
		} else if requestBody := fhctx.Request.Body(); len(requestBody) == 0 {
			errorMessage = "Empty request body"
		} else if err = ri.GetInput(fhctx); err != nil {
			errorMessage = "Unrecognised input"
		} else if n := max(findOversizedInteger(ri.decodedInput, config.Config.Linter.MaxIntegerBits), findOversizedInteger(ri.mtcInput, config.Config.Linter.MaxIntegerBits)); n > 0 {
			errorMessage = fmt.Sprintf("Input contains a %d-bit INTEGER, which exceeds the %d-bit limit", n, config.Config.Linter.MaxIntegerBits)
		} else if !ri.GetProfile(paramS(fhctx, "profile")) {
			errorMessage = "Unrecognised profile"
		} else if !ri.ProfileMatchesEndpoint() {
			errorMessage = "Profile not applicable to this endpoint"
		} else if err = ri.convertMTCCertificate(); err != nil {
			errorMessage = "Unable to convert Merkle Tree Certificate"
		} else if ri.minimumSeverity, ok = linter.Severity[paramS(fhctx, "severity")]; !ok {
			errorMessage = "Unrecognised severity"
		} else {
			// Construct the linting request.
			lreq := linter.LintingRequest{
				Ctx:          ctxWithDeadline,
				B64Input:     utils.B2S(ri.b64Input),
				DecodedInput: ri.decodedInput,
				Cert:         ri.cert,
				ProfileId:    ri.profileId,
				QueuedAt:     time.Now(),
				RespChannel:  make(chan linter.LintingResult),
			}

			// Determine the versions of the input that the linters can be sent.
			mldsaAlgorithm := ri.inputMLDSAAlgorithmName()
			in := linter.RequestInput{ProfileId: ri.profileId, MTCForm: ri.mtcForm, KeyIsMLDSA: mldsaAlgorithm != "", ParseFailure: ri.parseFailure}
			variants := ri.inputVariants(lreq)

			// Send the linting request to (one of) each linter's backend(s), for each linter that is both available and applicable.
			var lresp []linter.LintingResult
			nlresp := 0
			for _, l := range linter.Linters {
				variant, reason := selectInput(l, in, variants)
				if isApplicable := variant != linter.INPUT_NONE; isApplicable && (l.NumInstances > 0) {
					l.ReqChannel <- variants[variant]
					nlresp++
				} else {
					applicable := fmt.Sprintf("%t", isApplicable)
					if reason != "" {
						applicable += " (" + reason + ")"
					}
					lresp = append(lresp, linter.LintingResult{
						LinterName: l.Name,
						Severity:   linter.SEVERITY_META,
						Finding:    fmt.Sprintf("%s: Not used [Available:%t, Applicable:%s]", l.Name, (l.NumInstances > 0), applicable),
					})
				}
			}

			// The profiles belong to pkimetal, so pkimetal reports a subject public key algorithm that the profile does not permit.
			lresp = append(lresp, keyAlgorithmFindings(ri.profileId, mldsaAlgorithm)...)
			lresp = append(lresp, ri.parseErrorFindings()...)

			// Wait for all of the used linters to finish writing results to the
			// response channel, or for the request deadline to be exceeded.
			for nlresp > 0 {
				select {
				case resp := <-lreq.RespChannel:
					if resp.LinterName == linter.PKIMETAL_NAME && resp.Finding == linter.PKIMETAL_ENDOFRESULTS {
						nlresp--
					} else {
						lresp = append(lresp, resp)
					}
				case <-ctxWithDeadline.Done():
					// The linter backends observe the same deadline and will stop
					// writing to the response channel, so abandon the wait.
					nlresp = 0
				}
			}

			sortResults(lresp)

			// Prepend a meta result with the selected profile and the pkimetal version.
			lresp = append([]linter.LintingResult{{
				LinterName: linter.PKIMETAL_NAME,
				Severity:   linter.SEVERITY_META,
				Finding:    fmt.Sprintf("Profile: %s; Version: %s", linter.AllProfiles[lreq.ProfileId].Name, linter.VersionString(config.PkimetalVersion)),
			}}, lresp...)

			// Filter out results that are below the requested minimum severity level.
			for _, lres := range lresp {
				if lres.Severity >= ri.minimumSeverity {
					lrespFiltered = append(lrespFiltered, LintResult{
						Linter:   lres.LinterName,
						Finding:  lres.Finding,
						Field:    lres.Field,
						Code:     lres.Code,
						Severity: linter.SeverityString[lres.Severity],
					})
				}
			}
		}

		if errorMessage == "" {
			logger.SetDetails(fhctx, zap.InfoLevel, "Linting Request", nil, []zap.Field{
				zap.Int("num_results", len(lrespFiltered)),
			})
		} else {
			logger.SetDetails(fhctx, zap.InfoLevel, "Linting Request with Error", fmt.Errorf("%s", errorMessage), []zap.Field{
				zap.Error(err),
			})
			lrespFiltered = append(lrespFiltered, LintResult{
				Linter:   linter.PKIMETAL_NAME,
				Finding:  errorMessage,
				Severity: linter.SeverityString[linter.SEVERITY_FATAL],
			})
		}

		// Add Cross-Origin Resource Sharing (CORS) response header.
		fhctx.Response.Header.Set("Access-Control-Allow-Origin", "*")

		// Send response.
		switch responseFormat {
		case config.RESPONSEFORMAT_HTML:
			status = sendHTMLResponse(fhctx, lrespFiltered)
		case config.RESPONSEFORMAT_JSON:
			status = sendJSONResponse(fhctx, lrespFiltered)
		case config.RESPONSEFORMAT_TEXT:
			status = sendTEXTResponse(fhctx, lrespFiltered)
		}
		fhctx.SetStatusCode(status)
		doneChan <- status
	}()

	return health.CompleteRequest(ctxWithDeadline, doneChan)
}

// sortResults sorts linting results by linter name (with pkimetal's own findings first), then severity (most severe first), then finding description.
func sortResults(lresp []linter.LintingResult) {
	sort.SliceStable(lresp, func(i, j int) bool {
		if iIsPkimetal, jIsPkimetal := lresp[i].LinterName == linter.PKIMETAL_NAME, lresp[j].LinterName == linter.PKIMETAL_NAME; iIsPkimetal != jIsPkimetal {
			return iIsPkimetal
		} else if lresp[i].LinterName != lresp[j].LinterName {
			return lresp[i].LinterName < lresp[j].LinterName
		} else if lresp[i].Severity != lresp[j].Severity {
			return lresp[i].Severity > lresp[j].Severity
		} else {
			return lresp[i].Finding < lresp[j].Finding
		}
	})
}

// inputVariants returns the versions of the input that the linters can be sent, each based on lreq (which holds the input as submitted, or as converted from an MTC), and each with a description for the linters' meta findings.
func (ri *RequestInfo) inputVariants(lreq linter.LintingRequest) map[linter.InputVariant]linter.LintingRequest {
	isTBS := ri.endpoint == ENDPOINT_LINTTBSCERT || ri.endpoint == ENDPOINT_LINTTBSCRL || ri.endpoint == ENDPOINT_LINTTBSOCSP
	var source string
	switch ri.mtcForm {
	case linter.MTCFORM_CERTIFICATE:
		source = "converted from Merkle Tree Certificate"
	case linter.MTCFORM_TBSCERTENTRY:
		source = "converted from TBSCertificateLogEntry"
	}
	if ri.mtcInput == nil {
		lreq.InputDescription = describeInput("as submitted", isTBS, false)
	} else {
		// A TBSCertificateLogEntry only has a hash of the key, and an ML-DSA key is replaced when converting an MTC.
		lreq.InputDescription = describeInput(source, false, ri.mtcForm == linter.MTCFORM_TBSCERTENTRY || ri.inputMLDSAAlgorithmName() != "")
	}

	variants := map[linter.InputVariant]linter.LintingRequest{linter.INPUT_DUMMYKEY: lreq, linter.INPUT_REALKEY: lreq}
	if ri.mtcInput == nil {
		variants[linter.INPUT_ORIGINAL] = lreq
	} else {
		lreqOriginal := lreq
		lreqOriginal.B64Input = ri.mtcB64Input()
		lreqOriginal.DecodedInput = ri.mtcInput
		lreqOriginal.Cert = ri.mtcCert
		lreqOriginal.MTCForm = ri.mtcForm
		lreqOriginal.InputDescription = "as submitted"
		variants[linter.INPUT_ORIGINAL] = lreqOriginal
	}
	if ri.realKeyInput != nil {
		lreqRealKey := lreq
		lreqRealKey.B64Input = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ri.realKeyInput}))
		lreqRealKey.DecodedInput = ri.realKeyInput
		lreqRealKey.Cert = ri.realKeyCert
		lreqRealKey.InputDescription = source
		variants[linter.INPUT_REALKEY] = lreqRealKey
	}
	if ri.dummyKeyInput != nil {
		lreqDummyKey := lreq
		lreqDummyKey.B64Input = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ri.dummyKeyInput}))
		lreqDummyKey.DecodedInput = ri.dummyKeyInput
		lreqDummyKey.Cert = ri.dummyKeyCert
		if ri.mtcInput == nil {
			lreqDummyKey.InputDescription = describeInput("as submitted", isTBS, true)
		} else {
			lreqDummyKey.InputDescription = describeInput(source, false, true)
		}
		variants[linter.INPUT_DUMMYKEY] = lreqDummyKey
	}
	return variants
}

// describeInput describes a version of the input, e.g. "as submitted, with a dummy signature and key".
func describeInput(source string, dummySignature, dummyKey bool) string {
	var dummies []string
	if dummySignature {
		dummies = append(dummies, "signature")
	}
	if dummyKey {
		dummies = append(dummies, "key")
	}
	if len(dummies) == 0 {
		return source
	}
	return source + ", with a dummy " + strings.Join(dummies, " and ")
}

// selectInput determines which version of the input a linter is sent, or why the linter is not applicable.
func selectInput(l *linter.Linter, in linter.RequestInput, variants map[linter.InputVariant]linter.LintingRequest) (linter.InputVariant, string) {
	if !l.SupportsProfile(in.ProfileId) {
		return linter.INPUT_NONE, ""
	}
	variant, reason := l.SelectInput(in)
	// Never send a linter that reads the zcrypto-parsed certificate a certificate request without one.  (Cert is always nil for a CRL or OCSP response, which such a linter lints from the raw input.)
	if variant != linter.INPUT_NONE && l.UsesParsedCert && variants[variant].Cert == nil && !slices.Contains(linter.NonCertificateProfileIDs, in.ProfileId) {
		return linter.INPUT_NONE, linter.CertificateNotParsed
	}
	return variant, reason
}

func paramS(fhctx *fasthttp.RequestCtx, name string) string {
	return utils.B2S(paramB(fhctx, name))
}

func paramB(fhctx *fasthttp.RequestCtx, name string) []byte {
	if arg := fhctx.PostArgs().Peek(name); len(arg) > 0 {
		return arg
	} else if arg = fhctx.QueryArgs().Peek(name); len(arg) > 0 {
		return arg
	} else if form, err := fhctx.MultipartForm(); err == nil {
		if s := form.Value[name]; len(s) > 0 {
			return utils.S2B(s[0])
		}
	}

	return nil
}

func sendHTMLResponse(fhctx *fasthttp.RequestCtx, lrespFiltered []LintResult) int {
	// Encode and send the results as an HTML webpage.
	fhctx.SetContentType("text/html; charset=UTF-8")

	var response strings.Builder
	response.WriteString(`<!DOCTYPE HTML>
	<HTML>
	<HEAD>
	  <META http-equiv="Content-Type" content="text/html; charset=UTF-8">
	  <TITLE>pkimetal | PKI Meta-Linter</TITLE>
	  <LINK href="//fonts.googleapis.com/css?family=Roboto+Mono|Roboto:400,400i,700,700i" rel="stylesheet">
	  <STYLE type="text/css">
		table {
		  border-collapse: collapse;
		  color: #222222;
		  font: 12pt Roboto, sans-serif;
		  margin: auto
		}
		td, th {
		  padding: 3px 10px
		}
	  </STYLE>
	</HEAD>
	<BODY>
	  <TABLE>
		<TR>
		  <TH>Linter</TH>
		  <TH>Severity</TH>
		  <TH>Finding</TH>
		  <TH>Field</TH>
		  <TH>Code</TH>
		</TR>`)
	if len(lrespFiltered) == 0 {
		response.WriteString(`
		<TR><TD colspan="3" align="center">No findings</TD></TR>`)
	} else {
		for _, lres := range lrespFiltered {
			style := ""
			switch lres.Severity {
			case linter.SEVERITYSTRING_META:
				style = "color:#015258"
			case linter.SEVERITYSTRING_DEBUG:
				style = "background-color:#FAFAFA;color:#AAAAAA"
			case linter.SEVERITYSTRING_INFO:
				style = "background-color:#EFEFEF;color:#222222"
			case linter.SEVERITYSTRING_NOTICE:
				style = "background-color:#FFFFDF;color:#606000"
			case linter.SEVERITYSTRING_WARNING:
				style = "background-color:#FFEFDF;color:#DF6000"
			case linter.SEVERITYSTRING_ERROR:
				style = "background-color:#FFDFDF;color:#CC0000;font-weight:bold"
			case linter.SEVERITYSTRING_BUG, linter.SEVERITYSTRING_FATAL:
				style = "background-color:#0000AA;color:#FFFFFF;font-weight:bold"
			}
			response.WriteString(`
		<TR style="` + style + `">
		  <TD>` + html.EscapeString(lres.Linter) + `</TD>
		  <TD>` + html.EscapeString(strings.ToUpper(lres.Severity)) + `</TD>
		  <TD>` + html.EscapeString(lres.Finding) + `</TD>
		  <TD>` + html.EscapeString(lres.Field) + `</TD>
		  <TD>` + html.EscapeString(lres.Code) + `</TD>
		</TR>`)
		}
	}
	response.WriteString(`
	  </TABLE>
	</BODY>
	</HTML>
	`)

	fhctx.SetBodyString(response.String())

	return fasthttp.StatusOK
}

func sendJSONResponse(fhctx *fasthttp.RequestCtx, lrespFiltered []LintResult) int {
	// Encode and send the results as JSON.
	fhctx.SetContentType("application/json; charset=UTF-8")

	if len(lrespFiltered) == 0 {
		// The JSON encoder would emit "null", but we want to return an empty array.
		fhctx.SetBodyString("[]")
	} else {
		j := json.NewEncoder(fhctx)
		j.SetEscapeHTML(false)
		if config.Config.Response.JsonPrettyPrint {
			j.SetIndent("", "  ")
		}
		if err := j.Encode(lrespFiltered); err != nil {
			logger.SetDetails(fhctx, zap.ErrorLevel, "Failed to encode JSON", nil, nil)
		}
	}

	return fasthttp.StatusOK
}

func sendTEXTResponse(fhctx *fasthttp.RequestCtx, lrespFiltered []LintResult) int {
	// Encode and send the results as tab-separated plain text.
	fhctx.SetContentType("text/plain; charset=UTF-8")

	var response strings.Builder
	for _, lres := range lrespFiltered {
		finding := lres.Finding
		if lres.Field != "" {
			finding += " [" + lres.Field + "]"
		}
		response.WriteString(fmt.Sprintf("%s\t%s\t%s\n", lres.Linter, strings.ToUpper(lres.Severity), finding))
	}

	fhctx.SetBodyString(response.String())

	return fasthttp.StatusOK
}
