package report

import (
	_ "embed"
	"encoding/json"
	"html"
	"io"
	"strings"
)

//go:embed report.html
var htmlPage string

// WriteHTML writes a self-contained HTML page for the report: no external
// assets, the report itself embedded as JSON.
func (r *Report) WriteHTML(w io.Writer) error {
	// json.Marshal escapes <, > and &, so the data cannot close its <script>.
	data, err := json.Marshal(r)
	if err != nil {
		return err
	}
	page := strings.Replace(htmlPage, "{{TITLE}}", html.EscapeString("faultline: "+r.Headline()), 1)
	page = strings.Replace(page, "{{REPORT}}", string(data), 1)
	_, err = io.WriteString(w, page)
	return err
}
