package sink

import (
	"encoding/json"
	"fmt"
	"strings"
)

// RenderText produces the human-readable report.
func RenderText(findings []Finding, color bool) string {
	paint := func(s, code string) string {
		if !color {
			return s
		}
		return fmt.Sprintf("\x1b[%sm%s\x1b[0m", code, s)
	}

	var b strings.Builder
	if len(findings) == 0 {
		b.WriteString(fmt.Sprintf("\n%s askance: no insecure LLM-output handling found.\n\n", paint("✓", "32")))
		return b.String()
	}

	var blockers, warnings []Finding
	for _, f := range findings {
		if f.Sev == Blocker {
			blockers = append(blockers, f)
		} else {
			warnings = append(warnings, f)
		}
	}

	writeGroup := func(title, col string, items []Finding) {
		if len(items) == 0 {
			return
		}
		b.WriteString(fmt.Sprintf("\n%s %d %s:\n", paint("●", col), len(items), title))
		for _, f := range items {
			b.WriteString(fmt.Sprintf(
				"  %s  %s\n      %s\n      %s\n",
				paint(fmt.Sprintf("%s:%d:%d", f.File, f.Line, f.Col), "1"),
				paint(f.Message, col),
				paint("↳ "+f.Hint, "90"),
				paint("["+f.RuleID+" · "+f.Ref+"]", "90"),
			))
		}
	}

	writeGroup("insecure LLM-output sink(s)", "31", blockers)
	writeGroup("unescaped LLM-output warning(s)", "33", warnings)

	b.WriteString(fmt.Sprintf(
		"\n%d blocker%s · %d warning%s\n\n",
		len(blockers), plural(len(blockers)), len(warnings), plural(len(warnings)),
	))
	return b.String()
}

func plural(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}

// ToJSON produces machine-readable output.
func ToJSON(findings []Finding) string {
	type jf struct {
		Rule     string `json:"rule"`
		Severity string `json:"severity"`
		File     string `json:"file"`
		Line     int    `json:"line"`
		Col      int    `json:"col"`
		Match    string `json:"match"`
		Message  string `json:"message"`
		Hint     string `json:"hint"`
		Ref      string `json:"ref"`
	}
	items := make([]jf, 0, len(findings))
	blockers := 0
	for _, f := range findings {
		if f.Sev == Blocker {
			blockers++
		}
		items = append(items, jf{f.RuleID, f.Sev.String(), f.File, f.Line, f.Col, f.Match, f.Message, f.Hint, f.Ref})
	}
	out, err := json.MarshalIndent(map[string]any{
		"total":    len(findings),
		"blockers": blockers,
		"warnings": len(findings) - blockers,
		"findings": items,
	}, "", "  ")
	if err != nil {
		return "{}"
	}
	return string(out)
}
