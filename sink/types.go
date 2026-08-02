package sink

// Severity ranks a finding. Blockers fail the gate; warnings fail only under
// --strict. askance emits two rules: AO001 (a blocker — LLM output reaching a
// dangerous sink) and AO002 (a warning — LLM output returned/rendered unescaped).
type Severity int

const (
	Warning Severity = iota
	Blocker
)

func (s Severity) String() string {
	if s == Blocker {
		return "blocker"
	}
	return "warning"
}

// Finding is one insecure-output-handling issue askance found. Findings are
// line-scoped: they point at the exact sink, name the LLM-tainted value that
// reached it, and carry a fix hint plus OWASP provenance (LLM02).
type Finding struct {
	RuleID  string
	Sev     Severity
	File    string
	Line    int
	Col     int
	Match   string // the offending statement, e.g. `exec(out)`
	Message string
	Hint    string
	Ref     string // OWASP category, e.g. "OWASP-LLM02"
}

// HasBlocker reports whether any finding is a blocker.
func HasBlocker(findings []Finding) bool {
	for _, f := range findings {
		if f.Sev == Blocker {
			return true
		}
	}
	return false
}
