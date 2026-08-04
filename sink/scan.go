package sink

import (
	"os"
	"path/filepath"
	"strings"
)

var skipDirs = map[string]bool{
	".git": true, "node_modules": true, "vendor": true, "target": true,
	"dist": true, "build": true, ".venv": true, "venv": true, "__pycache__": true,
}

// codeExts limits scanning to the languages askance understands.
var codeExts = map[string]bool{
	".py": true, ".js": true, ".ts": true, ".jsx": true, ".tsx": true, ".go": true,
}

const maxFileBytes = 2 << 20 // 2 MiB

// suppressToken, on a sink's line, disables findings for that line.
const suppressToken = "askance:ignore"

// taintWindow bounds how far a tainted assignment reaches: a sink fires only if
// the LLM-tainted value was assigned within this many lines above it. This keeps
// the heuristic honest — it is a line/window approximation of data-flow, not a
// full inter-procedural analysis.
const taintWindow = 40

// Scan walks a file or directory and returns all findings.
func Scan(root string, ignores []string) ([]Finding, error) {
	info, err := os.Stat(root)
	if err != nil {
		return nil, err
	}
	var findings []Finding
	if !info.IsDir() {
		return scanFile(root, ignores), nil
	}
	err = filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return nil // skip unreadable entries
		}
		if d.IsDir() {
			if skipDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		findings = append(findings, scanFile(path, ignores)...)
		return nil
	})
	return findings, err
}

func scanFile(path string, ignores []string) []Finding {
	lower := strings.ToLower(filepath.ToSlash(path))
	for _, ig := range ignores {
		if ig != "" && strings.Contains(lower, strings.ToLower(ig)) {
			return nil
		}
	}
	ext := filepath.Ext(lower)
	if !codeExts[ext] {
		return nil
	}
	if fi, err := os.Stat(path); err != nil || fi.Size() > maxFileBytes {
		return nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	return analyze(path, string(data))
}

// ScanText runs the analysis on an in-memory body (used by tests and callers
// that already hold the content). The name's extension selects comment syntax.
func ScanText(name, text string) []Finding {
	return analyze(name, text)
}

// analyze is the core, line/window-scoped taint detection. Pure: no I/O.
//
// It makes a single forward pass. On each line it (1) checks whether an
// LLM-tainted value reaches a dangerous sink (AO001) or an unescaped
// return/render (AO002), then (2) records any new taint the line introduces.
// Taint is tracked per simple variable name with the line it was assigned; a
// sink consults only taints assigned within taintWindow lines above it.
func analyze(name, content string) []Finding {
	ext := strings.ToLower(filepath.Ext(name))
	lines := strings.Split(content, "\n")

	tainted := map[string]int{} // var name -> line index where it was tainted
	var out []Finding

	for i, raw := range lines {
		if strings.Contains(strings.ToLower(raw), suppressToken) {
			continue // inline suppression for this line
		}
		code := stripComment(raw, ext)

		// (1) Does an LLM-tainted value reach a dangerous sink on this line?
		if f, ok := detectAO001(name, code, i, tainted); ok {
			out = append(out, f)
		} else if f, ok := detectAO002(name, code, i, tainted); ok {
			out = append(out, f)
		}

		// (2) Record any taint this line introduces.
		if m := assignRe.FindStringSubmatch(code); m != nil {
			nameVar, rhs := m[1], m[2]
			if isTaintingAssignment(nameVar, rhs) {
				tainted[nameVar] = i
			}
		}
	}
	return out
}

// detectAO001 fires when a tainted value reaches a dangerous sink and is not
// first routed through a validate/parse/escape/sanitize call.
func detectAO001(name, code string, i int, tainted map[string]int) (Finding, bool) {
	for _, s := range ao001Sinks {
		loc := s.re.FindStringIndex(code)
		if loc == nil {
			continue
		}
		// yaml.load(..., Loader=SafeLoader) is the safe form.
		if s.kind == "deser" && strings.Contains(code, "SafeLoader") {
			continue
		}
		region := code[loc[0]:]
		v, ok := taintedVarInRegion(region, i, tainted)
		if !ok {
			continue
		}
		if s.stringBuilt && !stringBuiltRe.MatchString(region) {
			continue
		}
		if isHandled(region) {
			continue // validated/parsed/escaped before the sink
		}
		return Finding{
			RuleID:  "AO001",
			Sev:     Blocker,
			File:    name,
			Line:    i + 1,
			Col:     loc[0] + 1,
			Match:   strings.TrimSpace(code),
			Message: messageFor(s.kind, v),
			Hint:    hintFor(s.kind),
			Ref:     "OWASP-LLM02",
		}, true
	}
	return Finding{}, false
}

// detectAO002 fires when a tainted value is returned to an HTTP response or
// rendered to a template without being escaped first.
func detectAO002(name, code string, i int, tainted map[string]int) (Finding, bool) {
	for _, re := range ao002Renders {
		loc := re.FindStringIndex(code)
		if loc == nil {
			continue
		}
		region := code[loc[0]:]
		v, ok := taintedVarInRegion(region, i, tainted)
		if !ok {
			continue
		}
		if isHandled(region) {
			continue // escaped/validated before it reaches the user
		}
		return Finding{
			RuleID:  "AO002",
			Sev:     Warning,
			File:    name,
			Line:    i + 1,
			Col:     loc[0] + 1,
			Match:   strings.TrimSpace(code),
			Message: "LLM output (" + v + ") is returned/rendered to the user without escaping (Insecure Output Handling).",
			Hint:    "HTML-escape or validate model output before returning it in a response or template.",
			Ref:     "OWASP-LLM02",
		}, true
	}
	return Finding{}, false
}

// taintedVarInRegion reports the first tainted variable (assigned within the
// window and at or above line i) that appears as a whole word in region.
func taintedVarInRegion(region string, i int, tainted map[string]int) (string, bool) {
	for v, ln := range tainted {
		if ln > i || ln < i-taintWindow {
			continue
		}
		if wordIndex(region, v) >= 0 {
			return v, true
		}
	}
	return "", false
}

// wordIndex returns the index of the first whole-word occurrence of v in s, or
// -1. A whole word is bounded by a non-identifier character on both sides.
func wordIndex(s, v string) int {
	if v == "" {
		return -1
	}
	from := 0
	for {
		idx := strings.Index(s[from:], v)
		if idx < 0 {
			return -1
		}
		start := from + idx
		end := start + len(v)
		beforeOK := start == 0 || !isIdentChar(s[start-1])
		afterOK := end == len(s) || !isIdentChar(s[end])
		if beforeOK && afterOK {
			return start
		}
		from = start + 1
		if from >= len(s) {
			return -1
		}
	}
}

func isIdentChar(b byte) bool {
	return b == '_' || b == '$' ||
		(b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9')
}

// stripComment drops a trailing line comment so a sink inside a comment is not
// analyzed. Conservative and quote-unaware, which suits this line-scoped scan.
func stripComment(line, ext string) string {
	markers := []string{"//"}
	switch ext {
	case ".py":
		markers = []string{"#"}
	}
	res := line
	for _, mk := range markers {
		if idx := strings.Index(res, mk); idx >= 0 {
			res = res[:idx]
		}
	}
	return res
}

// LoadIgnores reads a .askanceignore file (one path-substring per line, # comments).
func LoadIgnores(path string) []string {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var out []string
	for _, ln := range strings.Split(string(data), "\n") {
		ln = strings.TrimSpace(ln)
		if ln != "" && !strings.HasPrefix(ln, "#") {
			out = append(out, ln)
		}
	}
	return out
}
