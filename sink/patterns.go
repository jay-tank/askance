package sink

import (
	"regexp"
	"strings"
)

// llmSourceRe matches the shapes that produce a value straight from an LLM call.
// It is curated deliberately — matching only the well-known provider entry points
// and their response accessors — so that a value is treated as "LLM-tainted" only
// when it genuinely originates from a model response, not from any function call.
//
//   - OpenAI:    .chat.completions.create(...) / .responses.create(...),
//     openai.ChatCompletion.create(...), .choices[0].message.content,
//     .output_text
//   - Anthropic: .messages.create(...), .content[0].text
//   - LiteLLM:   litellm.completion(...)
//
// JS/TS use the same accessors (openai.chat.completions.create, anthropic.messages.create).
var llmSourceRe = regexp.MustCompile(`(?i)` + strings.Join([]string{
	`\.chat\.completions\.create\s*\(`,
	`\.responses\.create\s*\(`,
	`openai\.ChatCompletion\.create\s*\(`,
	`\.messages\.create\s*\(`,
	`litellm\.completion\s*\(`,
	`\.choices\[0\]\.message\.content`,
	`\.output_text`,
	`\.content\[0\]\.text`,
}, "|"))

// llmVarRe matches identifier names that conventionally hold an LLM response. A
// variable is treated as LLM-tainted when its name matches AND it is assigned
// from a call (see isTaintingAssignment) — the name alone is not enough.
var llmVarRe = regexp.MustCompile(`^(?:completion|response|resp|llm_out|llm_output|answer|generated|reply|ai_\w+|gpt_\w+|llm_\w+)$`)

// assignRe captures `name = RHS`, optionally prefixed with const/let/var and
// suffixed with a semicolon. The RHS must not begin with `=`, so an equality
// test (`token == expected`) is never mistaken for an assignment.
var assignRe = regexp.MustCompile(`^\s*(?:(?:const|let|var)\s+)?([A-Za-z_$][\w$]*)\s*:?=\s*([^=].*?);?\s*$`)

// handlerRe matches a call that validates, parses, or escapes its argument. If a
// tainted value passes through one of these before (or at) the sink, askance
// treats the flow as handled and does not fire — the low-false-positive contract.
var handlerRe = regexp.MustCompile(`(?i)\b(?:escape|escapehtml|sanitize\w*|validate\w*|parse\w*|clean\w*|json\.loads|int|str|is_valid|allow_?list)\s*\(`)

// isLLMSource reports whether an expression produces a value from an LLM call.
func isLLMSource(rhs string) bool {
	return llmSourceRe.MatchString(rhs)
}

// isTaintingAssignment reports whether `name = rhs` should mark name as
// LLM-tainted: either the RHS is an LLM-source expression, or the name reads
// like an LLM response and the RHS is a call (has an open paren).
func isTaintingAssignment(name, rhs string) bool {
	if isLLMSource(rhs) {
		return true
	}
	return llmVarRe.MatchString(strings.ToLower(name)) && strings.Contains(rhs, "(")
}

// isHandled reports whether the sink argument region routes the tainted value
// through a validate/parse/escape/sanitize call first.
func isHandled(region string) bool {
	return handlerRe.MatchString(region)
}

// sinkSpec is one dangerous destination. kind drives the message and fix; when
// stringBuilt is set, the sink fires only if the argument is string-built
// (an f-string, concatenation, %-format, .format(), or fmt.Sprintf) — the shape
// that turns a value into executable SQL rather than a bound parameter.
type sinkSpec struct {
	re          *regexp.Regexp
	kind        string
	stringBuilt bool
}

// ao001Sinks are the dangerous sinks: LLM output reaching any of these is a
// blocker (RCE, SQLi, XSS, path traversal, or unsafe deserialization).
var ao001Sinks = []sinkSpec{
	{regexp.MustCompile(`\beval\s*\(`), "rce", false},
	{regexp.MustCompile(`\bexec\s*\(`), "rce", false},
	{regexp.MustCompile(`os\.system\s*\(`), "rce", false},
	{regexp.MustCompile(`subprocess\.(?:run|call|Popen|check_output)\s*\(`), "rce", false},
	{regexp.MustCompile(`new\s+Function\s*\(`), "rce", false},
	{regexp.MustCompile(`child_process\.exec(?:Sync)?\s*\(`), "rce", false},
	{regexp.MustCompile(`exec\.Command\s*\(`), "rce", false},
	{regexp.MustCompile(`pickle\.loads\s*\(`), "deser", false},
	{regexp.MustCompile(`yaml\.load\s*\(`), "deser", false},
	{regexp.MustCompile(`\.execute\s*\(`), "sqli", true},
	{regexp.MustCompile(`db\.Query\s*\(`), "sqli", true},
	{regexp.MustCompile(`render_template_string\s*\(`), "xss", false},
	{regexp.MustCompile(`\.innerHTML\s*=`), "xss", false},
	{regexp.MustCompile(`dangerouslySetInnerHTML`), "xss", false},
	{regexp.MustCompile(`v-html`), "xss", false},
	{regexp.MustCompile(`template\.HTML\s*\(`), "xss", false},
	{regexp.MustCompile(`\bopen\s*\(`), "traversal", false},
	{regexp.MustCompile(`os\.path\.join\s*\(`), "traversal", false},
}

// ao002Renders are the "handed to a user without escaping" destinations: LLM
// output returned to an HTTP response or rendered to a template. A warning.
var ao002Renders = []*regexp.Regexp{
	regexp.MustCompile(`^\s*return\b`),
	regexp.MustCompile(`res\.send\s*\(`),
	regexp.MustCompile(`res\.write\s*\(`),
	regexp.MustCompile(`res\.end\s*\(`),
	regexp.MustCompile(`render_template\s*\(`),
	regexp.MustCompile(`\brender\s*\(`),
}

// stringBuiltRe flags an argument that is assembled as a string rather than
// passed as a bound parameter — the precondition for SQL injection.
var stringBuiltRe = regexp.MustCompile("f\"|f'|fmt\\.Sprintf|\\.format\\s*\\(|\\+|%|`")

// messageFor renders the human-readable explanation for a sink kind.
func messageFor(kind, varName string) string {
	switch kind {
	case "rce":
		return "LLM output (" + varName + ") flows into a code/command execution sink — remote code execution (Insecure Output Handling)."
	case "sqli":
		return "LLM output (" + varName + ") is string-built into a SQL query — SQL injection (Insecure Output Handling)."
	case "xss":
		return "LLM output (" + varName + ") is rendered as raw HTML — cross-site scripting (Insecure Output Handling)."
	case "traversal":
		return "LLM output (" + varName + ") is used as a filesystem path — path traversal (Insecure Output Handling)."
	case "deser":
		return "LLM output (" + varName + ") is deserialized unsafely — object injection (Insecure Output Handling)."
	default:
		return "LLM output (" + varName + ") reaches a dangerous sink (Insecure Output Handling)."
	}
}

// hintFor maps a sink kind to the remediation guidance.
func hintFor(kind string) string {
	switch kind {
	case "rce":
		return "Never pass model output to eval/exec/os.system/subprocess/Function; map it to a fixed allow-list of actions instead."
	case "sqli":
		return "Use parameterized queries / bound parameters; never interpolate model output into SQL."
	case "xss":
		return "Escape the output or use textContent / auto-escaping templates; never innerHTML / dangerouslySetInnerHTML / v-html with raw model text."
	case "traversal":
		return "Resolve against a fixed base directory and validate the result; never open a model-controlled path."
	case "deser":
		return "Parse with json / a safe loader (yaml.safe_load); never pickle.loads / yaml.load model output."
	default:
		return "Validate, parse, or escape model output before it reaches a sink."
	}
}
