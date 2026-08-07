package sink

import "testing"

func rules(fs []Finding) map[string]bool {
	m := map[string]bool{}
	for _, f := range fs {
		m[f.RuleID] = true
	}
	return m
}

// --- AO001: LLM output reaching a dangerous sink -------------------------------

func TestPythonExecOfLLMOutputIsAO001(t *testing.T) {
	src := "out = client.chat.completions.create(model=\"m\", messages=x).choices[0].message.content\n" +
		"exec(out)\n"
	fs := ScanText("agent.py", src)
	if !rules(fs)["AO001"] {
		t.Fatalf("expected AO001 for exec() of LLM output, got %+v", fs)
	}
	if !HasBlocker(fs) {
		t.Fatalf("AO001 should be a blocker")
	}
	if fs[0].Ref != "OWASP-LLM02" {
		t.Fatalf("expected OWASP-LLM02 provenance, got %q", fs[0].Ref)
	}
}

func TestPythonSQLInterpolationIsAO001(t *testing.T) {
	src := "resp = client.responses.create(model=\"m\", input=p).output_text\n" +
		"cursor.execute(f\"SELECT * FROM t WHERE n = '{resp}'\")\n"
	fs := ScanText("db.py", src)
	if !rules(fs)["AO001"] {
		t.Fatalf("expected AO001 for SQL built from LLM output, got %+v", fs)
	}
}

func TestJSInnerHTMLFromLLMIsAO001(t *testing.T) {
	src := "const completion = (await openai.chat.completions.create(o)).choices[0].message.content;\n" +
		"el.innerHTML = completion;\n"
	fs := ScanText("ui.js", src)
	if !rules(fs)["AO001"] {
		t.Fatalf("expected AO001 for innerHTML from LLM output, got %+v", fs)
	}
}

func TestAnthropicSourceExecIsAO001(t *testing.T) {
	src := "answer = anthropic.messages.create(model=\"m\", messages=m).content[0].text\n" +
		"os.system(answer)\n"
	fs := ScanText("run.py", src)
	if !rules(fs)["AO001"] {
		t.Fatalf("expected AO001 for os.system of Anthropic output, got %+v", fs)
	}
}

func TestGoExecCommandFromLLMIsAO001(t *testing.T) {
	src := "resp := client.messages.create(req).content[0].text\n" +
		"exec.Command(\"sh\", \"-c\", resp)\n"
	fs := ScanText("main.go", src)
	if !rules(fs)["AO001"] {
		t.Fatalf("expected AO001 for exec.Command from LLM output, got %+v", fs)
	}
}

func TestPickleLoadsFromLLMIsAO001(t *testing.T) {
	src := "generated = litellm.completion(model=\"m\", messages=m).choices[0].message.content\n" +
		"obj = pickle.loads(generated)\n"
	fs := ScanText("d.py", src)
	if !rules(fs)["AO001"] {
		t.Fatalf("expected AO001 for pickle.loads of LLM output, got %+v", fs)
	}
}

// --- AO002: LLM output rendered/returned unescaped -----------------------------

func TestReturnOfLLMOutputIsAO002Warning(t *testing.T) {
	src := "resp = client.responses.create(model=\"m\", input=p).output_text\n" +
		"return resp\n"
	fs := ScanText("view.py", src)
	if !rules(fs)["AO002"] {
		t.Fatalf("expected AO002 for returning raw LLM output, got %+v", fs)
	}
	if HasBlocker(fs) {
		t.Fatalf("AO002 must be a warning, not a blocker: %+v", fs)
	}
}

// --- Negatives: the low-false-positive contract --------------------------------

func TestValidatedOutputIsClean(t *testing.T) {
	src := "out = client.chat.completions.create(o).choices[0].message.content\n" +
		"data = json.loads(out)\n" +
		"exec(json.loads(out))\n"
	fs := ScanText("safe.py", src)
	if len(fs) != 0 {
		t.Fatalf("parsed/validated LLM output must not fire, got %+v", fs)
	}
}

func TestEscapedOutputRenderIsClean(t *testing.T) {
	src := "answer = client.chat.completions.create(o).choices[0].message.content\n" +
		"safe = escape(answer)\n" +
		"return render_template(\"p.html\", body=safe)\n"
	fs := ScanText("view.py", src)
	if len(fs) != 0 {
		t.Fatalf("escaped output must not fire, got %+v", fs)
	}
}

func TestNonLLMValueIntoSinkIsClean(t *testing.T) {
	// The taint must originate from an LLM call — a plain input into exec is
	// out of scope for this tool and must not be flagged.
	src := "out = request.form.get(\"cmd\")\n" +
		"exec(out)\n"
	fs := ScanText("h.py", src)
	if len(fs) != 0 {
		t.Fatalf("non-LLM value into a sink must not fire, got %+v", fs)
	}
}

func TestSafeSinkFromLLMIsClean(t *testing.T) {
	src := "const completion = (await openai.chat.completions.create(o)).choices[0].message.content;\n" +
		"el.textContent = completion;\n"
	fs := ScanText("ui.js", src)
	if len(fs) != 0 {
		t.Fatalf("textContent is a safe sink, must not fire, got %+v", fs)
	}
}

func TestYamlSafeLoaderIsClean(t *testing.T) {
	src := "resp = client.responses.create(o).output_text\n" +
		"obj = yaml.load(resp, Loader=yaml.SafeLoader)\n"
	fs := ScanText("y.py", src)
	if len(fs) != 0 {
		t.Fatalf("yaml.load with SafeLoader must not fire, got %+v", fs)
	}
}

func TestInlineSuppression(t *testing.T) {
	src := "out = client.chat.completions.create(o).choices[0].message.content\n" +
		"exec(out)  # askance:ignore trusted internal prompt\n"
	fs := ScanText("s.py", src)
	if len(fs) != 0 {
		t.Fatalf("askance:ignore on the line should suppress, got %+v", fs)
	}
}

func TestSinkInsideCommentIsIgnored(t *testing.T) {
	src := "out = client.chat.completions.create(o).choices[0].message.content\n" +
		"# historically we did exec(out) here\n" +
		"value = 1\n"
	fs := ScanText("c.py", src)
	if len(fs) != 0 {
		t.Fatalf("a sink inside a comment should be ignored, got %+v", fs)
	}
}

func TestLineNumberIsAccurate(t *testing.T) {
	src := "a = 1\n" +
		"out = client.chat.completions.create(o).choices[0].message.content\n" +
		"exec(out)\n"
	fs := ScanText("n.py", src)
	if len(fs) == 0 || fs[0].Line != 3 {
		t.Fatalf("expected finding at line 3, got %+v", fs)
	}
}

func TestJSON(t *testing.T) {
	src := "out = client.chat.completions.create(o).choices[0].message.content\n" +
		"exec(out)\n"
	out := ToJSON(ScanText("a.py", src))
	if !contains(out, "OWASP-LLM02") || !contains(out, "AO001") {
		t.Fatalf("JSON should carry rule and ref, got %s", out)
	}
}

func contains(s, sub string) bool {
	return len(s) >= len(sub) && indexOf(s, sub) >= 0
}

func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}
