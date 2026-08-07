package main

import (
	"os"
	"path/filepath"
	"testing"
)

const llmExec = "out = client.chat.completions.create(model=\"m\", messages=x).choices[0].message.content\nexec(out)\n"

func TestRunCleanTree(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "ok.py"),
		[]byte("out = client.chat.completions.create(o).choices[0].message.content\ndata = json.loads(out)\n"), 0o644)
	if code := run([]string{dir, "--no-color"}); code != 0 {
		t.Fatalf("clean tree should exit 0, got %d", code)
	}
}

func TestRunLLMSinkExitsOne(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "bad.py"), []byte(llmExec), 0o644)
	if code := run([]string{dir, "--no-color"}); code != 1 {
		t.Fatalf("LLM output into a sink should exit 1, got %d", code)
	}
}

func TestRunJSON(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "bad.js"),
		[]byte("const completion = (await openai.chat.completions.create(o)).choices[0].message.content;\nel.innerHTML = completion;\n"), 0o644)
	if code := run([]string{dir, "--json"}); code != 1 {
		t.Fatalf("expected exit 1, got %d", code)
	}
}

func TestRunUnknownFlag(t *testing.T) {
	if code := run([]string{"--nope"}); code != 2 {
		t.Fatalf("unknown flag should exit 2, got %d", code)
	}
}

func TestRunMissingPath(t *testing.T) {
	if code := run([]string{"/no/such/path/xyz"}); code != 2 {
		t.Fatalf("missing path should exit 2, got %d", code)
	}
}

func TestVersionAndHelp(t *testing.T) {
	if code := run([]string{"--version"}); code != 0 {
		t.Fatalf("--version should exit 0, got %d", code)
	}
	if code := run([]string{"--help"}); code != 0 {
		t.Fatalf("--help should exit 0, got %d", code)
	}
}

func TestRunIgnoreFile(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "bad.py"), []byte(llmExec), 0o644)
	os.WriteFile(filepath.Join(dir, ".askanceignore"), []byte("bad.py\n"), 0o644)
	if code := run([]string{dir, "--no-color"}); code != 0 {
		t.Fatalf(".askanceignore should skip the file, got exit %d", code)
	}
}

func TestStrictPromotesWarning(t *testing.T) {
	dir := t.TempDir()
	// AO002 only (a warning): raw LLM output returned to the caller.
	os.WriteFile(filepath.Join(dir, "warn.py"),
		[]byte("resp = client.responses.create(model=\"m\", input=p).output_text\nreturn resp\n"), 0o644)
	if code := run([]string{dir, "--no-color"}); code != 0 {
		t.Fatalf("a lone warning should exit 0 without --strict, got %d", code)
	}
	if code := run([]string{dir, "--no-color", "--strict"}); code != 1 {
		t.Fatalf("--strict should promote the warning to exit 1, got %d", code)
	}
}
