# askance — usage

## What it looks for

For each line of a source file, askance asks two things:

1. **Is a value here LLM-tainted?** — it originates from a known model call. A
   value becomes tainted when it is assigned from an LLM source expression:
   - OpenAI: `.chat.completions.create(...)` / `.responses.create(...)`, then
     `.choices[0].message.content` / `.output_text`; `openai.ChatCompletion.create`.
   - Anthropic: `.messages.create(...)` / `.content[0].text`.
   - LiteLLM: `litellm.completion(...)`.
   - or a variable named like a response (`completion`, `response`, `answer`,
     `generated`, `ai_*`, `gpt_*`, `llm_*`) assigned from a call.
2. **Does that tainted value reach a dangerous destination?**

If both hold, askance fires.

### Rules

- **AO001 (blocker)** — a tainted value reaches a dangerous sink:
  - **RCE:** `eval`, `exec`, `os.system`, `subprocess.run/call/Popen/check_output`,
    `new Function`, `child_process.exec`, `exec.Command`.
  - **SQLi:** a string-built query — `cursor.execute(f"...")` / concatenation,
    `db.Query(fmt.Sprintf(...))`.
  - **XSS:** `.innerHTML =`, `dangerouslySetInnerHTML`, `v-html`,
    `render_template_string`, `template.HTML`.
  - **Traversal:** `open(...)`, `os.path.join(...)` on a model-controlled path.
  - **Deserialization:** `pickle.loads`, `yaml.load` (without `SafeLoader`).
- **AO002 (warning)** — a tainted value is returned to an HTTP response or
  rendered to a template/user (`return`, `res.send`/`res.write`/`res.end`,
  `render`/`render_template`) without escaping.

### Why insecure output handling is a bug

The model's response is untrusted input. Prompt injection — or an ordinary
hallucination — can turn it into `rm -rf /`, `<script>…</script>`, or
`'; DROP TABLE users; --`. An agent that executes, interpolates, or renders that
text hands the attacker code execution, XSS, or SQL injection. See
[OWASP LLM02, Insecure Output Handling](https://genai.owasp.org/).

## What is *not* flagged

- **Validated / parsed / escaped output** — if the tainted value passes through a
  `parse*`, `validate*`, `escape`, `sanitize*`, `json.loads`, `int(`, or
  allow-list call before the sink, the flow is treated as handled.
- **Safe sinks** — `el.textContent = completion`, `yaml.load(x, Loader=SafeLoader)`.
- **Non-LLM values** — a value that did not come from a model call is out of
  scope; `exec(request.form["cmd"])` is a real bug, but a different tool's job.

## Files scanned

Source files only — `.py .js .ts .jsx .tsx .go`. Vendor/build directories
(`node_modules`, `vendor`, `dist`, `build`, `.venv`, …) are skipped, as are files
over 2 MiB.

## Flags

| Flag | Purpose |
| :--- | :--- |
| `--strict` | AO002 warnings fail the run too (exit 1) |
| `--json` | Machine-readable output |
| `--no-color` | Disable ANSI color |
| `--version` | Print version |
| `-h`, `--help` | Show help |

## Exit codes

- `0` — no insecure LLM-output handling
- `1` — an AO001 blocker, or any finding under `--strict`
- `2` — usage error (bad flag, path not found)

## Suppressing findings

- **Per line:** add an `askance:ignore` comment on the sink's line.
- **Per path:** create a `.askanceignore` file in the scanned root; each line is
  a path substring to skip (`#` starts a comment).

## Honest limitations

askance is a **line/window taint heuristic**, not full data-flow analysis. It
tracks a value from its assignment to a sink within a small same-file window
(currently 40 lines). It can miss cross-function or cross-file flows, aliasing,
and unrecognized SDKs; and it can over-flag a value sanitized in a way it cannot
observe. Treat it as a fast gate for the common case, not a proof of safety.

## Example

```bash
$ askance examples --no-color
● 3 insecure LLM-output sink(s):
  examples/unsafe_llm.js:11:6  LLM output (completion) is rendered as raw HTML — cross-site scripting (Insecure Output Handling).
      ↳ Escape the output or use textContent / auto-escaping templates; never innerHTML / dangerouslySetInnerHTML / v-html with raw model text.
      [AO001 · OWASP-LLM02]
  ...

3 blockers · 0 warnings
```
