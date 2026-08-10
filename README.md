# askance

**Flag LLM output that flows into a dangerous sink — before your agent executes what the model told it to.**

An LLM's response is untrusted input. A prompt-injected or simply confused model
can be steered to emit `rm -rf /`, a `<script>` tag, or a malicious SQL fragment
— and agentic apps increasingly take that text and *run* it: `exec(model_output)`,
`cursor.execute(f"... {model_output}")`, `el.innerHTML = model_output`. That is
[OWASP LLM02, Insecure Output Handling](https://genai.owasp.org/): trusting the
model's words as code. Nothing *fails* when you do it — the demo works, the tests
pass — until an attacker controls the prompt.

`askance` is a zero-config, cross-language static gate that follows a value from
an LLM call to a dangerous sink and fails the build when it lands there raw.

```
$ askance .

● 1 insecure LLM-output sink(s):
  agent.py:12:5  LLM output (out) flows into a code/command execution sink — remote code execution (Insecure Output Handling).
      ↳ Never pass model output to eval/exec/os.system/subprocess/Function; map it to a fixed allow-list of actions instead.
      [AO001 · OWASP-LLM02]

1 blocker · 0 warnings
```

Exit code `1` when it finds one, so it drops straight into pre-commit or CI.

## How it works

askance is **context-aware**: it fires only when a value that *originates from an
LLM call* reaches a dangerous sink. It first marks a value as **LLM-tainted** when
it comes from a known model entry point — OpenAI `.chat.completions.create(...)` /
`.responses.create(...)` (then `.choices[0].message.content` / `.output_text`),
`openai.ChatCompletion.create`, Anthropic `.messages.create(...)` /
`.content[0].text`, or `litellm.completion(...)` — or from a variable named like a
response (`completion`, `response`, `answer`, `generated`, `ai_*`, `gpt_*`)
assigned from such a call. It then watches where that tainted value goes.

| Rule | Severity | Fires when a tainted value… |
| :--- | :--- | :--- |
| **AO001** | blocker | reaches a dangerous sink — `eval`/`exec`/`os.system`/`subprocess`/`Function` (RCE), a string-built SQL query (SQLi), `innerHTML`/`dangerouslySetInnerHTML`/`v-html`/raw template render (XSS), a file path/`open(`/path join (traversal), or `pickle.loads`/`yaml.load` (unsafe deserialization) |
| **AO002** | warning | is returned to an HTTP response or rendered to a template/user without escaping |

Sinks are curated per language (Python `exec`/`os.system`/`subprocess`/`cursor.execute`/
`pickle.loads`/`yaml.load`/`render_template_string`; JS/TS `eval`/`new Function`/
`child_process.exec`/`.innerHTML`/`dangerouslySetInnerHTML`; Go `exec.Command`/
`template.HTML`/`db.Query(fmt.Sprintf(...))`).

No code is executed, no network calls are made, and there is nothing to
configure. It is a single static binary.

## Install

```bash
go install github.com/jay-tank/askance@latest
```

Or build from source: `go build -o askance .`

## Usage

```bash
askance                  # scan the current directory
askance ./src            # scan a path
askance --json           # machine-readable output
askance --strict         # treat AO002 warnings as failures too
```

### In CI

```yaml
- run: go run github.com/jay-tank/askance@latest ./
```

Exit codes: `0` clean · `1` an LLM value in a dangerous sink (or any finding under
`--strict`) · `2` usage error.

## Low false positives

askance does **not** fire when the tainted value is validated, parsed, or escaped
before the sink — if it passes through a call named `parse*` / `validate*` /
`escape` / `sanitize*` / `json.loads` / `int(` (or an allow-list check) first, the
flow is treated as handled. Comparing the two example files:

```python
exec(out)                 # AO001 — raw model output executed
exec(json.loads(out))     # clean — parsed to a structure first
```

If a value into a sink did **not** come from an LLM call, it is out of scope and
is never flagged — this tool answers one question, not "is any input dangerous".

## Suppressing findings

- **Per line:** add an `askance:ignore` comment on the sink's line.
- **Per path:** list a path substring in a `.askanceignore` file in the scanned
  root (one per line, `#` for comments).

## Honest limits

askance is a **line/window taint heuristic**, not full data-flow analysis. Within
a file it tracks a value from its assignment to a sink a few lines below. It can
**miss** flows that cross functions or files, hide behind aliasing, or use an
LLM SDK it does not recognize; and it can **over-flag** a value that is sanitized
in a way it cannot see. It is a fast gate for the most common shape of the bug —
raw model output landing in a sink — not a proof of safety.

## License

MIT © Jay Tank
