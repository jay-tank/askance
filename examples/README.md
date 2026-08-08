# askance examples

- `unsafe_llm.py` — takes an OpenAI chat completion and pipes the raw text into
  `exec(...)` (RCE) and into a string-built `cursor.execute(f"... {out}")` (SQL
  injection). askance flags both as **AO001** (blocker, OWASP LLM02). The
  `json.loads(out)` line parses the output first, so it is **not** flagged.
- `unsafe_llm.js` — writes an OpenAI completion straight to `el.innerHTML` (XSS),
  flagged as **AO001**. The `el.textContent = completion` line is a safe sink and
  is **not** flagged.
- `safe_llm.py` — the same model output, but validated / parsed / escaped before
  every sink. askance passes it.

Try it:

```bash
askance examples/unsafe_llm.py    # -> AO001 blockers, exit 1
askance examples/unsafe_llm.js    # -> AO001 blocker, exit 1
askance examples/safe_llm.py      # -> clean, exit 0
```
