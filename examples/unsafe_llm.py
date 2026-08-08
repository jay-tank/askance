# EXAMPLE — Insecure Output Handling (OWASP LLM02). askance flags these (AO001).
# A prompt-injected model can be steered to emit `rm -rf /` or a malicious SQL
# fragment; feeding its raw output into exec() or a string-built query trusts the
# model as a code author. Context-aware: the value must originate from an LLM call.
import json

from openai import OpenAI

client = OpenAI()


def run_agent(prompt):
    out = client.chat.completions.create(model="gpt-4o", messages=[{"role": "user", "content": prompt}]).choices[0].message.content

    exec(out)  # AO001: model output executed as code (RCE)

    cursor.execute(f"SELECT * FROM logs WHERE note = '{out}'")  # AO001: SQL injection

    data = json.loads(out)  # parsed/validated first — NOT flagged
    return data
