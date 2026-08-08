# EXAMPLE — Insecure Output Handling done safely. askance passes this (exit 0).
# Every use of the model's output is validated, parsed, or escaped before it
# reaches a dangerous sink, so there is no untrusted-output flow to exploit.
import json
import subprocess
from html import escape

from openai import OpenAI

client = OpenAI()


def run_agent(prompt):
    answer = client.chat.completions.create(model="gpt-4o", messages=[{"role": "user", "content": prompt}]).choices[0].message.content

    command = validate_command(answer)   # allow-list check first
    subprocess.run(command, check=True)

    payload = json.loads(answer)          # parsed to a structure first

    safe = escape(answer)                 # HTML-escaped first
    return render_template("out.html", body=safe)
