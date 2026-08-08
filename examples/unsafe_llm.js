// EXAMPLE — Insecure Output Handling (OWASP LLM02). askance flags this (AO001).
// A prompt-injected model can return `<img src=x onerror=steal()>`; writing it
// to innerHTML executes attacker-controlled script in the victim's browser (XSS).
import OpenAI from "openai";

const client = new OpenAI();

async function render(el, prompt) {
  const completion = (await client.chat.completions.create({ model: "gpt-4o", messages: [{ role: "user", content: prompt }] })).choices[0].message.content;

  el.innerHTML = completion; // AO001: model output written to innerHTML (XSS)

  el.textContent = completion; // safe sink — NOT flagged
}
