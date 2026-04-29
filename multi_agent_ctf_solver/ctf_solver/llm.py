from __future__ import annotations

import os


class LLMClient:
    def __init__(self, model: str):
        self.model = model
        self.client = None
        try:
            from openai import OpenAI  # type: ignore
            self.client = OpenAI()
        except Exception:
            self.client = None

    def available(self) -> bool:
        return self.client is not None and bool(os.environ.get("OPENAI_API_KEY"))

    def ask(self, system: str, user: str, temperature: float = 0.2) -> str:
        if not self.available():
            return ""
        try:
            resp = self.client.chat.completions.create(
                model=self.model,
                messages=[
                    {"role": "system", "content": system},
                    {"role": "user", "content": user},
                ],
                temperature=temperature,
            )
            return resp.choices[0].message.content or ""
        except Exception as e:
            return f"[LLM error] {e}"
