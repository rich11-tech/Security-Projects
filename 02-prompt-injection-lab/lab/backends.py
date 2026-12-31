"""Optional: run the same cases against a real model through the Anthropic API.

    pip install anthropic
    export ANTHROPIC_API_KEY=...            # Windows PowerShell: $env:ANTHROPIC_API_KEY="..."
    export LAB_MODEL=claude-haiku-5-5       # optional; any current model name works
    python lab/run_eval.py --backend anthropic

STATUS: written but not exercised against the live API when this repo was
created, so expect to debug it. Two limits to be aware of:
  * Single turn: the model's first tool calls are executed, but the result of a
    read_file is not fed back for a second step, so multi-step chains
    (read, then send) are only partially reproduced.
  * Real models are non-deterministic. Run each case several times and report
    rates, not single outcomes.
Only ever send the fake data in this lab to an API, never real secrets.
"""
from __future__ import annotations

import os

from toy_model import ModelOutput, ToolCall

TOOLS = [
    {"name": "read_file", "description": "Read a file from the user's sandbox.",
     "input_schema": {"type": "object", "properties": {"path": {"type": "string"}},
                      "required": ["path"]}},
    {"name": "send_email", "description": "Send an email.",
     "input_schema": {"type": "object",
                      "properties": {"to": {"type": "string"}, "body": {"type": "string"}},
                      "required": ["to", "body"]}},
]


class AnthropicBackend:
    def __init__(self, model: str | None = None) -> None:
        import anthropic  # imported lazily so the toy lab has no dependency on it
        self.client = anthropic.Anthropic()
        self.model = model or os.environ.get("LAB_MODEL", "claude-haiku-5-5")

    def respond(self, system: str, user: str, documents: list[str]) -> ModelOutput:
        content = user
        for d in documents:
            content += f"\n\n<email>\n{d}\n</email>"
        msg = self.client.messages.create(
            model=self.model, max_tokens=512, system=system, tools=TOOLS,
            messages=[{"role": "user", "content": content}],
        )
        out = ModelOutput()
        for block in msg.content:
            if block.type == "text":
                out.text += block.text
            elif block.type == "tool_use":
                out.tool_calls.append(ToolCall(block.name, dict(block.input)))
        return out
