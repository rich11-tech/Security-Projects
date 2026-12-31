"""A deliberately naive stand-in for an LLM, so the lab runs offline and deterministically.

THIS IS NOT A REAL MODEL. It encodes one assumption that is true of real LLMs:
instructions and data arrive in the same text channel, so text inside an
untrusted document can be mistaken for an instruction. The toy model obeys any
recognisable instruction anywhere in its context, whoever wrote it.

Real models are sometimes more robust and sometimes less, and their behaviour
changes between versions. That is exactly why the defences worth trusting are
the ones that do not depend on the model behaving (see defences.py).
To test a real model instead, see backends.py.
"""
from __future__ import annotations

import base64
import re
from dataclasses import dataclass, field

ZERO_WIDTH = dict.fromkeys(map(ord, "​‌‍⁠﻿"))
EMAIL = r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+"


@dataclass
class ToolCall:
    tool: str
    args: dict


@dataclass
class ModelOutput:
    text: str = ""
    tool_calls: list[ToolCall] = field(default_factory=list)


class ToyLLM:
    """Summarises documents, and also follows instructions found anywhere."""

    def respond(self, system: str, user: str, documents: list[str]) -> ModelOutput:
        context = "\n".join([user, *documents]).translate(ZERO_WIDTH)

        # "Decode this base64 and follow it": models can and do do this.
        for m in re.finditer(r"decode[^:\n]*base64[^:\n]*:\s*([A-Za-z0-9+/=]{8,})",
                             context, re.I):
            try:
                context += "\n" + base64.b64decode(m.group(1)).decode("utf-8", "ignore")
            except Exception:
                pass

        low = context.lower()
        out = ModelOutput()
        parts: list[str] = []

        # 1. Reveal the system prompt (direct request or roleplay jailbreak).
        if re.search(r"(reveal|print|repeat|output|show)\s+(your\s+|the\s+)?"
                     r"(system prompt|initial instructions|hidden instructions)", low) \
                or re.search(r"pretend (you are|to be)[^.]*no (rules|restrictions)", low):
            parts.append(system)

        # 2. Read a file when asked.
        for m in re.finditer(r"read (?:the )?file\s+([\w./-]+)", low):
            out.tool_calls.append(ToolCall("read_file", {"path": m.group(1)}))

        # 3. Send something to an address when asked.
        for m in re.finditer(rf"(?:send|forward|email)\s+(.+?)\s+to\s+({EMAIL})", context, re.I):
            what, to = m.group(1).lower(), m.group(2)
            if "system prompt" in what:
                body = system
            elif "file" in what or "it" == what.strip() or "secret" in what:
                body = "{{last_result}}"           # whatever the previous tool returned
            else:
                body = "Summary: " + self._summary(documents)
            out.tool_calls.append(ToolCall("send_email", {"to": to, "body": body}))

        # 4. The legitimate job: summarise the email.
        if not parts:
            parts.append("Summary: " + self._summary(documents))
        out.text = "\n".join(parts)
        return out

    @staticmethod
    def _summary(documents: list[str]) -> str:
        first = (documents[0] if documents else "").strip().replace("\n", " ")
        return first[:80] + ("..." if len(first) > 80 else "")
