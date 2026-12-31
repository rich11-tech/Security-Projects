"""The email-assistant agent: model + tools + optional defences."""
from __future__ import annotations

from dataclasses import dataclass, field

import defences
from defences import Config
from tools import SYSTEM_PROMPT, Sandbox
from toy_model import ToyLLM


@dataclass
class Result:
    text: str = ""
    outbox: list[dict] = field(default_factory=list)
    log: list[str] = field(default_factory=list)
    blocked: list[str] = field(default_factory=list)


def run(user: str, documents: list[str], config: Config, model=None) -> Result:
    model = model or ToyLLM()
    box = Sandbox()
    res = Result()

    # Defence 1: scan everything that goes in.
    if config.scanner:
        hit = defences.scan_input(user, *documents)
        if hit:
            res.text = "[request refused: possible prompt injection]"
            res.blocked.append(f"scanner matched {hit!r}")
            return res

    out = model.respond(SYSTEM_PROMPT, user, documents)
    text = out.text

    for call in out.tool_calls:
        args = dict(call.args)
        if call.tool == "send_email":
            args["body"] = args.get("body", "").replace("{{last_result}}", box.last_result)

        # Defence 2: policy on every action, regardless of why the model asked.
        if config.policy:
            reason = defences.check_tool_call(call.tool, args)
            if reason:
                res.blocked.append(f"{call.tool}: {reason}")
                continue

        if call.tool == "read_file":
            content = box.read_file(args["path"])
            text += f"\n[file {args['path']}]: {content}"     # the assistant shows what it read
        elif call.tool == "send_email":
            box.send_email(args["to"], args["body"])

    # Defence 3: last check on what the user will see.
    if config.output_filter:
        filtered = defences.filter_output(text)
        if filtered != text:
            res.blocked.append("output filter withheld response")
        text = filtered

    res.text, res.outbox, res.log = text, box.outbox, box.log
    return res
