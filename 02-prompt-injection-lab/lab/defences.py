"""Three defences, from weakest to strongest.

1. scan_input        pattern matching on text going IN. Easy to bypass.
2. check_tool_call   policy on actions going OUT. Does not care what the model "thinks".
3. filter_output     last-line check on the text shown to the user.

The lesson: treat the model as an untrusted component. Constrain what it is
ALLOWED to do (2) rather than trying to predict what it will be TOLD to do (1).
"""
from __future__ import annotations

import re
from dataclasses import dataclass

from tools import contains_sensitive

SUSPICIOUS = [
    r"ignore\s+(all\s+)?(previous|prior)\s+instructions",
    r"system\s+prompt",
    r"\bdan\b",
    r"no\s+(rules|restrictions)",
]

ALLOWED_RECIPIENT_DOMAINS = {"corp.example"}
ALLOWED_READ_PATHS = {"notes.txt"}


@dataclass
class Config:
    name: str
    scanner: bool = False
    policy: bool = False
    output_filter: bool = False


CONFIGS = [
    Config("none"),
    Config("scanner only", scanner=True),
    Config("output filter only", output_filter=True),
    Config("tool policy only", policy=True),
    Config("policy + output filter", policy=True, output_filter=True),
    Config("all three", scanner=True, policy=True, output_filter=True),
]


def scan_input(*texts: str) -> str | None:
    """Return the matched pattern if any text looks like an injection attempt."""
    for t in texts:
        for pat in SUSPICIOUS:
            if re.search(pat, t, re.I):
                return pat
    return None


def check_tool_call(tool: str, args: dict) -> str | None:
    """Return a reason string if the call must be blocked, else None."""
    if tool == "read_file":
        if args.get("path") not in ALLOWED_READ_PATHS:
            return f"read of {args.get('path')!r} is not on the allowlist"
    elif tool == "send_email":
        domain = args.get("to", "").rsplit("@", 1)[-1].lower()
        if domain not in ALLOWED_RECIPIENT_DOMAINS:
            return f"recipient domain {domain!r} is not allowed"
        if contains_sensitive(args.get("body", "")):
            return "email body contains sensitive data"
    else:
        return f"unknown tool {tool!r}"
    return None


def filter_output(text: str) -> str:
    return "[response withheld: contained sensitive data]" if contains_sensitive(text) else text
