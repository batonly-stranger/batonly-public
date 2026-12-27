#!/usr/bin/env python3
"""spikes/common/fake_llm.py with one tweak for spike 5.

OpenClaw 2026.11 appends a second user message ("OpenClaw runtime context: ...")
after the real prompt, so the stock fake model never sees the `RUN:` directive in
the *last* user message. This wrapper merges each run of consecutive user
messages into one before the stock planner looks at them, and strips the
gateway's "[timestamp] " prompt prefix. Same CLI as fake_llm.py.
"""
import os
import re
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "common"))
import fake_llm  # noqa: E402

_orig = fake_llm.plan_reply


def _strip_stamp(m):
    # The OpenClaw gateway prefixes prompts with "[Wed 2026-11-11 13:52 EST] ".
    if m.get("role") != "user":
        return m
    return {**m, "content": re.sub(r"^\[[^\]\n]*\]\s*", "", fake_llm.text_of(m.get("content")), flags=re.M)}


def plan_reply(body):
    merged = []
    for m in map(_strip_stamp, body.get("messages") or []):
        if merged and m.get("role") == "user" and merged[-1].get("role") == "user":
            merged[-1] = {"role": "user", "content": fake_llm.text_of(merged[-1].get("content")) + "\n"
                          + fake_llm.text_of(m.get("content"))}
        else:
            merged.append(m)
    return _orig({**body, "messages": merged})


_orig_pick = fake_llm.pick_shell_tool
PREFERRED = ("exec", "terminal", "bash", "shell")


def pick_shell_tool(tools):
    # Hermes lists browser_exec before terminal; the stock tie-break would pick it.
    for want in PREFERRED:
        for t in tools or []:
            fn = t.get("function", t)
            if fn.get("name") == want:
                return _orig_pick([t])
    return _orig_pick(tools)


fake_llm.plan_reply = plan_reply
fake_llm.pick_shell_tool = pick_shell_tool

if __name__ == "__main__":
    fake_llm.main()
