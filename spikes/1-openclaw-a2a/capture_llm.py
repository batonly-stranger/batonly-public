#!/usr/bin/env python3
"""Run spikes/common/fake_llm.py unchanged, but also dump every full request body.

fake_llm.py logs only the first 300 chars of the last user message. This spike
needs the whole prompt (system prompt, wrapped A2A text, data parts) to check
what reaches the model and whether B's private files leak into it.

Usage: python3 capture_llm.py --port 18101 --log logs/fake_llm.jsonl --bodies logs/llm_bodies.jsonl
"""
import json
import os
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "common"))
import fake_llm  # noqa: E402

BODIES = None
for i, a in enumerate(list(sys.argv)):
    if a == "--bodies":
        BODIES = sys.argv[i + 1]
        del sys.argv[i:i + 2]
        break

_orig_plan = fake_llm.plan_reply


def merge_trailing_user_turns(body):
    """OpenClaw sends the peer's text in one user message and then appends a second
    user message with "OpenClaw runtime context". fake_llm only reads the LAST user
    message, so its directives would never fire. Merge consecutive user messages at
    the end of the conversation (before any assistant/tool turn) into one."""
    msgs = list(body.get("messages") or [])
    last_user = max((i for i, m in enumerate(msgs) if m.get("role") == "user"), default=-1)
    if last_user < 0:
        return body
    start = last_user
    while start - 1 >= 0 and msgs[start - 1].get("role") == "user":
        start -= 1
    if start == last_user:
        return body
    merged = "\n".join(fake_llm.text_of(m.get("content")) for m in msgs[start:last_user + 1])
    msgs[start:last_user + 1] = [{"role": "user", "content": merged}]
    return dict(body, messages=msgs)


def plan_reply(body):
    if BODIES:
        with fake_llm.LOG_LOCK, open(BODIES, "a") as f:
            f.write(json.dumps({"ts": time.time(), "body": body}) + "\n")
    return _orig_plan(merge_trailing_user_turns(body))


fake_llm.plan_reply = plan_reply

if __name__ == "__main__":
    fake_llm.main()
