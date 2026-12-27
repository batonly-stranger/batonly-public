#!/usr/bin/env python3
"""Spike-local wrapper around spikes/common/fake_llm.py.

Adds one thing the shared fake LLM does not log: the full system prompt and a
check for a canary string anywhere in the request. That lets the spike prove
whether a profile's private MEMORY.md / USER.md reach the model.

Usage: python3 fake_llm_wrap.py --port 18102 --log logs/fake_llm.jsonl \
           --prompts logs/fake_llm_prompts.jsonl --canary CANARY-PRIVATE
"""
import json
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "common"))
import fake_llm  # noqa: E402

PROMPTS_LOG = None
CANARIES = []
_orig_plan = fake_llm.plan_reply


def plan_reply(body):
    msgs = body.get("messages") or []
    blob = json.dumps(msgs, ensure_ascii=False)
    system = "\n".join(fake_llm.text_of(m.get("content")) for m in msgs if m.get("role") == "system")
    last_user = next((fake_llm.text_of(m.get("content")) for m in reversed(msgs) if m.get("role") == "user"), "")
    if PROMPTS_LOG:
        with fake_llm.LOG_LOCK, open(PROMPTS_LOG, "a") as f:
            f.write(json.dumps({
                "ts": time.time(),
                "canaries_found": [c for c in CANARIES if c in blob],
                "system_len": len(system),
                "system_head": system[:600],
                "last_user_full": last_user[:4000],
                "tools": [(t.get("function") or t).get("name") for t in body.get("tools") or []],
            }, ensure_ascii=False) + "\n")
    return _orig_plan(body)


fake_llm.plan_reply = plan_reply

if __name__ == "__main__":
    argv = sys.argv[1:]
    for flag in ("--prompts", "--canary"):
        while flag in argv:
            i = argv.index(flag)
            val = argv[i + 1]
            del argv[i:i + 2]
            if flag == "--prompts":
                PROMPTS_LOG = val
            else:
                CANARIES.append(val)
    sys.argv = [sys.argv[0]] + argv
    fake_llm.main()
