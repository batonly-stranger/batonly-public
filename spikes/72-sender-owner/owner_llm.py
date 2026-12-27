#!/usr/bin/env python3
"""spikes/common/fake_llm.py plus one directive for the senderIsOwner spike (#72).

  CALL: <tool> <json object>   call that tool by name with those arguments, even
                               if the runtime did not offer it, then answer with
                               the tool result (fake_llm's usual TOOL RESULT:)

Every request's offered tool names go to --tools-log as one JSON line, so the
spike can tell "not offered" from "offered but refused".

Usage: python3 owner_llm.py --port 18141 --log x.jsonl --tools-log tools.jsonl
"""
import json
import os
import re
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "common"))
import fake_llm  # noqa: E402

TOOLS_LOG = None
for i, a in enumerate(list(sys.argv)):
    if a == "--tools-log":
        TOOLS_LOG = sys.argv[i + 1]
        del sys.argv[i:i + 2]
        break

_orig_plan = fake_llm.plan_reply


def plan_reply(body):
    msgs = body.get("messages") or []
    names = sorted((t.get("function", t) or {}).get("name", "") for t in body.get("tools") or [])
    start, end = fake_llm.latest_user_turn(msgs)
    text = "\n".join(fake_llm.text_of(m.get("content")) for m in msgs[start:end + 1]) if end >= 0 else ""
    text = fake_llm.STAMP_RE.sub("", text)
    after = msgs[end + 1:] if end >= 0 else []
    if TOOLS_LOG:
        with fake_llm.LOG_LOCK, open(TOOLS_LOG, "a") as f:
            f.write(json.dumps({"ts": time.time(), "tools": names, "user": text[-300:]}) + "\n")
    m = re.search(r"^\s*CALL:\s*(\S+)\s+(\{.*\})\s*$", text, re.M)
    if m and not any(x.get("role") == "tool" for x in after):
        return ("tool", m.group(1), m.group(2))
    return _orig_plan(body)


fake_llm.plan_reply = plan_reply

if __name__ == "__main__":
    fake_llm.main()
