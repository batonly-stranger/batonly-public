#!/usr/bin/env python3
"""Scripted, OpenAI-compatible fake model for batonly Phase 0 spikes.

Lets agent runtimes (OpenClaw, Hermes, Goose, ...) run end to end without
spending tokens. Behaviour is driven by directives in the latest user turn:

  RUN: <shell command>   call the runtime's shell-like tool with that command,
                         then answer with the tool result
  SLEEP: <seconds>       wait before answering (simulates a long task)
  BIG: <kilobytes>       answer with that many KB of text
  ARGS: <json object>    extra arguments merged into the RUN: tool call, e.g.
                         {"sandbox_permissions": "require_escalated"} for Codex
  TOOL: <substring>      for RUN:, only consider tools whose name contains this
                         (e.g. "remote" to pick an MCP tool such as mcp__remote__shell)
  anything else          answer "fake-llm ok: <first 80 chars of the message>"

Directives can be combined, one per line. Every request is appended to the
JSONL log (--log) so spikes can inspect which tools and model a runtime sends.

Fixes folded in from the Phase 0 spikes (#1, #2, #5):
  - The "latest user turn" is every consecutive user message at the end of the
    conversation, merged. OpenClaw sends the peer's text and then a second user
    message ("OpenClaw runtime context"), so the last message alone has no
    directives.
  - A gateway timestamp prefix at the start of a line, such as OpenClaw's
    "[Wed 2026-11-11 13:52 EST] ", is stripped before directives are matched.
  - RUN: prefers a tool named exactly exec, terminal, bash or shell over partial
    matches. Hermes lists browser_exec before terminal.

Endpoints: GET /v1/models, POST /v1/chat/completions and POST /v1/responses
(OpenAI Responses API, used by Codex), each streaming and non-streaming.
Responses `input` items are mapped onto chat messages (message -> its role,
function_call / custom_tool_call / local_shell_call -> assistant,
*_call_output -> tool), so the same directives and "latest user turn" logic
apply. RUN: on the Responses API uses a function tool (shell, exec_command,
shell_command, ...), else a custom tool, else the built-in local_shell tool.
Functions inside a `namespace` tool (Codex groups MCP tools this way) are
offered as <namespace>__<name> and called with a `namespace` field.
--dump-dir DIR writes each request body to DIR as JSON, to inspect what a
runtime really sends.
Stdlib only. Usage: python3 fake_llm.py --port 18080 --log /tmp/fake_llm.jsonl
"""
import argparse
import json
import os
import re
import sys
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

SHELL_HINTS = ("bash", "shell", "exec", "terminal", "run_command", "command", "process")
EXACT_SHELL_NAMES = ("exec", "terminal", "bash", "shell")
# A bracketed prefix holding a date, e.g. "[Wed 2026-11-11 13:52 EST] ".
STAMP_RE = re.compile(r"^\[[^\]\n]*\d{4}-\d{2}-\d{2}[^\]\n]*\]\s*", re.M)
CMD_KEYS = ("command", "cmd", "script", "code", "input", "commands")
LOG_LOCK = threading.Lock()
ARGS = None


def text_of(content):
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        out = []
        for part in content:
            if isinstance(part, dict):
                out.append(part.get("text") or part.get("content") or "")
            elif isinstance(part, str):
                out.append(part)
        return "\n".join(x for x in out if isinstance(x, str))
    return ""


def _arg_key(fn):
    props = (fn.get("parameters") or {}).get("properties") or {}
    key = next((k for k in CMD_KEYS if k in props), None)
    if key is None:
        req = (fn.get("parameters") or {}).get("required") or []
        key = next((k for k in req if (props.get(k) or {}).get("type") == "string"), None)
    return key


def shell_arg(picked, cmd):
    """Shape the command for the tool's argument: a string, or an argv array
    (Codex's `shell` takes command: ["bash", "-lc", ...])."""
    if picked[1] == "commands":
        return [cmd]
    if picked[2] == "array":
        return ["bash", "-lc", cmd]
    return cmd


def _arg_type(fn):
    props = (fn.get("parameters") or {}).get("properties") or {}
    return (props.get(_arg_key(fn)) or {}).get("type")


def pick_shell_tool(tools):
    """Return (name, arg_key, arg_type) for the most shell-like tool offered, or None.

    An exact name (exec, terminal, bash, shell, in that order) wins; otherwise the
    tool whose name contains the most shell hints."""
    fns = [t.get("function", t) for t in tools or []]
    for want in EXACT_SHELL_NAMES:
        for fn in fns:
            if fn.get("name") == want and _arg_key(fn):
                return (want, _arg_key(fn), _arg_type(fn))
    best = None
    for fn in fns:
        name = fn.get("name", "")
        key = _arg_key(fn)
        score = sum(h in name.lower() for h in SHELL_HINTS)
        if key and score and (best is None or score > best[0]):
            best = (score, name, key, fn)
    return (best[1], best[2], _arg_type(best[3])) if best else None


def latest_user_turn(msgs):
    """Return (start, end) indices of the last run of consecutive user messages,
    or (-1, -1) if there is no user message."""
    end = max((i for i, m in enumerate(msgs) if m.get("role") == "user"), default=-1)
    if end < 0:
        return (-1, -1)
    start = end
    while start > 0 and msgs[start - 1].get("role") == "user":
        start -= 1
    return (start, end)


def plan_reply(body):
    """Decide the assistant turn: ('text', str) or ('tool', name, args_json)."""
    msgs = body.get("messages") or []
    start, end = latest_user_turn(msgs)
    user_text = "\n".join(text_of(m.get("content")) for m in msgs[start:end + 1]) if end >= 0 else ""
    user_text = STAMP_RE.sub("", user_text)
    after = msgs[end + 1:] if end >= 0 else []
    tool_results = [text_of(m.get("content")) for m in after if m.get("role") == "tool"]

    m = re.search(r"^\s*SLEEP:\s*(\d+(?:\.\d+)?)", user_text, re.M)
    if m and not after:
        time.sleep(float(m.group(1)))

    if tool_results:
        return ("text", "TOOL RESULT:\n" + tool_results[-1][:4000])

    m = re.search(r"^\s*RUN:\s*(.+)$", user_text, re.M)
    if m:
        tools = body.get("tools") or []
        only = re.search(r"^\s*TOOL:\s*(\S+)", user_text, re.M)
        if only:
            tools = [t for t in tools if only.group(1) in (t.get("function", t).get("name") or "")]
        picked = pick_shell_tool(tools)
        if picked:
            name, key = picked[:2]
            args = {key: shell_arg(picked, m.group(1).strip())}
            extra = re.search(r"^\s*ARGS:\s*(\{.*\})\s*$", user_text, re.M)
            if extra:
                args.update(json.loads(extra.group(1)))
            return ("tool", name, json.dumps(args))
        return ("text", "fake-llm: RUN requested but no shell-like tool was offered")

    m = re.search(r"^\s*BIG:\s*(\d+)", user_text, re.M)
    if m:
        return ("text", ("x" * 1023 + "\n") * int(m.group(1)))

    return ("text", "fake-llm ok: " + user_text.strip().replace("\n", " ")[:80])


# ---------- OpenAI Responses API ----------
CALL_TYPES = ("function_call", "custom_tool_call", "local_shell_call", "tool_search_call")


def responses_to_chat(body):
    """Map a Responses request onto the chat-shaped body plan_reply() reads."""
    msgs = []
    if body.get("instructions"):
        msgs.append({"role": "system", "content": body["instructions"]})
    items = body.get("input")
    if isinstance(items, str):
        items = [{"type": "message", "role": "user", "content": items}]
    for it in items or []:
        typ = it.get("type") or ("message" if "role" in it else None)
        if typ == "message":
            msgs.append({"role": it.get("role"), "content": text_of(it.get("content"))})
        elif typ in CALL_TYPES:
            msgs.append({"role": "assistant", "content": None})
        elif typ and typ.endswith("_output"):
            out = it.get("output")
            msgs.append({"role": "tool", "content": out if isinstance(out, str) else text_of(out)
                         if isinstance(out, list) else json.dumps(out)})
    tools = []
    for t in body.get("tools") or []:
        if t.get("type", "function") == "function":
            tools.append(t)
        elif t.get("type") == "namespace":  # Codex groups MCP tools: {"type":"namespace","name":"mcp__x","tools":[...]}
            tools += [dict(f, name=f"{t['name']}__{f['name']}", _ns=(t["name"], f["name"]))
                      for f in t.get("tools") or [] if f.get("type", "function") == "function"]
    return {"model": body.get("model"), "messages": msgs, "tools": tools}


def responses_tool_item(body, reply_tool, cmd):
    """Build the output item for a RUN: directive on the Responses API."""
    call_id = "call_" + uuid.uuid4().hex[:10]
    if reply_tool:
        item = {"type": "function_call", "id": "fc_" + uuid.uuid4().hex[:10], "status": "completed",
                "call_id": call_id, "name": reply_tool[0], "arguments": reply_tool[1]}
        ns = next((t["_ns"] for t in responses_to_chat(body)["tools"]
                   if t.get("_ns") and t["name"] == reply_tool[0]), None)
        if ns:  # a namespaced tool is called by its inner name plus the namespace
            item.update(name=ns[1], namespace=ns[0])
        return item
    tools = body.get("tools") or []
    custom = next((t for t in tools if t.get("type") == "custom"
                   and any(h in (t.get("name") or "").lower() for h in SHELL_HINTS)), None)
    if custom:
        return {"type": "custom_tool_call", "id": "ctc_" + uuid.uuid4().hex[:10], "status": "completed",
                "call_id": call_id, "name": custom["name"], "input": cmd}
    if any(t.get("type") == "local_shell" for t in tools):
        return {"type": "local_shell_call", "id": "lsh_" + uuid.uuid4().hex[:10], "status": "completed",
                "call_id": call_id, "action": {"type": "exec", "command": ["bash", "-lc", cmd]}}
    return None


def responses_plan(body):
    """Return (output_item, summary) for a Responses request."""
    chat = responses_to_chat(body)
    reply = plan_reply(chat)
    if reply[0] == "tool":
        return responses_tool_item(body, reply[1:], None), f"tool:{reply[1]}"
    if reply[1].startswith("fake-llm: RUN requested"):
        user_text = "\n".join(text_of(m.get("content")) for m in chat["messages"] if m.get("role") == "user")
        m = re.search(r"^\s*RUN:\s*(.+)$", STAMP_RE.sub("", user_text), re.M)
        item = responses_tool_item(body, None, m.group(1).strip()) if m else None
        if item:
            return item, f"tool:{item['type']}:{item.get('name', '')}"
    return ({"type": "message", "id": "msg_" + uuid.uuid4().hex[:10], "status": "completed", "role": "assistant",
             "content": [{"type": "output_text", "text": reply[1], "annotations": []}]}, "text")


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *a):
        if ARGS.verbose:
            sys.stderr.write("fake_llm: " + fmt % a + "\n")

    def _json(self, code, obj):
        data = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path.rstrip("/").endswith("/models"):
            return self._json(200, {"object": "list", "data": [
                {"id": ARGS.model, "object": "model", "owned_by": "fake"}]})
        if self.path in ("/", "/health"):
            return self._json(200, {"ok": True})
        self._json(404, {"error": {"message": "not found"}})

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        try:
            body = json.loads(self.rfile.read(length) or b"{}")
        except json.JSONDecodeError:
            return self._json(400, {"error": {"message": "bad json"}})
        if ARGS.dump_dir:
            os.makedirs(ARGS.dump_dir, exist_ok=True)
            with open(os.path.join(ARGS.dump_dir, f"{time.time():.3f}-{self.path.strip('/').replace('/', '_')}.json"),
                      "w") as f:
                json.dump(body, f, indent=1)
        if self.path.split("?")[0].rstrip("/").endswith("/responses"):
            return self._responses(body)
        if not self.path.rstrip("/").endswith("/chat/completions"):
            return self._json(404, {"error": {"message": f"unsupported path {self.path}"}})

        reply = plan_reply(body)
        with LOG_LOCK, open(ARGS.log, "a") as f:
            f.write(json.dumps({
                "ts": time.time(), "path": self.path,
                "auth": bool(self.headers.get("Authorization")),
                "model": body.get("model"), "stream": bool(body.get("stream")),
                "tools": [(t.get("function") or t).get("name") for t in body.get("tools") or []],
                "n_messages": len(body.get("messages") or []),
                "last_user": next((text_of(m.get("content"))[:300] for m in reversed(body.get("messages") or [])
                                   if m.get("role") == "user"), None),
                "reply": reply[0] if reply[0] == "text" else f"tool:{reply[1]}",
            }) + "\n")

        cid = "chatcmpl-" + uuid.uuid4().hex[:12]
        model = body.get("model") or ARGS.model
        if reply[0] == "text":
            msg = {"role": "assistant", "content": reply[1]}
            finish = "stop"
        else:
            msg = {"role": "assistant", "content": None, "tool_calls": [{
                "id": "call_" + uuid.uuid4().hex[:10], "type": "function",
                "function": {"name": reply[1], "arguments": reply[2]}}]}
            finish = "tool_calls"
        usage = {"prompt_tokens": 10, "completion_tokens": 10, "total_tokens": 20}

        if not body.get("stream"):
            return self._json(200, {"id": cid, "object": "chat.completion", "created": int(time.time()),
                                    "model": model, "usage": usage,
                                    "choices": [{"index": 0, "message": msg, "finish_reason": finish}]})

        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Connection", "close")
        self.end_headers()

        def chunk(delta, fin=None, extra=None):
            obj = {"id": cid, "object": "chat.completion.chunk", "created": int(time.time()), "model": model,
                   "choices": [{"index": 0, "delta": delta, "finish_reason": fin}]}
            if extra:
                obj.update(extra)
            self.wfile.write(b"data: " + json.dumps(obj).encode() + b"\n\n")
            self.wfile.flush()

        chunk({"role": "assistant"})
        if reply[0] == "text":
            for i in range(0, len(reply[1]), 512):
                chunk({"content": reply[1][i:i + 512]})
        else:
            tc = msg["tool_calls"][0]
            chunk({"tool_calls": [{"index": 0, "id": tc["id"], "type": "function",
                                   "function": {"name": tc["function"]["name"], "arguments": ""}}]})
            chunk({"tool_calls": [{"index": 0, "function": {"arguments": tc["function"]["arguments"]}}]})
        chunk({}, finish, {"usage": usage})
        self.wfile.write(b"data: [DONE]\n\n")
        self.wfile.flush()
        self.close_connection = True

    def _responses(self, body):
        if ARGS.fail_responses:
            with LOG_LOCK, open(ARGS.log, "a") as f:
                f.write(json.dumps({"ts": time.time(), "path": self.path, "api": "responses",
                                    "reply": f"forced-http-{ARGS.fail_responses}"}) + "\n")
            return self._json(ARGS.fail_responses, {"error": {
                "message": f"fake-llm: forced failure {ARGS.fail_responses}", "type": "server_error"}})
        item, summary = responses_plan(body)
        chat = responses_to_chat(body)
        with LOG_LOCK, open(ARGS.log, "a") as f:
            f.write(json.dumps({
                "ts": time.time(), "path": self.path, "api": "responses",
                "auth": bool(self.headers.get("Authorization")),
                "extra_headers": sorted(h for h in self.headers.keys() if h.lower().startswith("x-")),
                "model": body.get("model"), "stream": bool(body.get("stream")),
                "tools": [f"{t.get('type')}:{t.get('name', '')}" for t in body.get("tools") or []],
                "input_types": [it.get("type") or it.get("role") for it in body.get("input") or []
                                if isinstance(it, dict)],
                "last_user": next((text_of(m.get("content"))[:300] for m in reversed(chat["messages"])
                                   if m.get("role") == "user"), None),
                "reply": summary,
            }) + "\n")
        rid = "resp_" + uuid.uuid4().hex[:12]
        model = body.get("model") or ARGS.model
        usage = {"input_tokens": 10, "input_tokens_details": {"cached_tokens": 0},
                 "output_tokens": 10, "output_tokens_details": {"reasoning_tokens": 0}, "total_tokens": 20}
        base = {"id": rid, "object": "response", "created_at": int(time.time()), "model": model}
        if not body.get("stream"):
            return self._json(200, dict(base, status="completed", output=[item], usage=usage))

        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Connection", "close")
        self.end_headers()
        seq = [0]

        def ev(typ, **data):
            data = dict({"type": typ, "sequence_number": seq[0]}, **data)
            seq[0] += 1
            self.wfile.write(f"event: {typ}\ndata: ".encode() + json.dumps(data).encode() + b"\n\n")
            self.wfile.flush()

        ev("response.created", response=dict(base, status="in_progress", output=[]))
        ev("response.in_progress", response=dict(base, status="in_progress", output=[]))
        if item["type"] == "message":
            text = item["content"][0]["text"]
            ev("response.output_item.added", output_index=0, item=dict(item, status="in_progress", content=[]))
            ev("response.content_part.added", output_index=0, item_id=item["id"], content_index=0,
               part={"type": "output_text", "text": "", "annotations": []})
            for i in range(0, len(text), 512):
                ev("response.output_text.delta", output_index=0, item_id=item["id"], content_index=0,
                   delta=text[i:i + 512])
            ev("response.output_text.done", output_index=0, item_id=item["id"], content_index=0, text=text)
            ev("response.content_part.done", output_index=0, item_id=item["id"], content_index=0,
               part=item["content"][0])
        elif item["type"] == "function_call":
            ev("response.output_item.added", output_index=0, item=dict(item, status="in_progress", arguments=""))
            ev("response.function_call_arguments.delta", output_index=0, item_id=item["id"], delta=item["arguments"])
            ev("response.function_call_arguments.done", output_index=0, item_id=item["id"],
               arguments=item["arguments"])
        else:
            ev("response.output_item.added", output_index=0, item=item)
        ev("response.output_item.done", output_index=0, item=item)
        ev("response.completed", response=dict(base, status="completed", output=[item], usage=usage))
        self.close_connection = True


def main():
    global ARGS
    p = argparse.ArgumentParser()
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=18080)
    p.add_argument("--log", default="fake_llm.jsonl")
    p.add_argument("--model", default="fake-model")
    p.add_argument("--verbose", action="store_true")
    p.add_argument("--dump-dir", help="write every request body to this directory")
    p.add_argument("--fail-responses", type=int, default=0,
                   help="answer every /v1/responses call with this HTTP status (failure tests)")
    ARGS = p.parse_args()
    srv = ThreadingHTTPServer((ARGS.host, ARGS.port), Handler)
    print(f"fake_llm listening on http://{ARGS.host}:{ARGS.port}/v1 (log: {ARGS.log})", flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
