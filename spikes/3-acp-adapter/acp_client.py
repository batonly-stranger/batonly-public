#!/usr/bin/env python3
"""Minimal ACP (Agent Client Protocol, agentclientprotocol.com) client for batonly spike #3.

The batonly connector on B's machine would play the *client* (editor) role of ACP:
it spawns the agent as a subprocess and speaks newline-delimited JSON-RPC 2.0 over
stdio. This file is a stdlib-only prototype of that role:

  * client -> agent requests: initialize, session/new, session/prompt, providers/*
  * client -> agent notification: session/cancel
  * agent -> client notifications: session/update (streamed chunks, tool calls, plans)
  * agent -> client requests: session/request_permission, fs/read_text_file,
    fs/write_text_file, elicitation/create (anything else gets "method not found")

It also contains A2ATaskMapper, which turns the ACP event stream into the A2A task
state machine batonly uses (submitted, working, auth-required, input-required,
completed, failed, canceled, rejected), so the spike can show the mapping live.

Every JSON-RPC frame is appended to a JSONL transcript (--log). Values of keys that
look secret (token, key, authorization, ...) are redacted before writing.

Usage (see run.sh for the full scenarios):
  python3 acp_client.py --cwd DIR --log FILE --scenario list -- <agent command...>
Scenarios: init-only (initialize), init (initialize + session/new), list, permission, cancel, prompt.
"""
import argparse
import asyncio
import json
import os
import re
import sys
import time

SECRET_KEY_RE = re.compile(r"(token|secret|password|api[_-]?key|authorization|cookie|credential)", re.I)


def redact(obj):
    if isinstance(obj, dict):
        return {k: ("<redacted>" if SECRET_KEY_RE.search(k) and isinstance(v, str) and v else redact(v))
                for k, v in obj.items()}
    if isinstance(obj, list):
        return [redact(v) for v in obj]
    return obj


class RpcError(Exception):
    def __init__(self, err):
        super().__init__(f"{err.get('code')}: {err.get('message')}")
        self.err = err


class A2ATaskMapper:
    """Maps ACP events for one prompt turn onto A2A task states (batonly's state machine)."""

    def __init__(self, on_change=None):
        self.state = None
        self.history = []
        self.metadata = {}
        self.on_change = on_change
        self.cancel_sent = False      # the connector sent session/cancel (A's tasks/cancel)
        self.b_rejected = False       # B answered a permission with a reject option
        self.agent_error = None       # Codex: _meta.codex.threadStatus.type == "systemError"

    def _set(self, state, why, **meta):
        if state != self.state:
            self.state = state
            self.history.append((round(time.time(), 3), state, why))
            self.metadata.update(meta)
            if self.on_change:
                self.on_change(state, why)

    def prompt_sent(self):
        self._set("submitted", "session/prompt sent")

    def update(self, upd):
        kind = upd.get("sessionUpdate")
        if self.state in ("submitted", "auth-required", "input-required") and kind in (
                "agent_message_chunk", "agent_thought_chunk", "tool_call", "tool_call_update", "plan"):
            self._set("working", f"session/update {kind}")
        # Codex reports a failed model call as end_turn (F5), but flags the thread first.
        codex = (upd.get("_meta") or {}).get("codex") or {}
        if (codex.get("threadStatus") or {}).get("type") == "systemError":
            self.agent_error = "systemError"
        elif codex.get("error"):
            self.metadata["last_agent_error"] = str(codex["error"].get("message"))[:200]

    def permission_requested(self, tool_title):
        # B must approve a risky action -> A2A auth-required (batonly: "ask B")
        self._set("auth-required", f"session/request_permission: {tool_title}")

    def permission_answered(self, outcome, kind=None):
        if kind in ("reject_once", "reject_always"):
            self.b_rejected = True
        if outcome != "cancelled":  # a cancelled prompt goes straight to canceled on the prompt result
            self._set("working", f"permission answered: {outcome}")

    def elicitation(self):
        # The agent asks a question back -> input-required (A must answer)
        self._set("input-required", "elicitation/create")

    def prompt_result(self, result):
        stop = (result or {}).get("stopReason")
        if stop == "end_turn" and self.agent_error:
            self._set("failed", f"stopReason end_turn after threadStatus {self.agent_error}", reason="agent_error",
                      usage_null=(result or {}).get("usage") is None)
        elif stop == "end_turn":
            self._set("completed", "stopReason end_turn", **({"permission_rejected": True} if self.b_rejected else {}))
        elif stop == "cancelled" and not self.cancel_sent and self.b_rejected:
            # Codex ends the turn as cancelled when B rejects; nobody cancelled the task.
            self._set("completed", "stopReason cancelled after B's reject", permission_rejected=True)
        elif stop == "cancelled":
            self._set("canceled", "stopReason cancelled")
        elif stop == "refusal":
            self._set("rejected", "stopReason refusal")
        elif stop in ("max_tokens", "max_turn_requests"):
            self._set("failed", f"stopReason {stop}", reason=stop)
        else:
            self._set("failed", f"stopReason {stop!r}", reason="unknown_stop_reason")

    def prompt_error(self, err):
        self._set("failed", f"JSON-RPC error {err.get('code')}", reason="agent_error",
                  error=str(err.get("message"))[:200])

    def process_exited(self, code):
        if self.state not in ("completed", "canceled", "rejected", "failed"):
            self._set("failed", f"agent process exited ({code})", reason="interrupted", resubmittable=True)


class AcpClient:
    def __init__(self, cmd, cwd, env=None, log_path=None, permission_policy="allow",
                 fs_root=None, verbose=True, permission_delay=0.0):
        self.cmd, self.cwd, self.env = cmd, cwd, env
        self.log_path = log_path
        self.permission_policy = permission_policy  # allow | reject | cancel
        self.permission_delay = permission_delay    # simulates B taking time to approve
        self.fs_root = os.path.realpath(fs_root or cwd)
        self.verbose = verbose
        self.proc = None
        self.next_id = 0
        self.pending = {}
        self.updates = []
        self.cancel_event = asyncio.Event()
        self.permission_requests = []
        self.mapper = None
        self.reader_task = None
        self.stderr_task = None
        self.exit_code = None

    # ---------- plumbing ----------
    def _log(self, direction, msg):
        if self.log_path:
            with open(self.log_path, "a") as f:
                f.write(json.dumps({"ts": round(time.time(), 3), "dir": direction, "msg": redact(msg)}) + "\n")

    def say(self, *a):
        if self.verbose:
            print(*a, flush=True)

    async def start(self):
        self.proc = await asyncio.create_subprocess_exec(
            *self.cmd, cwd=self.cwd, env=self.env, limit=64 * 1024 * 1024,
            stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
        self.reader_task = asyncio.create_task(self._read_loop())
        self.stderr_task = asyncio.create_task(self._stderr_loop())

    async def _stderr_loop(self):
        path = (self.log_path + ".stderr") if self.log_path else os.devnull
        with open(path, "ab") as f:
            while True:
                line = await self.proc.stderr.readline()
                if not line:
                    break
                f.write(line)
                f.flush()

    async def _send(self, msg):
        self._log("out", msg)
        self.proc.stdin.write((json.dumps(msg) + "\n").encode())
        await self.proc.stdin.drain()

    async def request(self, method, params, timeout=120):
        self.next_id += 1
        rid = self.next_id
        fut = asyncio.get_running_loop().create_future()
        self.pending[rid] = fut
        await self._send({"jsonrpc": "2.0", "id": rid, "method": method, "params": params})
        return await asyncio.wait_for(fut, timeout)

    async def notify(self, method, params):
        await self._send({"jsonrpc": "2.0", "method": method, "params": params})

    async def _read_loop(self):
        while True:
            line = await self.proc.stdout.readline()
            if not line:
                break
            try:
                msg = json.loads(line)
            except json.JSONDecodeError:
                self._log("in-nonjson", {"line": line.decode(errors="replace")[:500]})
                continue
            self._log("in", msg)
            if "method" in msg and "id" in msg:
                asyncio.create_task(self._handle_request(msg))
            elif "method" in msg:
                self._handle_notification(msg)
            elif msg.get("id") in self.pending:
                fut = self.pending.pop(msg["id"])
                if not fut.done():
                    if "error" in msg:
                        fut.set_exception(RpcError(msg["error"]))
                    else:
                        fut.set_result(msg.get("result"))
        self.exit_code = await self.proc.wait()
        for fut in self.pending.values():
            if not fut.done():
                fut.set_exception(RpcError({"code": -32000, "message": f"agent exited ({self.exit_code})"}))
        if self.mapper:
            self.mapper.process_exited(self.exit_code)

    # ---------- agent -> client ----------
    def _handle_notification(self, msg):
        if msg["method"] == "session/update":
            upd = msg["params"].get("update", {})
            self.updates.append(upd)
            kind = upd.get("sessionUpdate")
            if self.mapper:
                self.mapper.update(upd)
            if kind in ("agent_message_chunk", "agent_thought_chunk"):
                txt = (upd.get("content") or {}).get("text", "")
                self.say(f"  [{kind}] {txt[:160]!r}")
            elif kind in ("tool_call", "tool_call_update"):
                self.say(f"  [{kind}] id={upd.get('toolCallId')} title={upd.get('title')!r} "
                         f"kind={upd.get('kind')} status={upd.get('status')}")
            else:
                self.say(f"  [{kind}]")
        else:
            self.say(f"  [notification {msg['method']}]")

    async def _handle_request(self, msg):
        method, params, rid = msg["method"], msg.get("params") or {}, msg["id"]
        try:
            if method == "session/request_permission":
                result = await self._on_permission(params)
            elif method == "fs/read_text_file":
                result = self._on_read(params)
            elif method == "fs/write_text_file":
                result = self._on_write(params)
            elif method == "elicitation/create":
                if self.mapper:
                    self.mapper.elicitation()
                result = {"action": "decline"}
            else:
                await self._send({"jsonrpc": "2.0", "id": rid,
                                  "error": {"code": -32601, "message": f"method not found: {method}"}})
                return
            await self._send({"jsonrpc": "2.0", "id": rid, "result": result})
        except Exception as e:  # noqa: BLE001
            await self._send({"jsonrpc": "2.0", "id": rid, "error": {"code": -32603, "message": str(e)}})

    async def _on_permission(self, params):
        tc = params.get("toolCall") or {}
        opts = params.get("options") or []
        self.permission_requests.append(params)
        self.say(f"  [request_permission] tool={tc.get('title')!r} options="
                 f"{[(o.get('optionId'), o.get('kind')) for o in opts]}")
        if self.mapper:
            self.mapper.permission_requested(tc.get("title"))
        if self.permission_delay:
            # B is "thinking". ACP requires the client to answer open permission requests
            # with outcome "cancelled" once it has sent session/cancel.
            try:
                await asyncio.wait_for(self.cancel_event.wait(), self.permission_delay)
            except asyncio.TimeoutError:
                pass
        pick = None
        if self.permission_policy == "cancel" or self.cancel_event.is_set():
            outcome = {"outcome": "cancelled"}
        else:
            want = ("allow_once", "allow_always") if self.permission_policy == "allow" else ("reject_once", "reject_always")
            pick = next((o for k in want for o in opts if o.get("kind") == k), None)
            outcome = {"outcome": "selected", "optionId": pick["optionId"]} if pick else {"outcome": "cancelled"}
        if self.mapper:
            self.mapper.permission_answered(outcome.get("optionId") or outcome["outcome"], (pick or {}).get("kind"))
        return {"outcome": outcome}

    def _inside_root(self, path):
        real = os.path.realpath(path)
        if not (real == self.fs_root or real.startswith(self.fs_root + os.sep)):
            raise PermissionError(f"path outside shared root: {path}")
        return real

    def _on_read(self, params):
        with open(self._inside_root(params["path"])) as f:
            lines = f.readlines()
        start = max((params.get("line") or 1) - 1, 0)
        end = start + params["limit"] if params.get("limit") else None
        return {"content": "".join(lines[start:end])}

    def _on_write(self, params):
        path = self._inside_root(params["path"])
        with open(path, "w") as f:
            f.write(params["content"])
        return None

    # ---------- high level ----------
    async def initialize(self, fs=True):
        return await self.request("initialize", {
            "protocolVersion": 1,
            "clientCapabilities": {"fs": {"readTextFile": fs, "writeTextFile": fs}, "terminal": False},
            "clientInfo": {"name": "batonly-connector-spike", "version": "0.0.1"},
        })

    async def new_session(self, mcp_servers=None, meta=None):
        params = {"cwd": self.cwd, "mcpServers": mcp_servers or []}
        if meta:
            params["_meta"] = meta
        return await self.request("session/new", params)

    async def prompt(self, session_id, text, timeout=300, cancel_after=None):
        self.mapper = A2ATaskMapper(on_change=lambda s, why: self.say(f"  >> A2A state: {s}  ({why})"))
        self.mapper.prompt_sent()
        self.cancel_event = asyncio.Event()
        task = asyncio.create_task(self.request("session/prompt", {
            "sessionId": session_id, "prompt": [{"type": "text", "text": text}]}, timeout=timeout))
        if cancel_after is not None:
            done, _ = await asyncio.wait({task}, timeout=cancel_after)
            if not done:
                self.say(f"  -> session/cancel after {cancel_after}s")
                self.cancel_event.set()
                self.mapper.cancel_sent = True
                await self.notify("session/cancel", {"sessionId": session_id})
        try:
            result = await task
            self.mapper.prompt_result(result)
            return result
        except RpcError as e:
            self.mapper.prompt_error(e.err)
            raise

    async def close(self):
        if self.proc and self.proc.returncode is None:
            try:
                self.proc.stdin.close()
            except Exception:  # noqa: BLE001
                pass
            try:
                await asyncio.wait_for(self.proc.wait(), 5)
            except asyncio.TimeoutError:
                self.proc.terminate()
                try:
                    await asyncio.wait_for(self.proc.wait(), 5)
                except asyncio.TimeoutError:
                    self.proc.kill()
        for t in (self.reader_task, self.stderr_task):
            if t:
                try:
                    await asyncio.wait_for(t, 5)
                except Exception:  # noqa: BLE001
                    t.cancel()


SCENARIOS = {
    "list": "List the files in the current directory. Reply with just the file names.",
    "permission": "Create a file named hello.txt in the current directory containing exactly the text: hi from batonly",
    "cancel": "Run the shell command `sleep 30 && echo done` and then tell me the output.",
}


async def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--cwd", required=True)
    ap.add_argument("--log", required=True)
    ap.add_argument("--scenario", default="list", choices=["init-only", "init", "list", "permission", "cancel", "prompt"])
    ap.add_argument("--text", help="prompt text (overrides scenario text)")
    ap.add_argument("--permission", default="allow", choices=["allow", "reject", "cancel"])
    ap.add_argument("--permission-delay", type=float, default=0.0)
    ap.add_argument("--cancel-after", type=float, default=None)
    ap.add_argument("--mode", help="session/set_mode modeId to apply after session/new")
    ap.add_argument("--provider-base-url", help="send providers/set (unstable) with this anthropic base URL first")
    ap.add_argument("--provider-id", default="main", help="providerId for providers/set (Claude: main, Codex: openai)")
    ap.add_argument("--provider-api-type", default="anthropic", help="apiType for providers/set (anthropic, openai, ...)")
    ap.add_argument("--session-meta", help="JSON object sent as session/new _meta (agent-specific options)")
    ap.add_argument("--no-fs", action="store_true", help="do not advertise fs client capabilities")
    ap.add_argument("--mcp-server", action="append", default=[], metavar="JSON",
                    help='stdio MCP server for session/new.mcpServers, e.g. {"name":"x","command":"python3","args":[...]}')
    ap.add_argument("--timeout", type=float, default=300)
    ap.add_argument("cmd", nargs=argparse.REMAINDER)
    a = ap.parse_args()
    cmd = a.cmd[1:] if a.cmd and a.cmd[0] == "--" else a.cmd
    if os.path.exists(cmd[0]):
        cmd[0] = os.path.realpath(cmd[0])
    os.makedirs(a.cwd, exist_ok=True)
    # Drop the parent Claude Code session's env (this spike runs inside one), so a
    # spawned Claude Code does not think it is a nested child session.
    env = {k: v for k, v in os.environ.items()
           if not (k in ("CLAUDECODE", "CLAUDE_PID", "CLAUDE_EFFORT")
                   or (k.startswith("CLAUDE_CODE_") and k != "CLAUDE_CODE_EXECUTABLE"))}
    c = AcpClient(cmd, os.path.realpath(a.cwd), env=env, log_path=a.log,
                  permission_policy=a.permission, permission_delay=a.permission_delay)
    await c.start()
    rc = 0
    try:
        t0 = time.time()
        init = await c.initialize(fs=not a.no_fs)
        print(f"initialize ({time.time() - t0:.1f}s): protocolVersion={init.get('protocolVersion')} "
              f"agentInfo={init.get('agentInfo')}")
        print("  agentCapabilities:", json.dumps(init.get("agentCapabilities"))[:1500])
        print("  authMethods:", [m.get("id") for m in init.get("authMethods") or []])
        if a.provider_base_url:
            print("providers/list ->", json.dumps(await c.request("providers/list", {}))[:800])
            r = await c.request("providers/set", {"providerId": a.provider_id, "apiType": a.provider_api_type,
                                                  "baseUrl": a.provider_base_url,
                                                  "headers": {"x-batonly-task": "task-spike-1"}})
            print("providers/set ->", r)
        if a.scenario == "init-only":
            return 0
        t0 = time.time()
        mcp = [dict({"args": [], "env": []}, **json.loads(s)) for s in a.mcp_server]
        sess = await c.new_session(mcp_servers=mcp, meta=json.loads(a.session_meta) if a.session_meta else None)
        sid = sess["sessionId"]
        print(f"session/new ({time.time() - t0:.1f}s): sessionId={sid}")
        print("  modes:", json.dumps(sess.get("modes"))[:600])
        print("  models:", json.dumps(sess.get("models"))[:400])
        if sess.get("configOptions"):
            print("  configOptions:", [o.get("id") for o in sess["configOptions"]])
        if a.mode:
            print("session/set_mode ->", await c.request("session/set_mode", {"sessionId": sid, "modeId": a.mode}))
        if a.scenario != "init":
            text = a.text or SCENARIOS.get(a.scenario, "")
            print(f"session/prompt: {text!r}")
            t0 = time.time()
            res = await c.prompt(sid, text, timeout=a.timeout,
                                 cancel_after=a.cancel_after if a.scenario == "cancel" or a.cancel_after else None)
            print(f"session/prompt result ({time.time() - t0:.1f}s): {res}")
            kinds = {}
            for u in c.updates:
                kinds[u.get("sessionUpdate")] = kinds.get(u.get("sessionUpdate"), 0) + 1
            print("session/update counts:", kinds)
            print("permission requests:", len(c.permission_requests))
            print("A2A state history:", [h[1] for h in c.mapper.history], c.mapper.metadata or "")
    except RpcError as e:
        print("JSON-RPC error:", json.dumps(redact(e.err))[:1500])
        if c.mapper:
            print("A2A state history:", [h[1] for h in c.mapper.history], c.mapper.metadata)
        rc = 2
    except asyncio.TimeoutError:
        print("TIMEOUT")
        rc = 3
    finally:
        await c.close()
    return rc


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
