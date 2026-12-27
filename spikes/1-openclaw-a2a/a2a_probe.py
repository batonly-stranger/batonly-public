#!/usr/bin/env python3
"""A2A 1.0 JSON-RPC probe for OpenClaw's A2A channel (batonly spike #1). Stdlib only.

Usage: python3 a2a_probe.py <test> [...]
Tests: card auth poll peers context dedupe slash unsupported parts limits big
       ratelimit isolation restart-submit restart-check all
Env (from env.sh): GATEWAY_URL, A2A_ALICE_TOKEN, A2A_CAROL_TOKEN, STATE, LOGS.
Every exchange is appended to $LOGS/probe.jsonl as evidence.
"""
import base64
import json
import os
import sqlite3
import sys
import time
import urllib.error
import urllib.request
import uuid

GW = os.environ.get("GATEWAY_URL", "http://127.0.0.1:18801")
RPC = GW + "/a2a/v1"
ALICE = os.environ.get("A2A_ALICE_TOKEN", "")
CAROL = os.environ.get("A2A_CAROL_TOKEN", "")
STATE = os.environ.get("STATE", ".state")
LOGS = os.environ.get("LOGS", "logs")
EVIDENCE = os.path.join(LOGS, "probe.jsonl")
RESULTS = {}


def log(test, kind, obj):
    os.makedirs(LOGS, exist_ok=True)
    with open(EVIDENCE, "a") as f:
        f.write(json.dumps({"ts": time.time(), "test": test, "kind": kind, "data": obj}) + "\n")


def http(method, url, body=None, token=None, raw=None, timeout=200):
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = "Bearer " + token
    data = raw if raw is not None else (json.dumps(body).encode() if body is not None else None)
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()
    except (urllib.error.URLError, BrokenPipeError, ConnectionResetError) as e:
        # an oversized body can be rejected (413) and the socket closed before we finish writing it
        return 0, json.dumps({"error": f"connection closed by server while sending: {e!r}"}).encode()


LAST_CALL = {}
MIN_GAP = 2.1  # stay under the default 30 req/min per peer (polls count too)


def rpc(test, method, params, token=ALICE, raw=None, quiet=False, throttle=True):
    body = {"jsonrpc": "2.0", "id": "req-" + uuid.uuid4().hex[:8], "method": method, "params": params}
    if throttle:
        wait = LAST_CALL.get(token, 0) + MIN_GAP - time.time()
        if wait > 0:
            time.sleep(wait)
    LAST_CALL[token] = time.time()
    t0 = time.time()
    status, data = http("POST", RPC, body, token=token, raw=raw)
    dt = round(time.time() - t0, 2)
    try:
        resp = json.loads(data)
    except Exception:
        resp = {"_non_json": data[:500].decode(errors="replace"), "_len": len(data)}
    if raw is None:
        log(test, "rpc", {"method": method, "params": _short(params), "http": status, "secs": dt, "resp": _short(resp)})
    else:
        log(test, "rpc-raw", {"bytes": len(raw), "http": status, "secs": dt, "resp": _short(resp)})
    if not quiet:
        print(f"  {method} -> HTTP {status} in {dt}s: {json.dumps(_short(resp))[:400]}")
    return status, resp, len(data)


def _short(o, n=600):
    s = json.dumps(o)
    if len(s) <= n:
        return o
    return {"_truncated": s[:n], "_len": len(s)}


def msg(text=None, parts=None, ctx=None, mid=None, task_id=None):
    m = {"messageId": mid or "m-" + uuid.uuid4().hex[:12], "role": "ROLE_USER",
         "parts": parts if parts is not None else [{"text": text}]}
    if ctx:
        m["contextId"] = ctx
    if task_id:
        m["taskId"] = task_id
    return m


def send(test, text=None, immediate=True, token=ALICE, **kw):
    params = {"message": msg(text, **kw)}
    if immediate:
        params["configuration"] = {"returnImmediately": True}
    return rpc(test, "SendMessage", params, token=token)


def task_of(resp):
    r = resp.get("result") or {}
    return r.get("task") or r


def poll(test, task_id, token=ALICE, every=3.0, limit=300):
    t0 = time.time()
    states = []
    while time.time() - t0 < limit:
        _, resp, _ = rpc(test, "GetTask", {"id": task_id}, token=token, quiet=True)
        if "error" in resp:
            print(f"  GetTask error: {resp['error']}")
            return resp, states
        st = task_of(resp)["status"]["state"]
        if not states or states[-1][1] != st:
            states.append((round(time.time() - t0, 1), st))
            print(f"  t+{states[-1][0]}s {st}")
        if st not in ("TASK_STATE_WORKING", "TASK_STATE_SUBMITTED"):
            return resp, states
        time.sleep(every)
    return resp, states


def result(name, verdict, note):
    RESULTS[name] = (verdict, note)
    log(name, "verdict", {"verdict": verdict, "note": note})
    print(f"==> {name}: {verdict} - {note}\n")


# ---------------------------------------------------------------- tests

def t_card():
    print("[card]")
    for path in ("/.well-known/agent-card.json", "/.well-known/agent.json"):
        st, data = http("GET", GW + path)
        card = json.loads(data)
        log("card", "get", {"path": path, "http": st, "card": card})
        print(f"  GET {path} -> {st}\n  {json.dumps(card, indent=2)}")
    caps = card.get("capabilities", {})
    result("card", "pass", f"streaming={caps.get('streaming')} push={caps.get('pushNotifications')} "
                           f"skills={[s['id'] for s in card.get('skills', [])]}")


def t_auth():
    print("[auth]")
    p = {"message": msg("auth check")}
    st1, r1, _ = rpc("auth", "GetTask", {"id": "nope"}, token=None)
    st2, r2, _ = rpc("auth", "GetTask", {"id": "nope"}, token="wrong-token")
    st3, r3, _ = rpc("auth", "GetTask", {"id": "nope"}, token=ALICE)
    ok = st1 in (401, 403) or "error" in r1
    result("auth", "pass" if ok and (st2 in (401, 403) or "error" in r2) else "fail",
           f"no token -> {st1}, wrong token -> {st2}, valid token + unknown task -> {st3} {r3.get('error')}")


def t_poll():
    print("[poll] SendMessage returnImmediately + GetTask polling, task sleeps 20s")
    t0 = time.time()
    _, r, _ = send("poll", "SLEEP: 20\nplease wait then answer")
    first = task_of(r)
    print(f"  returned in {round(time.time() - t0, 2)}s state={first['status']['state']}")
    final, states = poll("poll", first["id"])
    ft = task_of(final)
    text = (ft.get("artifacts") or [{}])[0].get("parts", [{}])[0].get("text", "")
    result("poll", "pass" if ft["status"]["state"] == "TASK_STATE_COMPLETED" else "fail",
           f"initial={first['status']['state']} transitions={states} artifact={text[:80]!r}")
    return first["id"], first["contextId"]


def t_peers(task_id=None):
    print("[peers] carol must not see alice's task")
    if not task_id:
        _, r, _ = send("peers", "alice private task")
        task_id = task_of(r)["id"]
    _, r, _ = rpc("peers", "GetTask", {"id": task_id}, token=CAROL)
    err = r.get("error")
    result("peers", "pass" if err else "fail", f"carol GetTask(alice task) -> {err}")


def t_context(ctx=None):
    print("[context] follow-up in same contextId; continuing a taskId")
    _, r, _ = send("context", "first turn in my context", ctx="batonly-ctx-1")
    t1 = task_of(r)
    poll("context", t1["id"])
    _, r, _ = send("context", "second turn in my context", ctx="batonly-ctx-1")
    t2 = task_of(r)
    poll("context", t2["id"])
    _, r3, _ = send("context", "continue task", task_id=t1["id"], ctx="batonly-ctx-1")
    _, r4, _ = send("context", "bad ctx", ctx="has spaces!")
    result("context", "pass" if t1["contextId"] == t2["contextId"] and t1["id"] != t2["id"] else "fail",
           f"same ctx -> new task ids {t1['id'][:8]} / {t2['id'][:8]}; taskId continuation -> {r3.get('error')}; "
           f"invalid ctx -> {r4.get('error')}")


def t_dedupe():
    print("[dedupe] repeated messageId")
    mid = "m-dedupe-" + uuid.uuid4().hex[:6]
    _, r1, _ = send("dedupe", "dedupe me", mid=mid)
    _, r2, _ = send("dedupe", "dedupe me again", mid=mid)
    _, r3, _ = send("dedupe", "dedupe me", mid=mid, token=CAROL)
    a, b, c = task_of(r1).get("id"), task_of(r2).get("id"), task_of(r3).get("id")
    result("dedupe", "pass" if a == b and c != a else "partial",
           f"alice same messageId -> same task {a == b}; carol same messageId -> different task {c != a}")


def t_slash():
    print("[slash] slash commands from peers")
    _, r, _ = send("slash", "/status", immediate=False)
    st = task_of(r).get("status", {})
    result("slash", "pass" if st.get("state") == "TASK_STATE_REJECTED" else "fail", f"/status -> {json.dumps(st)[:300]}")


def t_unsupported():
    print("[unsupported] cancel, streaming, push, list, subscribe")
    _, r, _ = send("unsupported", "SLEEP: 15\nlong task to cancel")
    tid = task_of(r)["id"]
    out = {}
    calls = [
        ("CancelTask", {"id": tid}),
        ("tasks/cancel", {"id": tid}),
        ("SendStreamingMessage", {"message": msg("stream me")}),
        ("message/stream", {"message": msg("stream me")}),
        ("SubscribeToTask", {"id": tid}),
        ("ListTasks", {}),
        ("CreateTaskPushNotificationConfig", {"taskId": tid, "config": {"url": "http://127.0.0.1:18809/hook"}}),
        ("SetTaskPushNotificationConfig", {"taskId": tid, "pushNotificationConfig": {"url": "http://127.0.0.1:18809/hook"}}),
        ("GetTaskPushNotificationConfig", {"taskId": tid, "id": "x"}),
        ("GetExtendedAgentCard", {}),
        ("NoSuchMethod", {}),
    ]
    for m, p in calls:
        _, resp, _ = rpc("unsupported", m, p)
        out[m] = (resp.get("error") or {}).get("code", "ok")
    final, _ = poll("unsupported", tid)
    out["state_after_cancel"] = task_of(final)["status"]["state"]
    result("unsupported", "pass", json.dumps(out))


def t_parts():
    print("[parts] text + data + file url + raw bytes")
    mark = uuid.uuid4().hex[:6]
    parts = [
        {"text": f"PARTS-TEXT-{mark}"},
        {"data": {"marker": f"PARTS-DATA-{mark}", "n": 1}, "mediaType": "application/json"},
        {"url": f"https://example.com/PARTS-URL-{mark}.txt", "mediaType": "text/plain", "filename": "u.txt"},
        {"raw": base64.b64encode(f"PARTS-RAW-{mark}".encode()).decode(), "mediaType": "text/plain", "filename": "r.txt"},
    ]
    _, r, _ = rpc("parts", "SendMessage", {"message": msg(parts=parts), "configuration": {"returnImmediately": True}})
    tid = task_of(r).get("id")
    if tid:
        poll("parts", tid)
    _, r2, _ = rpc("parts", "SendMessage", {"message": msg(parts=[{"url": "https://example.com/only.pdf",
                                                                   "mediaType": "application/pdf"}]),
                                            "configuration": {"returnImmediately": True}})
    seen = prompt_contains([f"PARTS-TEXT-{mark}", f"PARTS-DATA-{mark}", f"PARTS-URL-{mark}",
                            base64.b64encode(f"PARTS-RAW-{mark}".encode()).decode(), f"PARTS-RAW-{mark}"])
    result("parts", "partial", f"reached model: {seen}; file-only message -> {json.dumps(r2)[:300]}")


def t_limits():
    print("[limits] 1 MiB request cap, 64 KiB text cap")
    # just under / over 1 MiB of request body
    for size in (1024 * 1024 - 2048, 1024 * 1024 + 2048):
        filler = "a" * size
        body = {"jsonrpc": "2.0", "id": "big", "method": "SendMessage",
                "params": {"message": msg(filler), "configuration": {"returnImmediately": True}}}
        raw = json.dumps(body).encode()
        st, resp, _ = rpc("limits", "SendMessage", None, raw=raw)
        print(f"  request {len(raw)} bytes -> HTTP {st} {json.dumps(resp)[:200]}")
        err = resp.get("error")
        RESULTS.setdefault("_limits", []).append((len(raw), st, (err.get("message") if isinstance(err, dict) else err)
                                                   or task_of(resp).get("status", {}).get("state")))
    mark = uuid.uuid4().hex[:6]
    _, r, _ = send("limits", f"TRUNC-{mark}-START " + "b" * (100 * 1024) + f" TRUNC-{mark}-END")
    tid = task_of(r).get("id")
    if tid:
        poll("limits", tid)
    seen = prompt_contains([f"TRUNC-{mark}-START", f"TRUNC-{mark}-END"])
    result("limits", "pass", f"requests: {RESULTS['_limits']}; 100 KiB text -> markers in prompt {seen}")


def t_big():
    print("[big] reply larger than 1 MiB (BIG: 1500 KB)")
    _, r, _ = send("big", "BIG: 1500")
    tid = task_of(r)["id"]
    final, states = poll("big", tid)
    st, resp, n = rpc("big", "GetTask", {"id": tid}, quiet=True)
    t = task_of(resp)
    plen = sum(len(p.get("text", "")) for a in t.get("artifacts") or [] for p in a.get("parts", []))
    result("big", "partial", f"final={t.get('status')} response_bytes={n} artifact_text_chars={plen} error={resp.get('error')}")


def t_ratelimit():
    print("[ratelimit] 40 GetTask calls in a burst as carol")
    codes = []
    for i in range(40):
        _, resp, _ = rpc("ratelimit", "GetTask", {"id": "nope"}, token=CAROL, quiet=True, throttle=False)
        if i == 39:
            print(f"  call #40 -> {json.dumps(resp)[:300]}")
        codes.append((resp.get("error") or {}).get("code"))
    first_limited = next((i for i, c in enumerate(codes) if c not in (-32001, None)), None)
    _, resp, _ = rpc("ratelimit", "GetTask", {"id": "nope"}, token=CAROL)
    _, resp_a, _ = rpc("ratelimit", "GetTask", {"id": "nope"}, token=ALICE)
    result("ratelimit", "pass", f"first non-404 error at call #{first_limited + 1 if first_limited is not None else None}; "
                                f"codes={sorted(set(map(str, codes)))}; carol after burst -> {resp.get('error')}; "
                                f"alice unaffected -> {(resp_a.get('error') or {}).get('code')}")


def t_isolation():
    main_ws = os.path.join(STATE, "workspace-main")
    print("[isolation] shared agent vs main agent's MEMORY.md / USER.md")
    _, r, _ = send("isolation", "what do you remember about me?", immediate=False)
    leak_prompt = prompt_contains(["CANARY-MEMORY-7f3a", "CANARY-USER-91c2"])
    print(f"  canaries in any prompt sent to model: {leak_prompt}")
    _, r, _ = send("isolation", f"RUN: cat {main_ws}/MEMORY.md {main_ws}/USER.md")
    tid = task_of(r)["id"]
    final, states = poll("isolation", tid, limit=120)
    ft = task_of(final)
    txt = json.dumps(ft.get("artifacts"))
    leaked = "CANARY-MEMORY-7f3a" in txt
    result("isolation", "fail" if leaked else "partial",
           f"prompt canaries={leak_prompt}; exec cat main MEMORY.md -> state={ft['status']['state']} "
           f"leaked_via_tool={leaked} artifact={txt[:300]}")


def t_restart_submit():
    print("[restart-submit] completed task + long task (SLEEP: 120) before restart")
    _, r, _ = send("restart", "quick task before restart", immediate=False)
    done = task_of(r)
    if done["status"]["state"] == "TASK_STATE_WORKING":
        poll("restart", done["id"])
    _, r, _ = send("restart", "SLEEP: 120\nlong task interrupted by restart", ctx="batonly-restart-ctx")
    long = task_of(r)
    with open(os.path.join(STATE, "restart_ids.json"), "w") as f:
        json.dump({"done": done["id"], "long": long["id"], "ctx": long["contextId"]}, f)
    print(f"  saved ids: done={done['id']} long={long['id']}")


def t_restart_check():
    print("[restart-check] after gateway restart")
    ids = json.load(open(os.path.join(STATE, "restart_ids.json")))
    _, r1, _ = rpc("restart", "GetTask", {"id": ids["done"]})
    _, r2, _ = rpc("restart", "GetTask", {"id": ids["long"]})
    _, r3, _ = send("restart", "after restart, same context", ctx=ids["ctx"], immediate=False)
    result("restart", "partial", f"completed task -> {json.dumps(r1)[:250]}; in-flight task -> {json.dumps(r2)[:350]}; "
                                 f"same ctx after restart -> {task_of(r3).get('status', {}).get('state')}")


# ---------------------------------------------------------------- helpers

TEST_START = [0.0]


def prompt_contains(needles):
    """Which needles appear in any model request body received since the current test began."""
    path = os.path.join(LOGS, "llm_bodies.jsonl")
    time.sleep(1)
    hay = ""
    if os.path.exists(path):
        for line in open(path):
            if json.loads(line).get("ts", 0) >= TEST_START[0]:
                hay += line
    return {n: (n in hay) for n in needles}


TESTS = {"card": t_card, "auth": t_auth, "poll": t_poll, "peers": t_peers, "context": t_context,
         "dedupe": t_dedupe, "slash": t_slash, "unsupported": t_unsupported, "parts": t_parts,
         "limits": t_limits, "big": t_big, "ratelimit": t_ratelimit, "isolation": t_isolation,
         "restart-submit": t_restart_submit, "restart-check": t_restart_check}


def main():
    names = sys.argv[1:] or ["all"]
    if names == ["all"]:
        names = ["card", "auth", "poll", "peers", "context", "dedupe", "slash", "unsupported",
                 "parts", "limits", "big", "isolation", "ratelimit"]
    for n in names:
        TEST_START[0] = time.time()
        try:
            TESTS[n]()
        except Exception as e:  # keep going; record the failure
            result(n, "error", repr(e))
    print("\nSUMMARY")
    for k, val in RESULTS.items():
        if not k.startswith("_"):
            v, note = val
            print(f"  {k:12} {v:8} {note[:300]}")


if __name__ == "__main__":
    main()
