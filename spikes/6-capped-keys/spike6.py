#!/usr/bin/env python3
"""Spike 6: OpenRouter per-task capped keys for Mode 2. Stdlib only.

Usage: spike6.py <command>
  preflight   check the management key works, show account credits, count spike keys
  basic       mint a capped key, GET /api/v1/key with it, one call, time until usage updates
  cap         non-streaming calls until the cap trips; how far past the cap the last call lands
  stream      one streaming request whose worst case is far above the cap (mid-stream cut-off?)
  parallel    several concurrent requests started just under the cap (overrun by concurrency)
  revoke      DELETE and PATCH disabled: how fast a key stops working, and the error returned
  inflight    revoke (disable, then delete) while a streaming request is in flight
  patch       PATCH limit up/down, limit_reset daily/weekly/monthly, include_byok_in_limit
  patchlag    how long a PATCHed limit takes to apply (lower to 0, raise again)
  expiry      expires_at a minute out: works before, fails after; how it lists
  sweep       dead-man sweeper demo: ledger + name prefix + deadline
  cleanup     delete every key in this run's ledger, then list to confirm none with the prefix remain
  all         preflight basic cap stream parallel revoke inflight patch patchlag expiry sweep cleanup

Safety:
  * The management key is read from ~/.config/batonly/openrouter-mgmt (or $OPENROUTER_MGMT_FILE)
    into memory and never printed. Child keys live only in memory; anything logged is passed
    through redact() first (first 8 chars + "...").
  * Only keys named PREFIX* are created. Only hashes recorded in this spike's ledger
    (.state/ledger.json, hashes only) are ever PATCHed or DELETEd.
  * Every test checks the account's spend since the baseline (GET /api/v1/credits) and stops
    if it would pass BUDGET_USD. Per-key limits are capped at MAX_KEY_LIMIT.
"""
import datetime as dt
import json
import os
import re
import sys
import threading
import time
import urllib.error
import urllib.request

API = "https://openrouter.ai/api/v1"
PREFIX = "batonly-spike6-"
MODEL = os.environ.get("SPIKE6_MODEL", "openai/gpt-4o-mini")  # $0.15/M in, $0.60/M out
BUDGET_USD = 1.00
MAX_KEY_LIMIT = 0.05
HERE = os.path.dirname(os.path.abspath(__file__))
STATE = os.path.join(HERE, ".state")
LOGS = os.path.join(HERE, "logs")
LEDGER = os.path.join(STATE, "ledger.json")
BASELINE = os.path.join(STATE, "baseline.json")
RUN_ID = dt.datetime.now(dt.timezone.utc).strftime("%m%d%H%M%S")
LOGFILE = os.path.join(LOGS, f"run-{RUN_ID}.jsonl")

_KEY_RE = re.compile(r"sk-or-[A-Za-z0-9_\-]+")
_SECRETS = []  # every key string we hold, so redact() also catches them outside the sk-or- pattern


def redact(obj):
    s = obj if isinstance(obj, str) else json.dumps(obj, default=str)
    for sec in _SECRETS:
        s = s.replace(sec, sec[:8] + "...")
    return _KEY_RE.sub(lambda m: m.group(0)[:8] + "...", s)


def log(event, **kw):
    os.makedirs(LOGS, exist_ok=True)
    rec = {"t": round(time.time(), 3), "event": event, **kw}
    line = redact(rec)
    with open(LOGFILE, "a") as f:
        f.write(line + "\n")
    print(line[:600])


def mgmt_key():
    path = os.environ.get("OPENROUTER_MGMT_FILE", os.path.expanduser("~/.config/batonly/openrouter-mgmt"))
    with open(path) as f:
        k = f.read().strip()
    _SECRETS.append(k)
    return k


MGMT = None


def http(method, path, key, body=None, timeout=60):
    """Returns (status, parsed_json_or_text, elapsed_s). Never raises on HTTP errors."""
    url = path if path.startswith("http") else API + path
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header("Authorization", "Bearer " + key)
    if data is not None:
        req.add_header("Content-Type", "application/json")
    t0 = time.time()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            raw = r.read().decode()
            status = r.status
    except urllib.error.HTTPError as e:
        raw = e.read().decode(errors="replace")
        status = e.code
    except Exception as e:  # network error
        return -1, f"{type(e).__name__}: {e}", time.time() - t0
    try:
        parsed = json.loads(raw) if raw else None
    except ValueError:
        parsed = raw
    return status, parsed, time.time() - t0


# ---------- spend guard ----------

def credits():
    st, body, _ = http("GET", "/credits", MGMT)
    if st != 200:
        raise SystemExit(f"GET /credits failed: {st} {redact(body)}")
    return body["data"]["total_credits"], body["data"]["total_usage"]


def baseline():
    if os.path.exists(BASELINE):
        return json.load(open(BASELINE))["total_usage"]
    _, used = credits()
    os.makedirs(STATE, exist_ok=True)
    json.dump({"total_usage": used, "at": time.time()}, open(BASELINE, "w"))
    return used


def guard(next_worst_case=0.0):
    """Stop if spend since baseline plus the next step's worst case would pass the budget."""
    total, used = credits()
    spent = used - baseline()
    log("spend", spent_since_baseline=round(spent, 6), next_worst_case=next_worst_case,
        account_remaining=round(total - used, 4))
    if spent + next_worst_case > BUDGET_USD:
        raise SystemExit(f"budget guard: spent {spent:.4f} + next {next_worst_case} > {BUDGET_USD}")
    return spent


# ---------- ledger (hashes only) and key minting ----------

def ledger():
    return json.load(open(LEDGER)) if os.path.exists(LEDGER) else []


def save_ledger(rows):
    os.makedirs(STATE, exist_ok=True)
    tmp = LEDGER + ".tmp"
    json.dump(rows, open(tmp, "w"), indent=1)
    os.replace(tmp, LEDGER)


def mint(tag, limit, ttl_s=900, **extra):
    """Create a capped key. Returns (hash, key_string, create_response_without_key)."""
    assert limit is not None and 0 < limit <= MAX_KEY_LIMIT, limit
    name = f"{PREFIX}{RUN_ID}-{tag}"
    body = {"name": name, "limit": limit, **extra}
    st, resp, el = http("POST", "/keys", MGMT, body)
    if st not in (200, 201):
        log("mint_failed", tag=tag, status=st, body=resp)
        return None, None, resp
    key = resp.pop("key")
    _SECRETS.append(key)
    h = resp["data"]["hash"]
    rows = ledger()
    rows.append({"hash": h, "name": name, "created": time.time(), "deadline": time.time() + ttl_s,
                 "state": "running"})
    save_ledger(rows)
    log("minted", tag=tag, status=st, elapsed=round(el, 3), key=key, data=resp["data"])
    return h, key, resp


def owned(h):
    return any(r["hash"] == h for r in ledger())


def mark(h, state):
    rows = ledger()
    for r in rows:
        if r["hash"] == h:
            r["state"] = state
    save_ledger(rows)


def delete_key(h):
    assert owned(h), "refusing to delete a key this spike did not create"
    st, body, el = http("DELETE", f"/keys/{h}", MGMT)
    log("deleted", hash=h, status=st, elapsed=round(el, 3), body=body)
    if st in (200, 404):
        mark(h, "deleted")
    return st


def patch_key(h, **fields):
    assert owned(h), "refusing to patch a key this spike did not create"
    st, body, el = http("PATCH", f"/keys/{h}", MGMT, fields)
    log("patched", hash=h, fields=fields, status=st, elapsed=round(el, 3), body=body)
    return st, body


def key_info_mgmt(h):
    st, body, _ = http("GET", f"/keys/{h}", MGMT)
    return body.get("data") if st == 200 and isinstance(body, dict) else {"status": st, "body": body}


def key_info_child(key):
    st, body, el = http("GET", "/key", key)
    return st, (body.get("data") if st == 200 else body), el


# ---------- model calls ----------

# gpt-4o-mini refuses "count to 3000" (about 50 tokens back); a long story gives 1-3k tokens per call.
LONG_PROMPT = ("Write a very long, detailed story of at least 5000 words about a lighthouse keeper and a storm. "
               "Use many chapters with headings. Keep writing until you reach the length; do not summarise.")


def chat(key, prompt="Say OK.", max_tokens=8, timeout=180):
    body = {"model": MODEL, "messages": [{"role": "user", "content": prompt}],
            "max_tokens": max_tokens, "usage": {"include": True}}
    st, resp, el = http("POST", "/chat/completions", key, body, timeout=timeout)
    out = {"status": st, "elapsed": round(el, 2)}
    if st == 200 and isinstance(resp, dict):
        u = resp.get("usage") or {}
        out.update(id=resp.get("id"), completion_tokens=u.get("completion_tokens"),
                   prompt_tokens=u.get("prompt_tokens"), cost=u.get("cost"),
                   finish=(resp.get("choices") or [{}])[0].get("finish_reason"))
    else:
        out["body"] = resp
    return out


def stream_chat(key, prompt=LONG_PROMPT, max_tokens=16000, on_chunk=None, timeout=300):
    """Streams a chat completion. Returns a summary including any error chunk or broken stream."""
    body = {"model": MODEL, "messages": [{"role": "user", "content": prompt}],
            "max_tokens": max_tokens, "stream": True, "usage": {"include": True}}
    req = urllib.request.Request(API + "/chat/completions", data=json.dumps(body).encode(), method="POST")
    req.add_header("Authorization", "Bearer " + key)
    req.add_header("Content-Type", "application/json")
    t0 = time.time()
    res = {"chunks": 0, "chars": 0, "usage": None, "finish": None, "error": None, "status": None,
           "comments": []}
    try:
        r = urllib.request.urlopen(req, timeout=timeout)
    except urllib.error.HTTPError as e:
        res.update(status=e.code, error=e.read().decode(errors="replace"), elapsed=round(time.time() - t0, 2))
        return res
    except Exception as e:
        res.update(status=-1, error=f"{type(e).__name__}: {e}", elapsed=round(time.time() - t0, 2))
        return res
    res["status"] = r.status
    try:
        for raw in r:
            line = raw.decode(errors="replace").strip()
            if not line:
                continue
            if line.startswith(":"):
                if len(res["comments"]) < 3:
                    res["comments"].append(line[:80])
                continue
            if not line.startswith("data:"):
                continue
            payload = line[5:].strip()
            if payload == "[DONE]":
                res["done"] = True
                break
            try:
                ev = json.loads(payload)
            except ValueError:
                continue
            if "error" in ev:
                res["error"] = ev["error"]
            ch = (ev.get("choices") or [{}])[0]
            delta = (ch.get("delta") or {}).get("content") or ""
            res["chunks"] += 1
            res["chars"] += len(delta)
            if ch.get("finish_reason"):
                res["finish"] = ch["finish_reason"]
            if ev.get("usage"):
                res["usage"] = {k: ev["usage"].get(k) for k in ("prompt_tokens", "completion_tokens", "cost")}
            res.setdefault("id", ev.get("id"))
            if on_chunk:
                on_chunk(res, time.time() - t0)
    except Exception as e:
        res["error"] = res["error"] or f"stream broke: {type(e).__name__}: {e}"
    res["elapsed"] = round(time.time() - t0, 2)
    return res


def wait_usage(key, before, expect_min=1e-9, max_wait=90, step=0.5):
    """Poll GET /api/v1/key with the child key until usage moves by expect_min. Returns (seconds, data)."""
    t0 = time.time()
    data = None
    while time.time() - t0 < max_wait:
        st, data, _ = key_info_child(key)
        if st == 200 and data.get("usage", 0) - before >= expect_min:
            return round(time.time() - t0, 2), data
        time.sleep(step)
    return None, data


def wait_usage_mgmt(h, before, max_wait=90, step=1.0):
    t0 = time.time()
    d = None
    while time.time() - t0 < max_wait:
        d = key_info_mgmt(h)
        if isinstance(d, dict) and d.get("usage", 0) > before:
            return round(time.time() - t0, 2), d
        time.sleep(step)
    return None, d


def settle(h, expect=0.0, max_wait=90):
    """Wait until the key's usage reaches `expect` (the sum of costs the responses reported) and
    then stops changing. Reads are eventually consistent (a later read can show a lower usage than
    an earlier one), so two equal reads alone are not enough: in the parallel run they settled on
    3 of 5 requests. Returns the final usage seen."""
    last, t0 = None, time.time()
    while time.time() - t0 < max_wait:
        u = key_info_mgmt(h).get("usage")
        if u is not None and u == last and u >= expect - 1e-9:
            return u
        last = u
        time.sleep(5)
    return last


# ---------- tests ----------

def t_preflight():
    total, used = credits()
    baseline()
    st, body, _ = http("GET", "/keys?include_disabled=true", MGMT)
    keys = body.get("data", []) if st == 200 else []
    log("preflight", list_status=st, total_credits=total, total_usage=used, remaining=round(total - used, 4),
        keys_listed=len(keys), spike_keys=[k["name"] for k in keys if k.get("name", "").startswith(PREFIX)],
        item_fields=sorted(keys[0].keys()) if keys else None)
    st, body, _ = http("GET", "/key", MGMT)
    log("mgmt_key_self", status=st, fields=sorted(body.get("data", {}).keys()) if st == 200 else body)


def t_basic():
    guard(0.01)
    h, key, resp = mint("basic", 0.01)
    st, data, el = key_info_child(key)
    log("child_get_key_fresh", status=st, latency=round(el, 3), data=data)
    before = data.get("usage", 0)
    r = chat(key)
    log("basic_call", **r)
    secs, data = wait_usage(key, before)
    log("usage_update_latency", seconds=secs, call_cost=r.get("cost"), data=data)
    # a second call and time again, to get two samples
    before = data.get("usage", 0) if data else before
    r = chat(key, max_tokens=50, prompt="Name five rivers.")
    log("basic_call2", **r)
    secs, data = wait_usage(key, before)
    log("usage_update_latency2", seconds=secs, call_cost=r.get("cost"), data=data)
    log("mgmt_view", data=key_info_mgmt(h))
    delete_key(h)


def t_cap():
    limit = 0.005
    guard(limit * 3)
    h, key, _ = mint("cap", limit)
    calls = []
    for i in range(30):
        r = chat(key, prompt=LONG_PROMPT, max_tokens=4000)
        st, d, _ = key_info_child(key)
        r["key_usage_after"] = d.get("usage") if st == 200 else d
        r["limit_remaining_after"] = d.get("limit_remaining") if st == 200 else None
        log("cap_call", i=i, **r)
        calls.append(r)
        if r["status"] != 200:
            break
    paid = sum(c.get("cost") or 0 for c in calls)
    final = settle(h, paid)
    log("cap_result", limit=limit, final_usage=final, sum_reported_cost=round(paid, 6),
        overrun=round((final or 0) - limit, 6), calls_ok=sum(c["status"] == 200 for c in calls))
    # one more call after settling, and a tiny one (does a tiny request still pass near the cap?)
    log("cap_after_settle_tiny", **chat(key, max_tokens=1))
    delete_key(h)


def t_stream():
    limit = 0.0005  # one 16k-token reply on gpt-4o-mini costs up to about $0.0096
    guard(0.02)
    h, key, _ = mint("stream", limit)
    marks = []

    def on_chunk(res, t):
        if res["chunks"] % 200 == 0:
            marks.append((round(t, 1), res["chars"]))

    r = stream_chat(key, max_tokens=16000, on_chunk=on_chunk)
    log("stream_result", limit=limit, progress=marks[-5:], **r)
    final = settle(h, (r.get("usage") or {}).get("cost") or 0)
    log("stream_overrun", limit=limit, final_usage=final, overrun=round((final or 0) - limit, 6))
    log("stream_after", **chat(key, max_tokens=1))
    delete_key(h)


def t_parallel():
    limit = 0.0005
    n = 5  # each worst case ~$0.0024 (4000 output tokens)
    guard(n * 0.0025 + 0.005)
    used0 = credits()[1]
    h, key, _ = mint("parallel", limit)
    out = [None] * n

    def worker(i):
        out[i] = stream_chat(key, max_tokens=4000)

    ths = [threading.Thread(target=worker, args=(i,)) for i in range(n)]
    for t in ths:
        t.start()
    for t in ths:
        t.join()
    for i, r in enumerate(out):
        log("parallel_call", i=i, **{k: r.get(k) for k in ("status", "chars", "finish", "usage", "error", "elapsed")})
    final = settle(h, sum((r.get("usage") or {}).get("cost") or 0 for r in out))
    log("parallel_overrun", limit=limit, n=n, final_usage=final, overrun=round((final or 0) - limit, 6),
        multiple_of_cap=round((final or 0) / limit, 2), account_usage_delta=round(credits()[1] - used0, 7))
    delete_key(h)


def hammer_until_fail(key, max_s=30):
    """Call GET /api/v1/key and a 1-token completion repeatedly until both fail. Returns timings."""
    t0 = time.time()
    first = {}
    ok = {"get_key": 0, "chat": 0}
    while time.time() - t0 < max_s and len(first) < 2:
        if "chat" not in first:
            r = chat(key, max_tokens=1)
            if r["status"] != 200:
                first["chat"] = {"after_s": round(time.time() - t0, 3), "status": r["status"], "body": r.get("body"),
                                 "ok_before": ok["chat"]}
            else:
                ok["chat"] += 1
        if "get_key" not in first:
            st, d, _ = key_info_child(key)
            if st != 200:
                first["get_key"] = {"after_s": round(time.time() - t0, 3), "status": st, "body": d,
                                    "ok_before": ok["get_key"]}
            else:
                ok["get_key"] += 1
    return first


def t_revoke():
    guard(0.01)
    # disable (soft revoke)
    h, key, _ = mint("disable", 0.01)
    log("pre_disable_call", **chat(key, max_tokens=1))
    patch_key(h, disabled=True)
    log("after_disable", **hammer_until_fail(key))
    patch_key(h, disabled=False)
    t0 = time.time()
    tries = 0
    while time.time() - t0 < 90:
        tries += 1
        r = chat(key, max_tokens=1)
        if r["status"] == 200:
            break
        time.sleep(2)
    log("after_reenable", seconds_after_patch=round(time.time() - t0, 2), tries=tries, **r)
    delete_key(h)
    # delete (hard revoke)
    h, key, _ = mint("delete", 0.01)
    log("pre_delete_call", **chat(key, max_tokens=1))
    delete_key(h)
    log("after_delete", **hammer_until_fail(key))
    st, body, _ = http("GET", f"/keys/{h}", MGMT)
    log("mgmt_get_deleted", status=st, body=body)
    st, body, _ = http("DELETE", f"/keys/{h}", MGMT)
    log("delete_again", status=st, body=body)


def _inflight(kind):
    h, key, _ = mint("inflight-" + kind, 0.02)
    state = {"revoked_at": None, "chars_at_revoke": None, "t_revoke": None}

    def on_chunk(res, t):
        if state["revoked_at"] is None and t > 3 and res["chars"] > 0:
            state["revoked_at"] = round(t, 2)
            state["chars_at_revoke"] = res["chars"]
            threading.Thread(target=revoke).start()

    def revoke():
        if kind == "disable":
            patch_key(h, disabled=True)
        else:
            delete_key(h)

    r = stream_chat(key, max_tokens=8000, on_chunk=on_chunk)
    log("inflight_result", kind=kind, revoked_at_s=state["revoked_at"], chars_at_revoke=state["chars_at_revoke"],
        **{k: r.get(k) for k in ("status", "chars", "finish", "usage", "error", "elapsed", "done")})
    if kind == "disable":
        final = settle(h, (r.get("usage") or {}).get("cost") or 0)
        log("inflight_disable_billed", final_usage=final)
        log("inflight_disable_next_call", **chat(key, max_tokens=1))
        delete_key(h)
    else:
        log("inflight_delete_next_call", **chat(key, max_tokens=1))
        if r.get("id"):
            st, body, _ = http("GET", f"/generation?id={r['id']}", MGMT)
            log("inflight_delete_generation", status=st, body=body)


def t_inflight():
    guard(0.02)
    _inflight("disable")
    _inflight("delete")


def t_patch():
    guard(0.01)
    h, key, resp = mint("patch", 0.002)
    log("patch_fresh", data=key_info_mgmt(h))
    # exhaust a tiny cap, then raise it and lower it
    for i in range(5):
        r = chat(key, prompt=LONG_PROMPT, max_tokens=4000)
        log("patch_fill", i=i, **{k: r.get(k) for k in ("status", "cost", "body")})
        if r["status"] != 200:
            break
    settle(h, 0.002)
    log("patch_capped_call", **chat(key, max_tokens=1))
    patch_key(h, limit=0.008)
    log("patch_after_raise", **_poll_chat(key, want_ok=True))
    usage = key_info_mgmt(h).get("usage")
    patch_key(h, limit=round(max(usage * 0.5, 0.0001), 6))
    log("patch_after_lower_below_usage", **_poll_chat(key, want_ok=False))
    # resets and byok flag
    for reset in ("daily", "weekly", "monthly", None, "hourly"):
        patch_key(h, limit_reset=reset)
    patch_key(h, include_byok_in_limit=False)
    patch_key(h, limit=None)  # remove the cap entirely? record what happens, then restore one
    log("patch_after_null_limit", data=key_info_mgmt(h))
    patch_key(h, limit=0.001)
    st, d, _ = key_info_child(key)
    log("patch_child_view", status=st, data=d)
    delete_key(h)
    # minting with limit_reset directly
    h2, key2, resp2 = mint("daily", 0.01, limit_reset="daily")
    st, d, _ = key_info_child(key2)
    log("daily_child_view", status=st, data=d)
    delete_key(h2)
    # limit 0 and a too-precise limit
    st, body, _ = http("POST", "/keys", MGMT, {"name": f"{PREFIX}{RUN_ID}-zero", "limit": 0})
    if st in (200, 201):
        k0 = body.pop("key")
        _SECRETS.append(k0)
        rows = ledger()
        rows.append({"hash": body["data"]["hash"], "name": body["data"]["name"], "created": time.time(),
                     "deadline": time.time(), "state": "running"})
        save_ledger(rows)
        log("zero_limit_minted", data=body["data"])
        log("zero_limit_call", **chat(k0, max_tokens=1))
        delete_key(body["data"]["hash"])
    else:
        log("zero_limit_rejected", status=st, body=body)


def _poll_chat(key, want_ok, max_s=90):
    t0, n = time.time(), 0
    while time.time() - t0 < max_s:
        n += 1
        r = chat(key, max_tokens=1)
        if (r["status"] == 200) == want_ok:
            return {"seconds": round(time.time() - t0, 2), "calls": n, "status": r["status"],
                    "body": r.get("body")}
    return {"seconds": None, "calls": n}


def t_patchlag():
    """How long a PATCHed limit takes to apply, in both directions (1-token calls, ~$0.000002 each)."""
    guard(0.005)
    h, key, _ = mint("patchlag", 0.005)
    log("patchlag_first", **chat(key, max_tokens=1))
    patch_key(h, limit=0)
    log("patchlag_lowered_to_0", **_poll_chat(key, want_ok=False))
    patch_key(h, limit=0.005)
    log("patchlag_raised_again", **_poll_chat(key, want_ok=True))
    patch_key(h, limit_reset="daily")
    st, d, _ = key_info_child(key)
    log("patchlag_daily_child_view", status=st, limit_reset=d.get("limit_reset") if st == 200 else d,
        effective_budget=d.get("effective_budget") if st == 200 else None)
    delete_key(h)


def t_expiry():
    guard(0.005)
    exp = (dt.datetime.now(dt.timezone.utc) + dt.timedelta(seconds=60)).strftime("%Y-%m-%dT%H:%M:%SZ")
    h, key, resp = mint("expiry", 0.005, expires_at=exp)
    if not h:
        return
    log("expiry_before", **chat(key, max_tokens=1))
    st, d, _ = key_info_child(key)
    log("expiry_child_view", status=st, data=d)
    exp_t = dt.datetime.strptime(exp, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=dt.timezone.utc).timestamp()
    while time.time() < exp_t - 1:
        time.sleep(1)
    t_fail = None
    while time.time() < exp_t + 120:
        r = chat(key, max_tokens=1)
        if r["status"] != 200:
            t_fail = round(time.time() - exp_t, 2)
            log("expiry_after", seconds_after_expires_at=t_fail, **r)
            break
        time.sleep(1)
    if t_fail is None:
        log("expiry_after", note="still working 120 s after expires_at")
    st, body, _ = http("GET", "/keys?include_expired=false", MGMT)
    listed = any(k["hash"] == h for k in body.get("data", []))
    st2, body2, _ = http("GET", "/keys?include_expired=true", MGMT)
    listed2 = [k for k in body2.get("data", []) if k["hash"] == h]
    log("expiry_listing", in_default_list=listed, in_include_expired=bool(listed2),
        item=listed2[0] if listed2 else None)
    # past and minute-precision expiries
    for bad in ("2020-01-01T00:00:00Z", dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%MZ")):
        st, body, _ = http("POST", "/keys", MGMT, {"name": f"{PREFIX}{RUN_ID}-badexp", "limit": 0.001,
                                                   "expires_at": bad})
        if st in (200, 201):
            _SECRETS.append(body.pop("key"))
            rows = ledger()
            rows.append({"hash": body["data"]["hash"], "name": body["data"]["name"], "created": time.time(),
                         "deadline": time.time(), "state": "running"})
            save_ledger(rows)
        log("expiry_bad_value", value=bad, status=st, body=body)
    delete_key(h)


def list_prefix_keys():
    """All keys named PREFIX*, across pages, including disabled and expired ones."""
    out, offset = [], 0
    while True:
        st, body, _ = http("GET", f"/keys?include_disabled=true&include_expired=true&offset={offset}", MGMT)
        if st != 200:
            raise SystemExit(f"list failed {st} {redact(body)}")
        page = body.get("data", [])
        out += [k for k in page if (k.get("name") or "").startswith(PREFIX)]
        if len(page) < 100:
            return out
        offset += len(page)


def sweep(now=None, dry=False):
    """Dead-man sweeper. Deletes a key only if its name has PREFIX *and* it is in the local ledger
    *and* its task is finished or past its deadline. Keys in the ledger but missing upstream are
    marked gone. Prefix keys not in the ledger are reported as orphans, never deleted here."""
    now = now or time.time()
    upstream = {k["hash"]: k for k in list_prefix_keys()}
    rows = ledger()
    actions = []
    for r in rows:
        if r["state"] == "deleted":
            continue
        if r["hash"] not in upstream:
            actions.append(("gone", r["name"]))
            r["state"] = "deleted"
            continue
        if r["state"] in ("finished", "failed") or now > r["deadline"]:
            actions.append(("delete", r["name"]))
            if not dry:
                st, body, _ = http("DELETE", f"/keys/{r['hash']}", MGMT)
                if st in (200, 404):
                    r["state"] = "deleted"
                actions[-1] += (st,)
        else:
            actions.append(("keep", r["name"]))
    save_ledger(rows)
    known = {r["hash"] for r in rows}
    orphans = [k["name"] for h, k in upstream.items() if h not in known]
    return actions, orphans


def t_sweep():
    guard(0.0)
    live_h, _, _ = mint("sweep-live", 0.001, ttl_s=3600)
    stale_h, _, _ = mint("sweep-stale", 0.001, ttl_s=-1)
    done_h, _, _ = mint("sweep-done", 0.001, ttl_s=3600)
    mark(done_h, "finished")
    t0 = time.time()
    actions, orphans = sweep()
    log("sweep_pass1", seconds=round(time.time() - t0, 2), actions=actions, orphans=orphans)
    actions, orphans = sweep(now=time.time() + 7200)  # simulate the app restarting two hours later
    log("sweep_pass2_later", actions=actions, orphans=orphans)


def t_cleanup():
    for r in ledger():
        if r["state"] != "deleted":
            delete_key(r["hash"])
    remaining = list_prefix_keys()
    _, used = credits()
    log("cleanup", remaining_prefix_keys=[k["name"] for k in remaining],
        spent_since_baseline=round(used - baseline(), 6))


TESTS = {"preflight": t_preflight, "basic": t_basic, "cap": t_cap, "stream": t_stream, "parallel": t_parallel,
         "revoke": t_revoke, "inflight": t_inflight, "patch": t_patch, "patchlag": t_patchlag, "expiry": t_expiry, "sweep": t_sweep,
         "cleanup": t_cleanup}


def main():
    global MGMT
    if len(sys.argv) < 2 or sys.argv[1] not in list(TESTS) + ["all"]:
        print(__doc__)
        sys.exit(2)
    MGMT = mgmt_key()
    names = list(TESTS) if sys.argv[1] == "all" else [sys.argv[1]]
    for n in names:
        log("test_start", test=n, model=MODEL)
        try:
            TESTS[n]()
        except SystemExit:
            raise
        except Exception as e:
            log("test_error", test=n, error=f"{type(e).__name__}: {e}")
        if n != "cleanup":
            log("ledger_open", hashes=[r["name"] for r in ledger() if r["state"] != "deleted"])


if __name__ == "__main__":
    main()
