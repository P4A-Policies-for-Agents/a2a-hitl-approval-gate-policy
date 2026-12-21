#!/usr/bin/env python3
"""Cross-replica race checks for the two-replica playground (storage.mode: remote, shared Redis).

Run after `docker compose up -d` (see docker-compose.yaml). Stdlib only:
    python3 -I race.py [rounds]

Scenario 1: one approved gate, 24 simultaneous resumes spread over both replicas.
            Expect exactly 1 forwarded, the rest APPROVAL_ALREADY_USED.
Scenario 2: approve and reject callbacks racing across both replicas, then resumes.
            Expect a single winning decision; resumes must agree with it.
Exit code is non-zero if any expectation fails.
"""
import base64, collections, hashlib, hmac, json, sys, threading, time, urllib.error, urllib.request

SECRET = b"playground-only-secret-change-me-0123456789"  # matches config/api.yaml
PORTS = {"A": 8081, "B": 8082}
CALLER = {"authorization": "Bearer caller"}
ROUNDS = int(sys.argv[1]) if len(sys.argv) > 1 else 20
failures = []


def b64(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def token(decision, sub):
    h = b64(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
    p = b64(json.dumps({"sub": sub, "decision": decision, "approver": "it@example.com",
                        "exp": int(time.time()) + 600}).encode())
    return f"{h}.{p}." + b64(hmac.new(SECRET, f"{h}.{p}".encode(), hashlib.sha256).digest())


def call(url, body=None, headers=None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method="POST",
                                 headers={"content-type": "application/json", **(headers or {})})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.status, r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()


def rpc(rid, gate=None):
    m = {"messageId": f"m{rid}", "role": "ROLE_USER", "parts": [{"text": "please delete the table"}]}
    if gate:
        m["taskId"] = gate
    return {"jsonrpc": "2.0", "id": rid, "method": "SendMessage", "params": {"message": {**m}}}


def escalate(side, rid):
    _, b = call(f"http://localhost:{PORTS[side]}/", rpc(rid), CALLER)
    return json.loads(b)["result"]["task"]["id"]


def callback(side, gate, decision):
    return call(f"http://localhost:{PORTS[side]}/a2a-hitl/decision/{gate}", None,
                {"authorization": "Bearer " + token(decision, gate)})


def resume(side, rid, gate):
    return call(f"http://localhost:{PORTS[side]}/", rpc(rid, gate), CALLER)


def reason(body):
    """Short, readable outcome of a gateway reply."""
    try:
        j = json.loads(body)
    except ValueError:
        return "non-json"
    err = j.get("error")
    if isinstance(err, dict):
        info = (err.get("data") or [{}])[0] if isinstance(err.get("data"), list) else {}
        return f"{err.get('code')}/{info.get('reason', '?')}: {(info.get('metadata') or {}).get('detail', err.get('message'))}"
    if "result" in j and "task" in j["result"]:
        return "task:" + j["result"]["task"].get("status", {}).get("state", "?")
    return "forwarded"  # upstream (httpbin) answered, not a gateway envelope


def cb_outcome(s, body):
    try:
        j = json.loads(body)
        detail = j.get("message")
    except ValueError:
        detail = body[:60]
    return f"{s}:{detail}"


def burst(jobs):
    out, bar = [None] * len(jobs), threading.Barrier(len(jobs))

    def run(i, f):
        bar.wait()
        out[i] = f()

    ts = [threading.Thread(target=run, args=(i, f)) for i, f in enumerate(jobs)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    return out


def check(ok, msg):
    if not ok:
        failures.append(msg)
        print("   FAIL:", msg)


print(f"== Scenario 1: {ROUNDS} rounds, 24 simultaneous resumes on an approved gate")
for rnd in range(ROUNDS):
    gate = escalate("A", 100 + rnd)
    s, _ = callback("B", gate, "approve")
    res = burst([lambda i=i: resume("AB"[i % 2], 1000 + i, gate) for i in range(24)])
    c = collections.Counter(reason(b) for _, b in res)
    forwarded = c.get("forwarded", 0)
    used = sum(n for k, n in c.items() if "APPROVAL_ALREADY_USED" in k)
    check(s == 200 and forwarded == 1 and used == 23, f"s1 round {rnd}: cb={s} {dict(c)}")
    if rnd < 2 or forwarded != 1:
        print(f" round {rnd}: cb={s}", dict(c))

print(f"== Scenario 2: {ROUNDS} rounds, approve/reject callbacks racing, then resumes")
tally = collections.Counter()
for rnd in range(ROUNDS):
    gate = escalate("A", 200 + rnd)
    plan = [("A", "approve"), ("B", "reject"), ("A", "reject"), ("B", "approve")]
    cbs = burst([lambda p=p: callback(p[0], gate, p[1]) for p in plan])
    ok = [(p[1], s) for p, (s, _) in zip(plan, cbs) if s == 200]
    bad = [(p[1], s) for p, (s, _) in zip(plan, cbs) if s != 200]
    winners = {d for d, _ in ok}
    check(len(winners) == 1, f"s2 round {rnd}: winners={winners} callbacks={[cb_outcome(*x) for x in cbs]}")
    check(all(s == 409 for _, s in bad), f"s2 round {rnd}: non-200 callbacks not all 409: {bad}")
    res = burst([lambda i=i: resume("AB"[i % 2], 2000 + i, gate) for i in range(4)])
    c = collections.Counter(reason(b) for _, b in res)
    winner = next(iter(winners), None)
    if winner == "approve":
        used = sum(n for k, n in c.items() if "APPROVAL_ALREADY_USED" in k)
        check(c.get("forwarded", 0) == 1 and used == 3, f"s2 round {rnd}: approve won but resumes={dict(c)}")
    elif winner == "reject":
        check(c.get("forwarded", 0) == 0, f"s2 round {rnd}: reject won but a resume was forwarded: {dict(c)}")
    tally[winner] += 1
    if rnd < 3:
        print(f" round {rnd}: winner={winner} callbacks={[cb_outcome(*x) for x in cbs]}")
        print(f"          resumes={dict(c)}")
print(" winners over all rounds:", dict(tally))

print("RESULT:", "PASS" if not failures else f"FAIL ({len(failures)})")
sys.exit(1 if failures else 0)
