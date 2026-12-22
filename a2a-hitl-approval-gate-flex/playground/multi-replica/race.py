#!/usr/bin/env python3
"""Cross-replica race checks for the two-replica playground (storage.mode: remote, shared Redis).

Run after `docker compose up -d` (see docker-compose.yaml). Stdlib only:
    python3 -I race.py [rounds]

The playground has no authentication policy, so no request carries an approver identity and
decisions cannot be made here (approve/reject paths are covered by the unit tests). What this
script proves is that the held gate is shared and consistent across replicas:

Scenario 1: a gate escalated on replica A is seen as input-required by 24 simultaneous resumes
            and GetTask calls spread over both replicas; nothing is forwarded.
Scenario 2: the caller cancels on both replicas while resumes race. The gate ends canceled, no
            resume is ever forwarded, and a decision attempt stays refused throughout.
Exit code is non-zero if any expectation fails.
"""
import collections, json, sys, threading, urllib.error, urllib.request

PORTS = {"A": 8081, "B": 8082}
CALLER = {"authorization": "Bearer caller"}
ROUNDS = int(sys.argv[1]) if len(sys.argv) > 1 else 20
failures = []


def call(url, body=None, headers=None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method="POST",
                                 headers={"content-type": "application/json", **(headers or {})})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.status, r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()


def rpc(rid, gate=None, decision=None):
    parts = [{"data": {"decision": decision}}] if decision else [{"text": "please delete the table"}]
    m = {"messageId": f"m{rid}", "role": "ROLE_USER", "parts": parts}
    if gate:
        m["taskId"] = gate
    return {"jsonrpc": "2.0", "id": rid, "method": "SendMessage", "params": {"message": {**m}}}


def escalate(side, rid):
    _, b = call(f"http://localhost:{PORTS[side]}/", rpc(rid), CALLER)
    return json.loads(b)["result"]["task"]["id"]


def resume(side, rid, gate):
    return call(f"http://localhost:{PORTS[side]}/", rpc(rid, gate), CALLER)


def decide(side, rid, gate, decision):
    return call(f"http://localhost:{PORTS[side]}/", rpc(rid, gate, decision),
                {"authorization": "Bearer approver"})


def get_task(side, rid, gate):
    return call(f"http://localhost:{PORTS[side]}/",
                {"jsonrpc": "2.0", "id": rid, "method": "GetTask", "params": {"id": gate}}, CALLER)


def cancel(side, rid, gate):
    return call(f"http://localhost:{PORTS[side]}/",
                {"jsonrpc": "2.0", "id": rid, "method": "CancelTask", "params": {"id": gate}}, CALLER)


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
    res = j.get("result", {})
    task = res.get("task", res if "status" in res else None)
    if task:
        return "task:" + task.get("status", {}).get("state", "?")
    return "forwarded"  # upstream (httpbin) answered, not a gateway envelope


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


print(f"== Scenario 1: {ROUNDS} rounds, 24 simultaneous resumes/GetTask on a held gate")
for rnd in range(ROUNDS):
    gate = escalate("A", 100 + rnd)
    jobs = [lambda i=i: resume("AB"[i % 2], 1000 + i, gate) for i in range(12)]
    jobs += [lambda i=i: get_task("AB"[i % 2], 1100 + i, gate) for i in range(12)]
    c = collections.Counter(reason(b) for _, b in burst(jobs))
    check(dict(c) == {"task:TASK_STATE_INPUT_REQUIRED": 24}, f"s1 round {rnd}: {dict(c)}")
    if rnd < 2:
        print(f" round {rnd}:", dict(c))

print(f"== Scenario 2: {ROUNDS} rounds, cancel on both replicas while resumes race")
for rnd in range(ROUNDS):
    gate = escalate("A", 200 + rnd)
    jobs = [lambda: cancel("A", 2000, gate), lambda: cancel("B", 2001, gate)]
    jobs += [lambda i=i: resume("AB"[i % 2], 2100 + i, gate) for i in range(8)]
    jobs += [lambda i=i: decide("AB"[i % 2], 2200 + i, gate, "approve") for i in range(4)]
    res = burst(jobs)
    c = collections.Counter(reason(b) for _, b in res)
    check(c.get("forwarded", 0) == 0, f"s2 round {rnd}: a resume was forwarded: {dict(c)}")
    _, body = get_task("B", 2300, gate)
    check(reason(body) == "task:TASK_STATE_CANCELED", f"s2 round {rnd}: final state {reason(body)}")
    if rnd < 2:
        print(f" round {rnd}:", dict(c))

print("RESULT:", "PASS" if not failures else f"FAIL ({len(failures)})")
sys.exit(1 if failures else 0)
