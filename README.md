# A2A HITL Approval Gate

A MuleSoft Omni Gateway custom policy that puts a **human in the loop** in front of risky
[A2A v1.0](https://a2a-protocol.org) agent invocations. Rules and an optional LLM judge classify each
`SendMessage` / `SendStreamingMessage` as allow, block or escalate. An escalated call is never forwarded
to the agent. The caller receives an `input-required` Task. An approver on the configured list decides
**in-band**, with a second A2A `SendMessage` on the same Task. When the caller resumes, the original request
is forwarded once.

Everything the gate does is defined by A2A v1.0: `TASK_STATE_INPUT_REQUIRED`, resuming with
`message.taskId`, `GetTask`, and `CancelTask`. The approver's decision is an ordinary `SendMessage` with a
data part. Nothing outside A2A is used: no callback route, no signed tokens, no out-of-band decision API.
The optional approval notification is a plain outbound webhook for the approver's convenience. It is not part
of the protocol.

Built with the [Policy Development Kit (PDK)](https://docs.mulesoft.com/pdk/latest/policies-pdk-overview)
1.11.0 as a split-model project. **A2A v1.0 only**: legacy v0.3 methods (`message/send`, ...) are rejected
with `VERSION_NOT_SUPPORTED`.

```
a2a-hitl-approval-gate-policy/
├── a2a-hitl-approval-gate-definition/   # gcl.yaml schema + exchange.json
├── a2a-hitl-approval-gate-flex/         # Rust implementation, unit + Docker integration tests, playground
└── docs/spec.md                         # behaviour spec (classification, gate Task, decisions, state machine)
```

## Prerequisite: an upstream authentication policy

The gate identifies approvers by the identity an **upstream authentication policy** sets in the filter chain.
Place an authentication policy (for example client ID enforcement or JWT validation) **before** this policy.
Without one, no caller can be identified as an approver, so every decision is refused with `NOT_AN_APPROVER`
and held requests can only expire.

## How it works

1. **Classify.** Rules (regex over JSON paths) and/or a judge produce `allow`, `block` or `escalate`.
   Non-A2A traffic, MCP, and other JSON-RPC pass through untouched.
2. **Hold.** On `escalate` the policy stores the original request under a gate id `hitl-<uuid>`. It answers the
   caller with a `TASK_STATE_INPUT_REQUIRED` Task whose `id` is the gate id. Nothing reaches the agent.
   If an approval channel is configured, it is notified too.
3. **Decide.** An approver sends `SendMessage` with `message.taskId` = gate id and a data part
   `{"data": {"decision": "approve"}}` (or `"reject"`). The gateway answers the decision itself and never
   forwards it. The approver must be on the `approvers` list. An approver cannot decide a request they submitted.
4. **Resume.** The caller polls `GetTask` on the gate id. Once the gate is approved, the caller resends the
   original message with `message.taskId` = gate id. The stored original body is forwarded, with the new
   JSON-RPC `id`, and the approval is consumed. A second resume is refused with `APPROVAL_ALREADY_USED`.

A rejected or expired gate answers `GetTask` and follow-ups with a terminal Task (`TASK_STATE_REJECTED`).
A canceled gate answers with `TASK_STATE_CANCELED`.

A held request is bound to the caller who submitted it (hash of `principalHeader`), its operation, wire binding
and route (canonical path, tenant prefix included). A different caller, or the same call on another route,
cannot resume it. A decision from an approver is checked against the approver list before the gate is looked up,
so the response does not reveal whether a gate id exists to someone who is not an approver.

Hardening: request paths are percent-decoded and dot-segments resolved before routing (so `/message%3Asend`
is still `message:send`); an A2A-shaped body the gateway cannot read strictly (invalid JSON, NaN, over-deep
nesting, a JSON-RPC batch, an empty or non-object HTTP+JSON send body) is rejected with `PARSE_ERROR`
instead of passed through; a request larger than the judge's `maxInputBytes` is held even if the judge
answers `allow` on the visible part.

## Configuration

| Property | Default | Notes |
| --- | --- | --- |
| `mode` | `rules` | `rules` (needs at least one rule), `llm-judge`, or `both` (rules first; a rule block skips the judge). |
| `rules[]` | `[]` | `name`, `path`, optional `pattern` (regex), `verdict` (`escalate` or `block`). `path` is dotted with `[idx]` / `[*]`, resolved against `params` (JSON-RPC) or the body (HTTP+JSON). Empty path means the whole root. |
| `judge.provider` | `openai-decisions` | Also `gemini-decisions`, `openai-chat`, `anthropic`, `gemini` (generateContent). |
| `judge.service` / `path` / `model` / `apiKey` | | `openai-decisions`: `POST /v1/decisions`, model `gpt-6-luna`, `Authorization: Bearer`. `gemini-decisions`: `POST /v1beta/decisions`, model `gemini-decision-2` (or `gemini-decision-1`), `x-goog-api-key`. |
| `judge.questions[]` | built-in | Decisions providers only: yes/no risk questions with `escalateAt` / `blockAt`. Ignored by chat providers. `gemini-decisions` names must match `[A-Za-z0-9_-]+`. |
| `judge.prompt` | | `prefix` + `instructions` + `suffix` form the system prompt. Placeholders `{{method}}`, `{{transport}}`, `{{contextId}}`, `{{principal}}`, `{{matchedRules}}`. `inputSelector` (DataWeave) picks what the judge sees; `maxInputBytes` caps it. |
| `judge.failMode` | `escalate` | Outcome on judge error, timeout, refusal or unparseable output (`escalate`, `block`, `allow`). |
| `approvers` | required | Non-empty list of client ids (preferred) or authentication principals allowed to approve or reject. Matched against the identity an upstream authentication policy sets. |
| `approvalTtlSeconds` | `3600` (min 30) | How long a held request waits for a decision before it expires. |
| `pendingMessage` | built-in | Caller-facing status text while a request is held (`TASK_STATE_INPUT_REQUIRED`). Up to 1024 characters. Keep rule and judge detail out; that goes to the approver view. Empty uses the built-in text, which asks the caller to poll `GetTask` and resend once approved. |
| `approvedMessage` | built-in | Caller-facing status text once approved (still `TASK_STATE_INPUT_REQUIRED`). Up to 1024 characters. Should tell the caller to resend the original message with `message.taskId` set. Empty uses the built-in text. |
| `timeoutAction` | `deny` | `allow` forwards the original request when a gate expires unanswered. `deny` answers the resume with `APPROVAL_TIMED_OUT`. |
| `includeRequest` | `true` | Include a truncated copy of the held request in the approver's view of the gate Task and in the notification. |
| `approvalChannel.service` / `path` / `timeoutMs` | none | Optional. Notifies an out-of-band system (chat, ticketing) that a request is waiting. Not part of A2A. Without it, the caller relays the gate task id to the approver. A failed notification fails closed. |
| `storage.mode` | `remote` | `remote` is shared across replicas (needs a Redis-backed store). `local` is single-replica only, for tests and the local playground. |
| `storage.name` | `a2a-hitl` | Storage namespace. |
| `storage.encryptStoredBody` | `false` | Requests at-rest encryption of the stored body (PDK experimental). A request only: honoured by Redis, filesystem and distributed storage on Omni 1.15+, plaintext elsewhere. |
| `auditSink` | none | Optional endpoint that receives one JSON event per decision (`allowed`, `blocked`, `escalated`, `approved`, `rejected`, `canceled`, `forwarded`, `forwarded_on_timeout`). |
| `principalHeader` | `authorization` | Header hashed to identify the caller. A held request can only be resumed by the same caller. |
| `maxRequestBytes` | `262144` | Larger send requests are refused, since the full body is stored while approval is pending. |

A minimal config:

```yaml
rules:
  - name: destructive-verbs
    path: message.parts[*].text
    pattern: "(?i)\\b(delete|drop|wire|transfer)\\b"
    verdict: escalate
approvers:
  - approver-service-account
storage:
  mode: remote
```

### Upgrading from 2.1.x

Version 2.2.0 changes no behaviour, configuration, or stored-record shape. It records the live check of 2.1.x on
a gateway with `storage.mode: remote` (gossip-replicated storage). On `local` storage the same check showed
intermittent `TASK_NOT_FOUND` on task-bound calls, because `local` is per-replica; on `remote` every call succeeded
on the first try. Keep `remote` for any deployment with more than one replica.

### Upgrading from 2.0.0

Version 2.1.0 lets a listed client decide its own held request. The 2.0.0 refusal (`SELF_APPROVAL_REFUSED`)
is removed. This is the pattern where an agent asks for confirmation before it completes a task. The
approval proves that a listed client confirmed the request, not that a human did. Keep approvers that must be
humans on a separate, human-driven client. No stored-record or configuration changes.

### Upgrading from 1.x

Version 2.0.0 removes the callback route, the `callbackPath` and `callbackSecret` properties, and the
HS256 verifier. Approval decisions move in-band (see above). The stored record shape also changed, so
records written by 1.x do not decode under 2.0.0. Drain or expire pending approvals before rolling out 2.0.0,
and update configurations to list `approvers`.

## Error responses

JSON-RPC errors are HTTP 200 with `error.data = [google.rpc.ErrorInfo]`. HTTP+JSON errors use the native
status with `{"error":{code,message,details:[ErrorInfo]}}`. The ErrorInfo `domain` is
`a2a-hitl-gate.p4a.ai`. Policy-owned denials use JSON-RPC code `-32020` and carry a fixed `reason` code. The
human-readable message is generic on purpose: rule names, judge output and judge health stay in the audit sink and
the approver's view, not in the caller's response.

| `reason` | JSON-RPC code | HTTP | When |
| --- | --- | --- | --- |
| `BLOCKED_BY_POLICY` | -32020 | 403 | A rule or the judge blocked the request. |
| `NOT_AN_APPROVER` | -32020 | 403 | A decision came from a client or principal not on `approvers`. Checked before the gate is looked up. |
| `APPROVAL_ALREADY_DECIDED` | -32020 | 409 | A conflicting decision: the gate is already approved, rejected or canceled. |
| `APPROVAL_ALREADY_USED` | -32020 | 403 | A resume after the approved request was already forwarded. |
| `APPROVAL_TIMED_OUT` | -32020 | 403 | A resume or decision after the approval window with `timeoutAction: deny`. |
| `APPROVAL_STORE_UNAVAILABLE` | -32020 | 503 | Shared storage failed. Fails closed. |
| `APPROVAL_CHANNEL_UNAVAILABLE` | -32020 | 503 | The approval notification failed. Fails closed. |
| `TASK_NOT_FOUND` | -32001 | 404 | Unknown gate id, or a caller that is neither listed nor the submitter asked for it. |
| `TASK_NOT_CANCELLABLE` | -32002 | 409 | `CancelTask` on a gate that is already terminal (rejected, expired or completed). |
| `UNSUPPORTED_OPERATION` | -32004 | 400 | `SubscribeToTask` on a gate id. |
| `VERSION_NOT_SUPPORTED` | -32009 | 400 | Legacy v0.3 method. |
| `REQUEST_TOO_LARGE` | -32600 | 413 | Send body over `maxRequestBytes`. |
| `INVALID_REQUEST` | -32600 | 400 | Operation or route does not match the held request, or a decision value other than `approve` / `reject`. |
| `PARSE_ERROR` | -32700 | 400 | A2A-shaped body the gateway cannot read strictly. |

A follow-up that resumes a rejected, canceled or pending gate is not an error: it returns the gate's current Task
(`TASK_STATE_REJECTED`, `TASK_STATE_CANCELED`, or `TASK_STATE_INPUT_REQUIRED`).

`SendMessage` / `SendStreamingMessage` on the A2A gRPC service (`service A2AService`, any proto package) are denied
in the caller's framing: gRPC and gRPC-Web get a trailers-only `grpc-status: 7`; Connect (JSON or proto) gets HTTP
403 with `{"code":"permission_denied"}`. Other gRPC and Connect methods pass.

## Build and test

Run these inside `a2a-hitl-approval-gate-flex/`. PDK 1.11 needs rustc 1.97.0, so select it first:

```bash
export RUSTUP_TOOLCHAIN=1.97.0
make build        # WASM + generated policy files
make test-unit    # pdk-unit tests, no Docker
make test         # Docker integration tests against Flex Gateway 1.13.0
make run          # local playground
```

Live judge checks need provider keys; copy `.env.example` to `.env` (gitignored) and fill it in.

`make test` generates `tests/config/registration.yaml` (gitignored, do not commit).
Docs and code move together: update `docs/spec.md` and this README in the same change as behaviour.
