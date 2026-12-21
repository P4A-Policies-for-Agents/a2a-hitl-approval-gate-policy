# A2A HITL Approval Gate

A MuleSoft Omni Gateway custom policy that puts a **human in the loop** in front of dangerous
[A2A v1.0](https://a2a-protocol.org) agent invocations. Rules and an optional LLM judge classify each
`SendMessage` / `SendStreamingMessage` as allow, block or escalate. An escalated call is not forwarded.
The caller gets an `input-required` Task, an approver is notified out of band, and the original request is
replayed to the agent only after a signed approval, once.

Built with the [Policy Development Kit (PDK)](https://docs.mulesoft.com/pdk/latest/policies-pdk-overview)
1.11.0 as a split-model project. **A2A v1.0 only**: legacy v0.3 methods (`message/send`, ...) are rejected
with `VERSION_NOT_SUPPORTED`.

```
a2a-hitl-approval-gate-policy/
├── a2a-hitl-approval-gate-definition/   # gcl.yaml schema + exchange.json
├── a2a-hitl-approval-gate-flex/         # Rust implementation, unit + Docker integration tests, playground
└── docs/spec.md                         # behaviour spec (flow, state machine, error table, token contract)
```

## How it works

1. **Classify.** Rules (regex over JSON paths) and/or a judge produce `allow`, `block` or `escalate`.
   Non-A2A traffic, MCP, and other JSON-RPC pass through untouched.
2. **Suspend.** On `escalate` the policy stores the original request (keyed by a gate id `hitl-<uuid>`),
   notifies the approval channel, and answers with a `TASK_STATE_INPUT_REQUIRED` Task carrying that id.
   Nothing reaches the agent.
3. **Approve.** The approver's system calls the gateway: `POST {callbackPath}/{approvalId}` with
   `Authorization: Bearer <HS256 JWT>`. Claims: `sub` = approval id, `decision` = `approve` | `reject`,
   `exp` (mandatory), optional `approver`.
4. **Resume.** The caller polls `GetTask` on the gate id (answered by the gateway), then sends a follow-up
   with `message.taskId` = gate id. If approved, the stored original body is forwarded (with the new
   JSON-RPC `id`) and the approval is consumed. A second replay is refused.

Approvals are bound to the original caller (hash of `principalHeader`), operation, wire binding and route
(canonical path, tenant prefix included), so a different caller, or the same call on another route, cannot
resume or replay someone else's call.

Hardening: request paths are percent-decoded and dot-segments resolved before routing (so `/message%3Asend`
is still `message:send`); an A2A-shaped body the gateway cannot read strictly (invalid JSON, NaN, over-deep
nesting, a JSON-RPC batch, an empty or non-object HTTP+JSON send body) is rejected with `PARSE_ERROR`
instead of passed through; a request larger than the judge's `maxInputBytes` is escalated even if the judge
answers `allow` on the visible part; `callbackPath: /` is refused at configure time.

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
| `approvalChannel.service` / `path` | required | Where the approval request is POSTed. A failed notification fails closed. |
| `approvalChannel.callbackPath` | `/a2a-hitl/decision` | Gateway path receiving signed decisions. |
| `approvalChannel.callbackSecret` | required | HS256 secret, **at least 32 bytes**. |
| `approvalChannel.approvalTtlSeconds` | `3600` (min 30) | Lifetime of a pending approval. |
| `approvalChannel.timeoutAction` | `deny` | `allow` forwards the original request when an approval expires unanswered. |
| `approvalChannel.includeRequest` | `true` | Include a truncated request preview in the notification. |
| `storage.mode` | `remote` | `remote` is shared across replicas (needs shared storage). Use `local` for a single replica or tests. |
| `storage.encryptStoredBody` | `false` | Requests at-rest encryption of the stored body. A request only: honoured by Redis, filesystem and distributed storage on Omni 1.15+, plaintext elsewhere. |
| `auditSink` | none | Optional endpoint that receives one JSON event per decision (`allowed`, `blocked`, `escalated`, `approved`, `rejected`, `canceled`, `forwarded`, `forwarded_on_timeout`). |
| `principalHeader` | `authorization` | Header hashed to identify the caller. |
| `maxRequestBytes` | `262144` | Larger send requests are refused, since the body is stored while pending. |

A minimal config:

```yaml
rules:
  - name: destructive-verbs
    path: message.parts[*].text
    pattern: "(?i)\\b(delete|drop|wire|transfer)\\b"
    verdict: escalate
approvalChannel:
  service: https://approvals.example.com
  callbackSecret: <32+ byte random secret>
storage:
  mode: remote
```

## Error responses

JSON-RPC errors are HTTP 200 with `error.data = [google.rpc.ErrorInfo]`. HTTP+JSON errors use the native
status with `{"error":{code,message,details:[ErrorInfo]}}`. The ErrorInfo `domain` is
`a2a-hitl-gate.p4a.ai`. Policy-owned denials use JSON-RPC code `-32020` and carry a fixed `reason` code. The
human-readable message is generic on purpose: rule names, judge output and judge health stay in the audit sink and
the approver notice, not in the caller's response.

| `reason` | JSON-RPC code | HTTP |
| --- | --- | --- |
| `BLOCKED_BY_POLICY`, `APPROVAL_REJECTED`, `APPROVAL_TIMED_OUT`, `APPROVAL_ALREADY_USED` | -32020 | 403 |
| `APPROVAL_STORE_UNAVAILABLE`, `APPROVAL_CHANNEL_UNAVAILABLE` | -32020 | 503 |
| `TASK_NOT_FOUND` | -32001 | 404 |
| `TASK_NOT_CANCELLABLE` | -32002 | 409 |
| `UNSUPPORTED_OPERATION` | -32004 | 400 |
| `VERSION_NOT_SUPPORTED` | -32009 | 400 |
| `REQUEST_TOO_LARGE` | -32600 | 413 |
| `INVALID_REQUEST` | -32600 | 400 |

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
