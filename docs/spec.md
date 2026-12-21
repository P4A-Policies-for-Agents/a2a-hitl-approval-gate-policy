# A2A HITL Approval Gate: behaviour spec

Scope: A2A **v1.0 only**. Classification is by JSON-RPC method name and HTTP route, never by the
`A2A-Version` header.

## Classification of inbound traffic

| Traffic | Result |
| --- | --- |
| JSON-RPC `SendMessage`, `SendStreamingMessage` | gated (rules / judge) |
| JSON-RPC `GetTask`, `CancelTask`, `SubscribeToTask` | answered locally if the id is a gate id (`hitl-...`), otherwise passed through |
| HTTP+JSON `POST /message:send`, `/message:stream`, `GET /tasks/{id}`, `POST /tasks/{id}:cancel`, `:subscribe` | same as the JSON-RPC equivalents; a tenant prefix is allowed, so the tail is matched |
| Legacy v0.3 slash methods (`message/send`, `tasks/get`, ...) | rejected, `VERSION_NOT_SUPPORTED` (-32009) |
| Other JSON-RPC (for example MCP), non-JSON, bodiless requests | passed through |
| A2A-shaped body that cannot be read strictly: JSON this parser rejects (NaN, trailing data, nesting > 128) but that starts with `{`/`[` or mentions `jsonrpc`; a JSON-RPC batch; an HTTP+JSON send route with an empty or non-object body | rejected, `PARSE_ERROR` (-32700 / HTTP 400). A UTF-8 BOM is stripped first. Plain text and form bodies without `jsonrpc` still pass |
| `SendMessage` / `SendStreamingMessage` on a service named `A2AService` (any proto package), in any content type: gRPC and gRPC-Web get trailers-only `grpc-status: 7`; Connect (JSON or proto) gets HTTP 403 `permission_denied` | denied |
| Other gRPC and Connect methods, including a `SendMessage` on another service | passed through |

Routing uses the canonical path: query dropped, percent-decoded (up to three rounds), `.`/`..` and empty segments
resolved, `\` treated as `/`. Over-matching is the safe direction, so a decoded `/` still splits segments.

Send bodies larger than `maxRequestBytes` get `REQUEST_TOO_LARGE`, checked after classification so
non-send traffic is never limited.

## Rules

`rules[].path` is resolved in Rust against `params` (JSON-RPC) or the whole body (HTTP+JSON). Syntax:
dotted names, `name[idx]`, `[*]`, empty = root. A `pattern` is a regex matched against string values at the
path; without a pattern the rule matches when the path exists. Verdicts are `escalate` or `block`; a rule
verdict of `allow` is rejected at configure time. Strongest verdict wins (`block` over `escalate`).
`mode: rules` with no rules is rejected at configure time (the policy would silently allow everything).

Modes: `rules`; `llm-judge`; `both` (rules first, a rule block short-circuits and skips the judge, otherwise
the stricter of rule and judge verdicts applies).

## Judge

System prompt = `prefix` + `instructions` + `suffix` (empty string removes a part; empty prefix or
instructions fall back to built-in text only when unset). Allowed placeholders: `{{method}}`,
`{{transport}}`, `{{contextId}}`, `{{principal}}`, `{{matchedRules}}`. Unknown placeholders, and
`{{request}}`, are rejected at configure time: the untrusted request never enters the system prompt.
The request is sent as a separate user/input turn, optionally narrowed by `inputSelector` (a null or failing
selector falls back to `params`), and cut to `maxInputBytes`. A cut input can hide risky content behind padding, so a request whose input exceeded
`maxInputBytes` is never allowed on the judge's say-so: the verdict is raised to at least `escalate` (a judge
`block` still blocks), independent of `failMode`.

Providers:

- `openai-decisions` (default): `POST /v1/decisions`, model `gpt-6-luna`; predicate yes/no questions, the
  answer's `probability` is compared to `escalateAt` / `blockAt`. The prompt text is a developer turn and the
  request is an `input_json` part of the user turn.
- `gemini-decisions`: `POST /v1beta/decisions`, model `gemini-decision-2` by default (`gemini-decision-1` also
  works), `x-goog-api-key`. Questions are `noul` (yes/no) entries in a map keyed by question name
  (`[A-Za-z0-9_-]+`, max 64); the answer's `noul` probability is compared to the thresholds. The API has no
  system turn, so the composed prompt text leads every question's instructions and the shared `input` holds
  only the untrusted request. Thresholds differ between models (Decision 1 clamps to 0.01..0.99), so
  recalibrate `escalateAt` / `blockAt` when switching. A safety block is HTTP 400 and follows `failMode`.
- `openai-chat`, `anthropic`, `gemini` (generateContent): verdict JSON; the `questions` list is ignored. Any judge error, timeout, refusal or parse failure applies `failMode`.

## Escalation and the gate Task

On escalate: create a `Pending` record under DataStorage key `hitl:{gateId}` (`StoreMode::Absent`), POST the
notification, return the gate Task. If the notification fails the record is marked `Rejected` and the caller
gets `APPROVAL_CHANNEL_UNAVAILABLE`. `approvalId == gateId == Task.id`.

Notification body: `event: approval_required`, `approvalId`, `gateTaskId`, `contextId`, `principal` (hash),
`method`, `transport`, `reason`, `matchedRules`, `judgeReasons`, `expiresAt`, `callback{method,path}`, and a
truncated `request` when `includeRequest` is true.

A streaming send that escalates returns a single SSE event carrying the gate Task.

## Approval callback

`POST {callbackPath}/{approvalId}` with `Authorization: Bearer <JWT>`:

- HS256, secret = `approvalChannel.callbackSecret` (at least 32 bytes). The policy verifies the signature itself (HMAC-SHA256, constant-time compare) and accepts only `alg: HS256`; `none`, other algorithms and tokens with extra segments are refused. The PDK `jwt` feature is deliberately not enabled, which keeps the RSA and `chrono` crates out of the build.
- Claims: `sub` = approvalId, `decision` = `approve` | `reject`, `exp` mandatory, `approver` optional.

| Status | Meaning |
| --- | --- |
| 200 | decision recorded |
| 200 | same decision already recorded (idempotent) |
| 401 | missing, invalid or expired token, or `sub` mismatch |
| 404 | unknown approval id |
| 405 | not a POST |
| 409 | conflicting decision, or the call was already canceled or consumed |
| 410 | approval expired |
| 503 | storage unavailable |

## States and continuation

`Pending -> Approved | Rejected | Canceled | Expired`; `Approved -> Consumed`. Expiry is lazy (evaluated on
access). The record outlives its approval window by 86400 s for audit and idempotent reads.

A follow-up send with `message.taskId` = gate id:

| State | Result |
| --- | --- |
| Pending | `input-required` Task again |
| Rejected, Canceled | `APPROVAL_REJECTED` |
| Expired | `APPROVAL_TIMED_OUT`, or forward the original request when `timeoutAction: allow` |
| Consumed | `APPROVAL_ALREADY_USED` |
| Approved | CAS to Consumed, then forward the stored original body with the current request's JSON-RPC `id` |

The caller principal (hash of `principalHeader`), operation, wire binding and canonical route path (tenant
prefix included) must equal the stored ones (operation, binding or route mismatch: `INVALID_REQUEST`, approval
not consumed; principal mismatch or unknown id: `TASK_NOT_FOUND`).
Storage errors fail closed (`APPROVAL_STORE_UNAVAILABLE`).

`GetTask` on a gate id returns the gate Task for the caller. `CancelTask` on a gate id sets Canceled
(idempotent; `TASK_NOT_CANCELLABLE` once terminal). `SubscribeToTask` on a gate id is `UNSUPPORTED_OPERATION`.

## Storage

`remote` (default) shares state across replicas and needs shared storage on the gateway; `local` is
single-replica only. `encryptStoredBody` only requests at-rest encryption; see the README for what honours it.
Approved requests are stored in full while pending, so the stored data is as sensitive as the request.

## Audit

If `auditSink` is set, one JSON event per decision: `event`, `timestamp`, `approvalId`, `method`,
`transport`, `principal` (hash), `matchedRules`, `reasons`, `approver`. Sink failures are logged and never
affect the request.

## Known gaps

- The gRPC match relies on the proto service name `A2AService`. An A2A gRPC service that declares a different
  name would not be gated for sends. The service name is the A2A v1 proto's; this has not been checked against a
  real gRPC agent.
- Caller-facing errors are generic (`blocked by policy`, `Human approval required ...`). Rule names and judge
  reasons go to the audit sink and the approver only, so an operator who needs the reason to reach the caller
  must read it from the audit trail.
- The OpenAI and Gemini Decisions request and reply shapes were checked against the live APIs on 2026-12-21 with the policy's own request bodies (unit tests replay those replies). Live smoke checks for the rest of the flow are not in CI.
