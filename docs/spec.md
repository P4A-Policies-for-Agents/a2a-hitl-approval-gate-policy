# A2A HITL Approval Gate: behaviour spec

Scope: A2A **v1.0 only**. Classification is by JSON-RPC method name and HTTP route, never by the
`A2A-Version` header.

Design rule: the gate uses only what A2A v1.0 defines. A held request is an `input-required` Task. The
approver's decision is a `SendMessage` on that Task. The caller resumes with a follow-up `SendMessage` on the
same Task. Nothing outside A2A (callback routes, signed tokens, decision APIs) is part of the gate.

## Classification of inbound traffic

| Traffic | Result |
| --- | --- |
| JSON-RPC `SendMessage`, `SendStreamingMessage` | gated (rules / judge), or a decision or continuation if `message.taskId` is a gate id |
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

Message routing for a send with a gate id in `message.taskId`:

1. A data part carrying `decision` (`{"data": {"decision": "approve" | "reject"}}`, first such part wins) is an
   **approver decision**. It is answered by the gateway and never forwarded.
2. Any other message is a **continuation** (resume).
3. A send without a gate id is gated normally.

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
selector falls back to `params`), and cut to `maxInputBytes`. A cut input can hide risky content behind padding,
so a request whose input exceeded `maxInputBytes` is never allowed on the judge's say-so: the verdict is raised
to at least `escalate` (a judge `block` still blocks), independent of `failMode`.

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
- `openai-chat`, `anthropic`, `gemini` (generateContent): verdict JSON; the `questions` list is ignored. Any judge
  error, timeout, refusal or parse failure applies `failMode`.

## Approver identity

An approver is identified by the **`Authentication`** data an upstream authentication policy sets on the
filter chain. This policy reads it and never authenticates callers itself. An upstream authentication policy
must run before this one; otherwise no decision can be attributed and every decision is refused.

- Listed: `client_id` or `principal` equals an entry in `approvers`. Client ids are preferred.
- The approver label recorded in the audit trail is the `client_id` when present, otherwise `principal:<hash>`.
  The raw principal (which may be a credential) is never logged.
- Submitter: a caller is the submitter of a gate when the credential fingerprint (hash of `principalHeader`)
  matches, or when `client_id` matches the `client_id` recorded at hold time. A submitter that is also listed
  in `approvers` may decide its own gate. This is the "agent asks for confirmation before completing a task"
  pattern. The gate proves that a listed client confirmed the request, not that a human did. Keep a human-driven
  client on the list if the confirmation must come from a person.

## Escalation and the gate Task

On escalate: create a `Pending` record under DataStorage key `hitl:{gateId}` (`StoreMode::Absent`). If an approval
channel is configured, POST the notification. If that fails, the record is marked `Rejected` and the caller gets
`APPROVAL_CHANNEL_UNAVAILABLE`. Otherwise return the gate Task. `approvalId == gateId == Task.id`.

The gate Task the caller sees (`TASK_STATE_*` by state):

| Gate state | Task state | Caller-facing status text |
| --- | --- | --- |
| Pending | `TASK_STATE_INPUT_REQUIRED` | `pendingMessage` if set; otherwise the built-in text: human approval required, poll `GetTask`, then resend with `message.taskId` set |
| Approved | `TASK_STATE_INPUT_REQUIRED` | `approvedMessage` if set; otherwise the built-in text: approved, resend the original message with `message.taskId` set |
| Rejected | `TASK_STATE_REJECTED` | Rejected |
| Expired | `TASK_STATE_REJECTED` | Approval timed out |
| Canceled | `TASK_STATE_CANCELED` | Canceled by the caller |
| Consumed | `TASK_STATE_COMPLETED` | Approved and forwarded |

Caller-facing text never includes rule names or judge output.

A streaming send that escalates returns a single SSE event carrying the gate Task.

### Approval notification (optional)

If `approvalChannel` is set, the gate POSTs a JSON body to it. This is a plain outbound webhook. It is not part of
A2A, and the approver's decision still comes back in-band. Body: `event: approval_required`, `approvalId`,
`gateTaskId`, `contextId`, `principal` (hash), `method`, `transport`, `reason`, `matchedRules`, `judgeReasons`,
`expiresAt`, and a truncated `request` when `includeRequest` is true. Without a channel the caller relays the gate
task id to the approver.

## Approver decisions

An approver sends a `SendMessage` whose `message.taskId` is the gate id and whose parts include a data part. The
body below is the `params` of a JSON-RPC `SendMessage`, or the body of `POST /message:send`:

```json
{
  "message": {
    "role": "ROLE_USER",
    "taskId": "hitl-<uuid>",
    "parts": [{ "data": { "decision": "approve" } }]
  }
}
```

`decision` is `approve` or `reject`. The gateway answers this message itself and never forwards it to the agent.

Checks, in order. Each refusal is a policy error (see the error table in the README):

| Check | Failure |
| --- | --- |
| Approver on `approvers` (by client id or principal) | `NOT_AN_APPROVER` (403). Checked before the gate is looked up, so an unlisted caller cannot tell whether a gate id exists. No state is written. |
| `decision` is `approve` or `reject` | `INVALID_REQUEST` (400) |
| Gate exists | `TASK_NOT_FOUND` (404) |
| Gate is Pending | recorded: Approved or Rejected, `approver` set, audit event `approved` / `rejected`. Answered with the gate Task |
| Same decision as already recorded | idempotent: answered with the gate Task |
| Conflicting decision (gate already decided or canceled) | `APPROVAL_ALREADY_DECIDED` (409) |
| Gate expired | `APPROVAL_TIMED_OUT` (403) |

Only the first decision is recorded. A second approver cannot overturn it.

`GetTask` on a gate id from an approver returns the **approver view**: the gate Task plus `requesterClientId`, the
hold reason, `matchedRules`, and a truncated `request` when `includeRequest` is true. The caller's own `GetTask`
returns the caller view, even when the submitter is also listed. Any caller that is neither listed nor the
submitter gets `TASK_NOT_FOUND`.

## States and continuation

`Pending -> Approved | Rejected | Canceled | Expired`; `Approved -> Consumed`. Expiry is lazy (evaluated on
access). The record outlives its approval window by 86400 s for audit and idempotent reads.

A follow-up send with `message.taskId` = gate id (continuation, not a decision):

| State | Result |
| --- | --- |
| Pending | gate Task, `TASK_STATE_INPUT_REQUIRED` (not an error) |
| Rejected | gate Task, `TASK_STATE_REJECTED` (not an error) |
| Canceled | gate Task, `TASK_STATE_CANCELED` (not an error) |
| Expired, `timeoutAction: deny` | `APPROVAL_TIMED_OUT` |
| Expired, `timeoutAction: allow` | CAS to Consumed, then forward the stored original body (audit `forwarded_on_timeout`) |
| Consumed | `APPROVAL_ALREADY_USED` |
| Approved | CAS to Consumed, then forward the stored original body with the current request's JSON-RPC `id` (audit `forwarded`) |

Before any of the above, the caller must match the stored record. Principal mismatch or unknown id:
`TASK_NOT_FOUND`. Operation, wire binding or canonical route path mismatch: `INVALID_REQUEST`, and the approval is
not consumed. A principal mismatch and an unknown id return the same `TASK_NOT_FOUND`, so a caller cannot probe for
other callers' gates.

Storage errors fail closed (`APPROVAL_STORE_UNAVAILABLE`), and the stored body is never forwarded on a storage
failure.

`CancelTask` on a gate id: Pending or Approved becomes Canceled (audit `canceled`). Canceled is idempotent. Rejected,
Expired and Consumed gates return `TASK_NOT_CANCELLABLE` (409). A canceled gate cannot be approved afterwards
(`APPROVAL_ALREADY_DECIDED`).

`SubscribeToTask` on a gate id is `UNSUPPORTED_OPERATION` (400).

## Storage

`remote` (default) shares state across replicas and needs a Redis-backed store on the gateway; `local` is
single-replica only. `encryptStoredBody` only requests at-rest encryption; see the README for what honours it.
Approved requests are stored in full while pending, so the stored data is as sensitive as the request.

The stored record includes the submitter's `client_id`. Records written by 1.x do not decode under 2.0.0.

## Audit

If `auditSink` is set, one JSON event per decision: `event`, `timestamp`, `approvalId`, `method`,
`transport`, `principal` (hash), `matchedRules`, `reasons`, `approver`. Events: `allowed`, `blocked`, `escalated`,
`approved`, `rejected`, `canceled`, `forwarded`, `forwarded_on_timeout`. Sink failures are logged and never affect
the request.

## Known gaps

- The gRPC match relies on the proto service name `A2AService`. An A2A gRPC service that declares a different
  name would not be gated for sends. The service name is the A2A v1 proto's; this has not been checked against a
  real gRPC agent.
- Caller-facing errors are generic (`blocked by policy`, `Human approval required ...`). Rule names and judge
  reasons go to the audit sink and the approver's view only, so an operator who needs the reason to reach the
  caller must read it from the audit trail.
- Approver identity depends on the upstream authentication policy. The gate does not verify approvers itself.
  If the upstream policy is missing or misconfigured, decisions are refused (fail closed), but the gate cannot
  tell that apart from a wrong approver list.
- Live checks at 2.1.x (approve, resume-once, replay refusal, reject, self-approval, non-approver, foreign-client
  resume, legacy v0.3) were run against a gateway on `storage.mode: remote` behind client-id-enforcement on
  2026-12-22 and behaved as specified. The live-judge path ran with the OpenAI judge only.
- The OpenAI and Gemini Decisions request and reply shapes were checked against the live APIs on 2026-12-21 with the
  policy's own request bodies (unit tests replay those replies). Live smoke checks for the rest of the flow are not
  in CI.
