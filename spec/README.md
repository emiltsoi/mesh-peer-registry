# Mesh Envelope Contract

This directory is the single source of truth for the `[mesh]` envelope format shared by `hermes-mesh`, `openclaw-mesh`, `diploid-mesh`, and `dsh`.

## Envelope format

```
[mesh][v:<version>][from:<sender>][to:<recipient>][id:<uuid>][session:<name>][from_session:<name>][action:do|info][reply:yes|no|end][ref:<uuid>][about:<path>@<sha256>][claim:C-<hex16>][finding:1]
<body>
```

### Canonical N11 token order

Parsers enforce **strict canonical order** (N11). Unknown tokens, duplicate tokens, empty token values (e.g. `[action:]`, `[ref:]`, `[thread:]`), leading whitespace before `[mesh]`, and out-of-position tokens are rejected with `EnvelopeError` rather than decaying into the body.

Canonical token order:

1. `[v:<version>]` — optional protocol version token.
2. `[from:<sender>]` — required sender id.
3. `[to:<recipient>]` — required recipient id.
4. `[id:<uuid>]` — required message id.
5. `[session:<name>]` — optional target session token.
6. `[from_session:<name>]` — optional sender session token.
7. `[action:do|info]` — required on send; defaults to `info` if omitted on receive.
8. `[reply:yes|no|end]` — required on send; defaults to `no` if omitted on receive.
9. `[ref:<uuid>]` — optional reference to a prior message `id` in the same thread.
10. `[about:<path>@<sha256>]` — optional `standing/1` reference token. `<path>` must be repo-root-relative (no leading `/` or `~`, no `\`, no `..` or empty path segments, no scheme, no whitespace, no `[` or `]`, no control characters); `<sha256>` must be 64 lowercase hex characters.
11. `[claim:C-<hex16>]` — optional `standing/1` claim id (`C-` followed by 16 lowercase hex characters).
12. `[finding:1]` — optional `standing/1` finding marker (literal `1` only).

`[thread:<token>]` is whitelisted for Hermes interop: it may appear at most once anywhere after `[id:]` and must match the standard token grammar.

- Standard token values (`v`, `from`, `to`, `id`, `session`, `from_session`, `thread`, `ref`) must match `^[A-Za-z0-9_.:-]{1,128}$`.
- Body is free text. A body beginning with `[mesh-dsn]` marks a delivery-status notification.

## Reply contract

- `reply=yes` — the sender expects a response.
- `reply=no` — the sender does not expect a response.
- `reply=end` — terminal message. No reply is owed. Any subsequent message referencing this `id` via `ref` must be rejected with `THREAD_CLOSED` unless it is a DSN.

## Delivery

- Outbound POSTs must include `X-Mesh-Signature` (base64 Ed25519) and `X-Mesh-Timestamp` (Unix seconds).
- Receivers verify the signature using the sender's `public_key` from the vault or registry.
- Receivers enforce a replay window for `id` values (default 300s).
- Receivers enforce `THREAD_CLOSED` for `ref` values that are terminal anchors.

## DSN

- DSNs use `X-Mesh-DSN: 1` and a body beginning with `[mesh-dsn]`.
- DSNs are `action=info` and `reply=no`.
- DSNs are exempt from `THREAD_CLOSED` checks.
- DSN-of-DSN is forbidden.

## Identity

See `identity.schema.json`. Each agent has an `identity.yaml` under `<vault>/mesh/agents/<name>/`. Supported platforms are `hermes`, `openclaw`, `diploid`, and `dsh`.
