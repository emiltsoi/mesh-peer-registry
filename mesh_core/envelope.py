"""Mesh envelope parsing, building, and validation."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Literal

from mesh_core.exceptions import EnvelopeError

# Tokens appear inside bracket envelope fields and in logs.
_ENVELOPE_TOKEN_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,128}$")


def validate_envelope_token(token: object, field: str = "token") -> str:
    """Validate a message id, ref, or agent name.

    Envelope tokens appear inside the bracket mesh header and in logs, so
    they must be short and free of injection/whitespace/control characters.
    """
    if not isinstance(token, str):
        raise EnvelopeError(f"{field} must be a string: {token!r}")
    if not token:
        raise EnvelopeError(f"{field} must not be empty")
    if not _ENVELOPE_TOKEN_RE.fullmatch(token):
        raise EnvelopeError(
            f"Invalid {field}: {token!r}. "
            "Allowed: 1-128 characters from A-Z, a-z, 0-9, _, ., -, :"
        )
    return token


# Token-loop parser (N11 — strict). The loop recognizes ANY token-shaped
# `[k:v]` bracket so an unknown token can be REJECTED instead of silently
# truncating the header into the body (the fail-open decay where
# `[id:m1][thread:t1][action:do][reply:yes]` read as action=info reply=no).
# The value may be EMPTY (`[finding:]`) so an empty value is a rejected token, not
# a place where the header stops parsing and the rest decays into the body.
_FIELD_LOOP_RE = re.compile(r"\[([A-Za-z_][A-Za-z0-9_]*):([^\]]*)\]")

# Known header keys in canonical order (the order build() emits). `thread`
# is whitelisted — hermes senders carry it — but deliberately holds no
# canonical position: it may appear anywhere after `id` and is not relied
# upon (spec §12.1 — the thread id lives on ref + the registry).
_KNOWN_TOKENS = {
    "v": 0,
    "from": 1,
    "to": 2,
    "id": 3,
    "session": 4,
    "from_session": 5,
    "action": 6,
    "reply": 7,
    "ref": 8,
    # mesh-standing (WO-20261218-5, SPEC §A1–§A3): optional on every message,
    # canonical position after `ref`, in the order about, claim, finding.
    "about": 9,
    "claim": 10,
    "finding": 11,
}
_FLEX_TOKENS = {"thread"}


# ---------------------------------------------------------------------------
# The three standing/1 token grammars (§A1–§A3)
#
# A malformed value is a REJECTION (EnvelopeError), as for any bad token: the
# parser is strict so a value it cannot read never reaches a peer as prose.
# ---------------------------------------------------------------------------

_CLAIM_RE = re.compile(r"^C-[0-9a-f]{16}$")
_ABOUT_SHA_RE = re.compile(r"^[0-9a-f]{64}$")
_SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.\-]*:")


def validate_about(value: object) -> str:
    """Validate an ``about=<path>@<sha256>`` token value (§A2).

    ``path`` is repo-root-relative — no leading ``/``, no ``~``, no scheme, no
    backslash, no ``..`` or empty path segments, no whitespace, no ``[`` or ``]``,
    no control characters. ``sha256`` is 64 lowercase hex (the digest of the
    exact bytes the sender read, never "latest"). The transport never fetches
    the file.
    """
    if not isinstance(value, str) or not value:
        raise EnvelopeError(f"Invalid about: {value!r}")
    path, sep, sha = value.rpartition("@")
    if not sep or not path:
        raise EnvelopeError(
            f"Invalid about: {value!r}. Expected <path>@<64 lowercase hex sha256>"
        )
    if not _ABOUT_SHA_RE.fullmatch(sha):
        raise EnvelopeError(
            f"Invalid about: {value!r} — sha256 must be 64 lowercase hex"
        )
    segments = path.split("/")
    if (
        path.startswith(("/", "~"))
        or "\\" in path
        or "://" in path
        or _SCHEME_RE.match(path)
        or any(seg in ("", "..") for seg in segments)
        or any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in path)
        or "[" in path
        or "]" in path
    ):
        raise EnvelopeError(
            f"Invalid about path: {path!r} — repo-relative; no leading / or ~, "
            "no backslash, no .. or empty segments, no scheme, no whitespace, "
            "no [ or ], no control characters"
        )
    return value


def validate_claim(value: object) -> str:
    """Validate a ``claim=C-<16 lowercase hex>`` token value (§A3)."""
    if not isinstance(value, str) or not _CLAIM_RE.fullmatch(value):
        raise EnvelopeError(
            f"Invalid claim: {value!r}. Expected C- followed by 16 lowercase hex"
        )
    return value


def validate_finding(value: object) -> str:
    """Validate a ``finding=1`` token value — the literal ``1`` only (§A1)."""
    if not isinstance(value, str) or value != "1":
        raise EnvelopeError(f"Invalid finding: {value!r} — literal 1 only")
    return value



@dataclass(frozen=True)
class MeshEnvelope:
    """Structured representation of a [mesh] envelope header."""

    sender: str
    recipient: str
    msg_id: str
    action: Literal["do", "info"]
    reply: Literal["yes", "no", "end"]
    ref: str | None = None
    version: str | None = None
    session: str | None = None
    from_session: str | None = None
    body: str = ""
    # mesh-standing (WO-20261218-5, SPEC §A1): optional on every message.
    about: str | None = None
    claim: str | None = None
    finding: str | None = None
    thread: str | None = None

    def build(self) -> str:
        """Build the bracketed [mesh] header for this envelope.

        Canonical token order (normative for build()):
        [v?][from][to][id][thread?][session?][from_session?][action][reply][ref?]
        [about?][claim?][finding?]
        """
        sender = validate_envelope_token(self.sender, "sender")
        recipient = validate_envelope_token(self.recipient, "recipient")
        msg_id = validate_envelope_token(self.msg_id, "msg_id")
        action = validate_envelope_token(self.action, "action")
        if action not in {"do", "info"}:
            raise EnvelopeError(f"Invalid action: {action!r}; must be 'do' or 'info'")
        reply = validate_envelope_token(self.reply, "reply")
        if reply not in {"yes", "no", "end"}:
            raise EnvelopeError(f"Invalid reply: {reply!r}; must be 'yes', 'no', or 'end'")

        header = "[mesh]"
        if self.version is not None:
            header += f"[v:{validate_envelope_token(self.version, 'version')}]"
        header += f"[from:{sender}][to:{recipient}][id:{msg_id}]"
        if self.thread is not None:
            header += f"[thread:{validate_envelope_token(self.thread, 'thread')}]"
        if self.session is not None:
            header += f"[session:{validate_envelope_token(self.session, 'session')}]"
        if self.from_session is not None:
            header += (
                f"[from_session:{validate_envelope_token(self.from_session, 'from_session')}]"
            )
        header += f"[action:{action}][reply:{reply}]"
        if self.ref is not None:
            header += f"[ref:{validate_envelope_token(self.ref, 'ref')}]"
        if self.about is not None:
            header += f"[about:{validate_about(self.about)}]"
        if self.claim is not None:
            header += f"[claim:{validate_claim(self.claim)}]"
        if self.finding is not None:
            header += f"[finding:{validate_finding(self.finding)}]"
        return f"{header} {self.body}"


def _parse_token_loop(text: str) -> tuple[dict[str, str], str]:
    """Parse the bracketed header with a strict token loop (N11).

    Returns (fields dict, remaining body text). The [mesh] marker is
    required. A message whose header cannot be parsed unambiguously is
    rejected, not reinterpreted: unknown tokens, duplicate tokens, and
    canonical-order violations all raise EnvelopeError. `thread` is
    whitelisted and position-flexible after `id` for hermes interop.
    """
    if not text.startswith("[mesh]"):
        raise EnvelopeError("Malformed mesh envelope header")

    fields: dict[str, str] = {}
    seen: set[str] = set()
    pos = len("[mesh]")
    last_order = -1
    while True:
        token_match = _FIELD_LOOP_RE.match(text, pos)
        if not token_match:
            break
        key, value = token_match.groups()
        if key in _FLEX_TOKENS:
            if last_order < _KNOWN_TOKENS["id"]:
                raise EnvelopeError(f"Mesh envelope token out of position: [{key}:]")
            if key in seen:
                raise EnvelopeError(f"Mesh envelope duplicate token: [{key}:{value}]")
            seen.add(key)
            fields[key] = value
            pos = token_match.end()
            continue
        if key not in _KNOWN_TOKENS:
            raise EnvelopeError(f"Mesh envelope unknown token: [{key}:{value}]")
        if key in seen:
            raise EnvelopeError(f"Mesh envelope duplicate token: [{key}:{value}]")
        if _KNOWN_TOKENS[key] <= last_order:
            raise EnvelopeError(f"Mesh envelope token out of position: [{key}:{value}]")
        seen.add(key)
        last_order = _KNOWN_TOKENS[key]
        fields["version" if key == "v" else key] = value
        pos = token_match.end()
    return fields, text[pos:].lstrip()


def parse_envelope(text: str) -> MeshEnvelope:
    """Parse a bracketed [mesh] envelope using strict canonical N11 ordering.

    Missing action/reply default to the conservative values info/no.
    Enforces strict canonical token order:
    ``[v?][from][to][id][session?][from_session?][action?][reply?][ref?][about?][claim?][finding?]``.
    ``[thread:]`` is whitelisted anywhere after ``[id:]`` (at most once) for
    Hermes interop. Unknown, duplicate, empty, or out-of-position tokens raise
    EnvelopeError.
    """
    fields, body_text = _parse_token_loop(text)
    if not fields.get("from") or not fields.get("to") or not fields.get("id"):
        raise EnvelopeError("Malformed mesh envelope header")
    sender = validate_envelope_token(fields["from"], "sender")
    recipient = validate_envelope_token(fields["to"], "recipient")
    msg_id = validate_envelope_token(fields["id"], "msg_id")
    action_raw = fields.get("action")
    reply_raw = fields.get("reply")
    ref_raw = fields.get("ref")
    version_raw = fields.get("version")
    session_raw = fields.get("session")
    from_session_raw = fields.get("from_session")
    thread_raw = fields.get("thread")
    about_raw = fields.get("about")
    claim_raw = fields.get("claim")
    finding_raw = fields.get("finding")

    action_val = (
        validate_envelope_token(action_raw, "action")
        if action_raw is not None
        else "info"
    )
    if action_val not in {"do", "info"}:
        raise EnvelopeError(f"Invalid action: {action_val!r}; must be 'do' or 'info'")

    reply_val = (
        validate_envelope_token(reply_raw, "reply")
        if reply_raw is not None
        else "no"
    )
    if reply_val not in {"yes", "no", "end"}:
        raise EnvelopeError(f"Invalid reply: {reply_val!r}; must be 'yes', 'no', or 'end'")

    ref = validate_envelope_token(ref_raw, "ref") if ref_raw is not None else None
    version = (
        validate_envelope_token(version_raw, "version")
        if version_raw is not None
        else None
    )
    session = (
        validate_envelope_token(session_raw, "session")
        if session_raw is not None
        else None
    )
    from_session = (
        validate_envelope_token(from_session_raw, "from_session")
        if from_session_raw is not None
        else None
    )
    thread = (
        validate_envelope_token(thread_raw, "thread")
        if thread_raw is not None
        else None
    )
    about = validate_about(about_raw) if about_raw is not None else None
    claim = validate_claim(claim_raw) if claim_raw is not None else None
    finding = validate_finding(finding_raw) if finding_raw is not None else None

    return MeshEnvelope(
        sender=sender,
        recipient=recipient,
        msg_id=msg_id,
        action=action_val,  # type: ignore[arg-type]
        reply=reply_val,  # type: ignore[arg-type]
        ref=ref,
        version=version,
        session=session,
        from_session=from_session,
        body=body_text,
        about=about,
        claim=claim,
        finding=finding,
        thread=thread,
    )


def parse_envelope_safe(text: str) -> MeshEnvelope | None:
    """Parse a [mesh] envelope, returning None if the text is not a valid envelope."""
    try:
        return parse_envelope(text)
    except EnvelopeError:
        return None


def strip_envelope(text: str) -> str:
    """Return the body text with the [mesh] header removed."""
    env = parse_envelope_safe(text)
    if env is None:
        return text
    return env.body


def is_envelope(text: str) -> bool:
    """Return True if text starts with a valid [mesh] envelope header."""
    return parse_envelope_safe(text) is not None
