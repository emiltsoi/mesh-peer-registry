"""AC1 — the standing/1 reference tokens on the envelope (WO-20261218-5, SPEC rev 2).

§A1–§A3 + VECTORS V1–V5: three OPTIONAL tokens after `ref` in canonical order —
`about=<path>@<sha256>` (64 lowercase hex, repo-relative path), `claim=C-<16 hex>`,
`finding=1` (literal). Unknown tokens stay rejected; a malformed value is a
rejection, as for any bad token.

RED-FIRST: written before `mesh_core/envelope.py` knows about / claim / finding.
"""

from __future__ import annotations

import pytest

from mesh_core import EnvelopeError, MeshEnvelope, parse_envelope, parse_envelope_safe

PATH = "fleet/shared/scripts/x.py"
SHA = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
ABOUT = f"{PATH}@{SHA}"
CID = "C-0123456789abcdef"


def _header(tokens: str = "", body: str = "body") -> str:
    """A valid minimal envelope with *tokens* appended after [reply:no]."""
    return (
        "[mesh][from:linda][to:cleopatra][id:m1][action:info][reply:no]"
        f"{tokens} {body}"
    )


# ---------------------------------------------------------------------------
# V1 / V2 / V3 — the three tokens parse with their exact values
# ---------------------------------------------------------------------------


def test_v1_v2_v3_three_tokens_parse():
    text = _header(f"[about:{ABOUT}][claim:{CID}][finding:1]", "a finding about the script")
    env = parse_envelope(text)
    assert env.about == ABOUT
    assert env.claim == CID
    assert env.finding == "1"
    assert env.body == "a finding about the script"


def test_v5_nothing_added_parses_as_today_with_null_fields():
    env = parse_envelope(_header())
    assert env.about is None
    assert env.claim is None
    assert env.finding is None


def test_build_emits_canonical_order_and_round_trips():
    env = MeshEnvelope(
        sender="linda",
        recipient="cleopatra",
        msg_id="m1",
        action="info",
        reply="no",
        ref="r1",
        about=ABOUT,
        claim=CID,
        finding="1",
        body="a finding",
    )
    text = env.build()
    assert f"[ref:r1][about:{ABOUT}][claim:{CID}][finding:1]" in text
    assert parse_envelope(text) == env


def test_tokens_before_ref_are_out_of_position():
    """Canonical order: about/claim/finding come AFTER ref (§A1)."""
    text = _header(f"[about:{ABOUT}][ref:r1]")
    with pytest.raises(EnvelopeError, match="position"):
        parse_envelope(text)


# ---------------------------------------------------------------------------
# V1b–V1f — a malformed `about` is rejected
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "about_value, why",
    [
        (PATH, "no @"),
        (f"{PATH}@deadbeef", "short sha"),
        (SHA, "sha only, no path"),
        (f"/etc/passwd@{SHA}", "absolute path"),
        (f"{PATH}@{SHA.upper()}", "uppercase hex"),
        (f"~/{PATH}@{SHA}", "home-relative path"),
        (f"file://{PATH}@{SHA}", "scheme"),
        (f"fleet/shared/scripts/x y.py@{SHA}", "whitespace in path"),
        (f"{PATH}@{SHA}0", "65 hex chars"),
        (f"{PATH}@{SHA}\n", "trailing newline on sha"),
        (f"../secret.py@{SHA}", "leading parent traversal"),
        (f"fleet/../secret.py@{SHA}", "middle parent traversal"),
        (f"fleet/..@{SHA}", "trailing parent traversal"),
        (f"fleet\\scripts\\x.py@{SHA}", "backslash path"),
        (f"\\\\server\\share\\x.py@{SHA}", "Windows UNC path"),
        (f"fleet//scripts/x.py@{SHA}", "double slash empty segment"),
        (f"fleet/scripts/@{SHA}", "trailing slash empty segment"),
        (f"fleet/scripts/x[0].py@{SHA}", "open bracket in path"),
        (f"fleet/scripts/x\x00.py@{SHA}", "NUL control char in path"),
        (f"fleet/scripts/x\x07.py@{SHA}", "BEL control char in path"),
        (f"fleet/scripts/x\x7f.py@{SHA}", "DEL control char in path"),
        ("", "empty"),
    ],
)
def test_malformed_about_is_rejected(about_value, why):
    text = _header(f"[about:{about_value}]")
    assert parse_envelope_safe(text) is None, f"about with {why} must not parse"
    with pytest.raises(EnvelopeError):
        parse_envelope(text)


# ---------------------------------------------------------------------------
# V2b / V3b — claim and finding shapes
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("claim_value", ["C-xyz", "C-0123456789ABCDEF", "D-0123456789abcdef", "C-0123456789abcde"])
def test_malformed_claim_is_rejected(claim_value):
    text = _header(f"[claim:{claim_value}]")
    assert parse_envelope_safe(text) is None
    with pytest.raises(EnvelopeError):
        parse_envelope(text)


@pytest.mark.parametrize("finding_value", ["0", "yes", ""])
def test_v3b_finding_literal_one_only(finding_value):
    text = _header(f"[finding:{finding_value}]")
    assert parse_envelope_safe(text) is None
    with pytest.raises(EnvelopeError):
        parse_envelope(text)


# ---------------------------------------------------------------------------
# V4 — strictness is unchanged: an unknown token is still rejected
# ---------------------------------------------------------------------------


def test_v4_unknown_token_still_rejected():
    with pytest.raises(EnvelopeError, match="unknown token"):
        parse_envelope(_header("[weight:3]"))
