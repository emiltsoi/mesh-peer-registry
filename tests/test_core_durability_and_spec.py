"""Regression tests for Wave 1B core durability, hardening, and spec alignment."""

from __future__ import annotations

import json
import os
import stat
import threading
from pathlib import Path

import jsonschema
import pytest

import mesh_core
import mesh_core.outbox as outbox_mod
import mesh_core.replay as replay_mod
import mesh_core.threads as threads_mod
from mesh_core import (
    EnvelopeError,
    IdentityVault,
    MeshEnvelope,
    MeshIdentity,
    OutboxEntry,
    ReplayWindow,
    append,
    append_send_failure,
    is_closed,
    is_envelope,
    list_closed,
    list_entries,
    parse_envelope,
    record,
    strip_envelope,
    validate_about,
    validate_claim,
    validate_finding,
)

SHA = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
ABOUT = f"mesh_core/envelope.py@{SHA}"
CLAIM = "C-0123456789abcdef"
SPEC_DIR = Path(__file__).parent.parent / "spec"


# ---------------------------------------------------------------------------
# 1. Envelope hardening & parser unification
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "token_fragment",
    [
        "[action:]",
        "[reply:]",
        "[ref:]",
        "[session:]",
        "[from_session:]",
        "[thread:]",
    ],
)
def test_n11_empty_tokens_rejected(token_fragment: str) -> None:
    if token_fragment == "[action:]":
        text = f"[mesh][from:a][to:b][id:m1]{token_fragment}[reply:yes] hi"
    elif token_fragment == "[reply:]":
        text = f"[mesh][from:a][to:b][id:m1][action:do]{token_fragment} hi"
    else:
        text = f"[mesh][from:a][to:b][id:m1][action:do][reply:yes]{token_fragment} hi"
    with pytest.raises(EnvelopeError):
        parse_envelope(text)
    assert is_envelope(text) is False


def test_n11_empty_version_rejected() -> None:
    text = "[mesh][v:][from:a][to:b][id:m1][action:do][reply:yes] hi"
    with pytest.raises(EnvelopeError):
        parse_envelope(text)
    assert is_envelope(text) is False


@pytest.mark.parametrize("bad_thread", ["", "t 1", "t1\n", "t\r1", "t\t1", "t\x001", "t\x7f1", " t1", "t1 "])
def test_thread_token_rejects_invalid_values(bad_thread: str) -> None:
    text = f"[mesh][from:a][to:b][id:m1][thread:{bad_thread}][action:do][reply:yes] hi"
    with pytest.raises(EnvelopeError):
        parse_envelope(text)
    assert is_envelope(text) is False


def test_is_envelope_agrees_with_parse_envelope_on_leading_whitespace() -> None:
    leading_ws = "  [mesh][from:a][to:b][id:m1][action:do][reply:yes] hi"
    with pytest.raises(EnvelopeError):
        parse_envelope(leading_ws)
    assert is_envelope(leading_ws) is False
    assert strip_envelope(leading_ws) == leading_ws


def test_strip_envelope_handles_hermes_thread_and_standing_tokens() -> None:
    text = (
        f"[mesh][from:linda][to:vera][id:m1][thread:t-77][session:rev]"
        f"[from_session:chat][action:info][reply:no][ref:r1]"
        f"[about:{ABOUT}][claim:{CLAIM}][finding:1] Clean [body] text"
    )
    assert is_envelope(text) is True
    assert strip_envelope(text) == "Clean [body] text"

    # Malformed header must not be partially stripped.
    bad = "[mesh][from:linda][to:vera][id:m1][thread:bad value][action:info][reply:no] body"
    assert is_envelope(bad) is False
    assert strip_envelope(bad) == bad


def test_build_validates_all_fields_against_injection() -> None:
    base = {
        "sender": "alice",
        "recipient": "bob",
        "msg_id": "m-1",
        "action": "do",
        "reply": "yes",
        "body": "hello",
    }
    cases = [
        {"sender": "alice][evil:1"},
        {"recipient": "bob\n"},
        {"msg_id": "m 1"},
        {"action": "ask"},
        {"reply": "maybe"},
        {"ref": ""},
        {"version": "1\n"},
        {"session": "bad session"},
        {"from_session": ""},
        {"thread": "t\n1"},
        {"about": f"../escape.py@{SHA}"},
        {"claim": "C-INVALID"},
        {"finding": "2"},
    ]
    for override in cases:
        env = MeshEnvelope(**{**base, **override})  # type: ignore[arg-type]
        with pytest.raises(EnvelopeError):
            env.build()


def test_build_round_trips_with_thread_and_all_tokens() -> None:
    env = MeshEnvelope(
        sender="alice",
        recipient="bob",
        msg_id="m-1",
        action="info",
        reply="no",
        ref="r-1",
        version="1",
        session="review",
        from_session="chat",
        about=ABOUT,
        claim=CLAIM,
        finding="1",
        thread="t-9",
        body="ok",
    )
    built = env.build()
    assert is_envelope(built) is True
    assert parse_envelope(built) == env


def test_parse_envelope_docstring_reflects_n11_strict_order() -> None:
    doc = parse_envelope.__doc__ or ""
    assert "ANY order" not in doc
    assert "canonical" in doc.lower()


# ---------------------------------------------------------------------------
# 2. ReplayWindow thread-safety, monotonic clock, O(1) expiry & max_size
# ---------------------------------------------------------------------------


def test_replay_window_uses_monotonic_clock_and_evicts_from_front(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    now = [100.0]
    monkeypatch.setattr(replay_mod.time, "monotonic", lambda: now[0])
    monkeypatch.setattr(
        replay_mod.time,
        "time",
        lambda: (_ for _ in ()).throw(AssertionError("ReplayWindow must use monotonic()")),
    )

    rw = ReplayWindow(ttl=10.0, max_size=3)
    assert rw.check_and_add("m1") is False
    now[0] = 105.0
    assert rw.check_and_add("m2") is False
    now[0] = 112.0
    # m1 (100.0) expired; m2 (105.0) still fresh.
    assert rw.has("m1") is False
    assert rw.has("m2") is True


def test_replay_window_enforces_max_size_without_off_by_one() -> None:
    rw = ReplayWindow(ttl=60.0, max_size=2)
    rw.add("m1")
    rw.add("m2")
    rw.add("m3")
    assert len(rw._seen) == 2
    assert rw.has("m1") is False
    assert rw.has("m2") is True
    assert rw.has("m3") is True


def test_replay_window_handles_zero_and_negative_max_size() -> None:
    for limit in (0, -5):
        rw = ReplayWindow(ttl=60.0, max_size=limit)
        assert rw.check_and_add("m1") is False
        assert len(rw._seen) == 0
        assert rw.has("m1") is False


def test_replay_window_check_and_add_is_atomic_under_threads() -> None:
    rw = ReplayWindow(ttl=60.0, max_size=100)
    barrier = threading.Barrier(16)
    results: list[bool] = []
    results_lock = threading.Lock()

    def worker() -> None:
        barrier.wait()
        seen = rw.check_and_add("race-msg-1")
        with results_lock:
            results.append(seen)

    threads = [threading.Thread(target=worker) for _ in range(16)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    # Exactly one thread records the message (False); all others see replay (True).
    assert results.count(False) == 1
    assert results.count(True) == 15


# ---------------------------------------------------------------------------
# 3. threads.py cross-vault isolation, corrupt entry handling & I/O errors
# ---------------------------------------------------------------------------


def test_threads_cache_never_leaks_across_vaults(tmp_path: Path) -> None:
    td1 = tmp_path / "vault1"
    td2 = tmp_path / "vault2"
    record("anchor-shared", "hermes-0", vault_path=td1)
    assert is_closed("anchor-shared", vault_path=td1) is True
    assert is_closed("anchor-shared", vault_path=td2) is False
    assert list_closed(vault_path=td1) == ["anchor-shared"]
    assert list_closed(vault_path=td2) == []

    # Alternating back must still remember td1 without cross-contamination.
    assert is_closed("anchor-shared", vault_path=td1) is True
    threads_mod.clear(vault_path=td1)
    assert is_closed("anchor-shared", vault_path=td1) is False


def test_threads_hydrate_skips_invalid_entry_with_warning(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    reg_path = tmp_path / "mesh" / "closed-threads.json"
    reg_path.parent.mkdir(parents=True, exist_ok=True)
    reg_path.write_text(
        json.dumps(
            [
                {"anchor_task_id": "bad anchor/with space", "closed_at": 1.0, "closed_by": "a"},
                {"anchor_task_id": "good-anchor", "closed_at": 2.0, "closed_by": "a"},
            ]
        ),
        encoding="utf-8",
    )
    with caplog.at_level("WARNING"):
        assert is_closed("good-anchor", vault_path=tmp_path) is True
    assert "skipping invalid closed-threads anchor" in caplog.text


def test_threads_read_entries_strict_propagates_oserror_without_overwriting(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    record("existing-anchor", "hermes-0", vault_path=tmp_path)
    reg_path = tmp_path / "mesh" / "closed-threads.json"
    original_bytes = reg_path.read_text(encoding="utf-8")

    orig_read_text = Path.read_text

    def fail_io(self: Path, *args, **kwargs):
        if self == reg_path:
            raise OSError("transient disk error")
        return orig_read_text(self, *args, **kwargs)

    monkeypatch.setattr(Path, "read_text", fail_io)
    with pytest.raises(OSError, match="transient disk error"):
        threads_mod._read_entries_strict(reg_path)
    with pytest.raises(OSError, match="transient disk error"):
        record("new-anchor", "hermes-0", vault_path=tmp_path)

    # Restore and confirm prior anchor was NOT overwritten or backed up as corrupt.
    monkeypatch.undo()
    assert reg_path.read_text(encoding="utf-8") == original_bytes
    assert list(reg_path.parent.glob("*.corrupt-*")) == []


def test_threads_load_list_clear_acquire_registry_lock(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    events: list[str] = []
    orig_lock = threads_mod._registry_lock

    from contextlib import contextmanager

    @contextmanager
    def tracking_lock(path: Path):
        events.append("enter")
        with orig_lock(path):
            try:
                yield
            finally:
                events.append("exit")

    monkeypatch.setattr(threads_mod, "_registry_lock", tracking_lock)
    threads_mod.load(vault_path=tmp_path)
    threads_mod.list_closed(vault_path=tmp_path)
    threads_mod.clear(vault_path=tmp_path)
    assert events == ["enter", "exit", "enter", "exit", "enter", "exit"]


# ---------------------------------------------------------------------------
# 4. outbox.py token preservation, locking/fsync & streaming
# ---------------------------------------------------------------------------


def test_outbox_append_send_failure_preserves_session_and_standing_tokens(
    tmp_path: Path,
) -> None:
    env = MeshEnvelope(
        sender="linda",
        recipient="vera",
        msg_id="m-out-1",
        action="info",
        reply="no",
        ref="r-1",
        version="1",
        session="review",
        from_session="chat",
        about=ABOUT,
        claim=CLAIM,
        finding="1",
        body="finding body",
    )
    append_send_failure(env, error="timeout", status=504, attempts=3, outbox_dir=tmp_path)
    entries = list_entries(outbox_dir=tmp_path)
    assert len(entries) == 1
    assert entries[0].envelope == {
        "sender": "linda",
        "recipient": "vera",
        "msg_id": "m-out-1",
        "action": "info",
        "reply": "no",
        "ref": "r-1",
        "version": "1",
        "session": "review",
        "from_session": "chat",
        "about": ABOUT,
        "claim": CLAIM,
        "finding": "1",
    }


def test_outbox_append_uses_fsync_and_secure_open(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fsync_calls: list[int] = []
    open_modes: list[tuple[int, int]] = []
    orig_os_open = os.open
    orig_fsync = os.fsync

    def tracking_open(path, flags, mode=0o777, *args, **kwargs):
        open_modes.append((flags, mode))
        return orig_os_open(path, flags, mode, *args, **kwargs)

    def tracking_fsync(fd):
        fsync_calls.append(fd)
        return orig_fsync(fd)

    monkeypatch.setattr(outbox_mod.os, "open", tracking_open)
    monkeypatch.setattr(outbox_mod.os, "fsync", tracking_fsync)

    append(OutboxEntry(direction="send", ts=1.0, peer="bob", text="a"), outbox_dir=tmp_path)
    append(OutboxEntry(direction="send", ts=2.0, peer="bob", text="b"), outbox_dir=tmp_path)

    assert len(fsync_calls) == 2
    assert all((flags & os.O_APPEND) and (flags & os.O_CREAT) and mode == 0o600 for flags, mode in open_modes)

    if os.name == "posix":
        outbox_file = next(tmp_path.glob("*.jsonl"))
        assert stat.S_IMODE(outbox_file.stat().st_mode) == 0o600

    entries = list_entries(outbox_dir=tmp_path)
    assert [e.text for e in entries] == ["a", "b"]


def test_outbox_list_entries_skips_oversized_line_and_streams(tmp_path: Path) -> None:
    outbox_file = tmp_path / "2026-12-26.jsonl"
    oversized = json.dumps({"direction": "send", "ts": 1.0, "text": "x" * (outbox_mod._MAX_LINE_BYTES + 100)})
    valid = json.dumps({"direction": "send", "ts": 2.0, "text": "ok"})
    outbox_file.write_text(f"{oversized}\n{valid}\n", encoding="utf-8")

    entries = list_entries(outbox_dir=tmp_path)
    assert len(entries) == 1
    assert entries[0].text == "ok"


# ---------------------------------------------------------------------------
# 5. IdentityVault fail-closed env vars, null transports & atomic save
# ---------------------------------------------------------------------------


def test_identity_vault_clears_unresolved_env_var_secret(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("MISSING_MESH_TOKEN", raising=False)
    monkeypatch.delenv("MISSING_MESH_KEY", raising=False)
    monkeypatch.delenv("MISSING_MESH_VALUE", raising=False)

    vault = IdentityVault(root=tmp_path)
    id_file = vault._identity_file("alice")
    id_file.parent.mkdir(parents=True, exist_ok=True)
    id_file.write_text(
        """
id: alice
name: alice
platform: dsh
transports:
  hermes_webhook:
    url: http://127.0.0.1:9000/mesh/receive
    auth:
      token: "${MISSING_MESH_TOKEN}"
      public_key: "${MISSING_MESH_KEY}"
      value: "${MISSING_MESH_VALUE}"
""".lstrip(),
        encoding="utf-8",
    )

    raw = vault._load_with_cache(id_file)
    assert raw is not None
    auth = raw["transports"]["hermes_webhook"]["auth"]
    assert "token" not in auth
    assert "public_key" not in auth
    assert "value" not in auth
    assert vault.get_public_key("alice") is None


def test_identity_vault_handles_null_transports(tmp_path: Path) -> None:
    vault = IdentityVault(root=tmp_path)
    id_file = vault._identity_file("nullbot")
    id_file.parent.mkdir(parents=True, exist_ok=True)
    id_file.write_text("id: nullbot\nname: nullbot\ntransports: null\n", encoding="utf-8")

    identity = vault.get("nullbot")
    assert identity is not None
    assert identity.url == ""
    assert identity.public_key == ""


def test_identity_vault_save_is_atomic(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    vault = IdentityVault(root=tmp_path)
    replaced: list[tuple[str, Path]] = []
    orig_replace = os.replace

    def tracking_replace(src, dst):
        replaced.append((str(src), Path(dst)))
        return orig_replace(src, dst)

    monkeypatch.setattr("mesh_core.identity.os.replace", tracking_replace)
    vault.save(
        "dsh-0",
        MeshIdentity(
            id="dsh-0",
            name="dsh-0",
            role="worker",
            description="dsh node",
            url="http://127.0.0.1:4010/mesh/receive",
            public_key="pk",
            platform="dsh",
        ),
    )
    assert len(replaced) == 1
    src, dst = replaced[0]
    assert dst == vault._identity_file("dsh-0")
    assert src != str(dst)
    assert not Path(src).exists()
    assert dst.exists()


# ---------------------------------------------------------------------------
# 6. Spec, Schema & Test-Vector alignment
# ---------------------------------------------------------------------------


def test_spec_vectors_validate_against_envelope_schema_and_parser() -> None:
    schema = json.loads((SPEC_DIR / "envelope.schema.json").read_text(encoding="utf-8"))
    valid = json.loads((SPEC_DIR / "test-vectors" / "valid.json").read_text(encoding="utf-8"))
    invalid = json.loads((SPEC_DIR / "test-vectors" / "invalid.json").read_text(encoding="utf-8"))

    for case in valid:
        text = case["text"]
        env = parse_envelope(text)
        expected = case["expected"]
        for key in (
            "sender",
            "recipient",
            "msg_id",
            "action",
            "reply",
            "ref",
            "version",
            "session",
            "from_session",
            "thread",
            "about",
            "claim",
            "finding",
            "body",
        ):
            if key in expected:
                assert getattr(env, key) == expected[key], f"{case['name']}: mismatch on {key}"

        header = text.split(" ", 1)[0]
        doc = {
            "header": header,
            "version": env.version,
            "from": env.sender,
            "to": env.recipient,
            "id": env.msg_id,
            "session": env.session,
            "from_session": env.from_session,
            "thread": env.thread,
            "action": env.action,
            "reply": env.reply,
            "ref": env.ref,
            "about": env.about,
            "claim": env.claim,
            "finding": env.finding,
            "body": env.body,
            "dsn": env.body.startswith("[mesh-dsn]"),
        }
        jsonschema.validate(instance=doc, schema=schema)

    for case in invalid:
        text = case["text"]
        with pytest.raises(EnvelopeError):
            parse_envelope(text)
        header = text.split(" ", 1)[0] if not text.startswith(" ") else text
        with pytest.raises(jsonschema.ValidationError):
            jsonschema.validate(instance={"header": header}, schema=schema)


def test_identity_schema_accepts_dsh_and_auth_value() -> None:
    schema = json.loads((SPEC_DIR / "identity.schema.json").read_text(encoding="utf-8"))
    doc = {
        "id": "dsh-0",
        "name": "dsh-0",
        "platform": "dsh",
        "transports": {
            "hermes_webhook": {
                "url": "http://127.0.0.1:4010/mesh/receive",
                "auth": {"value": "secret-val"},
            }
        },
    }
    jsonschema.validate(instance=doc, schema=schema)


# ---------------------------------------------------------------------------
# 7. Package metadata
# ---------------------------------------------------------------------------


def test_package_metadata_and_exports() -> None:
    assert mesh_core.__version__ != "0.1.0"
    assert mesh_core.validate_about is validate_about
    assert mesh_core.validate_claim is validate_claim
    assert mesh_core.validate_finding is validate_finding
    assert (Path(mesh_core.__file__).parent / "py.typed").is_file()
