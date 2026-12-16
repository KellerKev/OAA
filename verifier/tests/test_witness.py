# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Kevin Keller
"""Witnesses and record counts (specs/14, OAA 1.1): the verifier against
vectors/witness, and the reference witness's rules."""
import copy
import json
import subprocess
import sys
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parents[2]
VEC = ROOT / "vectors"
sys.path.insert(0, str(ROOT / "verifier"))
sys.path.insert(0, str(ROOT / "witness"))
import oaa_verify as mv  # noqa: E402
import oaa_witness as ow  # noqa: E402

W = json.loads((VEC / "witness" / "expected.json").read_text(encoding="utf-8"))
PUB = W["instance_pubkey"]
TRUSTED = W["witnesses"]


def ledger_lines(name):
    return (VEC / name).read_text(encoding="utf-8").splitlines()


def cosigs(name):
    return mv.load_cosignatures((VEC / name).read_text(encoding="utf-8"))


@pytest.mark.parametrize("case,expect", W["witnessed"].items())
def test_witnessed(case, expect):
    led, cos = case.split(" + ")
    r = mv.audit_witnessed(ledger_lines(led), cosigs(cos), PUB, TRUSTED, allow_gaps=expect["mode"] == "slice")
    assert r.ok is expect["ok"], r.problems
    if "checked" in expect:
        assert r.checked == expect["checked"]
    if "not_checkable" in expect:
        assert r.not_checkable == expect["not_checkable"]
    if "problems" in expect:
        assert len(r.problems) == expect["problems"], r.problems
    if "problem" in expect:
        assert any(expect["problem"] in p for p in r.problems), r.problems
    if "latest" in expect:
        assert list(r.latest) == expect["latest"]


def test_split_view_needs_no_ledger():
    bodies = [mv.verify_cosignature(d, TRUSTED) for d in cosigs("witness/cosignatures-split.json")]
    assert mv.split_views(bodies) == [f"split view: log {W['log']} has 2 different hashes at seq 3"]


def test_checkpoint_signed_by_another_key_is_refused():
    doc = cosigs("witness/cosignatures.json")[0]
    with pytest.raises(mv.VerifyError, match="not the instance key"):
        mv.verify_cosignature(doc, TRUSTED, ["11" * 32])
    edited = copy.deepcopy(doc)
    edited["cosignature"]["checkpoint"]["seq"] = 3
    with pytest.raises(mv.VerifyError, match="signature invalid"):
        mv.verify_cosignature(edited, TRUSTED)


def test_checkpoints_verify_with_the_instance_key():
    for doc in W["checkpoints"]:
        assert mv.verify_checkpoint(doc, PUB)["kind"] == "checkpoint"
    with pytest.raises(mv.VerifyError):
        mv.verify_checkpoint(W["checkpoints"][0], "11" * 32)


@pytest.mark.parametrize("name,expect", W["records"].items())
def test_receipt_counts_its_records(name, expect):
    r = mv.audit_receipts(ledger_lines("ledger/valid.jsonl"), [W["receipts"][name]], PUB)
    assert r.ok is expect["ok"], r.problems
    if expect["ok"]:
        assert r.records_checked == 1
    else:
        assert any(expect["problem"] in p for p in r.problems), r.problems
    if "with_passes" in expect:
        facts = mv.verify_receipt(W["receipts"][name], PUB)
        probs = mv.receipt_records_problems(facts, passes=True)
        assert bool(probs) is not expect["with_passes"]["ok"]
        assert any(expect["with_passes"]["problem"] in p for p in probs)


def test_count_not_checked_in_a_slice():
    r = mv.audit_receipts(ledger_lines("ledger/tenant-42-slice.jsonl"),
                          [W["receipts"]["never recorded, counted as 1"]], PUB, allow_gaps=True)
    assert r.ok and r.records_checked == 0


def test_cli_witnessed():
    w = [a for n, k in TRUSTED.items() for a in ("--witness", f"{n}={k}")]
    cmd = [sys.executable, str(ROOT / "verifier" / "oaa_verify.py"), "witnessed", str(VEC / "ledger" / "valid.jsonl"),
           "--pubkey", PUB, "--cosignatures", str(VEC / "witness" / "cosignatures.json"), *w]
    out = subprocess.run(cmd, capture_output=True, text=True)
    assert out.returncode == 0, out.stdout + out.stderr
    assert "4 cosigned checkpoint(s) match" in out.stdout
    cmd[5] = str(VEC / "ledger" / "rewritten.jsonl")
    assert subprocess.run(cmd, capture_output=True, text=True).returncode == 1


# ------------------------------------------------------------ the reference witness
INSTANCE = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(
    json.loads((VEC / "ledger" / "expected.json").read_text())["instance_seed_TEST_ONLY"]))


def signed(seq, h, ts, key=INSTANCE, log=None):
    cp = {"kind": "checkpoint", "log": log or W["log"], "seq": seq, "hash": h, "ts": ts}
    from cryptography.hazmat.primitives import serialization
    pub = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()
    return {"checkpoint": cp, "sig": key.sign(mv.canonical(cp).encode()).hex(), "pubkey": pub}


@pytest.fixture
def witness(tmp_path):
    return ow.Witness("w-test", Ed25519PrivateKey.generate(), tmp_path / "state.json", {W["log"]: PUB})


def test_witness_countersigns_and_never_goes_back(witness, tmp_path):
    now = 1767225700
    out = witness.witness(signed(4, "aa" * 32, now), now)
    assert mv.verify_cosignature(out, {"w-test": witness.pubkey}, [PUB])["ts"] == now
    witness.witness(signed(4, "aa" * 32, now + 60), now + 60)            # same head again: fine
    with pytest.raises(ow.Refused) as e:
        witness.witness(signed(3, "bb" * 32, now + 61), now + 61)
    assert e.value.code == "stale"
    with pytest.raises(ow.Refused) as e:
        witness.witness(signed(4, "cc" * 32, now + 62), now + 62)
    assert e.value.code == "conflict"
    assert len(witness.conflicts(W["log"])) == 1
    again = ow.Witness("w-test", witness.key, tmp_path / "state.json", {})   # state survives a restart
    assert again.latest(W["log"])["cosignature"]["checkpoint"]["seq"] == 4
    assert len(again.conflicts(W["log"])) == 1


def test_witness_refuses(witness):
    now = 1767225700
    cases = [
        (signed(5, "aa" * 32, now, log="other.example/gw"), "unknown_log"),
        (signed(5, "aa" * 32, now, key=Ed25519PrivateKey.generate()), "bad_key"),
        (signed(5, "aa" * 32, now - 301), "clock"),
        ({"checkpoint": {"kind": "posture"}}, "malformed"),
    ]
    for doc, code in cases:
        with pytest.raises(ow.Refused) as e:
            witness.witness(doc, now)
        assert e.value.code == code
    bad = signed(5, "aa" * 32, now)
    bad["checkpoint"]["seq"] = 6
    with pytest.raises(ow.Refused) as e:
        witness.witness(bad, now)
    assert e.value.code == "bad_signature"


def test_witness_follows_a_rotation(witness):
    """The gateway rotated (vectors/key-rotation: INSTANCE -> key 2 -> key 3): a checkpoint signed
    with the new key is accepted with the rotation records, refused without them."""
    import hashlib
    k3 = Ed25519PrivateKey.from_private_bytes(hashlib.sha256(b"oaa test vector: instance key 3").digest())
    rots = json.loads((VEC / "key-rotation" / "instance-keys.json").read_text())["rotations"]
    now = 1767225700
    with pytest.raises(ow.Refused) as e:
        witness.witness(signed(9, "aa" * 32, now, key=k3), now)
    assert e.value.code == "bad_key"
    doc = dict(signed(9, "aa" * 32, now, key=k3), rotations=rots)
    out = witness.witness(doc, now)
    assert out["cosignature"]["checkpoint_pubkey"] == doc["pubkey"]
    assert witness.witness(signed(10, "bb" * 32, now + 1, key=k3), now + 1)   # now pinned to the new key


def test_reset_log_after_a_restore(witness, tmp_path):
    """A gateway restored from backup sends a lower seq: refused as stale until the witness's
    operator sets the earlier head aside; it stays published in the history."""
    now = 1767225700
    witness.witness(signed(9, "aa" * 32, now), now)
    with pytest.raises(ow.Refused) as e:
        witness.witness(signed(5, "bb" * 32, now + 10), now + 10)
    assert e.value.code == "stale"
    ow.reset_log(tmp_path / "state.json", W["log"], "restored from backup, ledger_restored at seq 5", now + 20)
    again = ow.Witness("w-test", witness.key, tmp_path / "state.json", {})
    assert again.latest(W["log"]) is None
    (old,) = again.history(W["log"])
    assert old["latest"]["cosignature"]["checkpoint"]["seq"] == 9 and "ledger_restored" in old["reason"]
    assert again.witness(signed(5, "bb" * 32, now + 30), now + 30)["cosignature"]["checkpoint"]["seq"] == 5
    with pytest.raises(SystemExit):
        ow.reset_log(tmp_path / "state.json", "other.example/gw", "x")
