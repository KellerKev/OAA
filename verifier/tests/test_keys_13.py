# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Kevin Keller
"""Keys committed in advance, possession and a reported compromise (specs/01 §7.4, §7.5, OAA 1.3),
and the COSE envelope (specs/17): the verifier against vectors/key-commitment and vectors/cose.json."""
import base64
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
VEC = ROOT / "vectors"
KC = VEC / "key-commitment"
sys.path.insert(0, str(ROOT / "verifier"))
import oaa_verify as mv  # noqa: E402

E = json.loads((KC / "expected.json").read_text(encoding="utf-8"))
C = json.loads((VEC / "cose.json").read_text(encoding="utf-8"))


def text(name):
    return (KC / name).read_text(encoding="utf-8")


def unb64(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


@pytest.mark.parametrize("case,expect", E["ledger_cases"].items())
def test_ledger(case, expect):
    name = expect.get("file", case.split(" ")[0].rstrip(","))
    rots = mv.load_rotations(text(expect["rotations"])) if expect.get("rotations") else None
    r = mv.verify_ledger(text(name).splitlines(), E["keys"][expect["pin"]], rotations=rots)
    assert r.ok is expect["ok"], r.error
    if not r.ok:
        assert expect["error"] in r.error, r.error
        return
    assert r.entries == expect["entries"] and len(r.keys) == expect["keys"]
    if "commitment" in expect:
        assert r.commitment == expect["commitment"]
    if "not_vouched" in expect:
        assert [list(x) for x in r.not_vouched] == expect["not_vouched"]
    if "note" in expect:
        assert any(expect["note"] in n for n in r.notes), r.notes


@pytest.mark.parametrize("case,expect", E["records"].items())
def test_records_on_their_own(case, expect):
    """Rotation records and key documents given with a slice, a receipt or a checkpoint: a pinned
    commitment binds a rotation wherever its record comes from (review finding 1)."""
    recs = []
    for name in expect["records"]:
        recs += mv.load_rotations(text(name))
    if expect["ok"]:
        assert len(mv.key_state(E["keys"][expect["pin"]], recs)[0]) == expect["keys"]
    else:
        with pytest.raises(mv.VerifyError, match=expect["error"]):
            mv.key_state(E["keys"][expect["pin"]], recs)


def test_a_pinned_commitment_binds_a_rotation_outside_the_file(tmp_path, capsys):
    """The thief of the first key rotates to a key of their own. Whoever pinned the commitment
    refuses it in a slice, in a ledger after a deletion, for a checkpoint and for an envelope."""
    first, pinned = E["keys"]["first"], mv.load_rotations(text("operator-keys-first.json"))
    thief = mv.load_rotations(text("thief-instance-keys.json"))
    lines = text("rotation-to-another-key.jsonl").splitlines()
    after = [ln for ln in lines if json.loads(ln)["seq"] > 6]            # what the thief's key signed
    assert mv.verify_ledger(after, first, allow_gaps=True, rotations=thief).ok          # the key alone
    r = mv.verify_ledger(after, first, allow_gaps=True, rotations=thief + pinned)
    assert not r.ok and "another key than the one committed" in r.error
    assert not mv.audit_receipts(after, [], first, allow_gaps=True, rotations=thief + pinned).ok
    f = tmp_path / "keys.json"
    f.write_text(json.dumps(thief + pinned))
    assert mv.main(["keys", str(f), "--pubkey", first]) == 1
    assert "another key than the one committed" in capsys.readouterr().out


def test_possession_covers_the_whole_rotation():
    """The retired key signs its rotation again with a report of a compromise, or with another
    commitment for the new key: the new key signed neither (review finding 2)."""
    genuine = json.loads(text("instance-keys.json"))["rotations"][0]
    assert mv.rotation_of(genuine).possessed
    with pytest.raises(mv.VerifyError, match="possession invalid"):
        mv.rotation_of(json.loads(text("resigned-rotation.json")))
    msg = json.loads(mv.possession_message(genuine))
    assert msg["kind"] == "key_possession" and "possession" not in msg["record"] and "hash" not in msg["record"]
    assert msg["record"]["next_pubkey_sha256"] == genuine["next_pubkey_sha256"] and msg["record"]["seq"] == 6


def test_keys_cli_refuses_what_is_not_a_key_record(tmp_path, capsys):
    """A file of something else holds no rotation, and must not read as 'the pinned key is
    current' (review finding 8)."""
    first = E["keys"]["first"]
    doc = json.loads(text("instance-keys.json"))
    cases = {"several.json": json.dumps({"instances": {"a": doc, "b": doc}}),
             "mixed.jsonl": json.dumps(doc["rotations"][0]) + "\n" + json.dumps({"action": "gateway_started"}),
             "array.json": json.dumps(["not a record"]),
             "posture.json": json.dumps({"attestation": {"pubkey": first}, "sig": "00", "pubkey": first})}
    for name, body in cases.items():
        f = tmp_path / name
        f.write_text(body)
        assert mv.main(["keys", str(f), "--pubkey", first]) == 1, name
        assert "FAILED" in capsys.readouterr().out
    f = tmp_path / "several.json"
    assert mv.main(["keys", str(f), "--pubkey", first, "--instance", "a"]) == 0


def test_plain_rotations_are_unchanged():
    """A 1.2 ledger with rotations and no commitment verifies as before, without a note about it."""
    d = VEC / "key-rotation"
    x = json.loads((d / "expected.json").read_text(encoding="utf-8"))
    r = mv.verify_ledger((d / "ledger.jsonl").read_text(encoding="utf-8").splitlines(), x["keys"]["first"])
    assert r.ok and r.commitment is None and not r.not_vouched and not any("commitment" in n for n in r.notes)


def test_receipts_after_a_reported_compromise():
    rc = E["receipts"]["compromise.jsonl"]
    lines = text("compromise.jsonl").splitlines()
    ok = mv.audit_receipts(lines, [rc["vouched"]], E["keys"]["first"])
    assert ok.ok and ok.checked == 1
    bad = mv.audit_receipts(lines, [rc["not_vouched"]], E["keys"]["first"])
    assert not bad.ok and "does not vouch" in bad.problems[0]
    mv.verify_receipt(rc["not_vouched"], E["keys"]["first"])       # alone, its signature still verifies


def test_rotation_record_alone():
    recs = json.loads(text("instance-keys.json"))["rotations"]
    r = mv.rotation_of(recs[0])
    assert r.possessed and r.commits == mv.key_commitment(E["keys"]["third"]) and r.vouched is None
    changed = dict(recs[0], possession="00" * 64)
    changed["hash"] = mv.record_hash(changed)
    with pytest.raises(mv.VerifyError, match="hash mismatch|not signed|possession"):
        mv.rotation_of(changed)
    comp = [json.loads(ln) for ln in text("compromise.jsonl").splitlines() if "key_rotated" in ln][0]
    assert mv.rotation_of(comp).vouched == 6


def test_commitment_records_follow_the_key_history():
    doc = json.loads(text("instance-keys.json"))
    rots = [mv.rotation_of(r) for r in doc["rotations"]]
    keys, rots, _ = mv.key_history(E["keys"]["first"], rots)
    commits, since = mv.key_commitments(keys, rots, doc["commitments"])
    assert since[E["keys"]["first"]] == 2 and since[E["keys"]["third"]] == rots[1].seq
    assert commits[E["keys"]["first"]] == mv.key_commitment(E["keys"]["second"])
    assert commits[E["keys"]["third"]] == E["commitment_of_fourth"] == doc["next_pubkey_sha256"]
    other = doc["commitments"][0]
    assert mv.commitment_of(other)[1] == E["keys"]["first"]
    forged = dict(other, next_pubkey_sha256="ab" * 32)
    with pytest.raises(mv.VerifyError, match="hash mismatch"):
        mv.commitment_of(forged)


@pytest.mark.parametrize("case,expect", E["operator"].items())
def test_operator_document(case, expect):
    op, gw = case.split(" + ")
    if expect["ok"]:
        r = mv.check_operator_keys(text(op), text(gw))
        assert r["status"] == "agrees" and r["commitment"] == expect["commitment"]
    else:
        with pytest.raises(mv.VerifyError, match=expect["error"]):
            mv.check_operator_keys(text(op), text(gw))


def test_keys_cli(capsys):
    assert mv.main(["keys", str(KC / "instance-keys.json"), "--pubkey", E["keys"]["first"]]) == 0
    out = capsys.readouterr().out
    assert out.count("committed in advance") == 2 and E["commitment_of_fourth"] in out
    assert mv.main(["ledger", str(KC / "compromise.jsonl"), "--pubkey", E["keys"]["first"]]) == 0
    assert "seq 7 to 9 are not vouched for" in capsys.readouterr().out


# ------------------------------------------------------------------ COSE envelope (specs/17)
PUB = C["instance_pubkey"]


def test_cbor_known_values():
    """Examples of RFC 8949, appendix A."""
    for value, hx in [(0, "00"), (23, "17"), (24, "1818"), (1000, "1903e8"), (1000000, "1a000f4240"), (-1, "20"),
                      (-100, "3863"), (b"\x01\x02\x03\x04", "4401020304"), ("IETF", "6449455446"),
                      ([1, [2, 3], [4, 5]], "8301820203820405"), ({1: 2, 3: 4}, "a201020304"),
                      ((1, 1363896240), "c11a514b67b0")]:
        assert mv.cbor_encode(value).hex() == hx and mv.cbor_decode(bytes.fromhex(hx)) == value
    for bad in ["1817", "190017", "5f4101ff", "a201020103", "f5", "0000", "9f01ff", "fb3ff199999999999a", "62c328"]:
        with pytest.raises(mv.VerifyError):
            mv.cbor_decode(bytes.fromhex(bad))


def test_cose_receipt_and_records():
    r = mv.verify_cose(unb64(C["receipt"]["cose"]), PUB, C["log"])
    assert r["type"] == "receipt" and r["sub"] == C["receipt"]["sub"] and r["iss"] == C["log"]
    assert r["body"] == C["receipt"]["body"] == mv.verify_receipt(C["receipt"]["v1"], PUB)
    doc = mv.cbor_decode(unb64(C["receipt"]["cose"]))
    assert doc[0] == 18 and doc[1][0].hex() == C["receipt"]["protected_hex"]
    assert mv.cose_sig_structure(doc[1][0], doc[1][2]).hex() == C["receipt"]["sig_structure_hex"]
    assert mv.cbor_decode(doc[1][0]) == {1: -19, 3: "application/oaa-receipt+json", 4: bytes.fromhex(PUB),
                                         15: {1: C["log"], 2: C["receipt"]["sub"]}}
    rec = mv.verify_cose(unb64(C["record"]["cose"]), PUB)
    assert rec["type"] == "record" and rec["body"] == C["record"]["record"] and rec["sub"] == C["record"]["sub"]
    own = mv.verify_cose(unb64(C["gateway_record"]["cose"]), PUB)
    assert own["sub"] == C["log"] == own["iss"]


@pytest.mark.parametrize("name", C["accepted"])
def test_cose_accepted(name):
    assert mv.verify_cose(unb64(C["accepted"][name]), PUB, C["log"])["type"] == "receipt"


@pytest.mark.parametrize("name", C["refused"])
def test_cose_refused(name):
    case = C["refused"][name]
    with pytest.raises(mv.VerifyError, match=case["error"]):
        mv.verify_cose(unb64(case["cose"]), PUB, C["log"])


def test_cose_follows_rotations_forward_only():
    import hashlib
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    d = VEC / "key-rotation"
    x = json.loads((d / "expected.json").read_text(encoding="utf-8"))
    rots = json.loads((d / "instance-keys.json").read_text(encoding="utf-8"))["rotations"]
    third = Ed25519PrivateKey.from_private_bytes(hashlib.sha256(b"oaa test vector: instance key 3").digest())
    assert x["keys"]["first"] == PUB
    last = max(r["seq"] for r in rots)

    def envelope(ledger_seq):
        body = mv.canonical(dict(C["receipt"]["body"], ledger_seq=ledger_seq)).encode()
        protected = mv.cose_protected(x["keys"]["third"], mv.COSE_RECEIPT_TYPE, C["log"], C["receipt"]["sub"])
        return mv.cbor_encode((18, [protected, {}, body, third.sign(mv.cose_sig_structure(protected, body))]))
    env = envelope(last + 1)
    with pytest.raises(mv.VerifyError, match="not the pinned one"):
        mv.verify_cose(env, PUB)                                  # pinned the first key, no rotation records
    assert mv.verify_cose(env, PUB, rotations=rots)["pubkey"] == x["keys"]["third"]
    # the third key was not in force at a head from before its rotation (review finding 4)
    with pytest.raises(mv.VerifyError, match="not the instance key in force at the head"):
        mv.verify_cose(envelope(1), PUB, rotations=rots)
    # an envelope under the first key, shown to someone who pinned the third: rotations do not lead back
    with pytest.raises(mv.VerifyError, match="not the pinned one"):
        mv.verify_cose(unb64(C["receipt"]["cose"]), x["keys"]["third"], rotations=rots)


def test_cose_record_is_signed_with_the_key_in_force_at_its_seq():
    """A record is signed with the key in force at its seq, and its envelope with that key or a
    later one, never with a key the gateway had replaced before (review finding 4)."""
    import hashlib
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    d = VEC / "key-rotation"
    x = json.loads((d / "expected.json").read_text(encoding="utf-8"))
    rots = json.loads((d / "instance-keys.json").read_text(encoding="utf-8"))["rotations"]
    key = {n: Ed25519PrivateKey.from_private_bytes(hashlib.sha256(seed.encode()).digest())
           for n, seed in (("first", "malgra-spec test vector: instance key"), ("third", "oaa test vector: instance key 3"))}
    recs = [json.loads(ln) for ln in (d / "ledger.jsonl").read_text(encoding="utf-8").splitlines()]
    last = recs[-1]                                    # written under the third key

    def envelope(rec, signer):
        payload = mv.canonical(rec).encode()
        protected = mv.cose_protected(x["keys"][signer], mv.COSE_RECORD_TYPE, C["log"], mv.cose_subject(rec, C["log"]))
        return mv.cbor_encode((18, [protected, {}, payload, key[signer].sign(mv.cose_sig_structure(protected, payload))]))
    assert mv.verify_cose(envelope(last, "third"), PUB, rotations=rots)["type"] == "record"
    assert mv.verify_cose(envelope(recs[0], "third"), PUB, rotations=rots)["body"]["seq"] == 0   # enveloped later
    with pytest.raises(mv.VerifyError, match="replaced before the record"):
        mv.verify_cose(envelope(last, "first"), PUB, rotations=rots)
    forged = {k: v for k, v in last.items() if k not in ("hash", "sig")}
    forged["decision"] = "block"
    forged["hash"] = mv.record_hash(forged)
    forged["sig"] = key["first"].sign(forged["hash"].encode()).hex()       # the retired first key signs a late record
    with pytest.raises(mv.VerifyError, match="replaced before the record"):
        mv.verify_cose(envelope(forged, "first"), PUB, rotations=rots)
    with pytest.raises(mv.VerifyError, match="not signed with the instance key in force"):
        mv.verify_cose(envelope(forged, "third"), PUB, rotations=rots)
    with pytest.raises(mv.VerifyError, match="before the pinned key"):
        mv.verify_cose(envelope(recs[0], "third"), x["keys"]["third"], rotations=rots)


def test_cose_cli(tmp_path, capsys):
    f = tmp_path / "receipt.cose"
    f.write_bytes(unb64(C["receipt"]["cose"]))
    assert mv.main(["cose", str(f), "--pubkey", PUB, "--log", C["log"]]) == 0
    assert "receipt in a COSE envelope" in capsys.readouterr().out
    f.write_text(C["refused"]["payload changed"]["cose"])
    assert mv.main(["cose", str(f), "--pubkey", PUB]) == 1
