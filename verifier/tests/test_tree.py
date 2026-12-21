# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Kevin Keller
"""The ledger as a Merkle tree (specs/16, OAA 1.3): the verifier against vectors/tree, the tree
against published test values, and the proofs against each other."""
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
VEC = ROOT / "vectors" / "tree"
sys.path.insert(0, str(ROOT / "verifier"))
import oaa_verify as mv  # noqa: E402

E = json.loads((VEC / "expected.json").read_text(encoding="utf-8"))
PUB = E["instance_pubkey"]
TRUSTED = E["witnesses"]


def text(name):
    return (VEC / name).read_text(encoding="utf-8")


def test_known_tree_hashes():
    """RFC 6962 roots of the Certificate Transparency test leaves: values this repository did not make."""
    ka = E["known_answers"]
    leaves = [bytes.fromhex(x) for x in ka["leaves_hex"]]
    assert ka["roots"][0] == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    assert ka["roots"][1] == "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d"
    assert ka["roots"][8] == "5dc9da79a70659a9ad559cb701ded9a2ab9d823aad2f4960cfe370eff4604328"
    for n in range(9):
        assert mv.tree_root(leaves[:n]).hex() == ka["roots"][n]


def test_known_signed_note():
    """The example of c2sp.org/signed-note verifies, and its verifier key is rebuilt exactly."""
    ka = E["known_answers"]
    name, sig_type, pub = mv.parse_vkey(ka["note_vkey"])
    assert (name, sig_type) == ("example.com/foo", mv.NOTE_ED25519)
    assert mv.vkey(name, pub) == ka["note_vkey"]
    note = ka["note"]
    body, line = note[:note.rfind("\n\n") + 1], note[note.rfind("\n\n") + 2:].rstrip("\n")
    signer, _, b64 = line[2:].rpartition(" ")
    raw = mv._b64_strict(b64)
    assert signer == name and raw[:4] == mv.note_key_id(name, sig_type, bytes.fromhex(pub))
    assert mv.ed25519_ok(pub, body.encode(), raw[4:].hex())


def test_proofs_for_every_size():
    entries = [bytes([i]) * 32 for i in range(40)]
    roots = [mv.tree_root(entries[:n]) for n in range(41)]
    for n in range(1, 41):
        for i in range(n):
            p = mv.inclusion_proof(entries, i, n)
            assert mv.verify_inclusion(entries[i], i, n, p, roots[n])
            assert not mv.verify_inclusion(entries[i] + b"x", i, n, p, roots[n])
            assert not mv.verify_inclusion(entries[i], i, n, p + [b"\0" * 32], roots[n])
            if n > 1:
                assert not mv.verify_inclusion(entries[i], i, n, p[:-1], roots[n])
                assert not mv.verify_inclusion(entries[i], (i + 1) % n, n, p, roots[n])
    for n in range(41):
        for m in range(n + 1):
            p = mv.consistency_proof(entries, m, n)
            assert mv.verify_consistency(m, n, roots[m], roots[n], p)
            if 0 < m < n:
                assert not mv.verify_consistency(m, n, roots[m], roots[n], p[:-1])
                assert not mv.verify_consistency(m, n, roots[m - 1], roots[n], p)
                assert not mv.verify_consistency(m, n, roots[m], roots[n], p + [p[-1]])
    assert not mv.verify_consistency(3, 3, roots[3], roots[4], [])
    assert not mv.verify_consistency(0, 0, roots[0], roots[1], [])
    assert not mv.verify_consistency(0, 5, roots[0], roots[5], [roots[1]])
    assert not mv.verify_consistency(4, 3, roots[4], roots[3], [])


def test_tree_from_peaks_continues():
    entries = [bytes([i]) * 32 for i in range(30)]
    for n in range(31):
        t = mv.Tree()
        for e in entries[:n]:
            t.add(e)
        u = mv.Tree(t.peaks(), n)
        for e in entries[n:]:
            u.add(e)
        assert u.root() == mv.tree_root(entries)
    with pytest.raises(mv.VerifyError):
        mv.Tree([b"\0" * 32], 3)


def test_vkeys():
    assert mv.vkey(E["log"], PUB) == E["log_vkey"]
    for name, key in TRUSTED.items():
        assert mv.vkey(name, key, mv.NOTE_COSIGNATURE_ED25519) == E["witness_vkeys"][name]
    assert mv.trusted_witnesses(list(E["witness_vkeys"].values())) == TRUSTED
    assert mv.trusted_witnesses([f"{n}={k}" for n, k in TRUSTED.items()]) == TRUSTED
    with pytest.raises(mv.VerifyError, match="type 04"):
        mv.trusted_witnesses([E["log_vkey"]])
    with pytest.raises(mv.VerifyError, match="key id"):
        mv.parse_vkey("x.example/a+00000000+" + E["log_vkey"].split("+", 2)[2])


def test_ledger_tree():
    for name, want in E["tree"].items():
        r = mv.audit_tree(text(name).splitlines(), [], PUB)
        assert r.ok and (r.size, r.root) == (want["size"], want["root"])


@pytest.mark.parametrize("case,expect", E["audit"].items())
def test_audit(case, expect):
    led, cps = case.split(",")[0].split(" + ")
    rots = (mv.load_rotations(text("rotated-instance-keys.json")) if led.startswith("rotated") else None)
    r = mv.audit_tree(text(led).splitlines(), mv.load_checkpoints(text(cps)), PUB, TRUSTED, rots,
                      log=expect.get("log"), need=expect.get("need", 0))
    assert r.ok is expect["ok"], r.problems
    if "note" in expect:
        assert any(expect["note"] in n for n in r.notes), r.notes
    for k in ("checked", "before_retained", "lost_in_restore"):
        if k in expect:
            assert getattr(r, k) == expect[k], (k, r.problems)
    if "problems" in expect:
        assert len(r.problems) == expect["problems"], r.problems
    if "problem" in expect:
        assert any(expect["problem"] in p for p in r.problems), r.problems
    if "latest" in expect:
        assert list(r.latest[:2]) == expect["latest"]


@pytest.mark.parametrize("case,expect", E["checkpoint"].items())
def test_checkpoint_without_the_ledger(case, expect):
    """specs/16 §2: a checkpoint is signed with the key in force at its head, not with any key of
    the gateway's history (review finding 4)."""
    pin = PUB if expect.get("pin") != "second" else E["second_instance_pubkey"]
    rots = mv.load_rotations(text(expect["rotations"]))
    note = text(case.split(",")[0])
    if expect["ok"]:
        assert mv.checked_checkpoint(note, pin, rots, TRUSTED)[0].size == expect["size"]
    else:
        with pytest.raises(mv.VerifyError, match=expect["error"]):
            mv.checked_checkpoint(note, pin, rots, TRUSTED)


def test_one_key_is_one_witness():
    """A cosignature does not name its signer: w1's line relabelled as w2 must not count as a
    second witness (review finding 9)."""
    (w1, k1), (w2, _) = sorted(TRUSTED.items())
    with pytest.raises(mv.VerifyError, match="one key is one witness"):
        mv.trusted_witnesses([f"{w1}={k1}", f"{w2}={k1}"])
    r = mv.audit_tree(text("ledger.jsonl").splitlines(), mv.load_checkpoints(text("checkpoints.txt")), PUB,
                      {w1: k1, w2: k1})
    assert not r.ok and "one key is one witness" in r.problems[0]
    r = mv.audit_tree(text("ledger.jsonl").splitlines(), mv.load_checkpoints(text("checkpoints.txt")), PUB,
                      {w1: k1, "gw.example/self": PUB})
    assert not r.ok and "does not witness its own ledger" in r.problems[0]


@pytest.mark.parametrize("case,expect", E["inclusion"].items())
def test_inclusion(case, expect):
    proof, cp = case.split(" + ")
    c, cos = mv.checked_checkpoint(text(cp), PUB, None, TRUSTED, 1)
    if not expect["ok"]:
        with pytest.raises(mv.VerifyError, match=expect["error"]):
            mv.check_inclusion(json.loads(text(proof)), c)
        return
    info = mv.check_inclusion(json.loads(text(proof)), c)
    assert info["seq"] == expect["seq"]
    if expect.get("receipt"):
        facts = mv.verify_receipt(E["receipt"], PUB)
        assert (facts["ledger_seq"], facts["ledger_hash"]) == (info["seq"], info["hash"])


@pytest.mark.parametrize("case,expect", E["consistency"].items())
def test_consistency(case, expect):
    proof, cps = case.split(": ")
    old, new = cps.split(" -> ")
    a, _ = mv.checked_checkpoint(text(old), PUB, None, TRUSTED, 1)
    b, _ = mv.checked_checkpoint(text(new), PUB, None, TRUSTED, 1)
    if expect["ok"]:
        mv.check_consistency(json.loads(text(proof)), a, b)
    else:
        with pytest.raises(mv.VerifyError, match=expect["error"]):
            mv.check_consistency(json.loads(text(proof)), a, b)


def test_split_view_shows_without_the_ledger_matching():
    cps = [mv.parse_checkpoint(n) for n in mv.load_checkpoints(text("checkpoints-split.txt"))]
    assert cps[0].size == cps[1].size and cps[0].root != cps[1].root
    for c in cps:                                   # both are signed by the gateway and by a trusted witness
        mv.checkpoint_log_key(c, [PUB])
        assert mv.checkpoint_cosigners(c, TRUSTED)


@pytest.mark.parametrize("change,error", [
    (lambda n: n.replace("\n13\n", "\n013\n"), "leading zeros"),
    (lambda n: n.replace("\n13\n", "\n13\n\n", 1), "no empty line|malformed|root hash"),
    (lambda n: n.rstrip("\n"), "line feed"),
    (lambda n: n[:n.rfind("\n\n") + 2], "no signature"),
    (lambda n: n.replace("gateway.example/gw-test-1\n", "gateway example\n", 1), "log name"),
    (lambda n: n + n[n.rfind("\n\n") + 2:].split("\n")[0] + "\n", "two signature lines"),
])
def test_malformed_checkpoints(change, error):
    with pytest.raises(mv.VerifyError, match=error):
        mv.parse_checkpoint(change(text("checkpoint-13.txt")))


def test_checkpoint_of_another_log_is_not_counted():
    r = mv.audit_tree(text("ledger.jsonl").splitlines(), mv.load_checkpoints(text("checkpoints.txt")), PUB,
                      TRUSTED, log="other.example/gw")
    assert r.ok and r.checked == 0


def test_cli(capsys):
    assert mv.main(["tree", str(VEC / "ledger.jsonl"), "--pubkey", PUB, "--checkpoints", str(VEC / "checkpoints.txt"),
                    "--witness", E["witness_vkeys"]["w1.example/witness"],
                    "--witness", f"w2.example/witness={TRUSTED['w2.example/witness']}", "--need", "2"]) == 0
    out = capsys.readouterr().out
    assert "3 checkpoint(s) match" in out and "witnessed up to seq 12" in out
    assert mv.main(["tree", str(VEC / "rewritten.jsonl"), "--pubkey", PUB,
                    "--checkpoints", str(VEC / "checkpoints.txt")]) == 1
    assert mv.main(["inclusion", str(VEC / "inclusion-7-of-13.json"), "--checkpoint", str(VEC / "checkpoint-13.txt"),
                    "--pubkey", PUB, "--receipt", E["receipt"], "--need", "2",
                    *sum((["--witness", v] for v in E["witness_vkeys"].values()), [])]) == 0
    assert "the head the receipt pins" in capsys.readouterr().out
    assert mv.main(["inclusion", str(VEC / "inclusion-0-of-8.json"), "--checkpoint", str(VEC / "checkpoint-8.txt"),
                    "--pubkey", PUB, "--receipt", E["receipt"]]) == 1
    assert mv.main(["consistency", str(VEC / "consistency-8-13.json"), "--old", str(VEC / "checkpoint-8.txt"),
                    "--new", str(VEC / "checkpoint-13.txt"), "--pubkey", PUB]) == 0
    assert mv.main(["consistency", str(VEC / "consistency-short.json"), "--old", str(VEC / "checkpoint-8.txt"),
                    "--new", str(VEC / "checkpoint-13.txt"), "--pubkey", PUB]) == 1
    capsys.readouterr()
    assert mv.main(["vkey", E["log"], PUB]) == 0
    assert capsys.readouterr().out.strip() == E["log_vkey"]


def test_what_a_ledger_checkpoint_may_not_be():
    import retention_writer as rd
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    key = Ed25519PrivateKey.from_private_bytes(b"\x07" * 32)
    pub = rd._pub(key).hex()
    w = rd.Writer(key, tree=True)
    for i in range(3):
        w.append(1767225600 + i, "profiles_updated", result="ok")
    for origin, error in (("gateway", "a domain and a path"), ("gateway.example", "a domain and a path")):
        r = mv.audit_tree(w.lines(), [w.checkpoint(origin)], pub)
        assert not r.ok and error in r.problems[0]
    text = mv.checkpoint_text("gw.example/a", 3, w.tree_root()) + "extra line\n"
    r = mv.audit_tree(w.lines(), [text + "\n" + rd.sign_note(text, "gw.example/a", key)], pub)
    assert not r.ok and "extension lines" in r.problems[0]
    text = mv.checkpoint_text("gw.example/a", 0, mv.EMPTY_TREE_ROOT)
    r = mv.audit_tree(w.lines(), [text + "\n" + rd.sign_note(text, "gw.example/a", key)], pub)
    assert not r.ok and "no empty checkpoint" in r.problems[0]
    assert mv.audit_tree(w.lines(), [w.checkpoint("gw.example/a")], pub).checked == 1


def test_an_unsigned_checkpoint_proves_no_split_view():
    """Anyone can write a note; only one the gateway signed counts against it."""
    good = text("checkpoint-13.txt")
    forged = good.replace(good.split("\n")[2], mv._b64(b"\x07" * 32))      # another root, the old signatures
    r = mv.audit_tree(text("ledger.jsonl").splitlines(), [good, forged], PUB, TRUSTED)
    assert not r.ok and r.checked == 1
    assert not any("split view" in p for p in r.problems) and any("invalid" in p for p in r.problems)
