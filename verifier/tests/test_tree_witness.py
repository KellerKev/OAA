# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Kevin Keller
"""The reference witness on tree checkpoints (specs/16, OAA 1.3): the rules of
c2sp.org/tlog-witness, over the class and over HTTP, with ledgers the reference writer wrote."""
import base64
import hashlib
import json
import sys
import threading
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "verifier"))
sys.path.insert(0, str(ROOT / "witness"))
import oaa_verify as mv  # noqa: E402
import oaa_witness as ow  # noqa: E402
import retention_writer as rd  # noqa: E402

LOG = "gateway.example/gw-test-1"
NAME = "witness.example/w-test"
T0 = 1767225600


def key(label: str) -> Ed25519PrivateKey:
    return Ed25519PrivateKey.from_private_bytes(hashlib.sha256(label.encode()).digest())


GW, GW2 = key("tree witness test: gateway"), key("tree witness test: gateway 2")
PUB, PUB2 = rd._pub(GW).hex(), rd._pub(GW2).hex()


def ledger(n: int, k=GW, change: int | None = None) -> rd.Writer:
    w = rd.Writer(k, tree=True)
    for i in range(n):
        w.append(T0 + 60 * i, "inference_allowed", tenant="A", result="ok", decision="allow",
                 req=f"{'f' if i == change else 'a'}{i:015d}")
    return w


def submission(w: rd.Writer, old: int, size: int | None = None, proof=None, key_=None, origin: str = LOG) -> bytes:
    size = w.next_seq if size is None else size
    proof = w.consistency(origin, old, size)["proof"] if proof is None else proof
    lines = "".join(base64.b64encode(bytes.fromhex(h)).decode() + "\n" for h in proof)
    return (f"old {old}\n" + lines + "\n" + w.checkpoint(origin, size, key=key_)).encode("utf-8")


@pytest.fixture
def witness(tmp_path):
    return ow.Witness(NAME, key("tree witness test: witness"), tmp_path / "state.json", {}, {LOG: [PUB]})


def test_cosigns_what_extends_its_tree(witness, tmp_path):
    w = ledger(20)
    status, ctype, line = witness.add_checkpoint(submission(w, 0, 7), T0 + 500)
    assert status == 200 and line.startswith("— " + NAME + " ") and line.endswith("\n")
    cp = mv.parse_checkpoint(w.checkpoint(LOG, 7) + line)
    assert mv.checkpoint_cosigners(cp, {NAME: witness.pubkey}) == [(NAME, T0 + 500)]
    assert mv.trusted_witnesses([witness.vkey]) == {NAME: witness.pubkey}
    assert witness.add_checkpoint(submission(w, 7, 20), T0 + 1300)[0] == 200
    assert witness.add_checkpoint(submission(w, 20, 20), T0 + 1301)[0] == 200          # the same tree again
    # the verifier accepts the ledger against what the witness holds, and the witness serves it
    note = witness.tree_checkpoint(hashlib.sha256(LOG.encode()).hexdigest())
    r = mv.audit_tree(w.lines(), [note], PUB, {NAME: witness.pubkey}, need=1)
    assert r.ok and r.checked == 1 and r.latest[0] == 20
    again = ow.Witness(NAME, witness.key, tmp_path / "state.json", {}, {LOG: [PUB]})    # state survives a restart
    assert again.state["trees"][LOG]["size"] == 20
    assert again.add_checkpoint(submission(w, 7, 20), T0 + 1400)[:2] == (409, "text/x.tlog.size")


def test_never_goes_back_and_never_signs_a_fork(witness):
    w = ledger(20)
    assert witness.add_checkpoint(submission(w, 0, 12), T0)[0] == 200
    # an older tree: the witness says what it holds
    assert witness.add_checkpoint(submission(w, 0, 9), T0) == (409, "text/x.tlog.size", "12\n")
    assert witness.add_checkpoint(submission(w, 9, 12), T0) == (409, "text/x.tlog.size", "12\n")
    # the operator rewrote record 5 and signed everything again: no proof makes that an extension
    f = ledger(20, change=5)
    for proof in (None, w.consistency(LOG, 12, 20)["proof"]):
        assert witness.add_checkpoint(submission(f, 12, 20, proof=proof), T0)[0] == 422
    assert witness.add_checkpoint(submission(f, 12, 12), T0)[0] == 422                   # same size, another root
    assert len(witness.tree_refused(LOG)) == 3 and witness.state["trees"][LOG]["size"] == 12
    # a rewrite after the part the witness saw is an extension: it never saw those records
    g = ledger(20, change=15)
    assert witness.add_checkpoint(submission(g, 12, 20), T0)[0] == 200
    assert witness.add_checkpoint(submission(w, 20, 20), T0)[0] == 422


def test_refusals(witness):
    w = ledger(10)
    other = rd.Writer(GW, tree=True)
    assert witness.add_checkpoint(submission(w, 0, key_=GW2), T0)[0] == 403              # not the log's key
    body = submission(w, 0).replace(LOG.encode(), b"other.example/gw")
    assert witness.add_checkpoint(body, T0)[0] == 404
    assert witness.add_checkpoint(submission(w, 0)[:-10] + b"AAAAAAAAA\n", T0)[0] in (400, 403)
    assert witness.add_checkpoint(submission(w, 0, proof=["ab" * 32]), T0)[0] == 422     # a proof from nothing
    assert witness.add_checkpoint(b"old 11\n\n" + w.checkpoint(LOG).encode(), T0)[0] == 400
    assert witness.add_checkpoint(b"old 01\n\n" + w.checkpoint(LOG).encode(), T0)[0] == 400
    assert witness.add_checkpoint(b"new 0\n\n" + w.checkpoint(LOG).encode(), T0)[0] == 400
    assert witness.add_checkpoint(w.checkpoint(LOG).encode(), T0)[0] == 400
    assert witness.add_checkpoint(b"old 0\n" + b"AAAA\n" * 64 + b"\n" + w.checkpoint(LOG).encode(), T0)[0] == 400
    # an empty tree with another root than the empty one
    text = mv.checkpoint_text(LOG, 0, b"\x01" * 32)
    assert witness.add_checkpoint(("old 0\n\n" + text + "\n" + rd.sign_note(text, LOG, GW)).encode(), T0)[0] == 422
    assert other.next_seq == 0 and witness.state["trees"][LOG]["size"] == 0


def test_follows_a_rotation_when_given_the_next_key(tmp_path):
    w = ledger(6)
    wit = ow.Witness(NAME, key("w"), tmp_path / "s.json", {}, {LOG: [PUB]})
    assert wit.add_checkpoint(submission(w, 0), T0)[0] == 200
    w.rotate(T0 + 600, GW2, PUB, PUB2)
    w.append(T0 + 660, "inference_allowed", tenant="A", result="ok", decision="allow")
    assert wit.add_checkpoint(submission(w, 6), T0 + 700)[0] == 403                       # the next key is not known yet
    wit = ow.Witness(NAME, key("w"), tmp_path / "s.json", {}, {LOG: [PUB, PUB2]})         # its operator added it
    assert wit.add_checkpoint(submission(w, 6), T0 + 700)[0] == 200


def test_after_a_restore_the_ledger_takes_a_new_log_name(witness, tmp_path):
    """A witness never cosigns a second history of one log name (c2sp.org/tlog-cosignature): the
    restored ledger is refused under the old name and taken on under a new one (specs/16 §8)."""
    w = ledger(10)
    assert witness.add_checkpoint(submission(w, 0), T0)[0] == 200
    held = witness.tree_checkpoint(ow.hashlib.sha256(LOG.encode()).hexdigest())
    w.restore(5, T0 + 900, lost_through_seq=9)
    w.append(T0 + 960, "inference_allowed", tenant="A", result="ok", decision="allow")
    assert witness.add_checkpoint(submission(w, 0), T0 + 1000)[0] == 409
    assert witness.add_checkpoint(submission(w, 10, 8, proof=[]), T0 + 1000)[0] == 400     # smaller than what it holds
    for i in range(4):                                # grown past it: now it is seen not to extend it
        w.append(T0 + 1000 + i, "inference_allowed", tenant="A", result="ok", decision="allow")
    assert witness.add_checkpoint(submission(w, 10), T0 + 1050)[0] == 422
    with pytest.raises(SystemExit, match="is not reset"):
        ow.reset_log(tmp_path / "state.json", LOG, "restored from backup, ledger_restored at seq 6", now=T0 + 1100)
    new = LOG + "-r1"
    again = ow.Witness(NAME, witness.key, tmp_path / "state.json", {}, {LOG: [PUB], new: [PUB]})
    status, _, line = again.add_checkpoint(submission(w, 0, origin=new), T0 + 1200)
    assert status == 200 and line.startswith("\u2014 " + NAME)
    assert again.tree_checkpoint(ow.hashlib.sha256(LOG.encode()).hexdigest()) == held    # still served


def test_a_log_dropped_from_the_configuration_keeps_its_tree(witness, tmp_path):
    w = ledger(6)
    assert witness.add_checkpoint(submission(w, 0), T0)[0] == 200
    without = ow.Witness(NAME, witness.key, tmp_path / "state.json", {}, {})
    w.append(T0 + 600, "inference_allowed", tenant="A", result="ok", decision="allow")
    assert without.add_checkpoint(submission(w, 6), T0 + 700)[0] == 403                    # no key trusted for it
    back = ow.Witness(NAME, witness.key, tmp_path / "state.json", {}, {LOG: [PUB]})
    assert back.add_checkpoint(submission(w, 0), T0 + 700)[0] == 409                       # and nothing forgotten
    assert back.add_checkpoint(submission(w, 6), T0 + 700)[0] == 200


def test_two_processes_on_one_state_file_do_not_roll_back(witness, tmp_path):
    """Two workers that share the state file: the second reads what the first stored before it
    checks, so a checkpoint from the size it loaded at start is refused (review, witness atomicity)."""
    other = ow.Witness(NAME, witness.key, tmp_path / "state.json", {}, {LOG: [PUB]})
    w = ledger(6)
    assert witness.add_checkpoint(submission(w, 0), T0)[0] == 200
    status, ctype, body = other.add_checkpoint(submission(w, 0), T0 + 1)
    assert (status, ctype, body) == (409, "text/x.tlog.size", "6\n")


def test_over_http(witness):
    import io
    srv = ThreadingHTTPServer(("127.0.0.1", 0), None)
    port = srv.server_address[1]
    srv.server_close()
    t = threading.Thread(target=ow.serve, args=(witness, "127.0.0.1", port), daemon=True)
    stderr, sys.stderr = sys.stderr, io.StringIO()
    try:
        t.start()
        w = ledger(9)
        base = f"http://127.0.0.1:{port}"

        def post(body: bytes):
            req = urllib.request.Request(base + "/add-checkpoint", data=body, method="POST")
            for _ in range(50):
                try:
                    with urllib.request.urlopen(req, timeout=5) as r:
                        return r.status, r.headers["Content-Type"], r.read().decode()
                except urllib.error.HTTPError as e:
                    return e.code, e.headers["Content-Type"], e.read().decode()
                except urllib.error.URLError:
                    threading.Event().wait(0.1)
            raise AssertionError("the witness did not start")
        status, _, line = post(submission(w, 0, 4))
        assert status == 200 and mv.checkpoint_cosigners(mv.parse_checkpoint(w.checkpoint(LOG, 4) + line),
                                                         {NAME: witness.pubkey})
        assert post(submission(w, 0, 9)) == (409, "text/x.tlog.size", "4\n")
        assert post(submission(w, 4, 9))[0] == 200
        with urllib.request.urlopen(f"{base}/{hashlib.sha256(LOG.encode()).hexdigest()}/checkpoint") as r:
            cp = mv.parse_checkpoint(r.read().decode())
        assert cp.size == 9 and mv.checkpoint_log_key(cp, [PUB]) == PUB
        assert mv.checkpoint_cosigners(cp, {NAME: witness.pubkey})
        with urllib.request.urlopen(base + "/.well-known/oaa-witness.json") as r:
            d = json.loads(r.read())
        assert d["tree"]["vkey"] == witness.vkey and d["tree"]["logs"] == [LOG]
    finally:
        sys.stderr = stderr
