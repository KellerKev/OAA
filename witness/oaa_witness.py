#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Kevin Keller
"""A reference witness for OAA ledgers (specs/14, OAA 1.1, and specs/16, OAA 1.3).

A witness countersigns a gateway's checkpoints with its own clock and never goes back. It never
sees a record. It serves two kinds of checkpoint:

- a **tree checkpoint** (specs/16): the root of the ledger's Merkle tree, in the C2SP formats.
  The witness cosigns a new one only with a proof that it extends the last one it cosigned, so
  it never signs two histories of a ledger. This is the protocol of c2sp.org/tlog-witness: any
  witness that speaks it can serve an OAA ledger, and this one can serve any such log.
- a **position checkpoint** (specs/14): one position and its hash. The witness refuses an older
  position, and a second hash for the position it countersigned last.

    python oaa_witness.py keygen witness.key
    python oaa_witness.py serve --name witness.example.net/w1 --key witness.key \\
        --state state.json --tree-log <the log's verifier key> \\
        --log gw.example.org/gw-1=<instance pubkey hex> --port 8790
    python oaa_witness.py reset-log --state state.json --log gw.example.org/gw-1 \\
        --reason "restored from backup, ledger_restored at seq 1234"   (witness stopped)

HTTP, tree checkpoints (c2sp.org/tlog-witness):
    POST /add-checkpoint         body: "old <size>", consistency proof lines, an empty line, the
                                 signed checkpoint
                                 -> 200 this witness's cosignature line, 409 with the size it holds,
                                    404 unknown log, 403 no valid signature of the log's key,
                                    422 the proof does not verify, 400 malformed
    GET  /<sha256(log), hex>/checkpoint   the latest checkpoint this witness cosigned for that log

HTTP, position checkpoints (specs/14):
    POST /v1/witness             body: a checkpoint document (specs/14 §2), optionally with
                                 "rotations": [key_rotated records] from the pinned key on
                                 -> 200 a cosignature (§3), 409 {"error": "stale" | "conflict"},
                                    403 unknown log or bad signature, 400 malformed
    GET  /v1/latest?log=<log>    the latest cosignature for that log
    GET  /v1/conflicts?log=<log> the conflicting checkpoint pairs this witness refused
    GET  /v1/history?log=<log>   earlier heads set aside by reset-log, with the reason
    GET  /v1/witness-key         {"witness": <name>, "pubkey": <hex>}
    GET  /.well-known/oaa-witness.json   name, key, the logs witnessed, where to submit

Run it on infrastructure the gateway's operator does not control; a witness the operator runs
adds nothing. Put it behind TLS.
"""
from __future__ import annotations

import argparse
import contextlib
import json
import os
import sys
import threading
import time
try:
    import fcntl
except ImportError:           # not on this platform: one witness process per state file, then
    fcntl = None
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "verifier"))
from oaa_verify import (EMPTY_TREE_ROOT, NOTE_COSIGNATURE_ED25519, NOTE_ED25519,  # noqa: E402
                        WITNESS_LEEWAY_SECS, VerifyError, _b64, _b64_strict, _checkpoint_shape, _decimal,
                        _note_name_ok, canonical, checkpoint_log_key, cosignature_message, ed25519_ok,
                        key_history, loads_strict, note_key_id, parse_checkpoint, parse_vkey, rotation_of,
                        verify_consistency, vkey)
import hashlib  # noqa: E402

MAX_BODY = 256 * 1024


class Refused(Exception):
    def __init__(self, code: str, message: str, status: int):
        super().__init__(message)
        self.code, self.status = code, status


class Witness:
    """The witness's state: per log, the key it follows, the latest cosignature, and conflicts.

    `logs` maps log names to the instance key pinned for them; it seeds the state the first time
    and is otherwise only used for logs the state does not know yet."""

    def __init__(self, name: str, key: Ed25519PrivateKey, state_path: str | os.PathLike, logs: dict,
                 tree_logs: dict | None = None):
        self.name, self.key, self.path = name, key, Path(state_path)
        self.pubkey = key.public_key().public_bytes(serialization.Encoding.Raw,
                                                    serialization.PublicFormat.Raw).hex()
        self.lock = threading.Lock()
        self.state = {"logs": {}}
        if tree_logs and not _note_name_ok(name):
            raise ValueError("a witness of tree checkpoints needs a name without spaces or '+'")
        with self._exclusive():
            for log, pub in logs.items():
                self.state["logs"].setdefault(log, {"pubkey": pub.lower(), "latest": None, "conflicts": []})
            # specs/16: per log name, the instance keys trusted for it (the next key is added before
            # a rotation, the old one removed after it), and the tree this witness cosigned last. A
            # log that is no longer configured keeps its tree and loses its keys: nothing is
            # cosigned for it, and what was cosigned is never forgotten.
            trees = self.state.setdefault("trees", {})
            if tree_logs is not None:
                for log, entry in trees.items():
                    if log not in tree_logs:
                        entry["keys"] = []
            for log, keys in (tree_logs or {}).items():
                entry = trees.setdefault(log, {"keys": [], "size": 0, "root": None, "checkpoint": None,
                                               "refused": []})
                entry["keys"] = sorted({k.lower() for k in keys})
            self._save()

    @contextlib.contextmanager
    def _exclusive(self):
        """One check-and-store at a time: among this process's threads, and among processes that
        share the state file (several workers of one server), which read the state anew under a
        file lock. Without it two of them could each cosign from the size they loaded, and the
        later write would take the log back (c2sp.org/tlog-witness)."""
        with self.lock:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with open(self.path.with_suffix(self.path.suffix + ".lock"), "a") as lf:
                if fcntl is not None:
                    fcntl.flock(lf, fcntl.LOCK_EX)
                if self.path.exists():
                    self.state = json.loads(self.path.read_text("utf-8"))
                    self.state.setdefault("trees", {})
                yield

    @property
    def vkey(self) -> str:
        """What relying parties configure to trust this witness's tree cosignatures."""
        return vkey(self.name, self.pubkey, NOTE_COSIGNATURE_ED25519)

    def add_checkpoint(self, body: bytes, now: int | None = None) -> tuple:
        """c2sp.org/tlog-witness `add-checkpoint`: (HTTP status, content type, response body).
        On 200 the body is this witness's cosignature line for the checkpoint."""
        now = int(time.time()) if now is None else now

        def out(status: int, text: str, ctype: str = "text/plain; charset=utf-8") -> tuple:
            return status, ctype, text
        try:
            text = body.decode("utf-8")
            head, sep, note = text.partition("\n\n")
            lines = head.split("\n")
            if not sep or not lines[0].startswith("old "):
                raise VerifyError("the body is an old size line, proof lines, an empty line and a checkpoint")
            old = _decimal(lines[0][4:])
            if len(lines) - 1 > 63:
                raise VerifyError("more than 63 consistency proof lines")
            proof = [_b64_strict(ln) for ln in lines[1:]]
            if any(len(h) != 32 for h in proof):
                raise VerifyError("a consistency proof line is not a 32-byte hash")
            cp = parse_checkpoint(note)
        except (VerifyError, UnicodeDecodeError) as e:
            return out(400, f"{e}\n")
        with self._exclusive():
            entry = self.state["trees"].get(cp.origin)
            if entry is None:
                return out(404, f"this witness does not witness {cp.origin}\n")
            try:
                checkpoint_log_key(cp, entry["keys"])
            except VerifyError as e:
                return out(403, f"{e}\n")
            if old > cp.size:
                return out(400, "the old size is larger than the checkpoint's\n")
            if old != entry["size"]:
                return out(409, f"{entry['size']}\n", "text/x.tlog.size")
            have = bytes.fromhex(entry["root"]) if entry["root"] else EMPTY_TREE_ROOT
            if not verify_consistency(old, cp.size, have, cp.root, proof):
                # signed by the log and not an extension of what this witness cosigned: kept as evidence
                entry["refused"] = (entry["refused"] + [{"at": now, "held": entry["checkpoint"], "old": old,
                                                         "submitted": note}])[-50:]
                self._save()
                return out(422, "the checkpoint does not extend the tree this witness cosigned\n")
            sig = (note_key_id(self.name, NOTE_COSIGNATURE_ED25519, bytes.fromhex(self.pubkey))
                   + now.to_bytes(8, "big") + self.key.sign(cosignature_message(now, cp.text)))
            line = f"\u2014 {self.name} {_b64(sig)}\n"
            log_lines = "".join(f"\u2014 {n} {_b64(k + s_)}\n" for n, k, s_ in cp.signatures
                                if n == cp.origin and any(k == note_key_id(cp.origin, NOTE_ED25519, bytes.fromhex(x))
                                                          for x in entry["keys"]))
            entry.update(size=cp.size, root=cp.root.hex(), checkpoint=cp.text + "\n" + log_lines + line)
            self._save()                              # stored, then answered: never rolled back
            return out(200, line)

    def tree_checkpoint(self, origin_hash: str):
        """The latest checkpoint cosigned for the log whose name hashes to `origin_hash`, or None."""
        for log, e in self.state["trees"].items():
            if hashlib.sha256(log.encode("utf-8")).hexdigest() == origin_hash and e["checkpoint"]:
                return e["checkpoint"]
        return None

    def tree_refused(self, log: str):
        e = self.state["trees"].get(log)
        return None if e is None else e["refused"]

    def _save(self) -> None:
        tmp = self.path.with_suffix(self.path.suffix + ".tmp")
        with open(tmp, "w", encoding="utf-8") as f:
            f.write(json.dumps(self.state, ensure_ascii=False, sort_keys=True))
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, self.path)
        dfd = os.open(self.path.parent, os.O_RDONLY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)

    def witness(self, doc: dict, now: int | None = None) -> dict:
        """specs/14 §3 steps 1-5: check a checkpoint and countersign it, or refuse."""
        now = int(time.time()) if now is None else now
        if not isinstance(doc, dict) or not isinstance(doc.get("checkpoint"), dict):
            raise Refused("malformed", "not a checkpoint document", 400)
        cp, sig, pub = doc["checkpoint"], doc.get("sig"), doc.get("pubkey")
        try:
            _checkpoint_shape(cp)
        except VerifyError as e:
            raise Refused("malformed", str(e), 400) from None
        if not isinstance(sig, str) or not isinstance(pub, str):
            raise Refused("malformed", "checkpoint without sig or pubkey", 400)
        pub = pub.lower()
        with self._exclusive():
            entry = self.state["logs"].get(cp["log"])
            if entry is None:                                               # step 1
                raise Refused("unknown_log", f"this witness does not witness {cp['log']}", 403)
            if pub != entry["pubkey"]:                                      # step 2: follow rotations
                try:
                    rots = [rotation_of(r) for r in doc.get("rotations") or []]
                    keys, _, at = key_history(entry["pubkey"], rots)
                except VerifyError as e:
                    raise Refused("bad_key", f"cannot follow the key rotations: {e}", 403) from None
                if pub not in keys[at:]:
                    raise Refused("bad_key", "checkpoint signed with a key the rotations do not lead to", 403)
            if not ed25519_ok(pub, canonical(cp).encode("utf-8"), sig):
                raise Refused("bad_signature", "checkpoint signature invalid", 403)
            if abs(cp["ts"] - now) > WITNESS_LEEWAY_SECS:                   # step 3
                raise Refused("clock", f"checkpoint ts is {cp['ts'] - now:+d} s from this witness's clock", 409)
            last = entry["latest"]["cosignature"]["checkpoint"] if entry["latest"] else None
            if last is not None:                                            # step 4
                if cp["seq"] < last["seq"]:
                    raise Refused("stale", f"already countersigned seq {last['seq']}", 409)
                if cp["seq"] == last["seq"] and cp["hash"].lower() != last["hash"].lower():
                    entry["conflicts"].append({"seen": entry["latest"], "refused": doc, "at": now})
                    self._save()
                    raise Refused("conflict", f"a different hash for seq {cp['seq']} was countersigned before", 409)
            body = {"kind": "cosignature", "witness": self.name, "ts": now, "checkpoint": cp,
                    "checkpoint_sig": sig, "checkpoint_pubkey": pub}
            out = {"cosignature": body, "sig": self.key.sign(canonical(body).encode("utf-8")).hex(),
                   "pubkey": self.pubkey}
            entry["pubkey"] = pub
            entry["latest"] = out
            self._save()                                                    # step 5: stored, then answered
            return out

    def description(self) -> dict:
        """What `/.well-known/oaa-witness.json` publishes: who this witness is, its key, the logs
        it witnesses and where checkpoints go (specs/14 §4)."""
        return {"witness": self.name, "pubkey": self.pubkey, "logs": sorted(self.state["logs"]),
                "submit": "/v1/witness", "spec": "OAA 1.1, specs/14",
                "tree": {"vkey": self.vkey if _note_name_ok(self.name) else None,
                         "logs": sorted(self.state["trees"]), "submit": "/add-checkpoint",
                         "spec": "OAA 1.3, specs/16; c2sp.org/tlog-witness"}}

    def latest(self, log: str):
        e = self.state["logs"].get(log)
        return e and e["latest"]

    def history(self, log: str):
        e = self.state["logs"].get(log)
        return None if e is None else e.get("history", [])

    def conflicts(self, log: str):
        e = self.state["logs"].get(log)
        return None if e is None else e["conflicts"]


def reset_log(state_path: str | os.PathLike, log: str, reason: str, now: int | None = None) -> dict:
    """Accept a position log (specs/14) anew after its operator restored the gateway from a backup
    (specs/14 §4).

    The latest cosignature moves to the log's history with the reason, and stays published at
    /v1/history: the next checkpoint is accepted from any seq. Conflicts are kept. Run it with the
    witness stopped, after checking the gateway's `ledger_restored` record, never on request alone.

    A tree log (specs/16) is never reset: a cosignature says that every later one of this witness
    for that log name is of a tree at least as large (c2sp.org/tlog-cosignature), and a second
    history under the same name would break that. After a restore the gateway continues under a
    new log name (specs/16 §8), which is added to this witness as a new log; what it cosigned
    under the old name stays served."""
    path = Path(state_path)
    state = json.loads(path.read_text("utf-8"))
    entry, tree = state["logs"].get(log), state.get("trees", {}).get(log)
    if entry is None and tree is None:
        raise SystemExit(f"this witness does not witness {log}")
    if entry is None:
        raise SystemExit(f"{log} is a tree log (specs/16): it is not reset. After a restore the gateway continues "
                         "under a new log name (specs/16 §8); add that name with --tree-log")
    if not reason.strip():
        raise SystemExit("give the reason (which restore, which ledger_restored record)")
    at = int(time.time()) if now is None else now
    entry.setdefault("history", []).append({"latest": entry["latest"], "reason": reason.strip(), "at": at})
    entry["latest"] = None
    w = Witness.__new__(Witness)
    w.path, w.state = path, state
    w._save()
    return entry


def load_key(path: str) -> Ed25519PrivateKey:
    return Ed25519PrivateKey.from_private_bytes(bytes.fromhex(Path(path).read_text().strip()))


def serve(w: Witness, host: str, port: int) -> None:
    class H(BaseHTTPRequestHandler):
        def _send(self, status: int, obj) -> None:
            data = json.dumps(obj, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def _text(self, status: int, ctype: str, text: str) -> None:
            data = text.encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):  # noqa: N802
            u = urlparse(self.path)
            log = (parse_qs(u.query).get("log") or [None])[0]
            parts = u.path.strip("/").split("/")
            if len(parts) == 2 and parts[1] == "checkpoint" and len(parts[0]) == 64:
                note = w.tree_checkpoint(parts[0])
                return (self._text(200, "text/plain; charset=utf-8", note) if note
                        else self._text(404, "text/plain; charset=utf-8", "no checkpoint cosigned for that log\n"))
            if u.path == "/v1/tree-refused" and log:
                got = w.tree_refused(log)
                return self._send(200, got) if got is not None else self._send(404, {"error": "not_found"})
            if u.path == "/v1/witness-key":
                return self._send(200, {"witness": w.name, "pubkey": w.pubkey})
            if u.path == "/.well-known/oaa-witness.json":
                return self._send(200, w.description())
            if u.path in ("/v1/latest", "/v1/conflicts", "/v1/history") and log:
                got = {"/v1/latest": w.latest, "/v1/conflicts": w.conflicts, "/v1/history": w.history}[u.path](log)
                return self._send(200, got) if got is not None else self._send(404, {"error": "not_found"})
            self._send(404, {"error": "not_found"})

        def do_POST(self):  # noqa: N802
            if urlparse(self.path).path == "/add-checkpoint":
                n = int(self.headers.get("Content-Length") or 0)
                if n <= 0 or n > MAX_BODY:
                    return self._text(400, "text/plain; charset=utf-8", "body missing or too large\n")
                return self._text(*w.add_checkpoint(self.rfile.read(n)))
            if urlparse(self.path).path != "/v1/witness":
                return self._send(404, {"error": "not_found"})
            n = int(self.headers.get("Content-Length") or 0)
            if n <= 0 or n > MAX_BODY:
                return self._send(400, {"error": "malformed", "message": "body missing or too large"})
            try:
                doc = loads_strict(self.rfile.read(n).decode("utf-8"))
                self._send(200, w.witness(doc))
            except Refused as e:
                self._send(e.status, {"error": e.code, "message": str(e)})
            except (ValueError, UnicodeDecodeError) as e:
                self._send(400, {"error": "malformed", "message": str(e)})

        def log_message(self, fmt, *args):  # one line per request, no bodies
            sys.stderr.write(f"{self.address_string()} {fmt % args}\n")

    ThreadingHTTPServer((host, port), H).serve_forever()


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("keygen", help="write a new witness key (hex seed) to a file")
    p.add_argument("file")
    p = sub.add_parser("serve", help="run the witness over HTTP")
    p.add_argument("--name", required=True, help="the witness's name, as relying parties trust it")
    p.add_argument("--key", required=True)
    p.add_argument("--state", required=True, help="the witness's state file")
    p.add_argument("--log", action="append", default=[], metavar="LOG=HEX",
                   help="a log to witness and the instance key pinned for it; repeat for several")
    p.add_argument("--tree-log", action="append", default=[], metavar="VKEY",
                   help="a ledger whose tree checkpoints to witness (specs/16), as its verifier key "
                        "(`oaa_verify.py vkey <log> <instance key>`); repeat for several logs, and for a "
                        "log's next key before it rotates")
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=8790)
    p = sub.add_parser("reset-log", help="accept a log anew after a gateway restore (witness stopped)")
    p.add_argument("--state", required=True)
    p.add_argument("--log", required=True)
    p.add_argument("--reason", required=True, help="which restore, and the ledger_restored record checked")
    a = ap.parse_args(argv)
    if a.cmd == "reset-log":
        e = reset_log(a.state, a.log, a.reason)
        print(f"{a.log}: earlier head set aside ({len(e['history'])} in history); the next checkpoint starts it anew")
        return 0
    if a.cmd == "keygen":
        fd = os.open(a.file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        k = Ed25519PrivateKey.generate()
        os.write(fd, k.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                                     serialization.NoEncryption()).hex().encode() + b"\n")
        os.close(fd)
        pub = k.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()
        print(f"witness public key: {pub}")
        return 0
    logs = {}
    for item in a.log:
        log, _, key = item.rpartition("=")
        if not log or len(key) != 64:
            ap.error(f"--log wants LOG=<64 hex>, got {item!r}")
        logs[log] = key
    trees: dict = {}
    for item in a.tree_log:
        try:
            log, sig_type, key = parse_vkey(item)
        except VerifyError as e:
            ap.error(f"--tree-log: {e}")
        if sig_type != NOTE_ED25519:
            ap.error(f"--tree-log wants a log's verifier key (type 01), got type {sig_type:02x}")
        trees.setdefault(log, []).append(key)
    w = Witness(a.name, load_key(a.key), a.state, logs, trees)
    print(f"witness {w.name} ({w.pubkey}) on {a.host}:{a.port}, {len(w.state['logs'])} position log(s), "
          f"{len(w.state['trees'])} tree log(s)", file=sys.stderr)
    if trees:
        print(f"verifier key for relying parties: {w.vkey}", file=sys.stderr)
    serve(w, a.host, a.port)
    return 0


if __name__ == "__main__":
    sys.exit(main())
