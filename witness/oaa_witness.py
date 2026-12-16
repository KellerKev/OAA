#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Kevin Keller
"""A reference witness for OAA ledgers (specs/14, OAA 1.1).

A witness countersigns a gateway's checkpoints with its own clock and never goes back: it
refuses a checkpoint older than one it already countersigned, and keeps, as proof, two
checkpoints of one log that name different hashes for the same seq. It never sees a record.

    python oaa_witness.py keygen witness.key
    python oaa_witness.py serve --name witness.example.net --key witness.key \\
        --state state.json --log gw.example.org/gw-1=<instance pubkey hex> --port 8790
    python oaa_witness.py reset-log --state state.json --log gw.example.org/gw-1 \\
        --reason "restored from backup, ledger_restored at seq 1234"   (witness stopped)

HTTP:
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
import json
import os
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "verifier"))
from oaa_verify import (WITNESS_LEEWAY_SECS, VerifyError, _checkpoint_shape, canonical,  # noqa: E402
                        ed25519_ok, key_history, loads_strict, rotation_of)

MAX_BODY = 256 * 1024


class Refused(Exception):
    def __init__(self, code: str, message: str, status: int):
        super().__init__(message)
        self.code, self.status = code, status


class Witness:
    """The witness's state: per log, the key it follows, the latest cosignature, and conflicts.

    `logs` maps log names to the instance key pinned for them; it seeds the state the first time
    and is otherwise only used for logs the state does not know yet."""

    def __init__(self, name: str, key: Ed25519PrivateKey, state_path: str | os.PathLike, logs: dict):
        self.name, self.key, self.path = name, key, Path(state_path)
        self.pubkey = key.public_key().public_bytes(serialization.Encoding.Raw,
                                                    serialization.PublicFormat.Raw).hex()
        self.lock = threading.Lock()
        self.state = json.loads(self.path.read_text("utf-8")) if self.path.exists() else {"logs": {}}
        for log, pub in logs.items():
            self.state["logs"].setdefault(log, {"pubkey": pub.lower(), "latest": None, "conflicts": []})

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
        with self.lock:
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
                "submit": "/v1/witness", "spec": "OAA 1.1, specs/14"}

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
    """Accept a log anew after its operator restored the gateway from a backup (specs/14 §4).

    The latest cosignature moves to the log's history with the reason, and stays published at
    /v1/history: the next checkpoint is accepted from any seq. Conflicts are kept. Run it with the
    witness stopped, after checking the gateway's `ledger_restored` record, never on request alone."""
    path = Path(state_path)
    state = json.loads(path.read_text("utf-8"))
    entry = state["logs"].get(log)
    if entry is None:
        raise SystemExit(f"this witness does not witness {log}")
    if not reason.strip():
        raise SystemExit("give the reason (which restore, which ledger_restored record)")
    entry.setdefault("history", []).append(
        {"latest": entry["latest"], "reason": reason.strip(), "at": int(time.time()) if now is None else now})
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

        def do_GET(self):  # noqa: N802
            u = urlparse(self.path)
            log = (parse_qs(u.query).get("log") or [None])[0]
            if u.path == "/v1/witness-key":
                return self._send(200, {"witness": w.name, "pubkey": w.pubkey})
            if u.path == "/.well-known/oaa-witness.json":
                return self._send(200, w.description())
            if u.path in ("/v1/latest", "/v1/conflicts", "/v1/history") and log:
                got = {"/v1/latest": w.latest, "/v1/conflicts": w.conflicts, "/v1/history": w.history}[u.path](log)
                return self._send(200, got) if got is not None else self._send(404, {"error": "not_found"})
            self._send(404, {"error": "not_found"})

        def do_POST(self):  # noqa: N802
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
    w = Witness(a.name, load_key(a.key), a.state, logs)
    print(f"witness {w.name} ({w.pubkey}) on {a.host}:{a.port}, {len(w.state['logs'])} log(s)", file=sys.stderr)
    serve(w, a.host, a.port)
    return 0


if __name__ == "__main__":
    sys.exit(main())
