# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Kevin Keller
"""The FastAPI witness end to end: countersign, refuse, publish; then the verifier checks a
ledger against what it countersigned. Needs fastapi and httpx (pip install -r requirements.txt httpx pytest)."""
import json
import subprocess
import sys
import time
from pathlib import Path

import pytest

pytest.importorskip("fastapi")
from fastapi.testclient import TestClient  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(ROOT / "verifier"))
import app as witness_app  # noqa: E402
import oaa_verify as mv  # noqa: E402

LEDGER = ROOT / "vectors" / "ledger"
INFO = json.loads((LEDGER / "expected.json").read_text())
GATEWAY = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(INFO["instance_seed_TEST_ONLY"]))
LOG = "gateway.example/gw-test-1"
RECS = [json.loads(ln) for ln in (LEDGER / "valid.jsonl").read_text().splitlines()]


def checkpoint(seq, h=None):
    cp = {"kind": "checkpoint", "log": LOG, "seq": seq, "hash": h or RECS[seq]["hash"], "ts": int(time.time())}
    return {"checkpoint": cp, "sig": GATEWAY.sign(mv.canonical(cp).encode()).hex(), "pubkey": INFO["instance_pubkey"]}


@pytest.fixture
def client(tmp_path):
    key = tmp_path / "witness.key"
    key.write_text(Ed25519PrivateKey.generate().private_bytes_raw().hex())
    logs = tmp_path / "logs.json"
    logs.write_text(json.dumps({LOG: INFO["instance_pubkey"]}))
    return TestClient(witness_app.build("w-test.example", str(key), str(tmp_path / "state.json"), str(logs)))


def test_countersign_refuse_publish_and_verify(client, tmp_path):
    me = client.get("/.well-known/oaa-witness.json").json()
    assert me["witness"] == "w-test.example" and me["logs"] == [LOG]
    cos = [client.post("/v1/witness", json=checkpoint(s)).json() for s in (2, 4)]
    assert all("cosignature" in c for c in cos)
    r = client.post("/v1/witness", json=checkpoint(3))
    assert r.status_code == 409 and r.json()["error"] == "stale"
    r = client.post("/v1/witness", json=checkpoint(4, "ab" * 32))
    assert r.status_code == 409 and r.json()["error"] == "conflict"
    assert len(client.get("/v1/conflicts", params={"log": LOG}).json()) == 1
    assert client.get("/v1/latest", params={"log": LOG}).json() == cos[1]
    r = client.post("/v1/witness", json=dict(checkpoint(4), checkpoint={"kind": "checkpoint", "log": "x"}))
    assert r.status_code == 400

    trusted = {"w-test.example": me["pubkey"]}
    ok = mv.audit_witnessed((LEDGER / "valid.jsonl").read_text().splitlines(), cos, INFO["instance_pubkey"], trusted)
    assert ok.ok and ok.checked == 2
    bad = mv.audit_witnessed((LEDGER / "rewritten.jsonl").read_text().splitlines(), cos, INFO["instance_pubkey"], trusted)
    assert not bad.ok
