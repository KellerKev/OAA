# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Kevin Keller
"""An OAA witness as a FastAPI service (specs/14, OAA 1.1, and specs/16, OAA 1.3).

The rules live in ../oaa_witness.py (class `Witness`); this file only puts them behind HTTP.
Configuration comes from the environment:

    WITNESS_NAME      the name relying parties trust you by, e.g. witness.example.net
    WITNESS_KEY_FILE  your witness key (a hex seed; `python ../oaa_witness.py keygen <file>`)
    WITNESS_STATE     the state file: the latest head per log, and conflicts. Keep it on durable storage.
    WITNESS_LOGS      a JSON file: {"<log name>": "<the gateway's instance public key, hex>", ...}
    WITNESS_TREE_LOGS optional, for tree checkpoints (specs/16): a text file with one verifier key of a
                      ledger per line (`oaa_verify.py vkey <log name> <instance key>`). List a ledger's
                      next key as a second line before it rotates. WITNESS_NAME then has no spaces or '+'.

Run:

    uvicorn app:app --host 127.0.0.1 --port 8790

and put it behind a TLS reverse proxy.
"""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path

from fastapi import FastAPI, Query, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse, PlainTextResponse, Response

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from oaa_witness import MAX_BODY, Refused, Witness, load_key  # noqa: E402
from oaa_verify import NOTE_ED25519, loads_strict, parse_vkey  # noqa: E402  (oaa_witness puts ../../verifier on the path)


def build(name: str, key_file: str, state_file: str, logs_file: str, tree_logs_file: str | None = None) -> FastAPI:
    logs = json.loads(Path(logs_file).read_text(encoding="utf-8"))
    trees: dict = {}
    for line in (Path(tree_logs_file).read_text(encoding="utf-8").splitlines() if tree_logs_file else []):
        if line.strip():
            log, sig_type, key = parse_vkey(line)
            if sig_type != NOTE_ED25519:
                raise SystemExit(f"WITNESS_TREE_LOGS: {log} is not a log's verifier key (type 01)")
            trees.setdefault(log, []).append(key)
    witness = Witness(name, load_key(key_file), state_file, logs, trees)
    app = FastAPI(title="OAA witness", version="1.3",
                  description="Countersigns gateway ledger checkpoints (OAA specs/14 and specs/16).")

    @app.post("/add-checkpoint")
    async def add_checkpoint(request: Request):
        """c2sp.org/tlog-witness: cosign a tree checkpoint that extends the one cosigned before."""
        raw = await request.body()
        if not raw or len(raw) > MAX_BODY:
            return PlainTextResponse("body missing or too large\n", status_code=400)
        status, ctype, text = await run_in_threadpool(witness.add_checkpoint, raw)
        # the header exactly as the witness gives it: a 409 is `text/x.tlog.size`, with no parameter
        return Response(content=text.encode("utf-8"), status_code=status, headers={"Content-Type": ctype})

    @app.get("/{origin_hash}/checkpoint")
    def tree_checkpoint(origin_hash: str):
        note = witness.tree_checkpoint(origin_hash)
        return PlainTextResponse(note) if note else PlainTextResponse("no checkpoint cosigned for that log\n",
                                                                      status_code=404)

    @app.post("/v1/witness")
    async def countersign(request: Request):
        raw = await request.body()
        if not raw or len(raw) > MAX_BODY:
            return JSONResponse({"error": "malformed", "message": "body missing or too large"}, status_code=400)
        try:
            doc = loads_strict(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError) as e:
            return JSONResponse({"error": "malformed", "message": str(e)}, status_code=400)
        try:
            # the state is written to disk (fsync) before the answer: off the event loop
            return await run_in_threadpool(witness.witness, doc)
        except Refused as e:
            return JSONResponse({"error": e.code, "message": str(e)}, status_code=e.status)

    @app.get("/v1/latest")
    def latest(log: str = Query(...)):
        got = witness.latest(log)
        return got if got else JSONResponse({"error": "not_found"}, status_code=404)

    @app.get("/v1/conflicts")
    def conflicts(log: str = Query(...)):
        got = witness.conflicts(log)
        return got if got is not None else JSONResponse({"error": "not_found"}, status_code=404)

    @app.get("/v1/history")
    def history(log: str = Query(...)):
        got = witness.history(log)
        return got if got is not None else JSONResponse({"error": "not_found"}, status_code=404)

    @app.get("/v1/witness-key")
    def witness_key():
        return {"witness": witness.name, "pubkey": witness.pubkey}

    @app.get("/.well-known/oaa-witness.json")
    def well_known():
        return witness.description()

    app.state.witness = witness
    return app


def from_env() -> FastAPI:
    env = {k: os.environ.get(k) for k in ("WITNESS_NAME", "WITNESS_KEY_FILE", "WITNESS_STATE", "WITNESS_LOGS")}
    missing = [k for k, v in env.items() if not v]
    if missing:
        raise SystemExit(f"set {', '.join(missing)} (see the top of app.py)")
    return build(env["WITNESS_NAME"], env["WITNESS_KEY_FILE"], env["WITNESS_STATE"], env["WITNESS_LOGS"],
                 os.environ.get("WITNESS_TREE_LOGS"))


if os.environ.get("WITNESS_NAME"):
    app = from_env()
