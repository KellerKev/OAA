# Become an OAA witness

> Part of OAA 1.1 ([specs/14](../specs/14-witnesses.md)) and OAA 1.3 ([specs/16](../specs/16-merkle-tree.md)).

An AI gateway signs every decision it makes in a ledger. A signature proves a record was not changed,
but only someone outside the operator can prove the ledger was not **rewritten as a whole**, or shown
differently to different people. A witness is that someone.

A witness countersigns, every few minutes, where a gateway's ledger stands. Once you have countersigned
a position, any ledger the gateway shows later must agree with it, and anyone can check that offline.
You never see a single record: a checkpoint is a position and a hash.

## Contents

- [What you promise](#what-you-promise)
- [What you never see](#what-you-never-see)
- [Who makes a good witness](#who-makes-a-good-witness)
- [How it works](#how-it-works)
- [Tree checkpoints: the stronger promise](#tree-checkpoints-the-stronger-promise)
- [Become a witness in six steps](#become-a-witness-in-six-steps)
- [The API you serve](#the-api-you-serve)
- [Running it well](#running-it-well)
- [For relying parties: checking a ledger](#for-relying-parties-checking-a-ledger)
- [Files in this folder](#files-in-this-folder)

## What you promise

| Promise | Why it matters |
|---|---|
| **You never go back.** You refuse a checkpoint older than the newest one you countersigned for that log. | This is what stops a gateway from quietly rewriting its past. |
| **You never sign two histories.** For a tree checkpoint (OAA 1.3) you countersign only what provably extends the tree you countersigned before. For a position checkpoint (OAA 1.1) you refuse a second, different hash for the position you countersigned last, and you keep and publish both. | A witness that checks extension cannot be shown one history today and another tomorrow. Two signed hashes for one position prove the gateway showed two different ledgers. |
| **You are independent of the operator.** The gateway's operator does not run, host, administer or pay for your witness beyond an arm's-length fee. | A witness the operator controls proves nothing. |
| **Your clock is honest.** Your server's time is synchronised (NTP), and you refuse checkpoints more than 300 seconds off. | Your timestamp is the independent proof of *when* a ledger stood where it did. |
| **Your state survives.** You write each new head to durable storage before you answer, and keep backups. | A witness that forgets what it signed can be led back in time. |
| **You keep your key safe.** Your private key never leaves your witness. | Anyone holding it can countersign in your name. |

## What you never see

- No request, response, prompt or personal data. A checkpoint holds a log name, a position (`seq`), a
  hash and a time.
- No access to the gateway. The gateway contacts you; you need nothing from it but its public key.

Your web server's access log will hold the gateway's IP address, as any web server's does.

## Who makes a good witness

Anyone a gateway's users would trust not to collude with its operator:

- an **auditor** or certification body, for the gateways of the organisations it audits;
- a **customer** of a gateway, for the gateway it depends on;
- an industry association, a university or a public body;
- **another gateway operator**, witnessing each other's logs.

A gateway should have at least two witnesses from different organisations. Relying parties decide which
witnesses they trust and how many cosignatures they require.

## How it works

```mermaid
sequenceDiagram
    participant G as Gateway (operator)
    participant W as Witness (you)
    participant A as Auditor or customer
    loop every 5 minutes while the ledger grows, at least daily
        G->>G: sign checkpoint {log, seq, hash, ts}
        G->>W: POST /v1/witness
        W->>W: check signature, clock, never back, never two hashes
        W-->>G: cosignature (your signature, your time)
    end
    A->>G: GET /v1/checkpoint (or from you: /v1/latest)
    A->>A: verify the ledger against every cosignature, offline
```

The gateway serves the cosignatures it collected at `GET /v1/checkpoint`. You publish the latest one you
made for each log, and every conflict you refused. An auditor runs the open verifier against the ledger
and the cosignatures; a ledger that was rewritten, cut short or forked after you saw it fails.

## Tree checkpoints: the stronger promise

A position checkpoint (above) holds one position and its hash. You can refuse to go back, but you
cannot tell whether the next position you are shown continues the history you saw: that would need
the records. A **tree checkpoint** (OAA 1.3, [specs/16](../specs/16-merkle-tree.md)) holds the root
of a Merkle tree over the ledger, and the gateway must send, with each new one, a short proof that
it extends the tree you countersigned last. You check that proof and never see a record.

| | Position checkpoint (specs/14) | Tree checkpoint (specs/16) |
|---|---|---|
| You refuse | an older position; a second hash for the position you signed last | anything that does not extend the tree you signed last |
| A rewrite between two of your signatures | shows when someone verifies a ledger against both | you refuse it yourself |
| Format | OAA's own JSON documents | C2SP [tlog-checkpoint](https://c2sp.org/tlog-checkpoint) and [tlog-cosignature](https://c2sp.org/tlog-cosignature) |
| Protocol | `POST /v1/witness` | C2SP [tlog-witness](https://c2sp.org/tlog-witness): `POST /add-checkpoint` |

Because the formats are C2SP's, **you do not need this software to witness an OAA ledger**: a
witness that already serves transparency logs over tlog-witness takes an OAA ledger as one more
log, configured with the ledger's verifier key. The witness in this folder speaks both protocols.

To witness a ledger's tree with the reference witness:

```bash
# the ledger's verifier key, from its log name and instance key (ask the operator for it, and check it)
python ../verifier/oaa_verify.py vkey gateway.example.org/gw-1 <instance public key hex>
# gateway.example.org/gw-1+1a2b3c4d+AQ…

python oaa_witness.py serve --name witness.example.net/w1 --key witness.key \
    --state /var/lib/oaa-witness/state.json \
    --tree-log 'gateway.example.org/gw-1+1a2b3c4d+AQ…' --port 8790
# verifier key for relying parties: witness.example.net/w1+5e6f7a8b+BA…   <- you publish this
```

With the FastAPI sample, put the verifier keys in a file, one per line, and set `WITNESS_TREE_LOGS`
to it. Things that differ from position checkpoints:

- **Your name** has no spaces and no `+`, and should be a domain you control and a path
  (`witness.example.net/w1`). Relying parties pin your **verifier key**, which is derived from your
  name and public key.
- **Key rotation.** You trust the keys you configured. Before a gateway rotates, its operator gives
  you the next key's verifier key; add it as a second `--tree-log` for the same log and restart, and
  remove the old one once the rotation is done.
- **A restored gateway** cannot extend the tree you hold, and you refuse it. You never accept a
  second history under the same log name: your cosignature promises that every later one for that
  name is of a tree at least as large. The gateway continues under a **new log name**
  ([specs/16 §8](../specs/16-merkle-tree.md)), which its operator gives you with its verifier key;
  add it as a new `--tree-log`. What you cosigned under the old name stays in your state and stays
  served. `reset-log` is for position checkpoints only and refuses a tree log.
- **One state file, any number of workers.** Every check-and-store reads the state anew under a file
  lock, so several processes that share the state file cannot take a log back. Do not put the state
  on storage without file locks.
- **A log you stop witnessing** keeps its tree and loses its keys: remove its `--tree-log` and you
  cosign nothing more for it, and nothing you cosigned is forgotten if you add it again.
- **What you refused stays.** A checkpoint signed by the gateway that does not extend your tree is
  kept and served at `GET /v1/tree-refused?log=<log>`: it is evidence against the gateway.

## Become a witness in six steps

### 1. Create your witness key

```bash
python oaa_witness.py keygen witness.key
# witness public key: 3b6a27bc…   <- you publish this
```

Keep `witness.key` readable only by the witness's user (the command creates it with mode 600).

### 2. Agree with an operator which log you witness

You need two things from the operator, and you should check both on a channel you trust:

| What | Where it comes from |
|---|---|
| **Log name**, e.g. `gateway.example.org/gw-1` | The operator chooses it. It starts with a domain the operator controls and never changes. |
| **The gateway's instance public key** (64 hex characters) | The operator's `https://<operator domain>/.well-known/oaa-instance-keys.json` ([specs/01 §1](../specs/01-decision-records.md)). Compare it with `GET <gateway>/v1/instance-keys`. |

When the gateway later rotates its key, it sends the rotation records with its checkpoint, and your
witness follows them from the key you pinned. You do not need to change anything.

### 3. Run the service

**FastAPI** (recommended; the sample is in [`fastapi-sample/`](fastapi-sample/)):

```bash
cd fastapi-sample
pip install -r requirements.txt
echo '{"gateway.example.org/gw-1": "<instance public key hex>"}' > logs.json
export WITNESS_NAME=witness.example.net WITNESS_KEY_FILE=../witness.key \
       WITNESS_STATE=/var/lib/oaa-witness/state.json WITNESS_LOGS=logs.json
uvicorn app:app --host 127.0.0.1 --port 8790
```

**No dependencies beyond `cryptography`** (the standard library HTTP server):

```bash
python oaa_witness.py serve --name witness.example.net --key witness.key \
    --state /var/lib/oaa-witness/state.json \
    --log gateway.example.org/gw-1=<instance public key hex> --port 8790
```

Both use the same rules (`Witness` in [`oaa_witness.py`](oaa_witness.py)). To add a log, add it to the
list and restart; the state of the other logs is kept.

### 4. Put it behind TLS

Gateways reach witnesses only over HTTPS. A minimal nginx site:

```nginx
server {
    listen 443 ssl;
    server_name witness.example.net;
    ssl_certificate     /etc/letsencrypt/live/witness.example.net/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/witness.example.net/privkey.pem;
    client_max_body_size 256k;
    location / { proxy_pass http://127.0.0.1:8790; }
}
```

### 5. Publish who you are

Your service answers `GET /.well-known/oaa-witness.json`:

```json
{"witness": "witness.example.net", "pubkey": "3b6a27bc…", "logs": ["gateway.example.org/gw-1"],
 "submit": "/v1/witness", "spec": "OAA 1.1, specs/14"}
```

Also state your name and public key on a page people read, so that relying parties can pin your key
from somewhere other than the witness itself.

### 6. Tell the operator, and check that checkpoints arrive

The operator adds you to the gateway's configuration. In the reference gateway, for position
checkpoints:

```toml
[witness]
log = "gateway.example.org/gw-1"
interval_secs = 300          # a checkpoint at most this often while the ledger grows
idle_secs = 86400            # and at least daily while it does not

[[witness.witnesses]]
name = "witness.example.net"
url = "https://witness.example.net/v1/witness"
pubkey = "3b6a27bc…"
```

Within five minutes `GET https://witness.example.net/v1/latest?log=gateway.example.org/gw-1` returns your
first cosignature, and the gateway's `GET /v1/checkpoint` lists it.

## The API you serve

| Method and path | Body / parameters | Answer |
|---|---|---|
| `POST /v1/witness` | A checkpoint document `{"checkpoint": {...}, "sig", "pubkey"}`, optionally `"rotations": [key_rotated records]` | `200` a cosignature; `409 {"error": "stale"}` (older than what you signed), `409 {"error": "conflict"}` (a second hash for a position), `409 {"error": "clock"}`; `403 {"error": "unknown_log" \| "bad_key" \| "bad_signature"}`; `400 {"error": "malformed"}` |
| `GET /v1/latest?log=<log>` | | Your latest cosignature for that log |
| `GET /v1/conflicts?log=<log>` | | Every pair of conflicting checkpoints you refused: the proof of a split view |
| `GET /v1/history?log=<log>` | | Earlier heads you set aside after a gateway restore, each with your reason |
| `GET /v1/witness-key` | | `{"witness", "pubkey"}` |
| `POST /add-checkpoint` | Tree checkpoints (specs/16): `old <size>`, consistency proof lines, an empty line, the signed checkpoint | `200` your cosignature line; `409` with the size you hold (`text/x.tlog.size`); `404` a log you do not witness; `403` not signed by the log's key; `422` it does not extend your tree; `400` malformed |
| `GET /<sha256 of the log name, hex>/checkpoint` | | The latest tree checkpoint you countersigned for that log, with the gateway's signature and yours |
| `GET /v1/tree-refused?log=<log>` | | Signed checkpoints you refused because they did not extend your tree |
| `GET /.well-known/oaa-witness.json` | | Who you are, your key, your logs |

A checkpoint and your cosignature of it:

```jsonc
// what the gateway sends
{"checkpoint": {"kind": "checkpoint", "log": "gateway.example.org/gw-1", "seq": 4182,
                "hash": "9c1e…", "ts": 1767225630},
 "sig": "<gateway's ed25519 signature over the canonical checkpoint>", "pubkey": "<gateway key>"}

// what you answer
{"cosignature": {"kind": "cosignature", "witness": "witness.example.net", "ts": 1767225631,
                 "checkpoint": {…as received…}, "checkpoint_sig": "…", "checkpoint_pubkey": "…"},
 "sig": "<your ed25519 signature over the canonical cosignature>", "pubkey": "<your key>"}
```

Canonical means RFC 8785 JSON ([specs/00 §3](../specs/00-conventions.md)). Your cosignature carries the
gateway's own signature, so anyone can check it with the two public keys alone.

## Running it well

- **Durable state.** The state file is small. Put it on a disk that survives a crash, and back it up.
  If you ever restore it from a backup, you have forgotten what you signed since: say so publicly, with
  the time of the backup ([specs/14 §4](../specs/14-witnesses.md)).
- **Monitoring.** Alert when a log's latest cosignature is older than a day (the gateway stopped sending,
  or cannot reach you) and on every conflict.
- **Conflicts.** A conflict is evidence. Keep it, publish it, and tell the relying parties you know of.
  One legitimate cause exists: a gateway restored from a backup goes back and is refused until it passes
  the head you hold. Its operator should tell you. For position checkpoints (not for tree checkpoints,
  see above), check the gateway's `ledger_restored` record, then stop the witness and set the earlier
  head aside; it stays published at `/v1/history`:

  ```sh
  python oaa_witness.py reset-log --state state.json --log gateway.example.org/gw-1 \
      --reason "restored from backup on 2027-01-04, ledger_restored at seq 4100"
  ```
- **Availability.** A witness that is down for a while loses nothing: the gateway's next checkpoint
  covers everything before it. Aim for the uptime of an ordinary web service.
- **Your key.** If your key is ever exposed, publish a new one where you published the old, say from
  when, and keep the old one listed so that earlier cosignatures stay checkable.
- **Cost.** One small virtual server can witness many logs: each checkpoint is one signature check, one
  signature and one small write, a few hundred times a day per log.

## For relying parties: checking a ledger

```bash
python ../verifier/oaa_verify.py witnessed ledger.jsonl \
    --pubkey <gateway instance key> \
    --cosignatures cosignatures.json \
    --witness witness.example.net=<witness key> --witness other.example=<its key>
```

It fails when a cosigned position is missing (the ledger was cut short), holds another record (it was
changed afterwards), two cosignatures disagree (a split view), or a record is newer than the time a
witness already held its hash. It prints the highest witnessed position and the earliest time a witness
held it.

## Files in this folder

| File | What it is |
|---|---|
| [`oaa_witness.py`](oaa_witness.py) | The witness's rules (`Witness`) and a standard-library HTTP server. Needs Python 3.10+ and `cryptography`. |
| [`fastapi-sample/app.py`](fastapi-sample/app.py) | The same rules behind FastAPI. |
| [`fastapi-sample/test_app.py`](fastapi-sample/test_app.py) | An end-to-end test: countersign, refuse, publish, then verify a ledger against the cosignatures. |
| [`fastapi-sample/requirements.txt`](fastapi-sample/requirements.txt) | FastAPI, uvicorn, cryptography. |

Questions about becoming a witness: [kevinkeller.org/contact](https://kevinkeller.org/contact).
