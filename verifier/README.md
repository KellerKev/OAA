# Offline verifier

`oaa_verify.py` implements the verification procedures of the specifications in one file. Its only
dependency is `cryptography`. It makes no network calls.

| Command | Spec | Checks |
|---|---|---|
| `keys DOC --operator FILE [--instance ID]` | 01 §1 | pins from the operator's published keys (`/.well-known/oaa-instance-keys.json`) and checks the gateway's `GET /v1/instance-keys` against them |
| `keys DOC --pubkey HEX` | 01 §7 | follows the gateway's key rotations from the key you pinned |
| `ledger FILE [--pubkey HEX] [--allow-gaps] [--tenant T] [--rotations DOC]` | 01 §5, 12 §5 | the hash chain, every signature, a tenant's own chain, across rotations; that `ts` never steps back (`prev_ts`); a ledger or tenant slice that starts after a recorded deletion, and that what was deleted was older than the period; a recorded restore |
| `audit LEDGER --receipts FILE --pubkey HEX` | 03 §4, 12 §5.3, 01 §5.4 | a ledger shown later against the receipts that pinned its head; receipts that pin a deleted head are counted as before the retained ledger, receipts that pinned a record a recorded restore lost as lost in it |
| `receipt TOKEN --pubkey HEX [--request FILE] [--policy FILE] [--sent FILE]` | 03 §2 | the signature; prints the receipt's facts; with `--request`, `request_sha256`; the OAA 1.2 fields, and with `--policy` or `--sent`, `policy_hash` or `sent_sha256` against your own copy |
| `attestation FILE --pubkey HEX [--ledger FILE] [--binary FILE]` | 02 §2 | the signature and the pinned key; with the ledger, that the posture is bound to its head, that its `config_hash` is the one the ledger last named, and its `first_seq`; with `--binary`, that `build.sha256` (OAA 1.2) is the hash of the binary you trust |
| `statement FILE --pubkey HEX [--now T]` | 02 §5 | a governance statement for a caller: signature, key, freshness |
| `voucher TOKEN --launcher ID=HEX [--now T]` | 05 §2 | the launcher's signature and the validity window |
| `request-attestation JWT --key PEM --body FILE [--aud A] [--launcher ID=HEX]` | 04 §4 | signature, lifetime, audience and the `prompt_sha256` binding; with `--launcher`, the sandbox voucher it carries and its sandbox proof (05 §2) |
| `request-attestation JWT --key PEM --tool NAME --args FILE [--launcher ID=HEX]` | 04 §4 | a tool call's attestation: as above, with the `mcp[]` item that binds the tool and its arguments instead of `prompt_sha256`, and an attested `block` on it |
| `pack FILE --pubkey HEX [--tenant T] [--ledger FILE]` | 13 §4 | a sealed evidence pack: its hash without `seal`, the sealing record's hash and signature, the tenant it was sealed for, and a posture inside it (a posture attestation no later than the seal); with the ledger, the seal in its place and the posture bound to the same ledger |

Exit code 0 means verified, 1 means a check failed (the reason is printed), and 2 means the input could
not be read. Checking that a `jti` is single-use needs state across requests, so it is left to the
gateway.

The same functions can be imported from Python (`verify_ledger`, `verify_receipt`, …). `retention_writer.py`
is the reference writer for specs/12: it appends, deletes and restores as a gateway does, and writes `vectors/retention/`.

Tests: `pip install cryptography pytest && pytest verifier/tests`.
