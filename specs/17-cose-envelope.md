# 17 — COSE envelope

> Added in OAA 1.3. Optional. The receipt of specs/03 and the record of specs/01 are unchanged;
> this document defines a second way to carry them.

A receipt is `v1.<body>.<signature>` and a decision record is a JSON line: formats a few lines of
code can verify. Supply-chain transparency systems, and the libraries around them, carry signed
statements as **COSE** (RFC 9052) and expect the header of a SCITT Signed Statement (RFC 9943 §6).
A relying party that works with those needs OAA evidence in that shape.

The envelope puts the same bytes inside a `COSE_Sign1`. The payload is the canonical JSON that
specs/01 and specs/03 define, byte for byte; only the signature around it is COSE's. A consumer that
unwraps the payload holds what every other OAA document describes, and a gateway keeps one ledger
and one set of rules.

An envelope made as §2 says has the header RFC 9943 §6 asks of a Signed Statement: an issuer, a
subject, a content type, an algorithm and a key. It can be handed to a SCITT Transparency Service
as it is. OAA does not depend on one: the ledger, its witnesses (specs/16) and the receipt remain
the evidence.

## 1. What is wrapped

| Evidence | Payload | Content type |
|---|---|---|
| A receipt (specs/03) | the canonical JSON of the receipt body: the bytes that are base64url-encoded in `v1.<body>.<signature>` | `application/oaa-receipt+json` |
| A decision record (specs/01) | the canonical JSON of the record as the ledger exports it, with `hash` and `sig` | `application/oaa-record+json` |

The two content types are not registered media types yet; until they are, they are names defined
by this document.

## 2. The envelope

```
18([                                  ; COSE_Sign1, tagged
  protected:   bstr .cbor {
       1: -19,                        ; alg: Ed25519 (RFC 9864)
       3: "application/oaa-receipt+json",
       4: h'<the instance public key, 32 bytes>',     ; kid
      15: { 1: "<log name>",          ; CWT claims: iss
            2: "<subject>" }          ;             sub
  },
  unprotected: {},
  payload:     bstr,                  ; §1, attached
  signature:   bstr                   ; 64 bytes
])
```

- **`alg`** MUST be `-19` (Ed25519, RFC 9864) or `-8` (EdDSA, RFC 9053). A gateway SHOULD use `-19`;
  it MAY use `-8` for consumers whose COSE library does not know the newer number yet. With either,
  the key is Ed25519. A verifier MUST accept both and MUST refuse any other.
- **`kid`** is the instance public key itself, 32 bytes: the key in force when the envelope is
  signed (specs/01 §7.2). A verifier never trusts it for being there: it MUST be the key the
  verifier pinned, or one the rotation records lead to from it.
- **`iss`** is the ledger's log name (specs/16 §2, the `log` of specs/14 §2).
- **`sub`** is the request the evidence is about: the payload's `req`. For a receipt or a record
  without a `req` (a record about the gateway itself, for one), it is the log name.
- The protected header MUST be encoded deterministically (RFC 8949 §4.2: shortest form, map keys in
  bytewise order) and MUST NOT contain other parameters that a verifier has to understand (`crit`).
  The unprotected header is empty; a party that adds to it later (a transparency service's own
  receipt, for one) does not touch the signature.
- The payload is attached. A gateway MUST write the tag 18: RFC 9943 defines a Signed Statement as
  the tagged `COSE_Sign1`. A verifier accepts the array without it.
- **The signature** is Ed25519 over the `Sig_structure` of RFC 9052 §4.4,
  `["Signature1", protected, h'', payload]`, encoded as CBOR, with no external data.

The `Sig_structure` is CBOR and is not valid UTF-8, so what the instance key signs here cannot be
read as a receipt, a record hash, a checkpoint or any other message it signs.

## 3. Verifying

1. Decode the CBOR strictly: definite lengths, shortest encodings, no duplicate map keys, nothing
   after the value. It MUST be a `COSE_Sign1` with an attached payload.
2. The protected header MUST be as §2 says: `alg` -19 or -8, a content type of §1, a 32-byte `kid`,
   `iss` and `sub` as text, and no `crit`.
3. `kid` MUST be the pinned instance key or a later one that rotation records lead to from it
   (specs/01 §7). Every rotation record the verifier is given is checked as specs/01 §7.4 says. An
   envelope whose key, or whose record's key, was reported compromised (specs/01 §7.5) MUST be
   refused: on its own it proves nothing.
4. The signature MUST verify over the `Sig_structure` with that key.
5. The payload MUST be canonical JSON (re-serialising it gives the same bytes), and `sub` MUST be
   what §2 derives from it. When the verifier knows the log name, `iss` MUST equal it.
6. The payload is then checked as what its content type says:
   - a **receipt**: it MUST contain `route` and `policy`, and the checks of specs/03 §2 from step 3
     on apply (the request hash, the OAA 1.2 fields, the pinned head). When it pins a head
     (`ledger_seq`), `kid` MUST be the instance key in force after that head (specs/01 §7.2): a
     receipt is issued, and enveloped, with the response;
   - a **record**: its `hash` MUST be the hash of its body and its `sig` MUST verify with the
     instance key in force at its `seq` (specs/01 §2), and with no other key of the gateway's
     history: the envelope's key, or, when the gateway has rotated since, an earlier key that is the
     pinned one or follows from it. The envelope's key MUST NOT be one that was replaced before the
     record was written. Rotation records lead
     forward from a pinned key, never back (specs/01 §7.2): a verifier that pinned a later key than
     the record's cannot check that record alone. The record is then used as any exported record.

A content type that does not match the payload (a record presented as a receipt) fails at step 6.

## 4. How a gateway offers it

- **A receipt.** A client that wants the envelope sends the request header `OAA-Accept-Receipt:
  cose`. The response then carries `OAA-Receipt-COSE`, the envelope in base64url without padding,
  **in addition to** `OAA-Receipt`. Both state the same body. A gateway that does not make
  envelopes ignores the request header.
- **Records.** An export (specs/01 §6) asked for with `Accept: application/cose` MAY answer with a
  CBOR sequence (RFC 8742) of envelopes, one per record, in `seq` order. The NDJSON export stays
  the default and the form every verifier of specs/01 reads.
- With a signer apart from the gateway (specs/15), the signer makes the envelopes.

An envelope is a second signature over evidence the gateway has already signed. It adds no fact and
needs no record of its own.

## 5. What this is and is not

- It is a carrier. Verifying an envelope proves what verifying the receipt or the record inside
  proves, and nothing more: that this gateway signed these bytes.
- It is not registration with a transparency service, and carries no proof of one. A deployment
  that registers envelopes with a SCITT Transparency Service gets that service's receipt (RFC 9942)
  in addition; how the two are stored together is that deployment's choice.
- It does not replace the ledger: what makes OAA evidence complete (the hash chain, tenant chains,
  the count of records, witnesses) is in specs/01, specs/14 and specs/16, and applies to the
  payload whatever carried it.

## 6. Vectors

`vectors/cose.json`: a receipt as `v1` token and as envelope, with the protected header and the
`Sig_structure` in hex; a request's record and one of the gateway's own records; envelopes a
verifier accepts (without the tag, with `alg` -8) and ones it refuses (a changed payload, another
key, another algorithm, another subject, another log, a record presented as a receipt, a payload
that is not canonical, a header without an issuer).

The reference verifier checks an envelope with `oaa_verify.py cose <file> --pubkey <hex>`.
