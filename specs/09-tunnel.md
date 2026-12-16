# 09 — Inference tunnel

Ordinary model traffic carried over an [SMCP](https://github.com/KellerKev/smcp) v3 connection (specs/08). A local proxy accepts requests
from an agent that knows nothing about the gateway and forwards them through the tunnel. The agent's
machine needs no model credentials: the session is authenticated, and the gateway holds the upstream
keys.

**Status: profile, as implemented.** It inherits the properties and the known limitations of the
SMCP profile it runs over (specs/08). It is defined over SMCP v3: a gateway that speaks only SMCP 4.0
does not offer it.

## 1. Session

```
proxy   → gateway : handshake {node_id, protocol_version: "3.0", nonce}
gateway → proxy   : handshake {node_id, protocol_version, client_nonce}
proxy   → gateway : auth      {api_key}
gateway → proxy   : auth      {status: "success", token: <session token>, expires_in}
```

The proxy names itself with `node_id`, where an SMCP agent sends `client_id`. A gateway that serves
both SHOULD accept either. Every request payload afterwards echoes the session token as `token`.

## 2. Frames

All payloads travel inside encrypted envelopes. `request_id` is a UUID chosen by the proxy, and it
matches replies to requests on the shared connection.

| `type` | Direction | Payload |
|---|---|---|
| `inference_request` | proxy → gateway | `{request_id, dialect: "anthropic"\|"openai", path, headers, body, stream, token, attestation?}` |
| `inference_chunk` | gateway → proxy | `{request_id, data: "<raw SSE bytes>", done}`. The last frame has `done: true` and empty `data`. |
| `inference_response` | gateway → proxy | `{request_id, status, headers, body}` |
| `inference_error` | gateway → proxy | `{request_id, status, message, body?}`. Carries any non-2xx answer, so the agent sees the real status. |
| `model_list` | both | request `{token}`; reply `{models: […]}` |

- `headers` is a small allowlist (for example `anthropic-version`). The proxy MUST NOT forward the
  agent's placeholder `Authorization` header.
- `attestation` (specs/04 §2) is passed on to the gateway's inference path as `X-Malgra-Attestation`.

## 3. Behaviour

- One connection carries many concurrent requests.
- The proxy SHOULD send a keep-alive every 30 seconds, and SHOULD reconnect (handshake and auth again)
  when the connection drops. Requests in flight during an outage fail with **503**.
