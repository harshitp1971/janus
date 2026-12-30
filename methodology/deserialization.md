# Insecure Deserialization — deep

> Sources: OWASP Deserialization Cheat Sheet, PortSwigger Deserialization Academy. Tools: **httpx**, **nuclei**. Janus: `checks/detectors/deserialization.py`.

## What
Deserializing untrusted Java, PHP, Python pickle, YAML, or unsigned .NET ViewState bytes permits object injection, type tampering, or code execution.

## Where to look
- Base64/Hex blobs starting with `rO0AB` / `aced0005` (Java), `O:<len>:"` (PHP), `gASV` (Python pickle), `__VIEWSTATE`, cookies, hidden form fields, and `ObjectInputStream`/`unserialize` errors.

## Methodology
1. Audit headers, cookies, query/body params, and hidden inputs passively for serialized object magic prefixes and deserialization stack traces.
2. Compare `__VIEWSTATE` presence alongside `__VIEWSTATEGENERATOR` / encryption flags.
3. On flows carrying serialized payloads, send a benign malformed header probe (no RCE gadgets) to check whether the backend actively invokes `unserialize`/`ObjectInputStream`.

## Signals
- Serialized payload markers observed in client-modifiable transport parameters or parser exceptions (`InvalidClassException`, `unserialize()`) triggered by malformed header differential.

## Fix
- Replace binary object serialization with signed/allowlisted JSON schemas, enable ViewState MAC + encryption, and apply deserialization look-ahead filters (`ObjectInputFilter`).

