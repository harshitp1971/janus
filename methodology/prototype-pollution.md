# Prototype Pollution (Server-Side & Client-Side) — deep

> Sources: PortSwigger Prototype Pollution Academy, Gareth Heyes research. Tools: **gau**, **httpx**, **nuclei**. Janus: `checks/detectors/prototype_pollution.py`.

## What
Unsafe recursive object merging or URL query parsing allows attacker-controlled `__proto__`, `constructor.prototype`, or `prototype` properties to pollute shared `Object.prototype` chains.

## Where to look
- JSON `POST`/`PUT`/`PATCH` profile, config, and preference endpoints on Node.js / Express backends.
- Client-side SPAs parsing `location.search` / `location.hash` with custom `qs` / `merge` helpers near `innerHTML` or gadget properties.

## Methodology
1. Send benign baseline JSON request and verify compact formatting / status.
2. Probe non-destructive server-side gadgets (`{"__proto__": {"json spaces": 7}}` and `constructor.prototype`) followed by a clean baseline request to observe formatting shifts, then reset `json spaces` to `0`.
3. Probe client query parameters (`?__proto__[ar_pp_prop]=ar7k9z_pp`) with negative-control comparison.

## Signals
- Subsequent baseline JSON responses switch formatting (e.g. 7-space indentation) cleanly after `__proto__` probe.
- Polluted query property names serialize into client script/JSON configuration blocks while control properties do not.

## Fix
- Reject `__proto__`, `constructor`, and `prototype` keys during JSON/query validation, use `Object.create(null)` for lookup maps, and launch Node.js with `--disable-proto=delete`.

