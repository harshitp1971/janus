# Insecure Deserialization — deep

> Sources: OWASP Deserialization Cheat Sheet, PortSwigger Deserialization Academy, HackTricks, ysoserial / ysoserial.net / phpggc. Tools: **ysoserial** (Java), **ysoserial.net** (.NET), **phpggc** (PHP), **GadgetProbe**, **nuclei**. Janus: `checks/detectors/deserialization.py`.

## What
Deserializing untrusted bytes lets an attacker rebuild an arbitrary object graph. With a suitable **gadget chain** already on the classpath, that becomes data tampering, auth bypass, SSRF, file ops, or RCE. The bug is the `unserialize()` / `ObjectInputStream.readObject()` / `pickle.loads()` call on client-controlled input — the gadget chain is just the ammunition.

## Magic prefixes (where to look)
- Java: `rO0AB` (base64) / `aced0005` (hex); PHP: `O:<len>:"ClassName"` / `a:<n>:{`; Python pickle: `gASV` (proto 4) / `gAN`; .NET: `__VIEWSTATE`, `AAEAAAD` (BinaryFormatter b64); Ruby Marshal: `BAh`; Node: `_$$ND_FUNC$$_` / `node-serialize`; JSON type-confusion: `TypeNameHandling` / `@class` / `@type` keys.
- Transport: cookies, hidden fields, `Authorization`/custom headers, cache keys, message queues, and file uploads.

## Variants / advanced techniques
1. **Java** — CommonsCollections / Spring / Hibernate chains (ysoserial); JNDI-injection gadgets; `ObjectInputStream` behind RMI / JMX / T3 / JMS.
2. **.NET** — `BinaryFormatter` / `LosFormatter` / `ObjectStateFormatter` ViewState without MAC; `Json.NET` with `TypeNameHandling.All`; `__VIEWSTATE` with a known or blank `machineKey`.
3. **PHP** — POP chains via `__wakeup` / `__destruct` / `__toString` (phpggc for Laravel, Symfony, Monolog, WordPress); `phar://` deserialization through filesystem functions.
4. **Python** — `pickle` / `cPickle`, `yaml.load` (non-safe), `jsonpickle`, `shelve`.
5. **Ruby** — `Marshal.load`, Oj / `YAML.load` universal gadget.
6. **Node** — `node-serialize`, `funcster`, and prototype-pollution-to-RCE via unsafe merges (see `prototype-pollution`).
7. **Blind / DNS detection** — GadgetProbe or a URLDNS-style chain proves the sink deserializes without needing RCE.

## Methodology
1. Passively scan cookies, headers, params, hidden inputs, and cache keys for serialized magic prefixes and deserialization stack traces (`InvalidClassException`, `unserialize()`, `BinaryFormatter`).
2. For .NET, check `__VIEWSTATE` alongside `__VIEWSTATEGENERATOR` and whether MAC/encryption is enabled — unprotected ViewState is high risk.
3. Fingerprint format + framework from the prefix/class names to choose the right gadget family (do not fire RCE gadgets at live targets without authorization).
4. Confirm the sink non-destructively: a malformed-but-benign blob should raise a parser/type exception (proves active deserialization), or use a DNS-only probe where authorized.
5. Only in an authorized lab, build the minimal gadget (ysoserial / ysoserial.net / phpggc) matching the detected libraries.

## Signals
Serialized markers in client-modifiable transport; parser/type exception from a malformed differential probe; unprotected `__VIEWSTATE`; DNS callback from a blind-detection gadget.

## Fix
Prefer signed, allowlisted JSON schemas over native object serialization. Enable ViewState MAC + encryption with a strong non-default `machineKey`; disable `TypeNameHandling`; apply look-ahead deserialization allowlists (`ObjectInputFilter`, Java); use `yaml.safe_load` and never `pickle` untrusted data (Python); avoid `node-serialize`. Keep gadget libraries patched and off untrusted-input paths.
