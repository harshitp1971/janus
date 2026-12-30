# JWT & JWE attacks — deep

> Sources: RFC 8725 (JWT BCP), RFC 7515 (`crit`), RFC 7797 (`b64:false`), RFC 6750, PortSwigger JWT labs, HackTricks, CVE-2016-5431, CVE-2017-11424, CVE-2018-0114, CVE-2022-21449, CVE-2023-28155, CVE-2023-48238, CVE-2024-54150.
> Tools: **jwt_tool**, **hashcat** (`-m 16500`), **openssl**. Janus: `jwt_checks` (passive + active Bearer/Cookie/Query/Safe-POST JWS & JWE), `jwt_crack` (HS256/384/512 + `jwt_secrets.txt` + target/issuer-derived secret verification).

## Detection Surfaces (`jwt_checks` & `jwt_crack`)
Covers OAuth `id_token`, `Authorization: Bearer <jwt>`, HTTP `Cookie` JWTs, URL query JWTs (`?token=eyJ...`), JSON request/response body tokens, non-mutation GraphQL/lookup `POST` JWT endpoints, and 5-part JWE envelopes.

## Verification & Bypass Catalogue
1. **Unverified, Stripped & Empty-Key Signatures:** Modify claims keeping original signature; drop signature preserving trailing dot (`header.payload.`); switch asymmetric/custom token to `alg: HS256` signed with an empty `""` secret (null-key fallback).
2. **`alg: none` Case & Parser Confusion:** Test `none`, `None`, `NONE`, and `nOnE` across Bearer, Cookie, Query, and safe read-POST transports.
3. **RS/PS/ES/EdDSA → HS256 Algorithm Confusion (CVE-2016-5431 / CVE-2017-11424 / CVE-2023-48238):** Discover RSA, EC (`P-256/384/521`), and `Ed25519` (`kty=OKP`) keys from standard JWKS paths (`/.well-known/jwks.json`, `/jwks.json`, `/oauth/jwks`, `/api/.well-known/jwks.json`, `/auth/.well-known/jwks.json`), `/.well-known/openid-configuration` `jwks_uri`, and inline `x5c` DER certificates; convert to SPKI & PKCS#1 PEM and test live HS256 signature verification.
4. **JWKS Cryptographic Key Material Auditing:** Audit exposed JWKS documents for leaked private key scalar (`d`), leaked symmetric secret (`kty=oct` + `k`), and weak `< 2048`-bit RSA keys.
5. **Embedded `jwk`, Self-Signed `x5c` & `crit` Header Extension Enforcement (CVE-2018-0114 / RFC 7515):** Generate ephemeral RSA-2048 (`RS256`), EC P-256 (`ES256`), and `Ed25519` (`EdDSA`) keypairs, inject public `jwk` or self-signed `x5c` cert chains, and test active acceptance of unknown `"crit"` header extensions (`RFC 7515 §4.1.11`).
6. **ECDSA Psychic Signatures (CVE-2022-21449):** Test ASN.1 DER (`MAYCAQACAQA`) and raw 64-byte zeroed `(r=0, s=0)` signatures on `ES*` tokens.
7. **`kid` Traversal, SQL Injection & OOB SSRF:** Probe `../../../../dev/null`, `file:///dev/null` with empty secret, SQLi `' UNION SELECT 'janus_sqli_key'-- -` / `1' UNION SELECT 'janus_sqli_key'#` signed with `'janus_sqli_key'`, and `OOBManager` `http://.../key.pem` resolution.
8. **`jku` / `x5u` Remote Fetch & `@` Allowlist Bypass (`OOBManager`):** Probe direct OOB fetch and `@` userinfo parser confusion (`https://<trusted_host>@<oob_host>/jwks.json`).
9. **Claim Validation, Query Leakage & Weak Header Audits:** Verify live rejection of expired (`exp < now`) and premature (`nbf > now`) tokens; flag missing `exp`/`jti`, >30-day TTLs, `crit`, `b64:false` (`RFC 7797`), deprecated `RS1`/`HS1`/`RSA1_5` (Bleichenbacher oracle risk) & JWE `zip`, plaintext credential/secret claims, `cnf`/`act` binding/delegation claims, and URL query JWT leakage (`RFC 6750`).
10. **JWE Active Downgrades & Offline Secret Auditing (`jwt_crack`):** Probe 5-part JWE endpoints for unencrypted 3-part `alg:none` JWS fallback and empty-key `alg:dir` downgrade; audit HMAC tokens offline against ~140 curated framework/library secrets in `config/payloads/jwt_secrets.txt`, built-in defaults, and issuer/hostname-derived secret patterns.

## Methodology
1. Extract and decode all JWS & 5-part JWE tokens from OIDC responses, `Authorization`, `Cookie`, URL query params, JSON payloads, and safe GraphQL/lookup `POST` flows.
2. Verify HMAC tokens offline against `config/payloads/jwt_secrets.txt`, framework defaults, and target/issuer-derived secret variations (`jwt_crack`).
3. Probe live endpoints with expired/future-`nbf` replay, `alg:none` variants, blank signature, claim tampering, empty HMAC key, Psychic Signature, `kid` traversal/SQLi/OOB, ephemeral RSA/EC/Ed25519 `jwk`, RFC 7515 `crit` unknown extension, self-signed `x5c`, JWKS/OIDC/`x5c`-derived `RS/ES/EdDSA->HS256` confusion, `jku`/`x5u` OOB (`@` bypass), and JWE->`alg:none`/`dir` downgrades, plus JWKS `d`/`oct`/RSA-bit audits.

## Signals
Endpoint returns `200 OK` (non-error JSON) to tampered claims, blank/`none`/zeroed/empty-HMAC signatures, `/dev/null` or `UNION SELECT` `kid`, embedded RSA/EC/Ed25519 `jwk`, unknown `crit`, self-signed `x5c`, JWKS/`x5c` public-key HS256 confusion, JWE->`alg:none`/`dir`, expired or future-`nbf` JWT, or triggers OOB HTTP fetch on `kid`/`jku`/`x5u`; JWKS exposes `d`, `oct`, or `<2048`-bit RSA; offline HMAC matches weak/target-derived secret.

## Fix
Pin allowed verification algorithms explicitly server-side (reject `none`, `RSA1_5`, empty HMAC secrets, and RSA/EC/EdDSA↔HMAC confusion); ignore untrusted `jwk`/`jku`/`x5u`/`x5c` headers and parameterize `kid` lookups; never expose private `d` or symmetric `oct` keys in JWKS; enforce strict RFC 7515 `crit` rejection and RFC 8725 `exp`, `nbf`, `iss`, `aud`, and `cnf`/`act` verification; never transport JWTs in URL query params or store plaintext secrets inside JWT claims; use rotated `>=2048`-bit RSA / ECDSA / EdDSA keys or high-entropy secrets.
