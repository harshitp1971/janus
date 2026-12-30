# SAML SSO Authentication Bypasses — deep

> Sources: PortSwigger Research (The Fragile Lock / XML parser differentials), OWASP WSTG-ATHN,
> HackTricks (SAML). Tools: **SAML Raider** (Burp). Janus: `saml_checks`.

## What
SAML 2.0 authenticates users via signed XML assertions passed through the browser (`SAMLResponse`).
Parser differentials between the XML signature verifier and the business-logic XML parser allow
attackers to modify identity attributes (`NameID`, email, roles) while keeping a valid signature.

## Where to look
- `POST` requests carrying `SAMLResponse`/`SAMLRequest` or HTTP-Redirect query strings (DEFLATE + base64)
- `/saml/acs`, `/sso/saml`, `/auth/saml/callback`, `/adfs/ls` endpoints
- Base64-decoded XML assertions containing `<ds:Signature>`, `<saml:Assertion>`, `<saml:NameID>`, `<SignatureMethod>`

## Methodology
1. **Signature presence & stripping:** Remove `<ds:Signature>` entirely (`saml_checks` passive + active `saml_active`) or corrupt `SignatureValue` to verify signature enforcement.
2. **Outer Response-only & XSW checks:** Check whether only `<Response>` is signed while `<Assertion>` is unsigned, and test duplicate `<saml:Assertion>` elements (XSW) against ACS with invalid-XML negative control.
3. **XML comment / parser differential injection:** Insert XML comments inside `<saml:NameID>` (e.g. `victim@target.com<!--@attacker.com-->`) to see if signature verification and identity extraction disagree.
4. **Weak algorithm & XXE DTD surface:** Audit `<SignatureMethod>`/`<DigestMethod>` for deprecated SHA-1 and reject `<!DOCTYPE`/`<!ENTITY` DTD payloads.
5. **Assertion replay & recipient checks:** Replay a valid `SAMLResponse` after expiry (`NotOnOrAfter`) or to a different tenant/ACS (`Recipient` / `Audience`), and validate `RelayState` against open redirects.

## Signals
- Application logs in as the modified `NameID`/email while signature verification succeeds, or accepts an unsigned/expired/replayed `SAMLResponse`.

## Fix
Use a single hardened XML parser for both signature validation and assertion extraction; reject assertions with multiple `Assertion` elements or comments inside `NameID`; enforce `InResponseTo`, `Recipient`, `Audience`, and `NotOnOrAfter` with assertion ID replay cache.

