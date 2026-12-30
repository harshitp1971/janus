# Mix-up, account linking, nOAuth, forced linking (deep)

> Sources: Descope nOAuth, USENIX 2025 COAT/CORF, RFC 9207 (iss), PortSwigger forced-linking
> lab, HackTricks. Janus: `oauth_params:mixup`, `oauth_params:noauth`, `authn_bypass`.

## Mix-up attacks (multi-IdP)
When a client supports ≥2 IdPs, an attacker makes the client send a code/token issued by IdP
A to IdP B's token endpoint (or vice-versa).
- **No `iss` returned/validated** → client can't tell which IdP responded (RFC 9207 fixes this).
- **COAT/CORF (2025):** cross-app OAuth account takeover / request forgery across 15+ vendors.
- Test: with 2 IdPs configured, swap the authorization response between them; drop/alter `iss`;
  check if the client accepts a token minted for the other IdP/client (aud/iss confusion).

## nOAuth (unverified email claim) — pre-account-takeover
Relying party links/identifies accounts by the IdP's `email` claim **without checking
`email_verified`** (and email is mutable).
1. On an IdP you control (e.g. a free Entra tenant), set your profile `email` to the victim's.
2. "Sign in with <IdP>" to the target → it links by email → you're in the victim's account.
- Test: does the id_token carry `email` with `email_verified:false` (or absent)? Does the app
  link/identify by email? Janus `noauth` flags the claim; linking behaviour is manual.
- Defense: key accounts by `(iss, sub)`, never by a mutable/unverified `email`.

## Account linking abuse
Apps that let a logged-in (password) user **attach** a social profile.
- **Email auto-link:** attach links any social account whose email matches, unverified.
- **CSRF on the linking endpoint** (no `state`) → forced linking (below).

## Forced OAuth profile linking (PortSwigger lab class — needs exploit server)
The `/oauth-linking` (attach) flow has **no `state`** → CSRF.
1. As attacker, start the attach flow; intercept and **drop** the final
   `GET /oauth-linking?code=<attacker_code>` so the code stays **unused**.
2. Host a CSRF PoC: `<iframe src="https://LAB/oauth-linking?code=<attacker_code>"></iframe>`.
3. Deliver to the victim (logged into the blog). Their browser completes the link →
   **your** social identity is now linked to the **victim's** account.
4. "Log in with social media" (your account) → you're in the victim's account → /admin.

## authenticate-endpoint email trust, Unicode collision & JSON type confusion
- **nOAuth client-asserted identity (`oauth_authn_bypass_confirmed`):** Client posts `POST /authenticate {email, token}` and backend trusts client-supplied `email`/`user_id` without binding `token.sub`.
- **Unicode homoglyph & case collision (`oauth_authn_unicode_or_case_bypass`):** When exact victim email is blocked, test Turkish `İ` (`\u0130`), Kelvin `K` (`\u212a`), uppercase, or whitespace-padded emails colliding during canonical normalization, plus empty/omitted token (`oauth_authn_token_omission_bypass`).
- **JSON credential type confusion (`authn_json_password_type_confusion`):** Probe login endpoints with `password: true`, `null`, `""`, `0`, `[wrong]`, or omitted password field (strictly gated by wrong-string password negative control), plus spoofed `X-Authenticated-User`/`X-User-Email`/`Remote-User` proxy headers (`authn_trusted_proxy_identity_header`), user enumeration diffs, and `429` XFF rate-limit resets.

## Methodology
1. Map the flow: single or multi IdP? code or implicit? is there an attach/linking feature or JSON login route?
2. Check `iss`/`aud` validation (mix-up), `email_verified` handling (nOAuth), and `state` on the linking endpoint (forced linking).
3. Test `/authenticate` client-identity swap, Unicode/case collision, token omission, login JSON password type confusion, and spoofed upstream identity headers cleanly.

## Tools
Burp, exploit server, Janus `oauth_params` + `authn_bypass`.

## Fix
Validate `iss` (RFC 9207) + `aud`; apply canonical Unicode NFKC normalization + lowercasing consistently; reject non-string/null/missing JSON credentials strictly; strip client-supplied proxy identity headers; link only on verified email and bind by `(iss, sub)`; enforce `state` on all flows incl. linking; never trust client-supplied identity at `/authenticate`.
