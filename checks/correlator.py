"""Unified Deterministic Exploit-Chain Correlator.

Single source of truth combining all verified finding correlations across
core runs (`checks.runner` / CLI) and agent runs (`deep_thinker`).
Never fabricates missing prerequisites: every synthesized chain links concrete
supporting findings and ignores pure `info`-level reconnaissance clues.
"""
from __future__ import annotations

from typing import Any, Callable

from core.models import Confidence, Finding, Severity


def correlate_findings(findings: list[Finding]) -> list[Finding]:
    """Synthesize grounded P1/P2 multi-step attack chains from verified findings."""
    actionable = [
        f for f in (findings or [])
        if getattr(f, "category", "") != "attack-chain"
        and str(getattr(f, "severity", "medium")).lower() != Severity.INFO.value
    ]
    if not actionable:
        return []

    cats = {f.category for f in actionable}
    ids = {f.id for f in actionable}
    titles = " | ".join((f.title or "").lower() for f in actionable)
    chains: list[Finding] = []
    seen_ids: set[str] = set()

    def _supporting(pred: Callable[[Finding], bool]) -> list[dict[str, Any]]:
        return [
            {
                "id": f.id,
                "category": f.category,
                "endpoint": f.endpoint,
                "severity": f.severity,
                "confidence": f.confidence,
            }
            for f in actionable
            if pred(f)
        ][:8]

    def _add(
        *,
        fid: str,
        title: str,
        severity: str,
        confidence: str,
        components: list[str],
        pred: Callable[[Finding], bool],
        notes: str,
        steps: list[str],
    ) -> None:
        if fid in seen_ids:
            return
        seen_ids.add(fid)
        supp = _supporting(pred)
        ep_hint = next((s["endpoint"] for s in supp if s.get("endpoint")), "")
        chains.append(Finding(
            id=fid,
            title=title,
            category="attack-chain",
            severity=severity,
            confidence=confidence,
            endpoint=ep_hint,
            evidence={"components": components, "supporting": supp},
            poc="\n".join(f"Step {idx}: {st}" for idx, st in enumerate(steps, 1)),
            notes=notes,
        ))

    # 1) XSS + JWT in client storage -> Account Takeover
    has_xss = "xss" in cats
    has_client_jwt = ("dom_jwt" in ids or "localstorage" in titles or "sessionstorage" in titles)
    if has_xss and has_client_jwt:
        _add(
            fid="chain_xss_jwt_ato",
            title="Attack Chain: XSS + Client-Storage JWT -> Account Takeover",
            severity=Severity.CRITICAL.value,
            confidence=Confidence.HIGH.value,
            components=["xss", "client-storage-jwt"],
            pred=lambda f: f.category == "xss" or f.id == "dom_jwt" or "localstorage" in (f.title or "").lower() or "sessionstorage" in (f.title or "").lower(),
            notes="Both XSS execution/sink and client-side JS-readable JWT were verified; chaining yields token theft ATO.",
            steps=[
                "Trigger the verified XSS sink/reflection in victim browser context.",
                "Read JWT from client storage (`localStorage`/`sessionStorage`) cleanly from same-origin DOM.",
                "Replay extracted Bearer token against authenticated API endpoints as victim.",
            ],
        )

    # 2) Clickjacking on auth/consent + OAuth CSRF / prompt=none -> Silent Consent Hijack
    if "clickjacking_auth_page" in ids and ("oauth_state_csrf" in ids or "prompt_none" in ids):
        _add(
            fid="chain_oauth_clickjack_hijack",
            title="Attack Chain: Framable OAuth Page + Weak State/Consent -> Account Hijack",
            severity=Severity.HIGH.value,
            confidence=Confidence.HIGH.value,
            components=["clickjacking_auth_page", "oauth-csrf/prompt_none"],
            pred=lambda f: f.id in ("clickjacking_auth_page", "oauth_state_csrf", "prompt_none"),
            notes="Missing frame-ancestors on auth page paired with OAuth CSRF/consent weakness enables hidden consent framing.",
            steps=[
                "Embed framable auth/consent URL inside an external iframe (no XFO / frame-ancestors).",
                "Chain weak `state` or `prompt=none` silent approval to link attacker grant cleanly.",
            ],
        )

    # 3) CORS arbitrary origin + Bearer/Session API -> Cross-Origin Data/Credential Exfil
    if ({"cors_arbitrary_origin", "cors_null_origin", "cors_subdomain_wildcard"} & ids or "cors" in cats) and ({"jwt", "access-control", "bopla", "oauth-userinfo", "secrets-exposure"} & cats):
        if "cors_arbitrary_origin" in ids or "cors_null_origin" in ids:
            _add(
                fid="chain_cors_api_exfil",
                title="Attack Chain: Arbitrary CORS Trust + Authenticated API -> Cross-Origin Data Theft",
                severity=Severity.CRITICAL.value if ({"bopla", "secrets-exposure", "oauth-userinfo"} & cats) else Severity.HIGH.value,
                confidence=Confidence.HIGH.value,
                components=["cors-misconfiguration", "authenticated-sensitive-api"],
                pred=lambda f: f.category in ("cors", "jwt", "access-control", "bopla", "oauth-userinfo", "secrets-exposure"),
                notes="Untrusted Origin with credentials allowed cross-origin reads of authenticated user/token endpoints.",
                steps=[
                    "Send cross-origin credentialed `fetch(..., {credentials:'include'})` from untrusted/null Origin.",
                    "Confirm `Access-Control-Allow-Origin` echoes attacker Origin alongside `Access-Control-Allow-Credentials: true`.",
                    "Read sensitive JSON/PII/token payload returned by the authenticated API.",
                ],
            )

    # 4) Open Redirect + OAuth flow -> Authorization Code / Fragment Token Exfiltration
    if "open-redirect" in cats and ({"oauth-redirect", "oauth-csrf", "oauth-pkce", "oauth-flow"} & cats):
        _add(
            fid="chain_open_redirect_oauth_theft",
            title="Attack Chain: Open Redirect + OAuth Redirect Surface -> Token/Code Theft",
            severity=Severity.CRITICAL.value,
            confidence=Confidence.HIGH.value,
            components=["open-redirect", "oauth-flow"],
            pred=lambda f: f.category in ("open-redirect", "oauth-redirect", "oauth-csrf", "oauth-pkce", "oauth-flow"),
            notes="Chaining an open redirect on an allowlisted domain with OAuth redirect_uri exfiltrates codes/tokens to attacker origin.",
            steps=[
                "Initiate OAuth authorize request setting `redirect_uri` to the vulnerable on-domain redirector path.",
                "Verify IdP issues authorization code/token and bounces victim through open redirect to external host.",
                "Exchange leaked code/token directly without PKCE/state blocking to take over account.",
            ],
        )

    # 5) Password Reset Flaw + MFA Step-Skip / Weak OTP -> Full Account Takeover
    if "password-reset" in cats and "mfa" in cats:
        _add(
            fid="chain_pwreset_mfa_bypass_ato",
            title="Attack Chain: Password-Reset Flaw + MFA Bypass Surface -> Account Takeover",
            severity=Severity.CRITICAL.value,
            confidence=Confidence.MEDIUM.value,
            components=["password-reset", "mfa"],
            pred=lambda f: f.category in ("password-reset", "mfa"),
            notes="Password reset issues paired with weak/bypassable second-factor enforcement enable full ATO.",
            steps=[
                "Reset account credentials via the verified password-reset weakness (host poisoning / CC HPP / weak token).",
                "Bypass second-factor verification using the verified MFA step-skip / rate-limit bypass.",
            ],
        )

    # 6) Web Cache Poisoning / Host Header Injection + XSS -> Mass Stored-Effect Execution
    if ("web-cache-poisoning" in cats or "host-header-injection" in cats) and "xss" in cats:
        _add(
            fid="chain_cache_poison_xss",
            title="Attack Chain: Unkeyed Header/Cache Poisoning + XSS -> Mass Persistent XSS",
            severity=Severity.CRITICAL.value,
            confidence=Confidence.HIGH.value,
            components=["cache/host-poisoning", "xss"],
            pred=lambda f: f.category in ("web-cache-poisoning", "host-header-injection", "xss"),
            notes="Injecting reflected XSS through unkeyed headers/cached keys elevates reflected XSS to shared cache poisoning.",
            steps=[
                "Send cache-busted request carrying unkeyed header/cloaked param injecting verified XSS context.",
                "Re-fetch the exact same URL without injected headers to confirm shared cache serves poisoned body.",
            ],
        )

    # 7) Mass Assignment / Privilege Escalation + BOLA/IDOR -> Horizontal+Vertical Takeover
    if "mass-assignment" in cats and "access-control" in cats:
        _add(
            fid="chain_mass_assign_idor_privesc",
            title="Attack Chain: Mass Assignment + BOLA/IDOR -> Cross-Tenant Privilege Escalation",
            severity=Severity.CRITICAL.value,
            confidence=Confidence.HIGH.value,
            components=["mass-assignment", "access-control"],
            pred=lambda f: f.category in ("mass-assignment", "access-control"),
            notes="Verified IDOR/BOLA combined with mass-assignment writable fields enables cross-account role takeover.",
            steps=[
                "Identify victim object ID via confirmed BOLA/IDOR read endpoint.",
                "Submit privileged attribute (`role`, `is_admin`, `plan`) on update endpoint as User B.",
                "Verify User B gains cross-tenant/admin access.",
            ],
        )

    # 8) SSRF + Weak Auth Boundary -> Backend Pivot
    if "ssrf" in cats and ({"jwt", "oauth-userinfo", "access-control"} & cats):
        _add(
            fid="chain_ssrf_auth_pivot",
            title="Attack Chain: SSRF + Weak Auth Boundary -> Internal Service Pivot",
            severity=Severity.HIGH.value,
            confidence=Confidence.MEDIUM.value,
            components=["ssrf", "auth-weakness"],
            pred=lambda f: f.category in ("ssrf", "jwt", "oauth-userinfo", "access-control"),
            notes="SSRF alongside weak token/ACL boundaries exposes internal identity/metadata endpoints.",
            steps=[
                "Trigger verified SSRF callback via vulnerable URL/header/OIDC parameter.",
                "Leverage weak internal auth boundaries identified alongside SSRF for backend pivot.",
            ],
        )

    # 9) AuthN / Linking Bypass + IDOR/BFLA -> Cross-Tenant Account Takeover
    if "account-linking" in cats and "access-control" in cats:
        _add(
            fid="chain_auth_bypass_idor_ato",
            title="Attack Chain: Auth/Linking Bypass + IDOR/BFLA -> Cross-Tenant Account Takeover",
            severity=Severity.CRITICAL.value,
            confidence=Confidence.HIGH.value,
            components=["account-linking", "access-control"],
            pred=lambda f: f.category in ("account-linking", "access-control"),
            notes="Authentication or linking bypass combined with missing object/function-level authorization enables full tenant takeover.",
            steps=[
                "Authenticate via unverified email/identity bypass or omitted token assertion.",
                "Access cross-tenant/admin objects directly using confirmed IDOR/BFLA vectors.",
            ],
        )

    # 10) Weak/Forged JWT + Elevated API / GraphQL / BOLA Surface -> Admin Token Forgery
    if (
        ("jwt" in cats and ({"jwt_crack_weak_secret", "jwt_alg_none", "jwt_null_signature", "jwt_kid_traversal"} & ids or "weak" in titles or "none" in titles or "forged" in titles))
        and ({"access-control", "graphql", "mass-assignment"} & cats)
    ):
        _add(
            fid="chain_jwt_forge_priv_api",
            title="Attack Chain: Weak/Forgeable JWT + Privileged API/IDOR -> Admin Session Forgery",
            severity=Severity.CRITICAL.value,
            confidence=Confidence.HIGH.value,
            components=["jwt-forgery", "api-access-control"],
            pred=lambda f: f.category in ("jwt", "access-control", "graphql", "mass-assignment"),
            notes="Verified JWT signature/key weakness paired with privileged API surface allows arbitrary role forgery.",
            steps=[
                "Forge JWT signature using verified weakness (`alg:none`, `kid` traversal, or cracked HMAC secret).",
                "Submit forged admin/cross-user JWT against privileged API or GraphQL resolvers.",
            ],
        )

    # 11) SQLi/NoSQLi + Auth/Session Surface -> Credential Dump & Auth Bypass
    if ({"injection-sqli-nosqli", "nosqli"} & cats) and ({"account-linking", "session", "jwt", "access-control"} & cats):
        _add(
            fid="chain_injection_auth_bypass",
            title="Attack Chain: SQLi/NoSQLi + Auth/Session Surface -> Auth Bypass & Data Extraction",
            severity=Severity.CRITICAL.value,
            confidence=Confidence.HIGH.value,
            components=["sqli/nosqli", "auth-surface"],
            pred=lambda f: f.category in ("injection-sqli-nosqli", "nosqli", "account-linking", "session", "jwt", "access-control"),
            notes="Database query/operator injection on authentication or session-backed routes directly compromises account integrity.",
            steps=[
                "Reproduce verified SQL/NoSQL operator or boolean/error differential on query/login input.",
                "Use bypassed auth context or extracted session records to access protected user routes.",
            ],
        )

    # 12) File Upload + XSS / SSRF / Cache Poisoning -> Stored Script Execution or Pivot
    if "file-upload" in cats and ({"xss", "ssrf", "web-cache-poisoning"} & cats):
        _add(
            fid="chain_upload_stored_pivot",
            title="Attack Chain: Unrestricted File Upload + XSS/SSRF/Cache -> Persistent Pivot",
            severity=Severity.HIGH.value,
            confidence=Confidence.HIGH.value,
            components=["file-upload", "xss/ssrf/cache"],
            pred=lambda f: f.category in ("file-upload", "xss", "ssrf", "web-cache-poisoning"),
            notes="Serving attacker-controlled uploads without isolation alongside XSS/SSRF/caching elevates delivery impact.",
            steps=[
                "Upload benign SVG/file bypassing extension/re-encoding validation.",
                "Confirm inline serving without `Content-Disposition: attachment` / CSP sandbox on shared origin.",
            ],
        )

    # 13) Race Condition + Single-Use Auth / OTP / Reset / OAuth Code -> Replay ATO
    if "race-conditions" in cats and ({"oauth-code", "oauth-flow", "password-reset", "mfa"} & cats):
        _add(
            fid="chain_race_token_replay",
            title="Attack Chain: Race Condition + Single-Use Token/OTP Flow -> Multi-Use Replay",
            severity=Severity.HIGH.value,
            confidence=Confidence.MEDIUM.value,
            components=["race-conditions", "single-use-auth"],
            pred=lambda f: f.category in ("race-conditions", "oauth-code", "oauth-flow", "password-reset", "mfa"),
            notes="Parallel race window on single-use OAuth codes, OTPs, or reset tokens enables replay beyond intended limits.",
            steps=[
                "Send synchronized parallel requests to single-use token/OTP/limit endpoint.",
                "Verify multiple concurrent transitions succeed cleanly without database lock conflict.",
            ],
        )

    # 14) CSWSH WebSocket + Client Session / JWT -> Cross-Site WebSocket Session Hijack
    if "websocket" in cats and ({"jwt", "session", "access-control"} & cats):
        _add(
            fid="chain_cswsh_session_hijack",
            title="Attack Chain: WebSocket Origin Bypass + Authenticated Session -> CSWSH",
            severity=Severity.HIGH.value,
            confidence=Confidence.HIGH.value,
            components=["websocket", "session/jwt"],
            pred=lambda f: f.category in ("websocket", "jwt", "session", "access-control"),
            notes="WebSocket handshake missing Origin validation on cookie/session-authenticated endpoints exposes live user streams cross-origin.",
            steps=[
                "Initiate WebSocket Upgrade request with untrusted external `Origin` header alongside victim cookies.",
                "Verify HTTP `101 Switching Protocols` succeeds without origin validation.",
            ],
        )

    # 15) Prototype Pollution + XSS / Access Control -> Gadget Execution or Property Override
    if "prototype-pollution" in cats and ({"xss", "access-control", "mass-assignment"} & cats):
        _add(
            fid="chain_proto_pollution_escalation",
            title="Attack Chain: Prototype Pollution + XSS/Authz Gadget -> Privilege/Script Escalation",
            severity=Severity.CRITICAL.value,
            confidence=Confidence.HIGH.value,
            components=["prototype-pollution", "xss/access-control"],
            pred=lambda f: f.category in ("prototype-pollution", "xss", "access-control", "mass-assignment"),
            notes="Polluting prototype chains unlocks client-side DOM execution gadgets or overrides server-side role/config defaults.",
            steps=[
                "Deliver verified prototype-pollution JSON/query property to target merge sink.",
                "Verify downstream DOM gadget or authorization/JSON formatting behavior mutates cleanly.",
            ],
        )

    # 16) Path Traversal / XXE + JWT/Session Surface -> Signing Key Extraction & Forgery
    if ({"path-traversal", "xxe"} & cats) and ({"jwt", "session", "account-linking"} & cats):
        _add(
            fid="chain_fileread_signing_key_forge",
            title="Attack Chain: Arbitrary File Read (Traversal/XXE) + JWT/Session -> Signing Key Forgery",
            severity=Severity.CRITICAL.value,
            confidence=Confidence.HIGH.value,
            components=["path-traversal/xxe", "jwt/session"],
            pred=lambda f: f.category in ("path-traversal", "xxe", "jwt", "session", "account-linking"),
            notes="Server-side file/DTD disclosure paired with token/session handling enables config/key theft and session forgery.",
            steps=[
                "Verify active path-traversal file read or XML DTD expansion on target endpoint.",
                "Audit exposed config/key material to assess JWT/session signing impact.",
            ],
        )

    # 17) Exposed Secret / .env / Actuator Secret + JWT / Session Auth -> Token Forgery
    has_secret_cred = bool(
        {"secrets_js_credential_exposed", "secrets_dotenv_exposed", "secrets_actuator_env_exposed", "secrets_git_head_exposed"} & ids
    )
    if has_secret_cred and ({"jwt", "session", "account-linking"} & cats):
        _add(
            fid="chain_leaked_secret_token_forgery",
            title="Attack Chain: Exposed Secret/Config + Token/Session Auth -> Credential & Token Forgery",
            severity=Severity.CRITICAL.value,
            confidence=Confidence.HIGH.value,
            components=["secrets-exposure", "jwt/session"],
            pred=lambda f: f.category in ("secrets-exposure", "jwt", "session", "account-linking"),
            notes="Verified leaked credentials/configs paired with token/session handling create direct token/account forgery risk.",
            steps=[
                "Verify readable secret/.env/.git/actuator asset returns unmasked sensitive config.",
                "Confirm target application relies on JWT/session auth susceptible to secret reuse.",
            ],
        )

    # 18) CRLF Header Injection + Session / Cache / Redirect / Host -> Session Fixation, Cache Poisoning or Split
    has_crlf_fixation_or_split = bool({"crlf_set_cookie_injection", "crlf_response_splitting_confirmed"} & ids)
    if "crlf-injection" in cats and (
        has_crlf_fixation_or_split
        or ({"session", "web-cache-poisoning", "open-redirect", "xss", "host-header-injection", "cookies"} & cats)
    ):
        _add(
            fid="chain_crlf_session_cache_escalation",
            title="Attack Chain: CRLF Header Injection + Session/Cache/Redirect -> Response Splitting & Session Fixation",
            severity=Severity.CRITICAL.value,
            confidence=Confidence.HIGH.value,
            components=["crlf-injection", "set-cookie/cache/redirect"],
            pred=lambda f: f.category in (
                "crlf-injection", "session", "web-cache-poisoning", "open-redirect", "xss", "host-header-injection", "cookies"
            ),
            notes="Confirmed CRLF header/cookie/body injection paired with session handling, redirects, Host reflection, or shared caching enables session fixation, redirect hijacking, or poisoned cached XSS.",
            steps=[
                "Confirm benign `X-Janus-CRLF` / `Set-Cookie` / `Location` CRLF injection (or Unicode `%E5%98%8D%E5%98%8A`) against negative control.",
                "Pair header/cookie injection with session fixation, redirect diversion, or double-CRLF cached response splitting.",
            ],
        )

    # 19) Subdomain Takeover + Parent Domain Cookie Scope -> Cross-Subdomain Session Hijack
    has_parent_cookie_takeover = any(
        f.category == "subdomain-takeover"
        and bool((f.evidence or {}).get("shared_parent_cookie_domains"))
        for f in actionable
    )
    if has_parent_cookie_takeover or ("subdomain-takeover" in cats and "session" in cats):
        _add(
            fid="chain_takeover_cookie_session_hijack",
            title="Attack Chain: Subdomain Takeover + Broad Parent Cookie Scope -> Cross-Origin Session Hijack",
            severity=Severity.CRITICAL.value,
            confidence=Confidence.HIGH.value,
            components=["subdomain-takeover", "broad-cookie-scope"],
            pred=lambda f: f.category in ("subdomain-takeover", "session"),
            notes="Claimable subdomain shares parent Domain session cookies, enabling cookie tossing or session hijack.",
            steps=[
                "Verify unclaimed third-party DNS/CNAME signature on target subdomain.",
                "Confirm root application sets session cookies with parent `Domain=.root` scope.",
            ],
        )

    # 20) Exposed Production SourceMap + Access-Control / Mass-Assignment -> Hidden Privileged API Abuse
    if "secrets_exposed_sourcemap" in ids and ({"access-control", "mass-assignment", "graphql"} & cats):
        _add(
            fid="chain_sourcemap_hidden_api_escalation",
            title="Attack Chain: Exposed Source Map + Weak API Authz -> Privileged Internal Route Exploitation",
            severity=Severity.HIGH.value,
            confidence=Confidence.HIGH.value,
            components=["secrets_exposed_sourcemap", "access-control/mass-assignment"],
            pred=lambda f: f.id == "secrets_exposed_sourcemap" or f.category in ("access-control", "mass-assignment", "graphql"),
            notes="Exposed client source maps reveal hidden endpoints/fields alongside verified authorization gaps.",
            steps=[
                "Recover first-party internal routes and parameters from publicly exposed `.js.map`.",
                "Exercise recovered endpoints against confirmed weak access-control / mass-assignment checks.",
            ],
        )

    # 21) SSRF + Cloud Asset / Exposed Configs -> Cloud Infrastructure & Credential Pivot
    if "ssrf" in cats and ("secrets-exposure" in cats or "cloud_bucket_public_listing" in ids):
        _add(
            fid="chain_ssrf_cloud_asset_pivot",
            title="Attack Chain: Server-Side Request Forgery + Cloud Asset/Secret Surface -> Infrastructure Pivot",
            severity=Severity.CRITICAL.value,
            confidence=Confidence.MEDIUM.value,
            components=["ssrf", "secrets-exposure/cloud"],
            pred=lambda f: f.category in ("ssrf", "secrets-exposure"),
            notes="Confirmed SSRF paired with exposed cloud infrastructure/config clues elevates backend pivot risk.",
            steps=[
                "Confirm server-side outbound fetch via verified SSRF parameter/header.",
                "Correlate discovered cloud asset URLs and exposed configs to audit internal access exposure.",
            ],
        )

    # 22) Second-Order Stored SQLi/SSTI or SVG XXE + Auth/Privilege Surface -> Persistent Takeover
    has_second_order_or_upload_xxe = bool(
        {"sqli_second_order_confirmed", "ssti_second_order_confirmed", "file_upload_svg_xxe_entity_expansion", "file_upload_zip_slip_surface"} & ids
    )
    if has_second_order_or_upload_xxe and ({"access-control", "file-upload", "jwt", "session"} & cats):
        _add(
            fid="chain_stored_exec_or_upload_takeover",
            title="Attack Chain: Second-Order Injection / Upload XXE-ZipSlip + Auth Surface -> Full Compromise",
            severity=Severity.CRITICAL.value,
            confidence=Confidence.HIGH.value,
            components=["second-order-injection/upload-xxe", "auth-surface"],
            pred=lambda f: f.id in {
                "sqli_second_order_confirmed", "ssti_second_order_confirmed",
                "file_upload_svg_xxe_entity_expansion", "file_upload_zip_slip_surface",
            } or f.category in ("access-control", "jwt", "session"),
            notes="Stored/upload server-side evaluation flaws paired with authenticated workflows allow high-impact privilege escalation.",
            steps=[
                "Trigger stored input or benign archive/SVG upload check to confirm server-side processing.",
                "Correlate downstream read/admin evaluation path across authenticated flows.",
            ],
        )

    # 23) Account-Linking / Auth Bypass + Password Reset Weaknesses -> Persistent ATO
    if "account-linking" in cats and "password-reset" in cats:
        _add(
            fid="chain_account_linking_pwreset_ato",
            title="Attack Chain: Account-Linking Bypass + Password-Reset Weakness -> Persistent Account Takeover",
            severity=Severity.CRITICAL.value,
            confidence=Confidence.HIGH.value,
            components=["account-linking", "password-reset"],
            pred=lambda f: f.category in ("account-linking", "password-reset"),
            notes="Unverified identity linking combined with weak reset token/Host validation provides multiple persistent ATO paths.",
            steps=[
                "Trigger verified account-linking or reset host-poisoning/HPP differential.",
                "Verify attacker attains persistent session control over target identity.",
            ],
        )

    # 24) Web Cache Poisoning + Open Redirect -> Poisoned Edge Redirect Hijack
    if "web-cache-poisoning" in cats and "open-redirect" in cats:
        _add(
            fid="chain_cache_poison_open_redirect",
            title="Attack Chain: Web Cache Poisoning + Open Redirect -> Shared Edge Traffic Hijack",
            severity=Severity.HIGH.value,
            confidence=Confidence.HIGH.value,
            components=["web-cache-poisoning", "open-redirect"],
            pred=lambda f: f.category in ("web-cache-poisoning", "open-redirect"),
            notes="Caching unkeyed/redirected responses redirects subsequent benign visitors off-site.",
            steps=[
                "Send cache-busted request triggering verified open-redirect / unkeyed host response.",
                "Re-request clean URL without injected headers/params to confirm cached redirect delivery.",
            ],
        )

    # 25) Missing Cross-Origin Isolation + XS-Search / Session Surface -> Cross-Origin XS-Leak
    has_xs_oracle = "xs_leak_search_oracle" in ids or (
        ("xs_leak_missing_isolation_headers" in ids or "xs_leak_cross_site_fetch_metadata_ignored" in ids)
        and (
            "clickjacking_auth_page" in ids
            or "weak_samesite" in " ".join(ids)
            or "cookie" in titles
            or "session" in cats
            or "cors" in cats
        )
    )
    if has_xs_oracle:
        xs_ids = {
            "xs_leak_search_oracle", "xs_leak_missing_isolation_headers",
            "xs_leak_cross_site_fetch_metadata_ignored", "clickjacking_auth_page",
        }
        _add(
            fid="chain_xs_leak_cross_origin_oracle",
            title="Attack Chain: Missing Cross-Origin Isolation + Search/Status Oracle -> XS-Search Data Leak",
            severity=Severity.HIGH.value,
            confidence=Confidence.HIGH.value if "xs_leak_search_oracle" in ids else Confidence.MEDIUM.value,
            components=["xs-leak-isolation-gap", "search-status-timing-oracle/session"],
            pred=lambda f: f.id in xs_ids or f.category in ("session", "cors"),
            notes="Lack of COOP/CORP/frame-ancestors/Fetch-Metadata paired with status/size search differentials or weak SameSite enables cross-origin XS-Search inference.",
            steps=[
                "Trigger authenticated hit vs miss state from cross-site context (`Sec-Fetch-Site: cross-site`).",
                "Observe distinct status/size/timing/frame/error oracle unblocked by CORP, COOP, or SameSite cookies.",
            ],
        )

    # 26) Reflected CSS Injection + Downstream Token/CSRF Surface -> Attribute-Selector Exfil / UI Redress
    if "css_injection_reflected" in ids and (
        "csrf" in cats or "xss_dangling_markup" in ids or "weak_csp" in ids or "missing_csp" in ids
    ):
        _add(
            fid="chain_css_injection_data_exfil",
            title="Attack Chain: Reflected CSS Injection + Sensitive Token/Form Surface -> Selector Exfiltration",
            severity=Severity.HIGH.value,
            confidence=Confidence.HIGH.value,
            components=["css_injection_reflected", "sensitive-dom-tokens/weak-csp"],
            pred=lambda f: f.id in ("css_injection_reflected", "xss_dangling_markup", "weak_csp", "missing_csp") or f.category == "csrf",
            notes="Reflected CSS property/selector breakout combined with sensitive tokens or lax CSP allows non-JS attribute-selector exfiltration or UI redressing.",
            steps=[
                "Inject CSS selector breakout (`}` / `--ar:1;`) into style or `.css` surface.",
                "Target sensitive form/CSRF value attributes via CSS selectors or font unicode-range heuristics where style-src permits external imports.",
            ],
        )

    # 27) CSS/LESS Preprocessor Injection + @import (inline) -> Local File Read / SSRF
    has_less_surface = "less_code_injection_error" in ids or "css_injection_reflected" in ids
    has_less_exec = bool({"path_traversal_less_import_lfi", "ssrf_less_import_oob"} & ids) or (
        has_less_surface and bool({"path-traversal", "ssrf"} & cats)
    )
    if has_less_exec:
        _add(
            fid="chain_less_injection_lfi_ssrf",
            title="Attack Chain: CSS/LESS Preprocessor Injection + @import (inline) -> LFI / SSRF",
            severity=Severity.CRITICAL.value,
            confidence=Confidence.HIGH.value,
            components=["css/less-stylesheet-injection", "less-import-lfi/ssrf"],
            pred=lambda f: f.id in {
                "css_injection_reflected", "less_code_injection_error",
                "path_traversal_less_import_lfi", "ssrf_less_import_oob",
            } or f.category in ("path-traversal", "ssrf"),
            notes="Server-side LESS preprocessing combines stylesheet injection with `@import (inline)` arbitrary file read and outbound SSRF.",
            steps=[
                "Break out of stylesheet declaration/block via `;` or `}`.",
                "Verify LESS `@import (inline)` file read (`path_traversal_less_import_lfi`) or OOB callback (`ssrf_less_import_oob`).",
            ],
        )

    # 28) SSRF + CRLF Injection -> Internal Plain-Text Protocol Smuggling (Redis / Memcached / SMTP)
    if "ssrf" in cats and "crlf-injection" in cats:
        _add(
            fid="chain_ssrf_crlf_protocol_smuggling",
            title="Attack Chain: SSRF + CRLF Injection -> Internal Text-Protocol Smuggling",
            severity=Severity.CRITICAL.value,
            confidence=Confidence.HIGH.value,
            components=["ssrf", "crlf-injection"],
            pred=lambda f: f.category in ("ssrf", "crlf-injection"),
            notes="Verified SSRF combined with CRLF newline injection lets HTTP fetch clients smuggle raw commands into internal line-delimited services (Redis, Memcached, SMTP, HTTP/1.1).",
            steps=[
                "Confirm server-side outbound URL fetch via OOB callback or `.invalid` DNS error leak.",
                "Combine URL/header CRLF (`%0d%0a` / `%E5%98%8D%E5%98%8A`) with the SSRF sink in an authorized lab to verify newline smuggling boundaries.",
            ],
        )

    # 29) Command Surface / Argument Injection + Authz / Upload / Traversal / Secrets -> RCE & Host Compromise
    has_active_cmd = bool({
        "command_injection_echo_confirmed",
        "command_injection_filter_bypass",
        "command_injection_argument_flag",
        "command_injection_time_blind",
        "command_injection_oob_confirmed",
    } & ids)
    if "command-surface" in cats and (
        has_active_cmd or bool({"access-control", "file-upload", "path-traversal", "secrets-exposure", "ssrf"} & cats)
    ):
        _add(
            fid="chain_command_surface_rce_escalation",
            title="Attack Chain: OS Command / Argument Injection + Weak Boundary -> Remote Code Execution",
            severity=Severity.CRITICAL.value,
            confidence=Confidence.HIGH.value if has_active_cmd else Confidence.MEDIUM.value,
            components=["command-surface", "authz/upload/traversal"],
            pred=lambda f: f.category in ("command-surface", "access-control", "file-upload", "path-traversal", "secrets-exposure", "ssrf"),
            notes="Verified OS command/argument execution or subprocess trace paired with weak access control, file write, or leaked config escalates cleanly to host-level RCE.",
            steps=[
                "Confirm evaluated command/flag differential (`ar7k9z_cmd9x`, `4341`, timing control, OOB lookup, or CLI `--help`) at the target parameter.",
                "Verify privileged access bypass, upload path, or secret disclosure compounding host execution impact.",
            ],
        )

    # 30) CSPT + Web Cache Deception -> Custom-Header Account Takeover (Zere Technique)
    has_cspt_cache_proof = "cspt_cache_deception_ato" in ids or "web_cache_deception" in ids
    has_cspt_custom_auth = any(
        f.category == "cspt" and bool((f.evidence or {}).get("attaches_auth_headers"))
        for f in actionable
    )
    if ("cspt" in cats and ({"web-cache-poisoning", "session", "jwt", "cors", "access-control"} & cats or has_cspt_cache_proof or has_cspt_custom_auth)) and (
        "web-cache-poisoning" in cats or has_cspt_cache_proof
    ):
        _add(
            fid="chain_cspt_cache_deception_ato",
            title="Attack Chain: CSPT + Web Cache Deception -> Custom-Header Account Takeover",
            severity=Severity.CRITICAL.value,
            confidence=Confidence.HIGH.value,
            components=["cspt", "web-cache-deception"],
            pred=lambda f: f.category in ("cspt", "web-cache-poisoning", "session", "jwt", "cors", "access-control"),
            notes="Client-Side Path Traversal coerces victim's browser `fetch`/`axios` (with ambient/custom auth headers like `X-Auth-Token`/`Authorization`) to hit a cache-deception `.css`/delimiter URL readable unauthenticated.",
            steps=[
                "Confirm CSPT path traversal in client `fetch`/`axios` sink (especially with JS-attached `Authorization`/`X-Auth-Token` or `Cookie`).",
                "Verify traversal-normalized static URL (`..%2f{token_ep}.css`, `/assets/..%2f...`) caches authenticated output and serves it unauthenticated.",
            ],
        )

    # 31) CSPT -> CSRF / Upload Gadget / Open Redirect / XSS (CSPT2CSRF / CSPT2ATO)
    if "cspt" in cats and ({"csrf", "file-upload", "open-redirect", "xss"} & cats):
        _add(
            fid="chain_cspt_to_csrf_xss_redirect_takeover",
            title="Attack Chain: Client-Side Path Traversal (CSPT) + CSRF/Upload/Redirect/XSS -> On-Site ATO",
            severity=Severity.CRITICAL.value,
            confidence=Confidence.HIGH.value,
            components=["cspt", "csrf/upload/redirect/xss"],
            pred=lambda f: f.category in ("cspt", "csrf", "file-upload", "open-redirect", "xss"),
            notes="CSPT bypasses SameSite cookie boundaries by initiating same-origin authenticated requests via dot-segment path diversion or uploaded JSON/config gadgets.",
            steps=[
                "Confirm unencoded dot-segment traversal into `fetch`/`axios`/XHR or uploaded JSON/config field.",
                "Divert client request onto state-changing CSRF endpoint, open-redirect bounce, or client DOM-XSS source.",
            ],
        )

    # 32) Dynamic Composite Attack Graph: catch any unenumerated multi-stage combination
    entry_cats = cats & {"http-smuggling", "cors", "csrf", "websocket", "open-redirect", "crlf-injection", "cspt"}
    core_cats = cats & {"injection-sqli-nosqli", "nosqli", "ssti", "xxe", "deserialization", "business-logic"}
    exfil_cats = cats & {"access-control", "mass-assignment", "path-traversal", "ssrf", "web-cache-poisoning", "xss", "prototype-pollution", "secrets-exposure", "cspt"}
    if not chains and entry_cats and core_cats and exfil_cats:
        combo = [sorted(entry_cats)[0], sorted(core_cats)[0], sorted(exfil_cats)[0]]
        _add(
            fid=f"chain_composite_{'_'.join(c.replace('-', '_') for c in combo)}",
            title=f"Composite Attack Chain: {' -> '.join(combo)}",
            severity=Severity.CRITICAL.value,
            confidence=Confidence.HIGH.value,
            components=combo,
            pred=lambda f: f.category in set(combo),
            notes="Dynamic graph synthesized a 3-stage verified primitive path bridging entry, core execution, and escalation.",
            steps=[f"Exercise verified `{c}` finding and verify downstream impact across `{' -> '.join(combo)}`." for c in combo],
        )

    return chains
