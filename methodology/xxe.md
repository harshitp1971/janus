# XML External Entity (XXE) & DTD Processing — deep

> Sources: OWASP XXE Prevention Cheat Sheet, PortSwigger XXE Academy, HackTricks (xxe). Tools: **httpx**, **nuclei**, Burp Collaborator / **interactsh**. Janus: `checks/detectors/xxe.py` + `ssrf_surface` (XXE → SSRF OOB).

## What
An XML parser with external DTD/entity resolution enabled lets attacker-controlled entities read local files, perform SSRF, exfiltrate data out-of-band, or exhaust memory. Modern exposure is rarely a raw `<?xml>` body — it hides in SAML assertions, SOAP envelopes, SVG/DOCX/XLSX/PPTX uploads (all ZIP+XML), RSS/sitemaps, and JSON endpoints that also accept XML when the `Content-Type` is switched.

## Where to look
- `application/xml`, `text/xml`, `application/soap+xml`, SAML `SAMLResponse`, and `.svg` / `.xml` / `.docx` / `.xlsx` / `.pptx` (XML-inside-zip) uploads.
- JSON APIs: resend the same request with `Content-Type: application/xml` and an XML body — many stacks wire up both parsers.

## Variants / advanced techniques
1. **In-band file read** — internal entity referencing `file:///etc/passwd` reflected in the response.
2. **Blind / OOB (parameter entities)** — when output isn't reflected, host an external DTD on the collaborator: a parameter entity reads a file and appends it to an OOB URL (exfiltration over DNS/HTTP).
3. **Error-based exfiltration** — nest a parameter entity into a non-existent path so the parse-error message embeds the file contents.
4. **XInclude** — when you can't control the DOCTYPE (your data lands inside an existing document), inject `<xi:include href="file://…"/>` or `href="http://oob"`.
5. **SVG & Office XXE** — inline DTD inside an uploaded SVG, or inside `word/document.xml` of a DOCX/XLSX zip.
6. **XXE → SSRF** — external entity aimed at internal services or cloud metadata (coordinate with `ssrf`; IMDSv2 needs a token header).
7. **Protocol/wrapper tricks** — `php://filter/convert.base64-encode/resource=…` to exfiltrate source/binary; `jar:` / `netdoc:` on Java.
8. **Billion Laughs / quadratic blowup** — recursive entity expansion DoS (test only where DoS is explicitly in scope; Janus does not fire this).

## Methodology
1. Passively flag XML parser traces (`SAXParseException`, `lxml.etree`, `SimpleXMLElement`, `DocumentBuilder`).
2. Probe a benign internal-entity canary (`<!DOCTYPE t [<!ENTITY e "ar7k9z_xxe_ok">]><root>&e;</root>`) and check whether the canary evaluates in output.
3. On JSON endpoints, re-send with `Content-Type: application/xml` plus the canary to detect dual parsers.
4. For blind targets with authorized OOB, reference an external parameter-entity DTD on the collaborator and correlate DNS/HTTP callbacks.
5. For upload surfaces, embed an inline DTD in an SVG/DOCX and submit; watch for entity evaluation or OOB.
6. Where reflection is blocked, fall back to error-based exfiltration via a malformed parameter-entity path.

## Signals
Internal-entity canary evaluates in the response; OOB DNS/HTTP callback from the target's XML parser; a parse-error message leaks file contents; a JSON endpoint accepts XML and resolves entities.

## Fix
Disable DTDs and external entities entirely (`disallow-doctype-decl=true`, `FEATURE_SECURE_PROCESSING`, `defusedxml`, `libxml_set_external_entity_loader(null)`, `LIBXML_NONET`). Reject `application/xml` on JSON-only endpoints, sanitize/flatten uploaded SVG/Office XML, and never echo parser errors to the client.
