# XML External Entity (XXE) & DTD Processing — deep

> Sources: OWASP XXE Prevention Cheat Sheet, PortSwigger XXE Academy. Tools: **httpx**, **nuclei**. Janus: `checks/detectors/xxe.py`.

## What
XML parsers configured with external DTD/entity resolution enabled allow internal entity expansion, SSRF via external DTD URLs, or file disclosure.

## Where to look
- Endpoints accepting `application/xml`, `text/xml`, SOAP envelopes, SAML assertions, and `.svg`/`.xml` file uploads.

## Methodology
1. Monitor responses for leaked XML parser traces (`SAXParseException`, `lxml.etree`, `SimpleXMLElement`).
2. Probe with a benign internal entity (`<!DOCTYPE archeck [<!ENTITY ar_e "ar7k9z_xxe_ok">]><root>&ar_e;</root>`) checking whether `ar7k9z_xxe_ok` evaluates in output.
3. When authorized OOB callbacks are active, send a parameter-entity external DTD reference to `ctx.oob.generate_url("xxe")` and correlate callbacks.

## Signals
- Internal entity canary evaluates cleanly in XML response or OOB HTTP/DNS callback arrives from target parser.

## Fix
- Disable DTDs and external entities completely (`disallow-doctype-decl=true`, `defusedxml`, `LIBXML_NONET`).

