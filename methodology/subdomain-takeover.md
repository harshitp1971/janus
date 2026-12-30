# Subdomain takeover — deep

> Sources: HackTricks, Can-I-Take-Over-XYZ, PortSwigger, OWASP WSTG-CONF-10.
> Tools: **subzy**, **nuclei** (`takeovers/`), **dnsx**, **subfinder**. Janus: `subdomain_takeover` (passive fingerprints, `dnsx.jsonl` CNAME/NXDOMAIN audit, recon cloud assets, and active scoped probes).

## What
A DNS record (`CNAME`, `A`, or `NS`) on a domain/subdomain points to a deprovisioned or unclaimed
third-party cloud service (e.g., S3, GitHub Pages, Heroku, Azure, Fastly, Shopify, Vercel,
Netlify, Fly.io, DigitalOcean Spaces, Webflow, Help Scout) allowing unauthorized content hosting,
sibling-domain cookie theft (`Domain=.example.com`), CORS bypass, or OAuth `redirect_uri` abuse.

## Detection Layers
1. **Passive Provider Signatures (`subdomain_takeover_fingerprint`):**
   - Match captured HTTP responses against unclaimed error messages across 20+ SaaS/cloud providers.
2. **DNS / Dangling CNAME Audit (`subdomain_dangling_cname_candidate`):**
   - Parse `dnsx.jsonl` records for third-party provider CNAME targets (`s3.amazonaws.com`, `github.io`, `azurewebsites.net`, `vercel.app`, `fly.dev`, etc.) and `NXDOMAIN` / empty A-record dangling states.
3. **Active Scoped Provider Verification (`subdomain_takeover_confirmed`):**
   - Probe in-scope hosts discovered across `FlowStore`, `master_endpoints.json`, `dnsx.jsonl`, and recon `attack_surface.json["tech_profile"]["cloud_assets"]`, enriching findings with parent cookie scope (`Domain=.root`).

## Methodology
1. Gather in-scope subdomains and cloud asset hostnames from captured traffic, recon artifacts, and `dnsx.jsonl`.
2. Check DNS CNAME records for third-party SaaS targets and `NXDOMAIN` states passively.
3. Probe live in-scope hosts cleanly over HTTPS/HTTP (`SafeClient`) and match provider unclaimed fingerprints while noting parent-domain cookie scope exposure.

## Signals
DNS `CNAME` points to a third-party service with `NXDOMAIN` or provider error page (`NoSuchBucket`, `There isn't a GitHub Pages site here.`, `No such app`, `DEPLOYMENT_NOT_FOUND`, `Fastly error: unknown domain`).

## Remediation
Delete DNS records before deprovisioning third-party cloud resources; audit DNS zones continuously for dangling CNAMEs; avoid broad parent-domain cookie `Domain=` scopes and wildcard CORS/OAuth subdomain allowlists.
