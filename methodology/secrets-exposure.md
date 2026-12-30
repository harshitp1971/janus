# Secrets, Source Maps & Cloud Storage Exposure — deep

> Sources: OWASP ASVS V14, PortSwigger (information disclosure), TruffleHog / gitleaks heuristics. Tools: **Janus `recon/js_analyze.py`**, **nuclei** (exposures), **trufflehog** / **gitleaks** (entropy), **git-dumper**, **httpx**. Janus: `checks/detectors/secrets_and_cloud_exposure.py` (`secrets-exposure`).

## What
Secrets and internal structure leak through client-reachable artifacts: JS bundles and their source maps, exposed VCS/config files, verbose framework actuators, and world-readable cloud buckets. The high-value finding is a **live, privileged** credential — or a source map that reveals internal endpoints and logic — not a low-entropy string or a client-public key.

## Where to look
1. **JS & source maps** — `*.js.map`, inline `//# sourceMappingURL=`, webpack `webpackChunk`; reconstruct original source and grep for keys, internal hostnames, and hidden API routes.
2. **Exposed files** — `/.git/HEAD` + `/.git/config` (dump with git-dumper), `/.env`, `/.svn`, `/config.json`, `/appsettings.json`, backups (`~`, `.bak`, `.old`, `.swp`), `/.DS_Store` (directory names).
3. **Framework actuators / debug** — Spring `/actuator/env|heapdump`, `/debug`, Django debug pages, Laravel `/telescope`, GraphQL introspection.
4. **Cloud storage** — referenced `*.s3.amazonaws.com`, `storage.googleapis.com`, `*.blob.core.windows.net`; test unauthenticated listing (`?list-type=2`) and a single object read.
5. **CI/CD & artifacts** — public build logs, prod source maps on the CDN, exposed Swagger/OpenAPI with example tokens.

## Methodology
1. Mine recon JS bundles + source maps (`exposed_secrets`, `exposed_sourcemaps`) with token masking; extract endpoints, hostnames, and key patterns.
2. Probe common exposed paths (`/.git/HEAD`, `/.env`, `/actuator/env`) with soft-404 controls so a catch-all 200 is not reported as a hit.
3. For each referenced bucket, test unauthenticated list + one benign object read; note provider/region.
4. **Verify liveness and privilege** of any candidate key against the provider's cheapest read-only identity call (e.g. `sts:GetCallerIdentity`, `/user`) — never a write. A dead or client-public key (Algolia search-only, Stripe `pk_`, Firebase web config) is not a finding.
5. Correlate leaked creds / source maps into follow-ons: JWT/session forging, internal API discovery, provider-side access (see `jwt`, `access-control`).

## Signals
Source map reconstructs private source/endpoints; `/.git/HEAD` returns a ref; `.env`/actuator leaks a secret; a bucket lists objects unauthenticated; a candidate key authenticates to its provider with real scope.

## Fix
Strip source maps from production (or restrict to an authenticated staging host); block `/.git`, dotfiles, backups, and actuators at the edge; make buckets private with least-privilege IAM and Block Public Access; rotate any exposed secret and move secrets to a vault / CI secret store — never the client bundle.
