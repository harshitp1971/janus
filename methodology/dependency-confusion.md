# Dependency Confusion & Package Supply Chain — deep

> Sources: Alex Birsan "Dependency Confusion" (2021), Snyk / Chainguard / SLSA supply-chain guidance, OWASP LLM03 (AI supply chain). Tools: **Janus `recon/js_analyze.py`** (internal package-name discovery), **snync**, **trufflehog**, public registry APIs. Janus: agent/manual-guided (relates to `secrets-exposure` recon) — recon and reporting only, no automated exploit.

## What
A package manager resolves a **public** package in place of a same-named **private/internal** one, so an attacker who registers the unclaimed name on the public registry gets code executed in builds, CI, or developer machines. Root cause is resolver behaviour: pip treats `--index-url` + each `--extra-index-url` as one pool and picks the highest version; npm/yarn can fetch an unscoped internal name from the public registry. Demonstrated in 2021 and seen in real incidents (e.g. the PyTorch `torchtriton` case, 2022). This is the software-supply-chain half of OWASP LLM03 for AI stacks (poisoned SDKs / tool servers / RAG connectors).

## Where internal names leak (recon only)
- `package.json` / `package-lock.json` / `yarn.lock`, `requirements.txt`, `pom.xml`, `*.csproj`, `go.mod` referenced in or bundled with client assets.
- webpack chunk names, source maps, and import paths in JS bundles (`@company/…`, `internal-…`).
- CI config (`.npmrc`, `.yarnrc`, `pip.conf`), Dockerfiles, and error/stack traces naming internal modules.

## Methodology (non-destructive — enumerate and report, never publish)
1. Harvest internal / scoped package names from JS bundles, lockfiles, and source maps (see `secrets-exposure`).
2. For each name, query the public registry (npmjs, PyPI, etc.) to check whether it is **unclaimed** or owned by someone other than the org.
3. Flag the org's scope/namespace (`@org`) if it is **not reserved** on the public registry.
4. Report the exposure as a finding — do **not** publish a package to the name. Proof is the resolvable gap (unclaimed internal name + resolver config that would prefer public), not live execution.
5. Note related risks: typosquats of popular deps, and lockfiles missing integrity hashes.

## Signals
An internal package name referenced by the app is unregistered (or mis-owned) on the public registry; the org's npm scope is unreserved; pip config uses `--extra-index-url` for internal packages; a lockfile lacks integrity hashes.

## Fix
Reserve every internal name and the org scope on the public registries (even as empty placeholders). Pin internal packages to a single trusted source (npm scopes mapped to a registry; pip `--index-url`, not `--extra-index-url`). Require lockfiles with integrity hashes, enable registry/firewall policies that block public fallback for internal names, and verify provenance (SLSA) for critical dependencies.
