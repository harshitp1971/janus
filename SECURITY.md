# Security Policy

Janus is an **offensive** security testing tool. This policy covers
vulnerabilities in **Janus itself** — not in systems you test with it.

## Reporting a vulnerability in Janus

If you find a security issue in Janus (for example a scope-gate bypass, an
audit-log gap, unsafe handling of captured data, or code execution triggered by
a crafted target response), please report it **privately**:

- Open a [GitHub Security Advisory](../../security/advisories/new) (preferred), or
- contact the repository owner (see the commit history / repo profile).

Please include a description, the affected version or commit, and a minimal
reproduction. Allow reasonable time for a fix before any public disclosure.

## Responsible use

Run Janus only against targets you are authorized to test — your own
applications, the bundled offline labs, CTF targets, or bug-bounty programs
whose policy permits automated testing. The scope gate (`core/scope.py`), the
engagement allowlist (`core/engagement.py`), rate limiting (`core/ratelimit.py`),
and the audit log (`core/audit.py`) exist to keep activity lawful and
attributable — do not disable or circumvent them. See the README's
[Legal / Authorized Use](README.md#legal--authorized-use) section.

## Handling captured data

Run artifacts under `runs/` can contain cookies, tokens, and target response
bodies. They are git-ignored by default. **Never** commit `runs/`, `*.mitm`,
a real `config/scope.txt`, or a real `config/engagement.yaml` to a public
repository.
