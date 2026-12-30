# Wordlists — curated best-of (for future engagements)

What's bundled in this repo vs. what to pull on demand. Rule: bundle the small,
high-signal lists; reference (don't commit) the multi-MB/GB ones.

## Bundled here (`config/payloads/`)

| File | Used by | Source |
|---|---|---|
| `jwt_secrets.txt` (~104k) | `checks/detectors/jwt_crack.py` | curated common + [wallarm/jwt-secrets](https://github.com/wallarm/jwt-secrets) — common secrets first for fast hits, then the full list. Cracked PortSwigger `secret1` ✓ |
| `directories.txt` (317) | content discovery (`ffuf`); forced-browsing reference | curated high-signal (admin/auth/api/vcs/config/backup/actuator) — distilled from SecLists `common.txt`/`raft`, Assetnote, dirsearch; common/high-signal first |

## Reference — pull on demand (keep OUT of git; too large)

Fetch into `config/payloads/_installed/` (gitignored) or point tools at them.

### JWT / secrets
- https://github.com/wallarm/jwt-secrets — JWT HMAC secrets (already merged above)

### Subdomains (recon / `recon` + dnsx brute)
- https://github.com/danielmiessler/SecLists → `Discovery/DNS/subdomains-top1million-110000.txt`
- https://github.com/n0kovo/n0kovo_subdomains → `n0kovo_subdomains_huge.txt` (modern, high-hit)
- Prefer **passive** (crt.sh/certspotter/OTX) first; brute only to fill gaps.

### Content / directories (`ffuf`)
- **Bundled:** `directories.txt` (317 high-signal hidden dirs/files) — try first:
  `ffuf -w config/payloads/directories.txt -u https://TARGET/FUZZ`.
- SecLists → `Discovery/Web-Content/raft-medium-directories.txt` (~30k, thorough default),
  `raft-large-directories.txt` (exhaustive), `common.txt` (4,751, quick)
- https://github.com/orwagodfather/wordlist ; https://wordlists.assetnote.io/ — modern web-content

### Parameters (`arjun` / param mining)
- https://github.com/s0md3v/Arjun → `db/*` (ships with arjun)
- SecLists → `Discovery/Web-Content/burp-parameter-names.txt`

### Passwords (login brute — only where authorized + no lockout)
- SecLists → `Passwords/Leaked-Databases/rockyou-75.txt` (trimmed), `Common-Credentials/10-million-password-list-top-1000.txt`

### Payloads by class
- XSS: https://github.com/payloadbox/xss-payload-list ; SecLists `Fuzzing/XSS/`
- SQLi: SecLists `Fuzzing/SQLi/` ; sqlmap tamper scripts
- SSRF: https://github.com/swisskyrepo/PayloadsAllTheThings → `Server Side Request Forgery/`
- LFI/traversal: SecLists `Fuzzing/LFI/`
- PayloadsAllTheThings (everything): https://github.com/swisskyrepo/PayloadsAllTheThings

## Discipline
- Common/high-signal entries FIRST so real hits land in seconds (see jwt_secrets.txt ordering).
- Respect the engagement: rate-limit brute, never on OTP/login where it causes lockout
  unless the brief allows OTP-control testing.
