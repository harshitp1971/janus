# Access control: vertical priv-esc, BFLA, mass assignment (deep)

> Sources: OWASP API5/API6:2023, WSTG-ATHZ, PortSwigger access-control labs.
> Janus: `priv_esc`, `mass_assignment`, `bopla`, `api_auth_bypass`. (Horizontal IDOR -> see idor.md.)

## Detection Capabilities
1. **Passive A/B & Recon Privilege Escalation (`priv_esc`):**
   - Flags privileged routes seen in User A capture (`priv_esc`), confirms when User B's passive capture already received `2xx` on the same admin route (`priv_esc_ab_admin_accessible`), surfaces uncaptured `"admin"` recon endpoints (`priv_esc_recon_admin_surface`), and detects client-controlled privilege flags (`?role=`, `is_admin=`, cookies).
2. **Active BFLA & Recon Forced Browsing (`api_auth_bypass`):**
   - Replays User A privileged GET/HEAD routes as User B (`api_bfla`) and unauthenticated (`api_unauth_admin`), plus probes uncaptured recon `"admin"` paths filtered by a soft-404 negative control.
3. **Mass Assignment Schema Correlation (`mass_assignment`, OWASP API6):**
   - Correlates `GET` response model schemas and OpenAPI `body_params` against `POST`/`PUT`/`PATCH` update/create/signup/checkout flows (`mass_assignment`) and escalates mutations that directly transmit high-privilege fields (`mass_assignment_privileged_field_accepted`) without modifying live state.

## Methodology
1. Collect privileged paths from User A/B traffic, `robots.txt`, OpenAPI specs, and JS/SourceMap recon (`attack_surface.json`).
2. Compare A vs B passive access and run active BFLA replays plus soft-404-filtered unauthenticated probes.
3. Correlate mutation endpoints against GET model schemas and request fields for mass assignment surfaces.

## Signals
Low-privilege User B or unauthenticated requests receive `200 OK` on admin/internal paths; requests transmit client role/admin parameters; mutation handlers align with returned privileged model attributes.

## Fix
Enforce deny-by-default server-side role authorization on every admin/internal handler and recon-exposed route; never rely on client role flags or UI hiding; bind input strictly through allowlisted DTOs.
