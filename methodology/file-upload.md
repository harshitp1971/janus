# File upload vulnerabilities — deep

> Sources: HackTricks, PortSwigger Web Security Academy (file-upload), OWASP WSTG-BUSL-08 / WSTG-BUSL-09.
> Tools: Burp Suite, **ffuf**, **httpx**, **curl**.
> Janus: `file_upload` (passive serving-header, CSP sandbox, filename & auth audit + benign active validation, magic-byte/re-encoding, double-extension, traversal canonicalization, and IDOR checks).

## What
File upload features become vulnerable when the server trusts client-supplied `filename`,
`Content-Type`, or naive extension checks, skips magic-byte decoding and image re-encoding,
serves uploaded content inline on the main application origin without `Content-Disposition: attachment`,
`X-Content-Type-Options: nosniff`, and isolating `Content-Security-Policy` (`sandbox`), or fails
to canonicalize filenames and enforce authorization on served URLs.

## Validation & Misconfiguration Categories
1. **Extension Allowlist & Double-Extension Bypasses (`file_upload_ct_mismatch_accepted`, `file_upload_double_ext_accepted`):**
   - Trusting multipart `Content-Type` headers without matching the file extension or bytes, or checking substring/first-extension prefixes (e.g., rejecting `.txt` while accepting `.png.txt`).
2. **Magic-Byte Verification & Re-encoding Gaps (`file_upload_no_magic_bytes`, `file_upload_magic_header_only_no_reencode`):**
   - Accepting arbitrary plain-text bytes under image extensions (`.png`), or checking only the leading header magic bytes without decoding and re-encoding images to strip trailing data.
3. **Unsafe Serving Headers & Origin/CSP Isolation (`file_upload_inline_svg_html`, `file_upload_missing_nosniff`, `file_upload_missing_origin_isolation`, `file_upload_inline_svg_risk`):**
   - Serving `.svg`, `.html`, `.xml`, or user files inline on the main origin without `Content-Disposition: attachment`, `X-Content-Type-Options: nosniff`, and isolating `Content-Security-Policy: default-src 'none'; sandbox`.
4. **Filename Retention & Path Traversal Canonicalization (`file_upload_filename_preserved`, `file_upload_traversal_filename`, `file_upload_traversal_filename_reflected`):**
   - Retaining client-controlled filenames or unnormalized `../` segments rather than discarding them for randomized server-side UUIDs.
5. **Upload Access Control & BOLA/IDOR (`file_upload_unauthenticated_surface`, `file_upload_idor`):**
   - Unauthenticated uploads accepted on authenticated apps or private uploaded file URLs readable cross-user by User B.

## Methodology
1. **Map the upload surface and auth posture:** Identify `multipart/form-data` endpoints, filename retention, and unauthenticated upload routes.
2. **Audit serving headers passively and live:** Inspect `Content-Type`, `Content-Disposition: attachment`, `X-Content-Type-Options: nosniff`, and `Content-Security-Policy` (`sandbox` / `default-src 'none'`) on uploaded file URLs.
3. **Probe validation boundaries with strictly benign inputs:** Compare mismatched `Content-Type` (`ar7k9z_check.txt` as `image/png`), non-image `.png` bytes vs benign PNG-header + ASCII marker round-trip re-encoding, differential double-extension (`.png.txt`), inert zero-script SVG acceptance, and benign `sub/../norm.txt` canonicalization.
4. **Verify post-upload authorization (BOLA/IDOR):** Replay uploaded file URLs (both captured GETs and upload JSON URLs) as User B via 3-way diffing.

## Signals
Upload endpoint accepts plain text as `.png` or retains trailing bytes after image upload; rejects `.txt` yet accepts `.png.txt`; preserves unnormalized `../` filename segments; serves SVG/HTML/XML inline on the app origin without `Content-Disposition: attachment` or `CSP: sandbox`; User B accesses User A's uploaded file URL (`200`).

## Remediation
Enforce strict terminal extension allowlists; decode and re-encode images cleanly into fresh raster buffers; generate server-side random UUID filenames ignoring client paths; serve user uploads from an isolated sandbox domain with `Content-Disposition: attachment`, `X-Content-Type-Options: nosniff`, and `Content-Security-Policy: default-src 'none'; sandbox`; require session authentication and per-owner authorization on file access.
