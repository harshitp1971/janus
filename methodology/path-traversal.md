# Path Traversal / Arbitrary File Read — deep

> Sources: OWASP WSTG-ATHZ-01, PortSwigger Path Traversal Academy. Tools: **gau**, **httpx**, **nuclei**. Janus: `checks/detectors/path_traversal.py`.

## What
Unvalidated file, template, download, or report parameters concatenated directly onto filesystem paths allow escaping intended base directories via `../` sequences.

## Where to look
- Query and body parameters named `file`, `filepath`, `filename`, `doc`, `download`, `template`, `view`, `page`, `include`, `path`.
- Stack traces leaking `ENOENT`, `FileNotFoundException`, or `open_basedir`.

## Methodology
1. Collect clean baseline responses and send a bogus nonexistent traversal negative control (`../../../../ar_ctrl_nonexistent_9x`).
2. Test across GET query params AND POST JSON/form file/template fields: deep 6-level dot-dot (`../../../../../../etc/passwd`, `/etc/hosts`), URL-encoded (`..%2f`), double-URL-encoded (`..%252f`), non-recursive bypass (`....//`, `..././`), null-byte extension bypass (`%00.png`), direct absolute/file scheme (`/etc/passwd`, `file:///etc/passwd`), Windows (`..\\`, `C:/windows/system32/drivers/etc/hosts`), AND server-side LESS CSS `@import (inline)` LFI probes (`; @import (inline) "/etc/passwd";`, `path_traversal_less_import_lfi`) on CSS/style/theme endpoints.
3. Confirm strictly when authentic OS file markers appear in probe responses without appearing in baseline or negative control.

## Signals
- Confirmed OS file signatures (`root:x:0:0:`, `[fonts]`, `/etc/hosts` localhost dual-stack block, Windows `Microsoft Corp` hosts header) missing from baseline and control responses.

## Fix
- Map file parameters via indirect allowlisted IDs or enforce `os.path.realpath` prefix verification against the canonical upload/template root directory.

