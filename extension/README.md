# Janus Firefox Extension

Gives Janus eyes **inside** your Firefox — reads the client-side state the proxy can't
see (the `#access_token=...` URL fragment, `localStorage` / `sessionStorage`, rendered DOM)
and sends it to Janus on localhost. **Button-triggered, localhost-only, scope-gated.**

## Why it exists
In OAuth **implicit flow** the token arrives in the URL **fragment** (`#...`), which the
browser never sends to the server — so mitmproxy can't log it. Tokens also live in
`localStorage`. This extension reads them directly from the page.

## Load it (temporary, dev)
1. Start the bridge:  `./janus bridge`   (listens on 127.0.0.1:8099)
2. Firefox → `about:debugging#/runtime/this-firefox` → **Load Temporary Add-on…**
3. Select `extension/manifest.json` from this project.
4. An **Janus** button appears in the toolbar.

## Use it
- Browse to an **in-scope** page (host must be in `config/scope.txt`).
- Click the **Janus** button → **Capture this page**.
- The page's DOM/storage/fragment is sent to the bridge, which stores it in the run dir and
  prints any client-side findings (tokens in fragment/storage, JWTs exposed to JS, etc.).
- Include them in a report:  `./janus analyze <run_dir> --passive`

## Privacy / safety
- Nothing is sent until you click. Data goes **only** to `http://127.0.0.1:8099`.
- Out-of-scope hosts are rejected by the bridge and never stored.
- It reads only what page JS can already read (HttpOnly cookies stay invisible).
- "Load Temporary Add-on" unloads on Firefox restart — reload it when you need it.
