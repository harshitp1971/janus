# Firefox — one-time setup, then daily is 2 steps

Goal: configure a **dedicated testing profile** once. Your **normal Firefox stays untouched**
(no proxy, no risk to personal browsing). Daily you just open the testing profile and run one
command.

---

## ONE-TIME SETUP (do this once)

### 1. Create the pre-configured profile
```bash
./setup-firefox-profile.sh
```
This makes a Firefox profile named **janus** at `~/.janus-firefox` with the proxy
(127.0.0.1:8080) already set and localhost excluded. Nothing else on your Mac changes.

### 2. Start Janus (proxy + bridge, one command)
```bash
./janus start
```

### 3. Open the testing profile
```bash
/Applications/Firefox.app/Contents/MacOS/firefox -P janus -no-remote &
```
(First time, Firefox may show a profile window — pick **janus**.)

### 4. Trust the proxy certificate (inside the janus profile)
- Visit **http://mitm.it** → click **Firefox** → open the downloaded cert →
  **Settings → Privacy & Security → Certificates → View Certificates → Import** →
  tick *"Trust this CA to identify websites"* → OK.
- Done once — it persists in this profile forever.

### 5. Load the extension (inside the janus profile)
- Go to **about:debugging#/runtime/this-firefox** → **Load Temporary Add-on…** →
  pick `extension/manifest.json` (or `janus-extension.xpi`).
- The **Janus** button appears in the toolbar.

> On stable Firefox a temporary add-on unloads when Firefox **quits**. If you keep the testing
> profile open between sessions it stays loaded. For a truly permanent install, sign the
> `.xpi` via AMO self-distribution, or use Firefox Developer/ESR edition (the profile already
> sets `xpinstall.signatures.required=false`, which those editions honor).

---

## DAILY ROUTINE (2 steps)

```bash
# 1. start capture + bridge
./janus start
```
```bash
# 2. open the testing profile (keep it open across days to avoid reloading the extension)
/Applications/Firefox.app/Contents/MacOS/firefox -P janus -no-remote &
```

Then just browse your in-scope target. Click the **Janus** button on any page to grab its
DOM/storage/fragment. When done, **Ctrl-C** the `start` command, then:

```bash
./janus analyze runs/<timestamp> --passive      # zero traffic to target
# or:  ./janus analyze runs/<timestamp> --target https://<host>   (active checks)
```

### Make it even shorter (optional alias)
Add to your `~/.zshrc`:
```bash
alias ar-ff='/Applications/Firefox.app/Contents/MacOS/firefox -P janus -no-remote &'
alias ar-start='cd ~/Janus && ./janus start'
```
Then daily: `ar-start` in one terminal, `ar-ff` once.

---

## Notes
- **Scope first:** fill `config/scope.txt` — the bridge rejects out-of-scope pages.
- **Switching off:** your normal Firefox never had the proxy, so nothing to undo there.
- **Two accounts (IDOR):** run a second `./janus start --port 8081 --user B --run-dir <same>`
  and a second profile proxied to 8081 — or just test single-user for most OAuth work.
