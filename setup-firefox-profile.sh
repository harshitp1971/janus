#!/usr/bin/env bash
# Creates a DEDICATED, pre-configured Firefox profile for Janus testing.
# Your normal Firefox stays completely untouched (no proxy, no changes).
# One-time: run this once. Daily: just open the "janus" profile.
set -e

FF="/Applications/Firefox.app/Contents/MacOS/firefox"
PROFILE_DIR="$HOME/.janus-firefox"
PORT="${1:-8080}"

if [ ! -x "$FF" ]; then
  echo "Firefox not found at $FF — install Firefox or edit this script."; exit 1
fi

echo "[ff] creating profile 'janus' at $PROFILE_DIR ..."
"$FF" -CreateProfile "janus $PROFILE_DIR" 2>/dev/null || true
mkdir -p "$PROFILE_DIR"

echo "[ff] writing proxy + trust prefs (user.js) ..."
cat > "$PROFILE_DIR/user.js" <<EOF
// --- Janus testing profile — proxy all traffic through mitmproxy ---
user_pref("network.proxy.type", 1);
user_pref("network.proxy.http", "127.0.0.1");
user_pref("network.proxy.http_port", ${PORT});
user_pref("network.proxy.ssl", "127.0.0.1");
user_pref("network.proxy.ssl_port", ${PORT});
user_pref("network.proxy.share_proxy_settings", true);
// don't proxy localhost, so the extension can reach the bridge directly
user_pref("network.proxy.no_proxies_on", "localhost, 127.0.0.1");
user_pref("network.proxy.allow_hijacking_localhost", true);
// trust CAs from the macOS keychain (incl. mitmproxy CA if added there)
user_pref("security.enterprise_roots.enabled", true);
// quieter testing profile
user_pref("browser.aboutConfig.showWarning", false);
user_pref("datareporting.healthreport.uploadEnabled", false);
user_pref("app.shield.optoutstudies.enabled", false);
EOF

echo ""
echo "[ff] done. Profile is proxied to 127.0.0.1:${PORT}."
echo ""
echo "Next (one-time, inside this profile):"
echo "  1. Start Janus:        ./janus start"
echo "  2. Open the profile:        $FF -P janus -no-remote &"
echo "  3. Trust the proxy CA:      visit http://mitm.it -> Firefox -> import, trust websites"
echo "  4. Load the extension:      about:debugging#/runtime/this-firefox"
echo "                              -> Load Temporary Add-on -> pick extension/manifest.json"
echo ""
echo "After that, daily you only: run './janus start' + open the janus profile."
