// Janus content script — PASSIVE until the toolbar button is clicked.
// It ONLY reads client-side state (fragment, localStorage/sessionStorage, DOM)
// and hands it back to the popup, which does the localhost POST. Keeping the
// network call out of the page context avoids HTTPS->HTTP mixed-content blocks.

function gather() {
  const ls = {}, ss = {};
  try { for (let i = 0; i < localStorage.length; i++) { const k = localStorage.key(i); ls[k] = localStorage.getItem(k); } } catch (e) {}
  try { for (let i = 0; i < sessionStorage.length; i++) { const k = sessionStorage.key(i); ss[k] = sessionStorage.getItem(k); } } catch (e) {}
  const forms = [...document.forms].map(f => ({
    action: f.action, method: f.method,
    inputs: [...f.elements].map(el => ({ name: el.name, type: el.type }))
  }));
  const inlineScripts = [...document.scripts]
    .filter(s => !s.src && s.textContent)
    .map(s => s.textContent.slice(0, 4000))
    .join("\n")
    .slice(0, 16000);
  const metaCsp = [...document.querySelectorAll('meta[http-equiv]')].filter(
    m => (m.getAttribute('http-equiv') || '').toLowerCase() === 'content-security-policy'
  ).map(m => m.getAttribute('content') || '').filter(Boolean);
  const unsafeLinks = [];
  for (const el of document.querySelectorAll('[href],[src],[action],[formaction],iframe[srcdoc]')) {
    if (unsafeLinks.length >= 25) break;
    if (el.tagName === 'IFRAME' && el.hasAttribute('srcdoc')) {
      unsafeLinks.push({ tag: 'iframe', attr: 'srcdoc', value: (el.getAttribute('srcdoc') || '').slice(0, 160) });
      continue;
    }
    for (const attr of ['href', 'src', 'action', 'formaction']) {
      const val = (el.getAttribute(attr) || '').trim();
      if (/^(javascript|data\s*:\s*text\/html|vbscript)\s*:/i.test(val)) {
        unsafeLinks.push({ tag: el.tagName.toLowerCase(), attr, value: val.slice(0, 160) });
      }
    }
  }
  const frameworks = [];
  if (window.angular || document.querySelector('[ng-app],[ng-controller]')) frameworks.push('angularjs');
  if (window.__VUE__ || document.querySelector('[data-v-],[v-html]')) frameworks.push('vue');
  if (document.querySelector('[data-reactroot]') || window.__REACT_DEVTOOLS_GLOBAL_HOOK__) frameworks.push('react');
  const ssrHydration = [];
  for (const id of ['__NEXT_DATA__', '__NUXT_DATA__']) {
    const el = document.getElementById(id);
    if (el && el.outerHTML) ssrHydration.push(el.outerHTML.slice(0, 12000));
  }
  const resources = [];
  try {
    if (window.performance && performance.getEntriesByType) {
      for (const e of performance.getEntriesByType('resource').slice(0, 80)) {
        if (e.name) resources.push({ name: e.name, initiatorType: e.initiatorType || '' });
      }
    }
  } catch (e) {}
  return {
    url: location.href,
    host: location.host,
    title: document.title,
    fragment: location.hash,
    cookies: document.cookie,            // non-HttpOnly only
    localStorage: ls,
    sessionStorage: ss,
    forms: forms,
    dom_sample: document.documentElement.innerHTML.slice(0, 20000),
    ssr_hydration: ssrHydration,
    resources: resources,
    inline_scripts: inlineScripts,
    scripts: [...document.scripts].map(s => s.src).filter(Boolean).slice(0, 50),
    meta_csp: metaCsp,
    unsafe_links: unsafeLinks,
    frameworks: frameworks,
    trusted_types: typeof window.trustedTypes !== 'undefined'
  };
}

const api = (typeof browser !== "undefined") ? browser : chrome;

api.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (msg && msg.action === "capture") {
    try { sendResponse({ ok: true, snapshot: gather() }); }
    catch (e) { sendResponse({ ok: false, error: String(e) }); }
  }
});
