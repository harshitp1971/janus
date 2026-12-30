const api = (typeof browser !== "undefined") ? browser : chrome;
const BRIDGE = "http://127.0.0.1:8099/ingest";

document.getElementById("btn").addEventListener("click", async () => {
  const status = document.getElementById("status");
  status.textContent = "Capturing…";
  try {
    // 1. ask the content script to read the page's client-side state
    const tabs = await api.tabs.query({ active: true, currentWindow: true });
    const resp = await api.tabs.sendMessage(tabs[0].id, { action: "capture" });
    if (!resp || !resp.ok) {
      status.textContent = "Couldn't read page: " +
        ((resp && resp.error) || "reload the page, then retry");
      return;
    }
    // 2. POST it to the local bridge FROM the popup (extension context -> no
    //    mixed-content block)
    const r = await fetch(BRIDGE, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(resp.snapshot)
    });
    const j = await r.json();
    if (j.accepted) {
      status.textContent = `Sent ✓  (${j.findings} client-side finding(s))`;
      if (j.titles && j.titles.length) status.textContent += "\n\n• " + j.titles.join("\n• ");
    } else {
      status.textContent = `Rejected: ${j.reason}\n(add the host to config/scope.txt)`;
    }
  } catch (e) {
    status.textContent = "Error: " + e + "\n(Is the bridge running?  ./janus start)";
  }
});
