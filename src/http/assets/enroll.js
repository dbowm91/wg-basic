"use strict";
(() => {
  const status = document.getElementById("status");
  const link = document.getElementById("download");
  const steps = document.getElementById("import-steps");
  const qrNote = document.getElementById("qr-note");
  const token = new URLSearchParams(location.hash.slice(1)).get("token");
  history.replaceState(null, "", location.pathname);
  if (!token || !/^[A-Za-z0-9_-]{43}$/.test(token)) { status.textContent = "This enrollment link is invalid or unavailable."; return; }
  const match = /^\/enroll\/([0-9a-f-]{36})$/.exec(location.pathname);
  if (!match) { status.textContent = "This enrollment link is invalid or unavailable."; return; }
  const capability = match[1];
  addEventListener("pagehide", () => { document.body.replaceChildren(); }, { once: true });
  fetch(`/api/v1/enroll/${capability}/consume`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ token }), credentials: "same-origin", cache: "no-store", referrerPolicy: "no-referrer" })
    .then(async (response) => { if (!response.ok) throw new Error(); return response.text(); })
    .then((config) => {
      const url = URL.createObjectURL(new Blob([config], { type: "text/plain" }));
      link.href = url;
      link.download = "wireguard.conf";
      link.hidden = false;
      if (steps) steps.hidden = false;
      if (qrNote) qrNote.hidden = false;
      status.textContent = "Ready. Download, then import in WireGuard on this phone.";
    })
    .catch(() => { status.textContent = "This enrollment link is invalid or unavailable."; });
})();
