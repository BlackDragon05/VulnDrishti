/* VulnDrishti minimal progressive enhancement script */
(function () {
  "use strict";

  const scanStatusNode = document.querySelector("[data-live-scan-id]");
  if (!scanStatusNode) {
    return;
  }

  const scanId = scanStatusNode.getAttribute("data-live-scan-id");
  const currentStatus = scanStatusNode.getAttribute("data-scan-status");
  if (!["queued", "running", "pending", "cancelling"].includes(currentStatus)) {
    return;
  }

  const progressFill = document.getElementById("scan-progress-fill");
  const progressText = document.getElementById("scan-progress-text");
  const pagesNode = document.getElementById("scan-pages-crawled");
  const requestsNode = document.getElementById("scan-requests-sent");
  const statusBadge = document.getElementById("scan-status-badge");

  const pollInterval = setInterval(async () => {
    try {
      const resp = await fetch(`/api/v1/scans/${scanId}`, {
        headers: { Accept: "application/json" },
      });
      if (!resp.ok) {
        return;
      }
      const data = await resp.json();
      if (progressFill) progressFill.style.width = `${data.progress}%`;
      if (progressText) progressText.textContent = `${data.progress}%`;
      if (pagesNode) pagesNode.textContent = String(data.pages_crawled);
      if (requestsNode) requestsNode.textContent = String(data.requests_sent);
      if (statusBadge) statusBadge.textContent = data.status;

      if (!["queued", "running", "pending", "cancelling"].includes(data.status)) {
        clearInterval(pollInterval);
        window.location.reload();
      }
    } catch (_err) {
      // Non-fatal polling retry on transient failure.
    }
  }, 2000);
})();
