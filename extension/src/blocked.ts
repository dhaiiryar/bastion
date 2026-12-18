function initBlockedPage(): void {
  const params = new URLSearchParams(window.location.search);
  const blockedUrl = params.get("url") ?? "";
  const rawBlocks = params.get("blocks") ?? "";

  const urlElement = document.getElementById("blocked-url");
  const blocksList = document.getElementById("blocked-rules");
  const goBackButton = document.getElementById("go-back-btn");

  if (urlElement) {
    urlElement.textContent = blockedUrl || "Unknown URL";
  }

  if (blocksList) {
    blocksList.replaceChildren();
    const blockNames = rawBlocks
      .split(",")
      .map((name) => name.trim())
      .filter((name) => name.length > 0);

    if (blockNames.length === 0) {
      const fallbackTag = document.createElement("span");
      fallbackTag.className = "rule-pill";
      fallbackTag.textContent = "Active Bastion Block";
      blocksList.appendChild(fallbackTag);
    } else {
      for (const name of blockNames) {
        const tag = document.createElement("span");
        tag.className = "rule-pill";
        tag.textContent = name;
        blocksList.appendChild(tag);
      }
    }
  }

  if (goBackButton) {
    goBackButton.addEventListener("click", () => {
      if (window.history.length > 1) {
        window.history.back();
      } else {
        window.close();
      }
    });
  }
}

document.addEventListener("DOMContentLoaded", initBlockedPage);
