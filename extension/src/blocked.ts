import type { GoBackResponse } from "./types.js";
import { parseBlockedPageParams } from "./url.js";

export async function handleGoBack(blockedUrl: string, committed: boolean): Promise<void> {
  try {
    const response = (await chrome.runtime.sendMessage({
      type: "go_back",
      blockedUrl,
    })) as GoBackResponse | undefined;
    if (response?.handled) {
      return;
    }
  } catch {
    // Fall back to browser history if the background worker is unavailable.
  }

  if (committed) {
    if (window.history.length > 2) {
      window.history.go(-2);
    } else {
      window.close();
    }
  } else if (window.history.length > 1) {
    window.history.back();
  } else {
    window.close();
  }
}

function initBlockedPage(): void {
  const params = parseBlockedPageParams(window.location.search);

  const urlElement = document.getElementById("blocked-url");
  const blocksList = document.getElementById("blocked-rules");
  const goBackButton = document.getElementById("go-back-btn");

  if (urlElement) {
    urlElement.textContent = params.url || "Unknown URL";
  }

  if (blocksList) {
    blocksList.replaceChildren();

    if (params.blocks.length === 0) {
      const fallbackTag = document.createElement("span");
      fallbackTag.className = "rule-pill";
      fallbackTag.textContent = "Active Bastion Block";
      blocksList.appendChild(fallbackTag);
    } else {
      for (const name of params.blocks) {
        const tag = document.createElement("span");
        tag.className = "rule-pill";
        tag.textContent = name;
        blocksList.appendChild(tag);
      }
    }
  }

  if (goBackButton) {
    goBackButton.addEventListener("click", () => {
      void handleGoBack(params.url, params.committed);
    });
  }
}

document.addEventListener("DOMContentLoaded", initBlockedPage);
