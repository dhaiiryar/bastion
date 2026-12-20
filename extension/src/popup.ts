import type { ExtensionState, PopupMessage, PopupResponse } from "./types.js";

function formatTimestamp(iso: string | null): string {
  if (!iso) {
    return "Never";
  }
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) {
    return iso;
  }
  return date.toLocaleTimeString([], {
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

export function formatRemainingTime(remainingSecs: number, exhausted: boolean): string {
  if (exhausted || remainingSecs <= 0) {
    return "Exhausted";
  }
  const hours = Math.floor(remainingSecs / 3600);
  const minutes = Math.floor((remainingSecs % 3600) / 60);
  const seconds = remainingSecs % 60;
  if (hours > 0 && minutes > 0) {
    return `${hours}h ${minutes}m left`;
  }
  if (hours > 0) {
    return `${hours}h left`;
  }
  if (minutes > 0) {
    return `${minutes}m left`;
  }
  return `${seconds}s left`;
}

export function renderState(state: ExtensionState): void {
  const connectionBadge = document.getElementById("connection-badge");
  const webBlocksValue = document.getElementById("web-blocks-value");
  const activeCountValue = document.getElementById("active-blocks-value");
  const daemonVersionValue = document.getElementById("daemon-version-value");
  const lastHeartbeatValue = document.getElementById("last-heartbeat-value");
  const errorBox = document.getElementById("error-box");

  if (connectionBadge) {
    connectionBadge.textContent = state.connected ? "Connected" : "Disconnected";
    connectionBadge.className = state.connected
      ? "status-badge status-connected"
      : "status-badge status-disconnected";
  }

  if (webBlocksValue) {
    if (!state.connected) {
      webBlocksValue.textContent = "Unknown";
      webBlocksValue.className = "metric-value muted";
    } else if (state.activeWebBlocks) {
      webBlocksValue.textContent = "Active";
      webBlocksValue.className = "metric-value danger";
    } else {
      webBlocksValue.textContent = "Idle";
      webBlocksValue.className = "metric-value ok";
    }
  }

  if (activeCountValue) {
    if (state.activeBlockCount === null) {
      activeCountValue.textContent = "—";
    } else if (state.lockedBlockCount !== null && state.lockedBlockCount > 0) {
      activeCountValue.textContent = `${state.activeBlockCount} (${state.lockedBlockCount} locked)`;
    } else {
      activeCountValue.textContent = String(state.activeBlockCount);
    }
  }

  if (daemonVersionValue) {
    daemonVersionValue.textContent = state.daemonVersion ?? "—";
  }

  if (lastHeartbeatValue) {
    lastHeartbeatValue.textContent = formatTimestamp(state.lastHeartbeatAt);
  }

  const allowancesSection = document.getElementById("allowances-section");
  const allowancesList = document.getElementById("allowances-list");
  if (allowancesSection && allowancesList) {
    allowancesList.textContent = "";
    const allowances = Array.isArray(state.allowances) ? state.allowances : [];
    if (allowances.length === 0) {
      allowancesSection.hidden = true;
    } else {
      allowancesSection.hidden = false;
      for (const item of allowances) {
        const li = document.createElement("li");
        li.className = "allowance-item";

        const nameSpan = document.createElement("span");
        nameSpan.className = "allowance-name";
        nameSpan.textContent = item.block_name;

        const remainingSpan = document.createElement("span");
        if (item.exhausted || item.remaining_secs <= 0) {
          remainingSpan.className = "allowance-remaining danger";
        } else if (item.remaining_secs <= 300) {
          remainingSpan.className = "allowance-remaining warn";
        } else {
          remainingSpan.className = "allowance-remaining ok";
        }
        remainingSpan.textContent = formatRemainingTime(item.remaining_secs, item.exhausted);

        li.appendChild(nameSpan);
        li.appendChild(remainingSpan);
        allowancesList.appendChild(li);
      }
    }
  }

  if (errorBox) {
    if (state.lastError) {
      errorBox.textContent = state.lastError;
      errorBox.hidden = false;
    } else {
      errorBox.textContent = "";
      errorBox.hidden = true;
    }
  }
}

async function sendPopupMessage(message: PopupMessage): Promise<PopupResponse> {
  return chrome.runtime.sendMessage<PopupMessage, PopupResponse>(message);
}

async function loadInitialState(): Promise<void> {
  try {
    const response = await sendPopupMessage({ type: "get_state" });
    if (response?.state) {
      renderState(response.state);
    }
  } catch (err) {
    const errorBox = document.getElementById("error-box");
    if (errorBox) {
      errorBox.textContent = err instanceof Error ? err.message : String(err);
      errorBox.hidden = false;
    }
  }
}

async function handlePingClick(button: HTMLButtonElement): Promise<void> {
  button.disabled = true;
  button.textContent = "Checking...";
  try {
    const response = await sendPopupMessage({ type: "ping_daemon" });
    if (response?.state) {
      renderState(response.state);
    }
  } catch (err) {
    const errorBox = document.getElementById("error-box");
    if (errorBox) {
      errorBox.textContent = err instanceof Error ? err.message : String(err);
      errorBox.hidden = false;
    }
  } finally {
    button.disabled = false;
    button.textContent = "Ping Daemon";
  }
}

document.addEventListener("DOMContentLoaded", () => {
  void loadInitialState();

  const pingButton = document.getElementById("ping-btn");
  if (pingButton instanceof HTMLButtonElement) {
    pingButton.addEventListener("click", () => {
      void handlePingClick(pingButton);
    });
  }
});
