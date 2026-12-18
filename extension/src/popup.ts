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

function renderState(state: ExtensionState): void {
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
