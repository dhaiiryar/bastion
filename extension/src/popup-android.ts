import { DEFAULT_BRIDGE_PORT, isValidBridgePort } from "./loopback.js";
import type {
  AndroidExtensionState,
  AndroidPopupMessage,
  AndroidPopupResponse,
} from "./types.js";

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

let portDirty = false;
let repairFormOpen = false;

export function resetPopupUiStateForTest(): void {
  portDirty = false;
  repairFormOpen = false;
}

export function renderAndroidState(state: AndroidExtensionState): void {
  const connectionBadge = document.getElementById("connection-badge");
  const webBlocksValue = document.getElementById("web-blocks-value");
  const activeCountValue = document.getElementById("active-blocks-value");
  const vpnStatusValue = document.getElementById("vpn-status-value");
  const lastHeartbeatValue = document.getElementById("last-heartbeat-value");
  const portInput = document.getElementById("bridge-port-input") as HTMLInputElement | null;
  const privateNotice = document.getElementById("private-browsing-notice");
  const fallbackNotice = document.getElementById("fallback-notice");
  const pairSection = document.getElementById("pair-section");
  const repairToggleBtn = document.getElementById("repair-toggle-btn") as HTMLButtonElement | null;
  const allowancesSection = document.getElementById("allowances-section");
  const allowancesList = document.getElementById("allowances-list");
  const errorBox = document.getElementById("error-box");
  const unpairBtn = document.getElementById("unpair-btn") as HTMLButtonElement | null;
  const pingBtn = document.getElementById("ping-btn") as HTMLButtonElement | null;

  if (connectionBadge) {
    if (!state.paired) {
      connectionBadge.textContent = "Not paired";
      connectionBadge.className = "status-badge status-disconnected";
    } else if (state.authFailed) {
      connectionBadge.textContent = "Auth rejected";
      connectionBadge.className = "status-badge status-disconnected";
    } else if (state.originRejected) {
      connectionBadge.textContent = "Origin blocked";
      connectionBadge.className = "status-badge status-disconnected";
    } else if (state.connected) {
      connectionBadge.textContent = "Connected";
      connectionBadge.className = "status-badge status-connected";
    } else {
      connectionBadge.textContent = "Disconnected";
      connectionBadge.className = "status-badge status-disconnected";
    }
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

  if (vpnStatusValue) {
    if (state.vpnRunning === null) {
      vpnStatusValue.textContent = "—";
      vpnStatusValue.className = "metric-value muted";
    } else if (state.vpnRunning) {
      vpnStatusValue.textContent = "Active";
      vpnStatusValue.className = "metric-value ok";
    } else {
      vpnStatusValue.textContent = "Stopped";
      vpnStatusValue.className = "metric-value muted";
    }
  }

  if (lastHeartbeatValue) {
    lastHeartbeatValue.textContent = formatTimestamp(state.lastHeartbeatAt);
  }

  if (portInput && !portDirty) {
    portInput.value = String(state.bridgePort || DEFAULT_BRIDGE_PORT);
  }

  const healthyConnected =
    state.paired && state.connected && !state.authFailed && !state.originRejected;
  if (pairSection) {
    pairSection.hidden = healthyConnected && !repairFormOpen;
  }
  if (repairToggleBtn) {
    repairToggleBtn.hidden = !healthyConnected;
    repairToggleBtn.textContent = repairFormOpen ? "Hide pairing" : "Re-pair";
  }

  if (privateNotice) {
    privateNotice.hidden = state.privateBrowsingAllowed === true;
  }

  if (fallbackNotice) {
    if (!state.paired) {
      fallbackNotice.textContent =
        "Not paired yet. URL-path rules and tab usage reporting stay paused until paired; domain-level DNS blocking still applies if Bastion VPN is active.";
      fallbackNotice.hidden = false;
    } else if (!state.connected || state.authFailed || state.originRejected) {
      fallbackNotice.textContent =
        "Companion bridge is disconnected or rejected. If this extension is disabled or unpaired, only Bastion Android DNS blocking and optional Accessibility remain active.";
      fallbackNotice.hidden = false;
    } else {
      fallbackNotice.hidden = true;
    }
  }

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

  if (unpairBtn) {
    unpairBtn.hidden = !state.paired;
  }

  if (pingBtn) {
    pingBtn.hidden = !state.paired;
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

async function sendAndroidPopupMessage(
  message: AndroidPopupMessage,
): Promise<AndroidPopupResponse> {
  return chrome.runtime.sendMessage<AndroidPopupMessage, AndroidPopupResponse>(message);
}

function showError(message: string): void {
  const errorBox = document.getElementById("error-box");
  if (errorBox) {
    errorBox.textContent = message;
    errorBox.hidden = false;
  }
}

async function loadInitialState(): Promise<void> {
  try {
    const response = await sendAndroidPopupMessage({ type: "get_state" });
    if (response?.state) {
      renderAndroidState(response.state);
    }
  } catch (err) {
    showError(err instanceof Error ? err.message : String(err));
  }
}

async function handlePairSubmit(event: Event): Promise<void> {
  event.preventDefault();
  const portInput = document.getElementById("bridge-port-input") as HTMLInputElement | null;
  const tokenInput = document.getElementById("bridge-token-input") as HTMLInputElement | null;
  const pairBtn = document.getElementById("pair-btn") as HTMLButtonElement | null;

  const port = Number.parseInt(portInput?.value.trim() ?? "", 10);
  const token = tokenInput?.value.trim() ?? "";

  if (!isValidBridgePort(port)) {
    showError("Enter a valid local port from 1024 to 65535.");
    return;
  }
  if (!token) {
    showError("Enter the pairing code shown in Bastion Android.");
    return;
  }

  if (pairBtn) {
    pairBtn.disabled = true;
    pairBtn.textContent = "Pairing...";
  }
  try {
    const response = await sendAndroidPopupMessage({ type: "pair_bridge", port, token });
    if (tokenInput) {
      tokenInput.value = "";
    }
    if (response.ok) {
      portDirty = false;
      repairFormOpen = false;
    }
    if (response?.state) {
      renderAndroidState(response.state);
    }
    if (!response.ok) {
      showError(response.error);
    }
  } catch (err) {
    showError(err instanceof Error ? err.message : String(err));
  } finally {
    if (pairBtn) {
      pairBtn.disabled = false;
      pairBtn.textContent = "Pair with Bastion";
    }
  }
}

document.addEventListener("DOMContentLoaded", () => {
  void loadInitialState();

  const portInput = document.getElementById("bridge-port-input");
  if (portInput) {
    portInput.addEventListener("input", () => {
      portDirty = true;
    });
  }

  const pairForm = document.getElementById("pair-form");
  if (pairForm) {
    pairForm.addEventListener("submit", (event) => {
      void handlePairSubmit(event);
    });
  }

  const repairToggleBtn = document.getElementById("repair-toggle-btn");
  if (repairToggleBtn instanceof HTMLButtonElement) {
    repairToggleBtn.addEventListener("click", () => {
      repairFormOpen = !repairFormOpen;
      const pairSection = document.getElementById("pair-section");
      if (pairSection) {
        pairSection.hidden = !repairFormOpen;
      }
      repairToggleBtn.textContent = repairFormOpen ? "Hide pairing" : "Re-pair";
    });
  }

  const pingBtn = document.getElementById("ping-btn");
  if (pingBtn instanceof HTMLButtonElement) {
    pingBtn.addEventListener("click", () => {
      void (async () => {
        pingBtn.disabled = true;
        pingBtn.textContent = "Checking...";
        try {
          const response = await sendAndroidPopupMessage({ type: "ping_daemon" });
          if (response?.state) {
            renderAndroidState(response.state);
          }
        } catch (err) {
          showError(err instanceof Error ? err.message : String(err));
        } finally {
          pingBtn.disabled = false;
          pingBtn.textContent = "Check connection";
        }
      })();
    });
  }

  const unpairBtn = document.getElementById("unpair-btn");
  if (unpairBtn instanceof HTMLButtonElement) {
    unpairBtn.addEventListener("click", () => {
      void (async () => {
        unpairBtn.disabled = true;
        try {
          const response = await sendAndroidPopupMessage({ type: "unpair_bridge" });
          portDirty = false;
          repairFormOpen = false;
          if (response?.state) {
            renderAndroidState(response.state);
          }
        } catch (err) {
          showError(err instanceof Error ? err.message : String(err));
        } finally {
          unpairBtn.disabled = false;
        }
      })();
    });
  }
});
