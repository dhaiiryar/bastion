import { afterEach, describe, expect, it, vi } from "vitest";
import type { AndroidExtensionState } from "../src/types.js";

interface FakeElement {
  tagName: string;
  id: string;
  className: string;
  textContent: string;
  value: string;
  hidden: boolean;
  children: FakeElement[];
  appendChild: (child: FakeElement) => FakeElement;
}

function createFakeElement(tagName: string, id = ""): FakeElement {
  const el: FakeElement = {
    tagName,
    id,
    className: "",
    textContent: "",
    value: "",
    hidden: false,
    children: [],
    appendChild(child: FakeElement) {
      el.children.push(child);
      return child;
    },
  };
  return el;
}

async function loadAndroidPopup() {
  vi.resetModules();
  const elements = new Map<string, FakeElement>();
  for (const id of [
    "connection-badge",
    "web-blocks-value",
    "active-blocks-value",
    "vpn-status-value",
    "last-heartbeat-value",
    "bridge-port-input",
    "private-browsing-notice",
    "fallback-notice",
    "pair-section",
    "repair-toggle-btn",
    "allowances-section",
    "allowances-list",
    "error-box",
    "unpair-btn",
    "ping-btn",
  ]) {
    elements.set(id, createFakeElement("div", id));
  }
  const portEl = elements.get("bridge-port-input");
  if (portEl) {
    portEl.value = "47831";
  }

  vi.stubGlobal("document", {
    addEventListener: vi.fn(),
    getElementById: (id: string) => elements.get(id) ?? null,
    createElement: (tag: string) => createFakeElement(tag),
  });
  vi.stubGlobal("chrome", {
    runtime: { sendMessage: vi.fn() },
  });

  const mod = await import("../src/popup-android.js");
  return { mod, elements };
}

function baseAndroidState(
  overrides: Partial<AndroidExtensionState> = {},
): AndroidExtensionState {
  return {
    profileId: "p-1",
    paired: false,
    bridgePort: 47831,
    connected: false,
    activeWebBlocks: false,
    lastHeartbeatAt: null,
    lastError: null,
    nextHeartbeatSecs: 5,
    daemonVersion: null,
    activeBlockCount: null,
    lockedBlockCount: null,
    allowances: [],
    privateBrowsingAllowed: false,
    vpnRunning: null,
    accessibilityActive: null,
    authFailed: false,
    originRejected: false,
    ...overrides,
  };
}

describe("popup-android rendering and fallback notices", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("shows unpaired state, private browsing notice, and fallback notice before pairing", async () => {
    const { mod, elements } = await loadAndroidPopup();
    mod.renderAndroidState(baseAndroidState());

    expect(elements.get("connection-badge")?.textContent).toBe("Not paired");
    expect(elements.get("private-browsing-notice")?.hidden).toBe(false);
    expect(elements.get("fallback-notice")?.hidden).toBe(false);
    expect(elements.get("fallback-notice")?.textContent).toContain("Not paired yet");
    expect(elements.get("unpair-btn")?.hidden).toBe(true);
    expect(elements.get("ping-btn")?.hidden).toBe(true);
    expect(elements.get("bridge-port-input")?.value).toBe("47831");
  });

  it("shows custom saved port, hides pairing form behind Re-pair when connected, and renders allowances safely", async () => {
    const { mod, elements } = await loadAndroidPopup();
    mod.renderAndroidState(
      baseAndroidState({
        paired: true,
        connected: true,
        bridgePort: 48000,
        activeWebBlocks: true,
        activeBlockCount: 2,
        lockedBlockCount: 1,
        vpnRunning: true,
        privateBrowsingAllowed: true,
        allowances: [
          {
            block_id: "b1",
            block_name: "YouTube <script>",
            date: "2026-12-30",
            daily_limit_secs: 900,
            used_secs: 600,
            remaining_secs: 300,
            exhausted: false,
          },
        ],
      }),
    );

    expect(elements.get("connection-badge")?.textContent).toBe("Connected");
    expect(elements.get("bridge-port-input")?.value).toBe("48000");
    expect(elements.get("pair-section")?.hidden).toBe(true);
    expect(elements.get("repair-toggle-btn")?.hidden).toBe(false);
    expect(elements.get("private-browsing-notice")?.hidden).toBe(true);
    expect(elements.get("fallback-notice")?.hidden).toBe(true);
    expect(elements.get("vpn-status-value")?.textContent).toBe("Active");
    expect(elements.get("unpair-btn")?.hidden).toBe(false);
    expect(elements.get("ping-btn")?.hidden).toBe(false);
    expect(elements.get("allowances-list")?.children[0]?.children[0]?.textContent).toBe(
      "YouTube <script>",
    );
  });

  it("renders distinct badges and keeps pairing form open for auth rejected and origin blocked states", async () => {
    const { mod, elements } = await loadAndroidPopup();
    mod.renderAndroidState(
      baseAndroidState({
        paired: true,
        authFailed: true,
        lastError: "Token rejected",
      }),
    );
    expect(elements.get("connection-badge")?.textContent).toBe("Auth rejected");
    expect(elements.get("pair-section")?.hidden).toBe(false);
    expect(elements.get("repair-toggle-btn")?.hidden).toBe(true);
    expect(elements.get("fallback-notice")?.hidden).toBe(false);
    expect(elements.get("error-box")?.textContent).toBe("Token rejected");

    mod.renderAndroidState(
      baseAndroidState({
        paired: true,
        originRejected: true,
        lastError: "Origin mismatch",
      }),
    );
    expect(elements.get("connection-badge")?.textContent).toBe("Origin blocked");
    expect(elements.get("pair-section")?.hidden).toBe(false);
    expect(elements.get("fallback-notice")?.hidden).toBe(false);
  });
});
