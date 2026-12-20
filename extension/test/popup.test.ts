import { afterEach, describe, expect, it, vi } from "vitest";
import type { ExtensionState } from "../src/types.js";

interface FakeElement {
  tagName: string;
  id: string;
  className: string;
  textContent: string;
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
    hidden: false,
    children: [],
    appendChild(child: FakeElement) {
      el.children.push(child);
      return child;
    },
  };
  return el;
}

async function loadPopupModule() {
  vi.resetModules();

  const elements = new Map<string, FakeElement>();
  for (const id of [
    "connection-badge",
    "web-blocks-value",
    "active-blocks-value",
    "daemon-version-value",
    "last-heartbeat-value",
    "allowances-section",
    "allowances-list",
    "error-box",
  ]) {
    elements.set(id, createFakeElement("div", id));
  }

  vi.stubGlobal("document", {
    addEventListener: vi.fn(),
    getElementById: (id: string) => elements.get(id) ?? null,
    createElement: (tag: string) => createFakeElement(tag),
  });
  vi.stubGlobal("chrome", {
    runtime: {
      sendMessage: vi.fn(),
    },
  });

  const mod = await import("../src/popup.js");
  return { mod, elements };
}

function baseState(overrides: Partial<ExtensionState> = {}): ExtensionState {
  return {
    profileId: "profile-1",
    connected: true,
    activeWebBlocks: false,
    lastHeartbeatAt: "2026-12-20T11:00:00Z",
    lastError: null,
    nextHeartbeatSecs: 5,
    daemonVersion: "0.1.0",
    activeBlockCount: 1,
    lockedBlockCount: 0,
    allowances: [],
    ...overrides,
  };
}

describe("popup allowances rendering", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("formats remaining time accurately", async () => {
    const { mod } = await loadPopupModule();
    expect(mod.formatRemainingTime(0, true)).toBe("Exhausted");
    expect(mod.formatRemainingTime(120, true)).toBe("Exhausted");
    expect(mod.formatRemainingTime(0, false)).toBe("Exhausted");
    expect(mod.formatRemainingTime(-10, false)).toBe("Exhausted");
    expect(mod.formatRemainingTime(45, false)).toBe("45s left");
    expect(mod.formatRemainingTime(300, false)).toBe("5m left");
    expect(mod.formatRemainingTime(3600, false)).toBe("1h left");
    expect(mod.formatRemainingTime(5400, false)).toBe("1h 30m left");
  });

  it("hides allowances section when empty", async () => {
    const { mod, elements } = await loadPopupModule();
    mod.renderState(baseState({ allowances: [] }));

    expect(elements.get("allowances-section")?.hidden).toBe(true);
    expect(elements.get("allowances-list")?.children).toHaveLength(0);
  });

  it("renders allowances with color-coded status classes using safe DOM nodes", async () => {
    const { mod, elements } = await loadPopupModule();
    mod.renderState(
      baseState({
        allowances: [
          {
            block_id: "blk-1",
            block_name: "YouTube",
            date: "2026-12-20",
            daily_limit_secs: 3600,
            used_secs: 600,
            remaining_secs: 3000,
            exhausted: false,
          },
          {
            block_id: "blk-2",
            block_name: "Reddit",
            date: "2026-12-20",
            daily_limit_secs: 900,
            used_secs: 600,
            remaining_secs: 300,
            exhausted: false,
          },
          {
            block_id: "blk-3",
            block_name: "X <script>alert(1)</script>",
            date: "2026-12-20",
            daily_limit_secs: 600,
            used_secs: 600,
            remaining_secs: 0,
            exhausted: true,
          },
        ],
      }),
    );

    expect(elements.get("allowances-section")?.hidden).toBe(false);
    const items = elements.get("allowances-list")?.children ?? [];
    expect(items).toHaveLength(3);

    expect(items[0]?.className).toBe("allowance-item");
    expect(items[0]?.children[0]?.textContent).toBe("YouTube");
    expect(items[0]?.children[1]?.className).toBe("allowance-remaining ok");
    expect(items[0]?.children[1]?.textContent).toBe("50m left");

    expect(items[1]?.children[0]?.textContent).toBe("Reddit");
    expect(items[1]?.children[1]?.className).toBe("allowance-remaining warn");
    expect(items[1]?.children[1]?.textContent).toBe("5m left");

    expect(items[2]?.children[0]?.textContent).toBe("X <script>alert(1)</script>");
    expect(items[2]?.children[1]?.className).toBe("allowance-remaining danger");
    expect(items[2]?.children[1]?.textContent).toBe("Exhausted");
  });
});
