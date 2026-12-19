import { afterEach, describe, expect, it, vi } from "vitest";
import { parseBlockedPageParams } from "../src/url.js";

async function loadHandleGoBack(options: {
  historyLength: number;
  handled: boolean;
  rejectSendMessage?: boolean;
}) {
  vi.resetModules();

  const historyGo = vi.fn();
  const historyBack = vi.fn();
  const windowClose = vi.fn();
  const sendMessage = options.rejectSendMessage
    ? vi.fn(async () => {
        throw new Error("background unavailable");
      })
    : vi.fn(async () => ({ handled: options.handled }));

  vi.stubGlobal("document", {
    addEventListener: vi.fn(),
  });
  vi.stubGlobal("window", {
    location: { search: "" },
    history: {
      length: options.historyLength,
      go: historyGo,
      back: historyBack,
    },
    close: windowClose,
  });
  vi.stubGlobal("chrome", {
    runtime: {
      sendMessage,
    },
  });

  const mod = await import("../src/blocked.js");
  return {
    handleGoBack: mod.handleGoBack,
    sendMessage,
    historyGo,
    historyBack,
    windowClose,
  };
}

describe("blocked page go back", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("parses url, blocks, and committed query parameters", () => {
    expect(
      parseBlockedPageParams("?url=https%3A%2F%2Fx.com%2F&blocks=Focus%2C+Social&committed=1"),
    ).toEqual({
      url: "https://x.com/",
      blocks: ["Focus", "Social"],
      committed: true,
    });

    expect(parseBlockedPageParams("?url=https%3A%2F%2Fx.com%2F")).toEqual({
      url: "https://x.com/",
      blocks: [],
      committed: false,
    });
  });

  it("stops after background handles go_back in one click", async () => {
    const { handleGoBack, sendMessage, historyGo, historyBack, windowClose } =
      await loadHandleGoBack({ historyLength: 4, handled: true });

    await handleGoBack("https://x.com/", true);

    expect(sendMessage).toHaveBeenCalledWith({
      type: "go_back",
      blockedUrl: "https://x.com/",
    });
    expect(historyGo).not.toHaveBeenCalled();
    expect(historyBack).not.toHaveBeenCalled();
    expect(windowClose).not.toHaveBeenCalled();
  });

  it("falls back to history.go(-2) when committed=1 and history.length > 2", async () => {
    const { handleGoBack, historyGo, historyBack, windowClose } = await loadHandleGoBack({
      historyLength: 3,
      handled: false,
    });

    await handleGoBack("https://x.com/", true);

    expect(historyGo).toHaveBeenCalledWith(-2);
    expect(historyBack).not.toHaveBeenCalled();
    expect(windowClose).not.toHaveBeenCalled();
  });

  it("falls back to window.close() when committed=1 and history.length <= 2", async () => {
    const { handleGoBack, historyGo, historyBack, windowClose } = await loadHandleGoBack({
      historyLength: 2,
      handled: false,
    });

    await handleGoBack("https://x.com/", true);

    expect(windowClose).toHaveBeenCalledTimes(1);
    expect(historyGo).not.toHaveBeenCalled();
    expect(historyBack).not.toHaveBeenCalled();
  });

  it("falls back to history.back() when committed=false and history.length > 1", async () => {
    const { handleGoBack, historyGo, historyBack, windowClose } = await loadHandleGoBack({
      historyLength: 2,
      handled: false,
    });

    await handleGoBack("https://x.com/", false);

    expect(historyBack).toHaveBeenCalledTimes(1);
    expect(historyGo).not.toHaveBeenCalled();
    expect(windowClose).not.toHaveBeenCalled();
  });
});
