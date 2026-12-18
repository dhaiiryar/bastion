import { describe, expect, it } from "vitest";
import { buildBlockedPageUrl, extractHostname, shouldCheckUrl } from "../src/url.js";

describe("shouldCheckUrl", () => {
  it("accepts http and https URLs", () => {
    expect(shouldCheckUrl("http://example.com")).toBe(true);
    expect(shouldCheckUrl("https://example.com/watch?v=123#section")).toBe(true);
    expect(shouldCheckUrl("HTTPS://SUB.DOMAIN.EXAMPLE/path")).toBe(true);
  });

  it("rejects browser internal and non-web schemes", () => {
    const ignored = [
      "chrome://settings",
      "chrome-extension://bahldbmnikijppohkddifjndcknjmdol/blocked.html",
      "moz-extension://12345678-1234-1234-1234-1234567890ab/blocked.html",
      "about:blank",
      "about:config",
      "edge://settings",
      "brave://rewards",
      "vivaldi://settings",
      "file:///etc/hosts",
      "data:text/html,<h1>Hi</h1>",
      "blob:https://example.com/550e8400-e29b-41d4-a716-446655440000",
    ];
    for (const url of ignored) {
      expect(shouldCheckUrl(url)).toBe(false);
    }
  });

  it("rejects empty and malformed URLs", () => {
    expect(shouldCheckUrl("")).toBe(false);
    expect(shouldCheckUrl("not a url")).toBe(false);
    expect(shouldCheckUrl("example.com")).toBe(false);
  });
});

describe("buildBlockedPageUrl", () => {
  it("encodes blocked URL and matched block names as query parameters", () => {
    const blocked = buildBlockedPageUrl(
      "chrome-extension://bahldbmnikijppohkddifjndcknjmdol/",
      "https://reddit.com/r/rust?sort=top&t=week",
      ["Focus Mode", "Social Media"],
    );

    const parsed = new URL(blocked);
    expect(parsed.protocol).toBe("chrome-extension:");
    expect(parsed.host).toBe("bahldbmnikijppohkddifjndcknjmdol");
    expect(parsed.pathname).toBe("/blocked.html");
    expect(parsed.searchParams.get("url")).toBe("https://reddit.com/r/rust?sort=top&t=week");
    expect(parsed.searchParams.get("blocks")).toBe("Focus Mode,Social Media");
  });

  it("handles base URLs without a trailing slash", () => {
    const blocked = buildBlockedPageUrl(
      "moz-extension://abcdef",
      "https://example.com",
      ["Work"],
    );

    const parsed = new URL(blocked);
    expect(parsed.pathname).toBe("/blocked.html");
    expect(parsed.searchParams.get("url")).toBe("https://example.com");
    expect(parsed.searchParams.get("blocks")).toBe("Work");
  });
});

describe("extractHostname", () => {
  it("extracts normalized lowercase hostnames for http and https URLs", () => {
    expect(extractHostname("http://example.com")).toBe("example.com");
    expect(extractHostname("https://Example.COM:8443/path?a=1#frag")).toBe("example.com");
    expect(extractHostname("https://www.YouTube.com/shorts/abc")).toBe("www.youtube.com");
    expect(extractHostname("https://sub.domain.example./foo")).toBe("sub.domain.example");
  });

  it("returns null for non-http(s) schemes, empty hosts, and invalid URLs", () => {
    const ignored = [
      "",
      "not a url",
      "example.com",
      "http://",
      "https://",
      "chrome://settings",
      "chrome-extension://bahldbmnikijppohkddifjndcknjmdol/blocked.html",
      "moz-extension://12345678-1234-1234-1234-1234567890ab/blocked.html",
      "about:blank",
      "file:///etc/hosts",
      "data:text/html,<h1>Hi</h1>",
    ];
    for (const url of ignored) {
      expect(extractHostname(url)).toBeNull();
    }
  });
});
