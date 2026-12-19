export function shouldCheckUrl(url: string): boolean {
  if (!url) {
    return false;
  }
  try {
    const parsed = new URL(url);
    return parsed.protocol === "http:" || parsed.protocol === "https:";
  } catch {
    return false;
  }
}

export function extractHostname(rawUrl: string): string | null {
  if (!rawUrl) {
    return null;
  }
  try {
    const parsed = new URL(rawUrl);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      return null;
    }
    const hostname = parsed.hostname.toLowerCase().replace(/\.+$/, "");
    return hostname.length > 0 ? hostname : null;
  } catch {
    return null;
  }
}

export interface BlockedPageParams {
  url: string;
  blocks: string[];
  committed: boolean;
}

export function buildBlockedPageUrl(
  extensionBaseUrl: string,
  blockedUrl: string,
  blockNames: string[],
  committed = false,
): string {
  const normalizedBase = extensionBaseUrl.endsWith("/")
    ? extensionBaseUrl
    : `${extensionBaseUrl}/`;
  const target = new URL("blocked.html", normalizedBase);
  target.searchParams.set("url", blockedUrl);
  target.searchParams.set("blocks", blockNames.join(","));
  if (committed) {
    target.searchParams.set("committed", "1");
  }
  return target.toString();
}

export function parseBlockedPageParams(search: string): BlockedPageParams {
  const params = new URLSearchParams(search);
  const url = params.get("url") ?? "";
  const rawBlocks = params.get("blocks") ?? "";
  const blocks = rawBlocks
    .split(",")
    .map((name) => name.trim())
    .filter((name) => name.length > 0);
  const committed = params.get("committed") === "1";
  return { url, blocks, committed };
}
