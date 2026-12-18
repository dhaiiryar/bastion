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

export function buildBlockedPageUrl(
  extensionBaseUrl: string,
  blockedUrl: string,
  blockNames: string[],
): string {
  const normalizedBase = extensionBaseUrl.endsWith("/")
    ? extensionBaseUrl
    : `${extensionBaseUrl}/`;
  const target = new URL("blocked.html", normalizedBase);
  target.searchParams.set("url", blockedUrl);
  target.searchParams.set("blocks", blockNames.join(","));
  return target.toString();
}
