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
