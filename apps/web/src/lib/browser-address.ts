export type BrowserAddress =
  | { kind: "web"; href: string; secure: boolean }
  | { kind: "iilp"; canonical: string; name: string }
  | { kind: "invalid"; reason: string };

const CONTROL_OR_SPACE = /[\u0000-\u0020\u007f]/;

export function parseBrowserAddress(input: string): BrowserAddress {
  const value = input.trim();
  if (!value) return { kind: "invalid", reason: "Enter a web address or IILP name." };
  if (CONTROL_CHARACTERS.test(value)) {
    return { kind: "invalid", reason: "Addresses cannot contain spaces or control characters." };
  }

  if (/^iilp:\/\//i.test(value)) {
    try {
      const parsed = new URL(value);
      if (parsed.username || parsed.password || parsed.port || parsed.search || parsed.hash) {
        return { kind: "invalid", reason: "IILP addresses cannot contain credentials, ports, queries or fragments." };
      }
      if (parsed.hostname.toLowerCase() !== "infilink") {
        return { kind: "invalid", reason: "Use the iilp://infilink/<name> address format." };
      }
      const name = parsed.pathname.replace(/^\/+|\/+$/g, "");
      if (!name || name.includes("/") || !/^[a-z0-9][a-z0-9._-]{0,62}$/i.test(name)) {
        return { kind: "invalid", reason: "The IILP name is missing or invalid." };
      }
      return { kind: "iilp", canonical: `iilp://infilink/${name.toLowerCase()}`, name: name.toLowerCase() };
    } catch {
      return { kind: "invalid", reason: "The IILP address could not be parsed." };
    }
  }

  const candidate = /^[a-z][a-z0-9+.-]*:\/\//i.test(value)
    ? value
    : value.includes(".") || value === "localhost"
      ? `https://${value}`
      : `https://duckduckgo.com/?q=${encodeURIComponent(value)}`;

  try {
    const parsed = new URL(candidate);
    if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
      return { kind: "invalid", reason: "Only HTTP, HTTPS and IILP addresses are supported." };
    }
    if (parsed.username || parsed.password) {
      return { kind: "invalid", reason: "Addresses containing embedded credentials are blocked." };
    }
    if (!parsed.hostname) return { kind: "invalid", reason: "The web address has no hostname." };
    return { kind: "web", href: parsed.toString(), secure: parsed.protocol === "https:" };
  } catch {
    return { kind: "invalid", reason: "Enter a valid web address or search phrase." };
  }
}
