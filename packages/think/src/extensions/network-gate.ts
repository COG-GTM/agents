/**
 * NetworkGateLoopback — a WorkerEntrypoint that filters outbound requests
 * from extension Workers against an operator-configured host allowlist.
 *
 * Users must re-export this class from their worker entry point alongside
 * HostBridgeLoopback:
 *
 * ```typescript
 * export { HostBridgeLoopback, NetworkGateLoopback } from "@cloudflare/think/extensions";
 * ```
 *
 * @experimental The API surface may change before stabilizing.
 */

import { WorkerEntrypoint } from "cloudflare:workers";

export type NetworkGateLoopbackProps = {
  allowedHosts: string[];
};

function looksLikeHostname(hostname: string): boolean {
  if (
    !hostname ||
    hostname.length > 253 ||
    hostname.includes(":")
  )
    return false;
  return hostname.split(".").every((label) => {
    return (
      label.length > 0 &&
      label.length <= 63 &&
      /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/i.test(label)
    );
  });
}

/**
 * Normalize a manifest or policy network entry to a hostname.
 * Schemes, userinfo, ports, paths, and a trailing dot are ignored.
 */
export function normalizeAllowedHost(entry: string): string | null {
  const value = entry.trim().toLowerCase();
  if (!value || /\s/.test(value)) return null;

  const withoutScheme = value.replace(/^https?:\/\//, "");
  const hasWildcard = withoutScheme.startsWith("*.");
  const hostEntry = hasWildcard ? withoutScheme.slice(2) : withoutScheme;
  if (hostEntry.includes("*")) return null;
  if (withoutScheme.includes("://")) return null;

  let hostname: string;
  try {
    hostname = new URL(`http://${hostEntry}`).hostname
      .toLowerCase()
      .replace(/\.$/, "");
  } catch {
    return null;
  }

  if (!looksLikeHostname(hostname)) return null;
  return hasWildcard ? `*.${hostname}` : hostname;
}

/** Normalize, discard invalid entries, and deduplicate host patterns. */
export function normalizeAllowedHosts(entries: string[] | undefined): string[] {
  return [
    ...new Set(
      (entries ?? []).flatMap((entry) => {
        const normalized = normalizeAllowedHost(entry);
        return normalized ? [normalized] : [];
      })
    )
  ];
}

/**
 * Return whether a hostname matches one of the normalized allowlist entries.
 * Wildcards match strict subdomains, not the wildcard's apex hostname.
 */
export function isHostAllowed(
  hostname: string,
  allowedHosts: string[]
): boolean {
  const normalizedHostname = hostname.toLowerCase().replace(/\.$/, "");
  for (const allowedHost of allowedHosts) {
    const normalizedAllowedHost = allowedHost
      .toLowerCase()
      .replace(/\.$/, "");
    if (normalizedAllowedHost.startsWith("*.")) {
      const suffix = normalizedAllowedHost.slice(1);
      if (
        normalizedHostname.endsWith(suffix) &&
        normalizedHostname !== suffix.slice(1)
      ) {
        return true;
      }
    } else if (normalizedHostname === normalizedAllowedHost) {
      return true;
    }
  }
  return false;
}

export class NetworkGateLoopback extends WorkerEntrypoint<
  Record<string, unknown>,
  NetworkGateLoopbackProps
> {
  async fetch(request: Request): Promise<Response> {
    let url: URL;
    try {
      url = new URL(request.url);
    } catch {
      return new Response("Extension network allowlist blocked invalid URL", {
        status: 400
      });
    }

    const allowedHosts = this.ctx.props?.allowedHosts ?? [];
    if (
      (url.protocol !== "http:" && url.protocol !== "https:") ||
      !isHostAllowed(url.hostname, allowedHosts)
    ) {
      return new Response(
        `Extension network allowlist blocked host "${url.hostname}"`,
        { status: 403 }
      );
    }

    return fetch(request);
  }
}
