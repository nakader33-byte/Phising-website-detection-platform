import dns from 'node:dns/promises';
import net from 'node:net';

export interface SafeUrlValidationResult {
  valid: boolean;
  normalizedUrl?: string;
  parsed?: URL;
  resolvedIps?: string[];
  error?: string;
  blockedForSsrf?: boolean;
}

const BLOCKED_HOSTNAMES = new Set([
  'localhost',
  'localhost.localdomain',
  'ip6-localhost',
  'ip6-loopback',
  'metadata.google.internal',
  'metadata',
  '0.0.0.0',
]);

function ipv4ToInt(ip: string): number | null {
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  let num = 0;
  for (const part of parts) {
    if (!/^\d+$/.test(part)) return null;
    const n = Number(part);
    if (n < 0 || n > 255) return null;
    num = (num << 8) + n;
  }
  return num >>> 0;
}

function inCidr4(ipInt: number, baseIp: string, prefixLen: number): boolean {
  const baseInt = ipv4ToInt(baseIp);
  if (baseInt === null) return false;
  const mask = prefixLen === 0 ? 0 : (~0 << (32 - prefixLen)) >>> 0;
  return (ipInt & mask) === (baseInt & mask);
}

export function isPrivateOrReservedIp(ip: string): boolean {
  const trimmed = ip.trim().toLowerCase();
  const zoneIndex = trimmed.indexOf('%');
  const cleanIp = zoneIndex >= 0 ? trimmed.slice(0, zoneIndex) : trimmed;

  const ipVersion = net.isIP(cleanIp);
  if (ipVersion === 4) {
    const ipInt = ipv4ToInt(cleanIp);
    if (ipInt === null) return true;
    return (
      inCidr4(ipInt, '0.0.0.0', 8) ||
      inCidr4(ipInt, '10.0.0.0', 8) ||
      inCidr4(ipInt, '100.64.0.0', 10) ||
      inCidr4(ipInt, '127.0.0.0', 8) ||
      inCidr4(ipInt, '169.254.0.0', 16) ||
      inCidr4(ipInt, '172.16.0.0', 12) ||
      inCidr4(ipInt, '192.0.0.0', 24) ||
      inCidr4(ipInt, '192.0.2.0', 24) ||
      inCidr4(ipInt, '192.168.0.0', 16) ||
      inCidr4(ipInt, '198.18.0.0', 15) ||
      inCidr4(ipInt, '198.51.100.0', 24) ||
      inCidr4(ipInt, '203.0.113.0', 24) ||
      inCidr4(ipInt, '224.0.0.0', 4) ||
      inCidr4(ipInt, '240.0.0.0', 4)
    );
  }

  if (ipVersion === 6) {
    if (cleanIp === '::' || cleanIp === '::1') return true;
    if (cleanIp.startsWith('::ffff:')) {
      const mappedV4 = cleanIp.slice(7);
      if (net.isIP(mappedV4) === 4) {
        return isPrivateOrReservedIp(mappedV4);
      }
      return true;
    }
    // Unique local (fc00::/7), link-local (fe80::/10), multicast (ff00::/8)
    const firstWord = parseInt(cleanIp.split(':')[0] || '0', 16);
    if (Number.isNaN(firstWord)) return true;
    if ((firstWord & 0xfe00) === 0xfc00) return true;
    if ((firstWord & 0xffc0) === 0xfe80) return true;
    if ((firstWord & 0xff00) === 0xff00) return true;
    return false;
  }

  return true;
}

export function parseAndValidateUrlSyntax(rawInput: string): {
  ok: boolean;
  parsed?: URL;
  normalizedUrl?: string;
  error?: string;
  blockedForSsrf?: boolean;
} {
  const trimmed = (rawInput || '').trim();
  if (!trimmed) {
    return { ok: false, error: 'Please enter a website URL to scan.' };
  }
  if (trimmed.length > 2048) {
    return { ok: false, error: 'URL exceeds the maximum supported length of 2048 characters.' };
  }

  const lower = trimmed.toLowerCase();
  if (
    lower.startsWith('javascript:') ||
    lower.startsWith('data:') ||
    lower.startsWith('vbscript:') ||
    lower.startsWith('file:') ||
    lower.startsWith('ftp:')
  ) {
    return { ok: false, error: 'Only HTTP and HTTPS website URLs are permitted.' };
  }

  const candidate = /^https?:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`;

  let parsed: URL;
  try {
    parsed = new URL(candidate);
  } catch {
    return { ok: false, error: 'Invalid URL format. Example: https://example.com' };
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return { ok: false, error: 'Only HTTP and HTTPS schemes are supported.' };
  }

  const hostname = parsed.hostname.toLowerCase().replace(/\.$/, '');
  if (!hostname || hostname.length > 253) {
    return { ok: false, error: 'Invalid or missing domain hostname.' };
  }

  if (
    BLOCKED_HOSTNAMES.has(hostname) ||
    hostname.endsWith('.local') ||
    hostname.endsWith('.internal') ||
    hostname.endsWith('.localhost') ||
    hostname.endsWith('.arpa')
  ) {
    return {
      ok: false,
      blockedForSsrf: true,
      error: 'Internal, loopback, and local network hostnames are blocked for security.',
    };
  }

  const cleanHost = hostname.startsWith('[') && hostname.endsWith(']')
    ? hostname.slice(1, -1)
    : hostname;

  if (net.isIP(cleanHost) !== 0 && isPrivateOrReservedIp(cleanHost)) {
    return {
      ok: false,
      blockedForSsrf: true,
      error: 'Private, loopback, and reserved IP ranges cannot be probed.',
    };
  }

  // Require at least one dot for domain names unless it is a valid public IP literal
  if (net.isIP(cleanHost) === 0 && !hostname.includes('.')) {
    return { ok: false, error: 'Please provide a fully qualified domain name (e.g., example.com).' };
  }

  return { ok: true, parsed, normalizedUrl: parsed.toString() };
}

export async function resolveAndVerifyPublicHost(hostname: string): Promise<{
  safe: boolean;
  ips: string[];
  error?: string;
}> {
  const cleanHost = hostname.toLowerCase().replace(/^\[|\]$/g, '').replace(/\.$/, '');

  if (net.isIP(cleanHost) !== 0) {
    if (isPrivateOrReservedIp(cleanHost)) {
      return { safe: false, ips: [], error: 'Target IP address is private or reserved.' };
    }
    return { safe: true, ips: [cleanHost] };
  }

  try {
    const records = await Promise.race([
      dns.lookup(cleanHost, { all: true, verbatim: true }),
      new Promise<never>((_, reject) =>
        setTimeout(() => reject(new Error('DNS lookup timed out')), 3000)
      ),
    ]);

    const ips = records.map((r) => r.address);
    if (ips.length === 0) {
      return { safe: false, ips: [], error: 'Domain did not resolve to any IP address.' };
    }

    for (const ip of ips) {
      if (isPrivateOrReservedIp(ip)) {
        return {
          safe: false,
          ips: [],
          error: 'Domain resolved to a restricted internal or private IP address.',
        };
      }
    }

    return { safe: true, ips };
  } catch {
    return { safe: false, ips: [], error: 'Domain DNS resolution failed or timed out.' };
  }
}

export interface RedirectHop {
  url: string;
  statusCode: number;
  location?: string;
}

export interface RedirectInspectionResult {
  reachable: boolean;
  hops: RedirectHop[];
  finalUrl: string;
  crossDomainRedirect: boolean;
  blockedRedirectTarget?: string;
  error?: string;
}

export async function safeInspectRedirects(initialUrl: string): Promise<RedirectInspectionResult> {
  const hops: RedirectHop[] = [];
  let currentUrl = initialUrl;
  const initialParsed = new URL(initialUrl);
  const initialHost = initialParsed.hostname.toLowerCase();

  for (let i = 0; i < 5; i++) {
    const syntax = parseAndValidateUrlSyntax(currentUrl);
    if (!syntax.ok || !syntax.parsed) {
      return {
        reachable: hops.length > 0,
        hops,
        finalUrl: currentUrl,
        crossDomainRedirect: false,
        blockedRedirectTarget: syntax.blockedForSsrf ? currentUrl : undefined,
        error: syntax.error,
      };
    }

    // Do not send credentials in outbound probe
    if (syntax.parsed.username || syntax.parsed.password) {
      return {
        reachable: false,
        hops,
        finalUrl: currentUrl,
        crossDomainRedirect: false,
        error: 'URLs containing embedded user credentials are not fetched.',
      };
    }

    const dnsCheck = await resolveAndVerifyPublicHost(syntax.parsed.hostname);
    if (!dnsCheck.safe) {
      return {
        reachable: hops.length > 0,
        hops,
        finalUrl: currentUrl,
        crossDomainRedirect: false,
        blockedRedirectTarget: currentUrl,
        error: dnsCheck.error,
      };
    }

    try {
      const response = await fetch(syntax.parsed.toString(), {
        method: 'HEAD',
        redirect: 'manual',
        signal: AbortSignal.timeout(4000),
        headers: {
          'User-Agent': 'PhishGuard-URL-Inspector/1.0',
        },
      });

      // Immediately cancel body to avoid reading arbitrary payloads
      await response.body?.cancel().catch(() => undefined);

      const locationHeader = response.headers.get('location') || undefined;
      hops.push({
        url: syntax.parsed.toString(),
        statusCode: response.status,
        location: locationHeader,
      });

      if (response.status >= 300 && response.status < 400 && locationHeader) {
        let nextUrl: string;
        try {
          nextUrl = new URL(locationHeader, syntax.parsed).toString();
        } catch {
          break;
        }
        currentUrl = nextUrl;
        continue;
      }

      const finalHost = syntax.parsed.hostname.toLowerCase();
      return {
        reachable: true,
        hops,
        finalUrl: syntax.parsed.toString(),
        crossDomainRedirect: finalHost !== initialHost,
      };
    } catch {
      return {
        reachable: hops.length > 0,
        hops,
        finalUrl: currentUrl,
        crossDomainRedirect: false,
        error: 'HTTP probe timed out or connection refused.',
      };
    }
  }

  const finalHost = new URL(currentUrl).hostname.toLowerCase();
  return {
    reachable: true,
    hops,
    finalUrl: currentUrl,
    crossDomainRedirect: finalHost !== initialHost,
  };
}
