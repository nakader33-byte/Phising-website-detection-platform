import { db } from '../config/db.ts';
import { env } from '../config/env.ts';

export interface ThreatSourceResult {
  source: string;
  configured: boolean;
  checked: boolean;
  match: boolean;
  details: string;
}

export interface OpenPhishCacheState {
  urls: Set<string>;
  domains: Set<string>;
  fetchedAt: number;
  lastError: string | null;
}

const openPhishCache: OpenPhishCacheState = {
  urls: new Set(),
  domains: new Set(),
  fetchedAt: 0,
  lastError: null,
};

const OPENPHISH_TTL_MS = 30 * 60 * 1000;

async function logApiEvent(
  apiName: string,
  responseStatus: string,
  latencyMs: number,
  details: string
): Promise<void> {
  try {
    await db.run(
      'INSERT INTO api_logs (api_name, response_status, latency_ms, details) VALUES (?, ?, ?, ?)',
      [apiName, responseStatus, latencyMs, details.slice(0, 500)]
    );
  } catch (err) {
    console.error('Failed to write api_log:', err);
  }
}

export async function refreshOpenPhishFeed(force = false): Promise<{
  available: boolean;
  count: number;
  error?: string;
}> {
  const now = Date.now();
  if (!force && openPhishCache.urls.size > 0 && now - openPhishCache.fetchedAt < OPENPHISH_TTL_MS) {
    return { available: true, count: openPhishCache.urls.size };
  }

  const started = Date.now();
  try {
    const response = await fetch(env.openPhishFeedUrl, {
      method: 'GET',
      signal: AbortSignal.timeout(5000),
      headers: { 'User-Agent': 'PhishGuard-ThreatIntel/1.0' },
    });

    const latency = Date.now() - started;
    if (!response.ok) {
      openPhishCache.lastError = `HTTP ${response.status}`;
      await logApiEvent('OpenPhish Feed', `HTTP_${response.status}`, latency, 'Feed fetch returned non-OK status');
      return { available: openPhishCache.urls.size > 0, count: openPhishCache.urls.size, error: openPhishCache.lastError };
    }

    const text = await response.text();
    const lines = text.split(/\r?\n/).map((l) => l.trim()).filter(Boolean).slice(0, 5000);
    const urls = new Set<string>();
    const domains = new Set<string>();

    for (const line of lines) {
      try {
        const u = new URL(line);
        urls.add(u.toString().toLowerCase());
        domains.add(u.hostname.toLowerCase());
      } catch {
        // skip malformed lines
      }
    }

    openPhishCache.urls = urls;
    openPhishCache.domains = domains;
    openPhishCache.fetchedAt = now;
    openPhishCache.lastError = null;

    await logApiEvent('OpenPhish Feed', 'OK', latency, `Loaded ${urls.size} active feed entries`);
    return { available: true, count: urls.size };
  } catch (err) {
    const latency = Date.now() - started;
    const msg = err instanceof Error ? err.message : 'Feed unreachable';
    openPhishCache.lastError = msg;
    await logApiEvent('OpenPhish Feed', 'ERROR', latency, msg);
    return { available: openPhishCache.urls.size > 0, count: openPhishCache.urls.size, error: msg };
  }
}

export function getOpenPhishSample(limit = 25): Array<{ url: string; domain: string }> {
  const items: Array<{ url: string; domain: string }> = [];
  for (const url of openPhishCache.urls) {
    try {
      const parsed = new URL(url);
      items.push({ url, domain: parsed.hostname });
      if (items.length >= limit) break;
    } catch {
      // skip
    }
  }
  return items;
}

export async function checkExternalThreatFeeds(
  normalizedUrl: string,
  hostname: string
): Promise<ThreatSourceResult[]> {
  const results: ThreatSourceResult[] = [];
  const lowerUrl = normalizedUrl.toLowerCase();
  const lowerHost = hostname.toLowerCase();

  // 1. Local Verified Threat Reports Table
  try {
    const localReport = await db.get<{ id: number; threat_type: string; status: string }>(
      `SELECT id, threat_type, status FROM threat_reports
       WHERE status = 'verified' AND (LOWER(reported_url) = ? OR LOWER(domain) = ?)
       LIMIT 1`,
      [lowerUrl, lowerHost]
    );

    results.push({
      source: 'PhishGuard Community Database',
      configured: true,
      checked: true,
      match: Boolean(localReport),
      details: localReport
        ? `Matched verified threat report #${localReport.id} (${localReport.threat_type})`
        : 'No verified threat report match in local database',
    });
  } catch {
    results.push({
      source: 'PhishGuard Community Database',
      configured: true,
      checked: false,
      match: false,
      details: 'Database lookup unavailable',
    });
  }

  // 2. OpenPhish Community Feed
  const feedStatus = await refreshOpenPhishFeed(false);
  if (feedStatus.available) {
    const exactMatch = openPhishCache.urls.has(lowerUrl);
    const domainMatch = openPhishCache.domains.has(lowerHost);
    results.push({
      source: 'OpenPhish Live Feed',
      configured: true,
      checked: true,
      match: exactMatch || domainMatch,
      details: exactMatch
        ? 'Exact URL listed in active OpenPhish phishing feed'
        : domainMatch
          ? 'Hostname listed in active OpenPhish phishing feed'
          : `Checked against ${feedStatus.count} active OpenPhish entries`,
    });
  } else {
    results.push({
      source: 'OpenPhish Live Feed',
      configured: true,
      checked: false,
      match: false,
      details: `Feed temporarily unreachable (${feedStatus.error || 'network timeout'})`,
    });
  }

  // 3. Google Safe Browsing API v4
  if (env.googleSafeBrowsingKey) {
    const started = Date.now();
    try {
      const endpoint = `https://safebrowsing.googleapis.com/v4/threatMatches:find?key=${encodeURIComponent(env.googleSafeBrowsingKey)}`;
      const resp = await fetch(endpoint, {
        method: 'POST',
        signal: AbortSignal.timeout(4000),
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          client: { clientId: 'phishguard', clientVersion: '1.0.0' },
          threatInfo: {
            threatTypes: ['MALWARE', 'SOCIAL_ENGINEERING', 'UNWANTED_SOFTWARE', 'POTENTIALLY_HARMFUL_APPLICATION'],
            platformTypes: ['ANY_PLATFORM'],
            threatEntryTypes: ['URL'],
            threatEntries: [{ url: normalizedUrl }],
          },
        }),
      });
      const latency = Date.now() - started;

      if (resp.ok) {
        const data = (await resp.json()) as { matches?: Array<{ threatType: string }> };
        const matched = Array.isArray(data.matches) && data.matches.length > 0;
        await logApiEvent(
          'Google Safe Browsing',
          'OK',
          latency,
          matched ? `Match: ${data.matches![0].threatType}` : 'No threats found'
        );
        results.push({
          source: 'Google Safe Browsing API',
          configured: true,
          checked: true,
          match: matched,
          details: matched
            ? `Flagged by Google Safe Browsing (${data.matches!.map((m) => m.threatType).join(', ')})`
            : 'No threat match reported by Google Safe Browsing',
        });
      } else {
        await logApiEvent('Google Safe Browsing', `HTTP_${resp.status}`, latency, 'Lookup failed');
        results.push({
          source: 'Google Safe Browsing API',
          configured: true,
          checked: false,
          match: false,
          details: `API returned HTTP ${resp.status}`,
        });
      }
    } catch (err) {
      const latency = Date.now() - started;
      await logApiEvent('Google Safe Browsing', 'ERROR', latency, 'Request failed');
      results.push({
        source: 'Google Safe Browsing API',
        configured: true,
        checked: false,
        match: false,
        details: err instanceof Error ? err.message : 'Request error',
      });
    }
  } else {
    results.push({
      source: 'Google Safe Browsing API',
      configured: false,
      checked: false,
      match: false,
      details: 'Not configured (GOOGLE_SAFE_BROWSING_API_KEY not set)',
    });
  }

  // 4. PhishTank API
  if (env.phishTankKey) {
    const started = Date.now();
    try {
      const body = new URLSearchParams({
        url: normalizedUrl,
        format: 'json',
        app_key: env.phishTankKey,
      });
      const resp = await fetch('https://checkurl.phishtank.com/checkurl/', {
        method: 'POST',
        signal: AbortSignal.timeout(4000),
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          'User-Agent': 'phishtank/phishguard',
        },
        body: body.toString(),
      });
      const latency = Date.now() - started;

      if (resp.ok) {
        const data = (await resp.json()) as {
          results?: { in_database?: boolean; valid?: boolean };
        };
        const isPhish = Boolean(data.results?.in_database && data.results?.valid);
        await logApiEvent('PhishTank API', 'OK', latency, isPhish ? 'Verified phish match' : 'No match');
        results.push({
          source: 'PhishTank API',
          configured: true,
          checked: true,
          match: isPhish,
          details: isPhish
            ? 'Verified phishing URL in PhishTank database'
            : 'Not listed as an active verified phish in PhishTank',
        });
      } else {
        await logApiEvent('PhishTank API', `HTTP_${resp.status}`, latency, 'Lookup failed');
        results.push({
          source: 'PhishTank API',
          configured: true,
          checked: false,
          match: false,
          details: `API returned HTTP ${resp.status}`,
        });
      }
    } catch {
      const latency = Date.now() - started;
      await logApiEvent('PhishTank API', 'ERROR', latency, 'Request failed');
      results.push({
        source: 'PhishTank API',
        configured: true,
        checked: false,
        match: false,
        details: 'PhishTank lookup timed out or unreachable',
      });
    }
  } else {
    results.push({
      source: 'PhishTank API',
      configured: false,
      checked: false,
      match: false,
      details: 'Not configured (PHISHTANK_API_KEY not set)',
    });
  }

  return results;
}
