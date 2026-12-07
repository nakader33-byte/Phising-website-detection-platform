import net from 'node:net';

export interface LexicalFeatures {
  urlLength: number;
  hostnameLength: number;
  pathLength: number;
  queryParamCount: number;
  hasHttps: boolean;
  usesIpAddress: boolean;
  hasEmbeddedCredentials: boolean;
  hasAtSymbol: boolean;
  hasDoubleSlashInPath: boolean;
  hyphenCountInDomain: number;
  underscoreCount: number;
  dotCountInHost: number;
  subdomainDepth: number;
  isPunycode: boolean;
  tld: string;
  isSuspiciousTld: boolean;
  isUrlShortener: boolean;
  suspiciousKeywords: string[];
  impersonatedBrand: string | null;
  typosquattedBrand: string | null;
  domainEntropy: number;
}

const SUSPICIOUS_TLDS = new Set([
  'tk', 'ml', 'ga', 'cf', 'gq', 'xyz', 'top', 'click', 'zip', 'mov',
  'work', 'support', 'country', 'kim', 'cricket', 'science', 'party',
  'stream', 'download', 'racing', 'loan', 'win', 'bid', 'icu', 'buzz',
]);

const URL_SHORTENERS = new Set([
  'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'is.gd',
  'buff.ly', 'adf.ly', 'rebrand.ly', 'rb.gy', 'shorturl.at', 'cutt.ly',
]);

const SUSPICIOUS_KEYWORDS = [
  'login', 'signin', 'sign-in', 'verify', 'verification', 'account',
  'update', 'secure', 'security', 'banking', 'confirm', 'password',
  'credential', 'wallet', 'suspend', 'suspended', 'urgent', 'invoice',
  'webscr', 'auth', 'authenticate', 'unlock', 'recovery', 'billing',
  'payment', 'pay', 'support-ticket', 'mfa', '2fa', 'sso',
];

const PROTECTED_BRANDS: Array<{ brand: string; officialDomains: string[] }> = [
  { brand: 'PayPal', officialDomains: ['paypal.com', 'paypal.me'] },
  { brand: 'Microsoft', officialDomains: ['microsoft.com', 'live.com', 'outlook.com', 'office.com', 'azure.com'] },
  { brand: 'Apple', officialDomains: ['apple.com', 'icloud.com'] },
  { brand: 'Google', officialDomains: ['google.com', 'accounts.google.com', 'gmail.com', 'youtube.com'] },
  { brand: 'Amazon', officialDomains: ['amazon.com', 'amazon.co.uk', 'amazon.de', 'aws.amazon.com'] },
  { brand: 'Netflix', officialDomains: ['netflix.com'] },
  { brand: 'Chase', officialDomains: ['chase.com', 'jpmorganchase.com'] },
  { brand: 'Bank of America', officialDomains: ['bankofamerica.com', 'bofa.com'] },
  { brand: 'Wells Fargo', officialDomains: ['wellsfargo.com'] },
  { brand: 'DHL', officialDomains: ['dhl.com'] },
  { brand: 'FedEx', officialDomains: ['fedex.com'] },
  { brand: 'Coinbase', officialDomains: ['coinbase.com'] },
  { brand: 'Binance', officialDomains: ['binance.com', 'binance.us'] },
  { brand: 'Instagram', officialDomains: ['instagram.com'] },
  { brand: 'Facebook', officialDomains: ['facebook.com', 'fb.com', 'meta.com'] },
  { brand: 'LinkedIn', officialDomains: ['linkedin.com'] },
  { brand: 'GitHub', officialDomains: ['github.com'] },
  { brand: 'Dropbox', officialDomains: ['dropbox.com'] },
];

function computeEntropy(text: string): number {
  if (!text) return 0;
  const counts = new Map<string, number>();
  for (const ch of text) {
    counts.set(ch, (counts.get(ch) || 0) + 1);
  }
  let entropy = 0;
  for (const count of counts.values()) {
    const p = count / text.length;
    entropy -= p * Math.log2(p);
  }
  return Number(entropy.toFixed(2));
}

function levenshtein(a: string, b: string): number {
  const m = a.length;
  const n = b.length;
  const dp: number[][] = Array.from({ length: m + 1 }, () => Array(n + 1).fill(0));
  for (let i = 0; i <= m; i++) dp[i][0] = i;
  for (let j = 0; j <= n; j++) dp[0][j] = j;
  for (let i = 1; i <= m; i++) {
    for (let j = 1; j <= n; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      dp[i][j] = Math.min(
        dp[i - 1][j] + 1,
        dp[i][j - 1] + 1,
        dp[i - 1][j - 1] + cost
      );
    }
  }
  return dp[m][n];
}

export function getRegistrableDomain(hostname: string): string {
  const clean = hostname.toLowerCase().replace(/^\[|\]$/g, '').replace(/\.$/, '');
  if (net.isIP(clean) !== 0) return clean;
  const parts = clean.split('.').filter(Boolean);
  if (parts.length <= 2) return clean;
  const secondLevelCountry = new Set(['co', 'com', 'org', 'net', 'gov', 'edu', 'ac']);
  const last = parts[parts.length - 1];
  const secondLast = parts[parts.length - 2];
  if (last.length === 2 && secondLevelCountry.has(secondLast) && parts.length >= 3) {
    return parts.slice(-3).join('.');
  }
  return parts.slice(-2).join('.');
}

function matchesOfficialDomain(hostname: string, officialDomains: string[]): boolean {
  const lower = hostname.toLowerCase();
  return officialDomains.some((official) => lower === official || lower.endsWith(`.${official}`));
}

export function extractLexicalFeatures(parsed: URL, rawUrl: string): LexicalFeatures {
  const hostname = parsed.hostname.toLowerCase().replace(/\.$/, '');
  const cleanHost = hostname.startsWith('[') && hostname.endsWith(']')
    ? hostname.slice(1, -1)
    : hostname;

  const isNumericOrHexIp =
    net.isIP(cleanHost) !== 0 ||
    /^0x[0-9a-f]+$/i.test(cleanHost) ||
    /^\d{8,12}$/.test(cleanHost);

  const labels = cleanHost.split('.').filter(Boolean);
  const tld = isNumericOrHexIp ? '' : (labels[labels.length - 1] || '');
  const registrable = getRegistrableDomain(cleanHost);
  const regParts = registrable.split('.');
  const sld = regParts[0] || '';

  const subdomainDepth = isNumericOrHexIp
    ? 0
    : Math.max(0, labels.length - (registrable.split('.').length));

  const lowerFull = rawUrl.toLowerCase();
  const pathAndQuery = `${parsed.pathname}${parsed.search}`.toLowerCase();

  const matchedKeywords = SUSPICIOUS_KEYWORDS.filter((kw) => {
    const regex = new RegExp(`(^|[^a-z0-9])${kw.replace('-', '\\-')}([^a-z0-9]|$)`, 'i');
    return regex.test(lowerFull) || cleanHost.includes(kw);
  });

  let impersonatedBrand: string | null = null;
  let typosquattedBrand: string | null = null;

  if (!isNumericOrHexIp) {
    for (const entry of PROTECTED_BRANDS) {
      if (matchesOfficialDomain(cleanHost, entry.officialDomains)) {
        impersonatedBrand = null;
        typosquattedBrand = null;
        break;
      }
      const normalizedBrand = entry.brand.toLowerCase().replace(/\s+/g, '');
      if (
        normalizedBrand.length >= 4 &&
        (cleanHost.includes(normalizedBrand) || pathAndQuery.includes(`/${normalizedBrand}`))
      ) {
        impersonatedBrand = entry.brand;
        break;
      }

      if (normalizedBrand.length >= 5 && sld.length >= 4) {
        const dist = levenshtein(sld, normalizedBrand);
        if (dist > 0 && dist <= 2) {
          typosquattedBrand = entry.brand;
        }
      }
    }
  }

  return {
    urlLength: parsed.toString().length,
    hostnameLength: cleanHost.length,
    pathLength: parsed.pathname.length,
    queryParamCount: Array.from(parsed.searchParams.keys()).length,
    hasHttps: parsed.protocol === 'https:',
    usesIpAddress: isNumericOrHexIp,
    hasEmbeddedCredentials: Boolean(parsed.username || parsed.password),
    hasAtSymbol: rawUrl.includes('@'),
    hasDoubleSlashInPath: parsed.pathname.includes('//'),
    hyphenCountInDomain: (cleanHost.match(/-/g) || []).length,
    underscoreCount: (rawUrl.match(/_/g) || []).length,
    dotCountInHost: (cleanHost.match(/\./g) || []).length,
    subdomainDepth,
    isPunycode: labels.some((l) => l.startsWith('xn--')),
    tld,
    isSuspiciousTld: Boolean(tld && SUSPICIOUS_TLDS.has(tld)),
    isUrlShortener: URL_SHORTENERS.has(cleanHost) || URL_SHORTENERS.has(registrable),
    suspiciousKeywords: Array.from(new Set(matchedKeywords)),
    impersonatedBrand,
    typosquattedBrand,
    domainEntropy: computeEntropy(sld),
  };
}
