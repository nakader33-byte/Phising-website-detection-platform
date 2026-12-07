import net from 'node:net';
import tls from 'node:tls';
import {
  parseAndValidateUrlSyntax,
  resolveAndVerifyPublicHost,
  safeInspectRedirects,
  RedirectHop,
} from '../utils/ssrfGuard.ts';
import {
  extractLexicalFeatures,
  getRegistrableDomain,
  LexicalFeatures,
} from '../utils/urlFeatures.ts';
import {
  checkExternalThreatFeeds,
  ThreatSourceResult,
} from './threatIntelService.ts';

export type RiskClassification = 'Safe' | 'Suspicious' | 'Phishing';

export interface DetectionReason {
  code: string;
  title: string;
  description: string;
  severity: 'low' | 'medium' | 'high' | 'critical';
  weight: number;
}

export interface SslInspectionResult {
  httpsEnabled: boolean;
  checked: boolean;
  valid: boolean;
  issuer: string | null;
  subject: string | null;
  validFrom: string | null;
  validTo: string | null;
  daysUntilExpiry: number | null;
  certificateAgeDays: number | null;
  authorizationError: string | null;
}

export interface DomainAgeResult {
  checked: boolean;
  registeredAt: string | null;
  ageDays: number | null;
  registrar: string | null;
  statusNote: string;
}

export interface PhishingAnalysisResult {
  submittedUrl: string;
  normalizedUrl: string;
  domain: string;
  registrableDomain: string;
  riskScore: number;
  classification: RiskClassification;
  confidence: number;
  detectionReasons: DetectionReason[];
  recommendations: string[];
  analyzedFeatures: {
    lexical: LexicalFeatures;
    dns: {
      resolved: boolean;
      publicIps: string[];
      error?: string;
    };
    ssl: SslInspectionResult;
    domainAge: DomainAgeResult;
    redirects: {
      reachable: boolean;
      hopCount: number;
      hops: RedirectHop[];
      finalUrl: string;
      crossDomainRedirect: boolean;
      error?: string;
    };
    threatFeeds: ThreatSourceResult[];
    limitations: string[];
    scoringModel: string;
  };
}

// Modular interface allowing pluggable ML models in future iterations
export interface ScoringModelAdapter {
  name: string;
  evaluate: (context: {
    lexical: LexicalFeatures;
    dnsResolved: boolean;
    ssl: SslInspectionResult;
    domainAge: DomainAgeResult;
    crossDomainRedirect: boolean;
    redirectCount: number;
    threatFeeds: ThreatSourceResult[];
  }) => {
    riskScore: number;
    reasons: DetectionReason[];
  };
}

async function inspectTlsCertificate(
  hostname: string,
  port: number,
  resolvedIp: string
): Promise<SslInspectionResult> {
  return new Promise((resolve) => {
    let settled = false;
    const finish = (res: SslInspectionResult) => {
      if (!settled) {
        settled = true;
        resolve(res);
      }
    };

    const socket = tls.connect(
      {
        host: resolvedIp,
        port,
        servername: net.isIP(hostname) === 0 ? hostname : undefined,
        rejectUnauthorized: false,
        timeout: 3500,
      },
      () => {
        try {
          const cert = socket.getPeerCertificate(false);
          const authorized = socket.authorized;
          const authError = socket.authorizationError
            ? String(socket.authorizationError)
            : null;

          if (!cert || !cert.valid_to) {
            socket.destroy();
            return finish({
              httpsEnabled: true,
              checked: true,
              valid: false,
              issuer: null,
              subject: null,
              validFrom: null,
              validTo: null,
              daysUntilExpiry: null,
              certificateAgeDays: null,
              authorizationError: authError || 'No peer certificate presented',
            });
          }

          const now = Date.now();
          const validFromMs = Date.parse(cert.valid_from);
          const validToMs = Date.parse(cert.valid_to);
          const daysUntilExpiry = Number.isFinite(validToMs)
            ? Math.floor((validToMs - now) / (1000 * 60 * 60 * 24))
            : null;
          const certificateAgeDays = Number.isFinite(validFromMs)
            ? Math.max(0, Math.floor((now - validFromMs) / (1000 * 60 * 60 * 24)))
            : null;

          const toSingle = (v: string | string[] | undefined): string | null =>
            Array.isArray(v) ? (v[0] || null) : (v || null);

          const issuerStr = cert.issuer
            ? toSingle(cert.issuer.O) || toSingle(cert.issuer.CN)
            : null;
          const subjectStr = cert.subject
            ? toSingle(cert.subject.CN) || toSingle(cert.subject.O)
            : null;

          socket.destroy();
          finish({
            httpsEnabled: true,
            checked: true,
            valid: authorized && (daysUntilExpiry === null || daysUntilExpiry >= 0),
            issuer: issuerStr,
            subject: subjectStr,
            validFrom: cert.valid_from || null,
            validTo: cert.valid_to || null,
            daysUntilExpiry,
            certificateAgeDays,
            authorizationError: authorized ? null : authError || 'Certificate validation failed',
          });
        } catch {
          socket.destroy();
          finish({
            httpsEnabled: true,
            checked: false,
            valid: false,
            issuer: null,
            subject: null,
            validFrom: null,
            validTo: null,
            daysUntilExpiry: null,
            certificateAgeDays: null,
            authorizationError: 'Failed to parse TLS certificate',
          });
        }
      }
    );

    socket.on('timeout', () => {
      socket.destroy();
      finish({
        httpsEnabled: true,
        checked: false,
        valid: false,
        issuer: null,
        subject: null,
        validFrom: null,
        validTo: null,
        daysUntilExpiry: null,
        certificateAgeDays: null,
        authorizationError: 'TLS handshake timed out',
      });
    });

    socket.on('error', (err) => {
      socket.destroy();
      finish({
        httpsEnabled: true,
        checked: false,
        valid: false,
        issuer: null,
        subject: null,
        validFrom: null,
        validTo: null,
        daysUntilExpiry: null,
        certificateAgeDays: null,
        authorizationError: err.message || 'TLS connection failed',
      });
    });
  });
}

async function lookupDomainAgeRdap(registrableDomain: string): Promise<DomainAgeResult> {
  if (!registrableDomain || net.isIP(registrableDomain) !== 0) {
    return {
      checked: false,
      registeredAt: null,
      ageDays: null,
      registrar: null,
      statusNote: 'Domain age unavailable for IP addresses',
    };
  }

  try {
    const resp = await fetch(
      `https://rdap.org/domain/${encodeURIComponent(registrableDomain)}`,
      {
        method: 'GET',
        signal: AbortSignal.timeout(3500),
        headers: { Accept: 'application/rdap+json, application/json' },
      }
    );

    if (!resp.ok) {
      return {
        checked: true,
        registeredAt: null,
        ageDays: null,
        registrar: null,
        statusNote: `RDAP lookup returned HTTP ${resp.status}`,
      };
    }

    const data = (await resp.json()) as {
      events?: Array<{ eventAction?: string; eventDate?: string }>;
      entities?: Array<{
        roles?: string[];
        vcardArray?: [string, Array<[string, Record<string, unknown>, string, string]>];
      }>;
    };

    const regEvent = data.events?.find(
      (e) => e.eventAction === 'registration' && e.eventDate
    );

    let registrar: string | null = null;
    const registrarEntity = data.entities?.find((e) => e.roles?.includes('registrar'));
    if (registrarEntity?.vcardArray?.[1]) {
      const fnProp = registrarEntity.vcardArray[1].find((item) => item[0] === 'fn');
      if (fnProp && typeof fnProp[3] === 'string') {
        registrar = fnProp[3];
      }
    }

    if (!regEvent?.eventDate) {
      return {
        checked: true,
        registeredAt: null,
        ageDays: null,
        registrar,
        statusNote: 'Registration timestamp not disclosed by registry RDAP',
      };
    }

    const regMs = Date.parse(regEvent.eventDate);
    const ageDays = Number.isFinite(regMs)
      ? Math.max(0, Math.floor((Date.now() - regMs) / (1000 * 60 * 60 * 24)))
      : null;

    return {
      checked: true,
      registeredAt: regEvent.eventDate,
      ageDays,
      registrar,
      statusNote: ageDays !== null ? 'Verified via public RDAP registry' : 'Date parsing unavailable',
    };
  } catch {
    return {
      checked: false,
      registeredAt: null,
      ageDays: null,
      registrar: null,
      statusNote: 'RDAP registry lookup unavailable or timed out',
    };
  }
}

export const ruleBasedScoringModel: ScoringModelAdapter = {
  name: 'PhishGuard Explainable Heuristic Engine v1',
  evaluate: ({
    lexical,
    dnsResolved,
    ssl,
    domainAge,
    crossDomainRedirect,
    redirectCount,
    threatFeeds,
  }) => {
    const reasons: DetectionReason[] = [];
    let score = 0;

    // Threat intelligence feed hits (highest signal)
    for (const feed of threatFeeds) {
      if (feed.checked && feed.match) {
        const weight = feed.source.includes('Community') ? 55 : 65;
        score += weight;
        reasons.push({
          code: 'THREAT_FEED_MATCH',
          title: `Listed on ${feed.source}`,
          description: feed.details,
          severity: 'critical',
          weight,
        });
      }
    }

    // Impersonation / Typosquatting
    if (lexical.impersonatedBrand) {
      score += 34;
      reasons.push({
        code: 'BRAND_IMPERSONATION',
        title: `Potential ${lexical.impersonatedBrand} brand impersonation`,
        description: `URL references "${lexical.impersonatedBrand}" outside its verified official domains.`,
        severity: 'high',
        weight: 34,
      });
    } else if (lexical.typosquattedBrand) {
      score += 30;
      reasons.push({
        code: 'TYPOSQUATTING',
        title: `Lookalike domain resembling ${lexical.typosquattedBrand}`,
        description: `Domain spelling closely mimics ${lexical.typosquattedBrand}, a common credential-harvesting tactic.`,
        severity: 'high',
        weight: 30,
      });
    }

    // IP literal in URL
    if (lexical.usesIpAddress) {
      score += 28;
      reasons.push({
        code: 'IP_ADDRESS_URL',
        title: 'Direct IP address used instead of domain name',
        description: 'Legitimate consumer portals rarely ask users to sign in on raw IP addresses.',
        severity: 'high',
        weight: 28,
      });
    }

    // Embedded credentials / @ symbol
    if (lexical.hasEmbeddedCredentials || lexical.hasAtSymbol) {
      score += 26;
      reasons.push({
        code: 'AT_SYMBOL_OBFUSCATION',
        title: 'URL contains "@" or embedded credential syntax',
        description: 'Attackers use "@" to disguise the true destination host in browsers.',
        severity: 'high',
        weight: 26,
      });
    }

    // Punycode / IDN Homograph
    if (lexical.isPunycode) {
      score += 22;
      reasons.push({
        code: 'PUNYCODE_HOMOGRAPH',
        title: 'Internationalized Punycode domain (xn--)',
        description: 'Punycode domains can be used in homograph attacks to visually mimic trusted letters.',
        severity: 'medium',
        weight: 22,
      });
    }

    // HTTPS & SSL checks
    if (!lexical.hasHttps) {
      score += 18;
      reasons.push({
        code: 'NO_HTTPS',
        title: 'Unencrypted HTTP protocol',
        description: 'Site does not enforce HTTPS transport encryption.',
        severity: 'medium',
        weight: 18,
      });
    } else if (ssl.checked && !ssl.valid) {
      score += 24;
      reasons.push({
        code: 'INVALID_TLS_CERT',
        title: 'Invalid or untrusted SSL/TLS certificate',
        description: ssl.authorizationError || 'Certificate chain or hostname verification failed.',
        severity: 'high',
        weight: 24,
      });
    }

    // Suspicious keywords
    if (lexical.suspiciousKeywords.length >= 2) {
      const weight = Math.min(24, lexical.suspiciousKeywords.length * 7);
      score += weight;
      reasons.push({
        code: 'MULTI_PHISHING_KEYWORDS',
        title: 'Multiple credential-lure keywords in URL',
        description: `Detected sensitive terms: ${lexical.suspiciousKeywords.slice(0, 6).join(', ')}.`,
        severity: 'medium',
        weight,
      });
    } else if (lexical.suspiciousKeywords.length === 1) {
      score += 6;
      reasons.push({
        code: 'SINGLE_SENSITIVE_KEYWORD',
        title: `Sensitive path/domain keyword ("${lexical.suspiciousKeywords[0]}")`,
        description: 'URL contains an authentication or account-action term that warrants caution on unfamiliar domains.',
        severity: 'low',
        weight: 6,
      });
    }

    // URL length & structure
    if (lexical.urlLength > 100) {
      const weight = lexical.urlLength > 160 ? 14 : 8;
      score += weight;
      reasons.push({
        code: 'EXCESSIVE_URL_LENGTH',
        title: `Unusually long URL (${lexical.urlLength} characters)`,
        description: 'Long URLs are often used to push deceptive parameters out of the visible address bar.',
        severity: 'low',
        weight,
      });
    }

    if (lexical.subdomainDepth >= 3) {
      score += 14;
      reasons.push({
        code: 'DEEP_SUBDOMAIN_CHAIN',
        title: `Deep subdomain nesting (${lexical.subdomainDepth} subdomain levels)`,
        description: 'Attackers prepend trusted brand names as subdomains before a disposable root domain.',
        severity: 'medium',
        weight: 14,
      });
    }

    if (lexical.hyphenCountInDomain >= 3) {
      score += 10;
      reasons.push({
        code: 'EXCESSIVE_HYPHENS',
        title: `Multiple hyphens in hostname (${lexical.hyphenCountInDomain})`,
        description: 'Hyphen-heavy domains frequently correlate with synthetic phishing infrastructure.',
        severity: 'low',
        weight: 10,
      });
    }

    if (lexical.hasDoubleSlashInPath) {
      score += 8;
      reasons.push({
        code: 'DOUBLE_SLASH_PATH',
        title: 'Suspicious "//" sequence inside URL path',
        description: 'Double slashes in the path may indicate an open-redirect wrapper.',
        severity: 'low',
        weight: 8,
      });
    }

    if (lexical.isSuspiciousTld) {
      score += 12;
      reasons.push({
        code: 'HIGH_ABUSE_TLD',
        title: `High-abuse top-level domain (.${lexical.tld})`,
        description: `The .${lexical.tld} TLD experiences elevated abuse rates in phishing campaigns.`,
        severity: 'medium',
        weight: 12,
      });
    }

    if (lexical.isUrlShortener) {
      score += 14;
      reasons.push({
        code: 'URL_SHORTENER',
        title: 'URL shortening service detected',
        description: 'Shortened links obscure the final destination domain until followed.',
        severity: 'medium',
        weight: 14,
      });
    }

    if (lexical.domainEntropy >= 3.8 && lexical.hostnameLength >= 14) {
      score += 10;
      reasons.push({
        code: 'HIGH_DOMAIN_ENTROPY',
        title: `High hostname randomness (entropy ${lexical.domainEntropy})`,
        description: 'Domain string shows algorithmic or randomized character distribution.',
        severity: 'low',
        weight: 10,
      });
    }

    // Domain age checks
    if (domainAge.checked && domainAge.ageDays !== null) {
      if (domainAge.ageDays < 30) {
        score += 22;
        reasons.push({
          code: 'NEWLY_REGISTERED_DOMAIN',
          title: `Newly registered domain (${domainAge.ageDays} days old)`,
          description: 'Domains registered within the last 30 days pose significantly higher phishing risk.',
          severity: 'high',
          weight: 22,
        });
      } else if (domainAge.ageDays < 180) {
        score += 10;
        reasons.push({
          code: 'YOUNG_DOMAIN',
          title: `Young domain (${domainAge.ageDays} days old)`,
          description: 'Domain was registered less than 6 months ago.',
          severity: 'low',
          weight: 10,
        });
      }
    }

    // Redirect checks
    if (crossDomainRedirect) {
      score += 15;
      reasons.push({
        code: 'CROSS_DOMAIN_REDIRECT',
        title: 'Redirects to a different domain',
        description: `Link redirected across ${redirectCount} hop(s) to another hostname.`,
        severity: 'medium',
        weight: 15,
      });
    }

    // DNS failure note (does not automatically make safe, adds moderate caution)
    if (!dnsResolved) {
      score += 10;
      reasons.push({
        code: 'DNS_UNRESOLVED',
        title: 'Hostname did not resolve in DNS',
        description: 'Domain may be newly taken down, misconfigured, or offline; live TLS/redirect checks could not complete.',
        severity: 'low',
        weight: 10,
      });
    }

    const boundedScore = Math.max(0, Math.min(100, Math.round(score)));
    if (reasons.length === 0) {
      reasons.push({
        code: 'CLEAN_SIGNALS',
        title: 'No malicious lexical or structural indicators found',
        description: 'Domain structure, HTTPS usage, and available threat feeds showed no phishing indicators.',
        severity: 'low',
        weight: 0,
      });
    }

    return { riskScore: boundedScore, reasons };
  },
};

function buildRecommendations(
  classification: RiskClassification,
  lexical: LexicalFeatures,
  ssl: SslInspectionResult
): string[] {
  const recs: string[] = [];

  if (classification === 'Phishing') {
    recs.push('Do not open this URL, enter credentials, or download any files from this domain.');
    recs.push('If you received this link via email or SMS, report it to your security team and delete the message.');
    if (lexical.impersonatedBrand || lexical.typosquattedBrand) {
      const target = lexical.impersonatedBrand || lexical.typosquattedBrand;
      recs.push(`Navigate directly to ${target} by typing its official domain manually or using a saved bookmark.`);
    }
    recs.push('If credentials were already submitted, immediately reset your password and enable hardware/app MFA.');
  } else if (classification === 'Suspicious') {
    recs.push('Verify the sender identity out-of-band before submitting any login or payment information.');
    if (!lexical.hasHttps || (ssl.checked && !ssl.valid)) {
      recs.push('Avoid entering sensitive data because HTTPS transport or certificate validation failed.');
    }
    if (lexical.isUrlShortener) {
      recs.push('Inspect the expanded destination domain before trusting shortened links.');
    }
    recs.push('Check the registrable domain carefully right before the first "/" to confirm ownership.');
  } else {
    recs.push('URL passed structural and available threat checks, though always confirm the domain matches your intended service.');
    recs.push('Keep a password manager enabled so credentials only auto-fill on exact verified domains.');
  }

  return recs;
}

export async function analyzeUrl(
  rawUrl: string,
  model: ScoringModelAdapter = ruleBasedScoringModel
): Promise<PhishingAnalysisResult> {
  const syntax = parseAndValidateUrlSyntax(rawUrl);
  if (!syntax.ok || !syntax.parsed || !syntax.normalizedUrl) {
    const err = new Error(syntax.error || 'Invalid URL');
    (err as Error & { statusCode?: number }).statusCode = syntax.blockedForSsrf ? 403 : 400;
    throw err;
  }

  const parsed = syntax.parsed;
  const normalizedUrl = syntax.normalizedUrl;
  const hostname = parsed.hostname.toLowerCase().replace(/\.$/, '');
  const registrableDomain = getRegistrableDomain(hostname);

  const lexical = extractLexicalFeatures(parsed, rawUrl);

  // Run DNS check + threat intel feeds in parallel
  const [dnsResult, threatFeeds, domainAge] = await Promise.all([
    resolveAndVerifyPublicHost(hostname),
    checkExternalThreatFeeds(normalizedUrl, hostname),
    lookupDomainAgeRdap(registrableDomain),
  ]);

  let ssl: SslInspectionResult = {
    httpsEnabled: lexical.hasHttps,
    checked: false,
    valid: false,
    issuer: null,
    subject: null,
    validFrom: null,
    validTo: null,
    daysUntilExpiry: null,
    certificateAgeDays: null,
    authorizationError: lexical.hasHttps ? 'Skipped because DNS failed' : 'Site uses HTTP (no TLS)',
  };

  let redirectInfo = {
    reachable: false,
    hopCount: 0,
    hops: [] as RedirectHop[],
    finalUrl: normalizedUrl,
    crossDomainRedirect: false,
    error: dnsResult.safe ? undefined : dnsResult.error,
  };

  if (dnsResult.safe && dnsResult.ips.length > 0) {
    const targetPort = parsed.port
      ? Number(parsed.port)
      : parsed.protocol === 'https:'
        ? 443
        : 80;

    const [tlsRes, redirRes] = await Promise.all([
      parsed.protocol === 'https:'
        ? inspectTlsCertificate(hostname, targetPort, dnsResult.ips[0])
        : Promise.resolve(ssl),
      safeInspectRedirects(normalizedUrl),
    ]);

    ssl = tlsRes;
    redirectInfo = {
      reachable: redirRes.reachable,
      hopCount: redirRes.hops.length,
      hops: redirRes.hops,
      finalUrl: redirRes.finalUrl,
      crossDomainRedirect: redirRes.crossDomainRedirect,
      error: redirRes.error,
    };
  }

  const { riskScore, reasons } = model.evaluate({
    lexical,
    dnsResolved: dnsResult.safe,
    ssl,
    domainAge,
    crossDomainRedirect: redirectInfo.crossDomainRedirect,
    redirectCount: redirectInfo.hopCount,
    threatFeeds,
  });

  const classification: RiskClassification =
    riskScore >= 65 ? 'Phishing' : riskScore >= 30 ? 'Suspicious' : 'Safe';

  // Calculate explainable confidence based on how many independent inspection layers completed
  let completedLayers = 1; // Lexical always runs
  const totalLayers = 6;
  if (dnsResult.safe) completedLayers += 1;
  if (!lexical.hasHttps || ssl.checked) completedLayers += 1;
  if (domainAge.checked && domainAge.ageDays !== null) completedLayers += 1;
  if (redirectInfo.reachable) completedLayers += 1;
  if (threatFeeds.some((f) => f.configured && f.checked)) completedLayers += 1;

  const confidence = Math.min(98, Math.round(45 + (completedLayers / totalLayers) * 53));

  const limitations: string[] = [];
  for (const feed of threatFeeds) {
    if (!feed.configured) {
      limitations.push(`${feed.source}: ${feed.details}`);
    } else if (!feed.checked) {
      limitations.push(`${feed.source}: ${feed.details}`);
    }
  }
  if (!domainAge.checked || domainAge.ageDays === null) {
    limitations.push(`Domain Age: ${domainAge.statusNote}`);
  }
  if (!dnsResult.safe) {
    limitations.push(`Network Probes: ${dnsResult.error || 'DNS resolution failed'}`);
  }

  const recommendations = buildRecommendations(classification, lexical, ssl);

  return {
    submittedUrl: rawUrl.trim(),
    normalizedUrl,
    domain: hostname,
    registrableDomain,
    riskScore,
    classification,
    confidence,
    detectionReasons: reasons,
    recommendations,
    analyzedFeatures: {
      lexical,
      dns: {
        resolved: dnsResult.safe,
        publicIps: dnsResult.ips,
        error: dnsResult.error,
      },
      ssl,
      domainAge,
      redirects: redirectInfo,
      threatFeeds,
      limitations,
      scoringModel: model.name,
    },
  };
}
