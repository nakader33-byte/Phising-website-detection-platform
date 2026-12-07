export type RiskClassification = 'Safe' | 'Suspicious' | 'Phishing';

export interface User {
  id: number;
  name: string;
  email: string;
  role: 'user' | 'admin';
  created_at: string;
}

export interface UserSettings {
  notification_enabled: boolean;
  high_risk_alerts: boolean;
  auto_report_phishing: boolean;
  updated_at?: string;
}

export interface DetectionReason {
  code: string;
  title: string;
  description: string;
  severity: 'low' | 'medium' | 'high' | 'critical';
  weight: number;
}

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

export interface AnalyzedFeatures {
  lexical: LexicalFeatures;
  dns: {
    resolved: boolean;
    publicIps: string[];
    error?: string;
  };
  ssl: {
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
  };
  domainAge: {
    checked: boolean;
    registeredAt: string | null;
    ageDays: number | null;
    registrar: string | null;
    statusNote: string;
  };
  redirects: {
    reachable: boolean;
    hopCount: number;
    hops: Array<{ url: string; statusCode: number; location?: string }>;
    finalUrl: string;
    crossDomainRedirect: boolean;
    error?: string;
  };
  threatFeeds: Array<{
    source: string;
    configured: boolean;
    checked: boolean;
    match: boolean;
    details: string;
  }>;
  limitations: string[];
  scoringModel: string;
}

export interface ScanAnalysisResponse {
  scanId?: number;
  id?: number;
  scanDate: string;
  submittedUrl?: string;
  normalizedUrl?: string;
  scannedUrl?: string;
  domain: string;
  registrableDomain?: string;
  riskScore: number;
  classification: RiskClassification;
  confidence: number;
  detectionReasons: DetectionReason[];
  analyzedFeatures: AnalyzedFeatures | null;
  recommendations: string[];
}

export interface DashboardStats {
  totalScans: number;
  safeCount: number;
  suspiciousCount: number;
  phishingCount: number;
  averageRiskScore: number;
  dailyTrend: Array<{
    date: string;
    safe: number;
    suspicious: number;
    phishing: number;
  }>;
  recentScans: ScanAnalysisResponse[];
}

export interface PublicStats {
  totalScans: number;
  threatsDetected: number;
  safeWebsites: number;
  suspiciousWebsites: number;
  verifiedReports: number;
}

export interface ThreatReport {
  id: number;
  reported_url: string;
  domain: string;
  threat_type: string;
  description: string;
  status: 'pending' | 'verified' | 'dismissed';
  reported_by: number | null;
  reporter_email?: string | null;
  created_at: string;
}

export interface ApiLog {
  id: number;
  api_name: string;
  response_status: string;
  latency_ms: number | null;
  details: string | null;
  created_at: string;
}

export interface ThreatIntelPayload {
  stats: PublicStats;
  feedStatus: {
    openPhishAvailable: boolean;
    openPhishCount: number;
    openPhishError: string | null;
  };
  openPhishEntries: Array<{ url: string; domain: string }>;
  verifiedReports: ThreatReport[];
  recentFlaggedScans: Array<{
    id: number;
    scannedUrl: string;
    domain: string;
    riskScore: number;
    classification: RiskClassification;
    scanDate: string;
  }>;
  categories: Array<{ threat_type: string; count: number }>;
  apiLogs: ApiLog[];
}

export interface AdminAnalytics {
  totalUsers: number;
  totalScans: number;
  phishingDetections: number;
  suspiciousDetections: number;
  safeDetections: number;
  pendingReports: number;
  verifiedReports: number;
  dailyVolume: Array<{
    date: string;
    safe: number;
    suspicious: number;
    phishing: number;
  }>;
  apiLogs: ApiLog[];
}
