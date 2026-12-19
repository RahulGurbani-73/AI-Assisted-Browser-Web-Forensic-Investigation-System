export type BrowserSource = 'chrome' | 'firefox' | 'csv' | 'json' | 'zip';

export type ReviewPriority = 'low' | 'review' | 'high';

export type IntegrityStatus = 'verified' | 'pending' | 'mismatch';

export interface HistoryEntry {
  id: string;
  evidenceId: string;
  sourceRecordId: string;
  browser: 'chrome' | 'firefox';
  url: string;
  title: string;
  domain: string;
  visitCount: number;
  originalTimestamp: string;
  originalFormat: string;
  timestampUtc: string; // ISO-8601 UTC
  transitionType?: string;
  groundTruthLabel?: 0 | 1; // Optional: only present in controlled evaluation datasets
}

export interface DownloadEntry {
  id: string;
  evidenceId: string;
  sourceRecordId: string;
  browser: 'chrome' | 'firefox';
  filename: string;
  sourceUrl: string;
  domain: string;
  targetPath: string;
  mimeType: string;
  totalBytes: number;
  state: 'complete' | 'interrupted' | 'in_progress' | 'unknown';
  originalTimestamp: string;
  timestampUtc: string;
}

export interface SearchEntry {
  id: string;
  evidenceId: string;
  browser: 'chrome' | 'firefox';
  term: string;
  engine: string;
  url: string;
  timestampUtc: string;
}

export interface EvidenceItem {
  id: string;
  caseId: string;
  filename: string;
  sourceType: BrowserSource;
  sizeBytes: number;
  sha256Initial: string;
  sha256Current: string;
  integrityStatus: IntegrityStatus;
  parserVersion: string;
  uploadedAtUtc: string;
  lastVerifiedAtUtc: string;
  notes?: string;
  historyCount: number;
  downloadCount: number;
  searchCount: number;
}

export interface UrlHeuristicFlag {
  code: string;
  label: string;
  weight: number;
  detail: string;
}

export interface UrlAnalysisResult {
  url: string;
  domain: string;
  hostname: string;
  protocol: string;
  subdomainCount: number;
  urlLength: number;
  entropy: number;
  isIpAddress: boolean;
  isHttp: boolean;
  isShortener: boolean;
  hasSuspiciousTld: boolean;
  matchedKeywords: string[];
  flags: UrlHeuristicFlag[];
  heuristicScore: number; // 0 to 1
  classification: 'ordinary' | 'unusual' | 'flagged';
}

export interface FeatureContribution {
  feature: string;
  label: string;
  value: string;
  zScore: number;
  contribution: number; // 0 to 1 normalized contribution
}

export interface AnomalyFinding {
  id: string;
  evidenceId: string;
  historyId: string;
  url: string;
  title: string;
  domain: string;
  browser: 'chrome' | 'firefox';
  timestampUtc: string;
  anomalyScore: number; // Isolation Forest score 0..1
  heuristicScore: number; // URL analysis score 0..1
  combinedScore: number; // Weighted review priority score 0..1
  priority: ReviewPriority;
  clusterId: number;
  clusterLabel: string;
  flags: UrlHeuristicFlag[];
  contributions: FeatureContribution[];
  explanation: string;
  correlatedDownloadCount: number;
  groundTruthLabel?: 0 | 1;
}

export interface ClusterSummary {
  clusterId: number;
  label: string;
  count: number;
  avgAnomalyScore: number;
  avgUrlLength: number;
  httpRatio: number;
  nightActivityRatio: number;
}

export interface RocPoint {
  fpr: number;
  tpr: number;
  threshold: number;
}

export interface ModelEvaluationMetrics {
  sampleCount: number;
  positives: number;
  negatives: number;
  threshold: number;
  tp: number;
  fp: number;
  tn: number;
  fn: number;
  precision: number;
  recall: number;
  f1Score: number;
  falsePositiveRate: number;
  accuracy: number;
  rocAuc: number;
  rocCurve: RocPoint[];
  splitMethod: string;
}

export interface TimelineEvent {
  id: string;
  caseId: string;
  evidenceId: string;
  sourceId: string;
  eventType: 'visit' | 'search' | 'download' | 'alert';
  browser: 'chrome' | 'firefox';
  timestampUtc: string;
  title: string;
  detail: string;
  domain: string;
  priority: ReviewPriority;
  anomalyScore?: number;
  relatedIds?: string[];
}

export interface CorrelatedChain {
  id: string;
  domain: string;
  downloadId: string;
  filename: string;
  downloadTimeUtc: string;
  sourceUrl: string;
  mimeType: string;
  totalBytes: number;
  relatedVisits: HistoryEntry[];
  relatedSearches: SearchEntry[];
  matchBasis: 'exact_url' | 'same_domain_window' | 'search_referral';
  deltaSeconds: number;
  maxPriority: ReviewPriority;
  evidenceRefIds: string[];
}

export interface DomainActivitySummary {
  domain: string;
  visitCount: number;
  uniqueUrls: number;
  downloadCount: number;
  httpVisits: number;
  firstSeenUtc: string;
  lastSeenUtc: string;
  maxScore: number;
  burstDetected: boolean;
}

export interface AuditLogEntry {
  id: string;
  caseId: string;
  action: string;
  actor: string;
  timestampUtc: string;
  details: string;
}

export interface CaseRecord {
  id: string;
  name: string;
  investigator: string;
  description: string;
  datasetSource: string;
  createdAtUtc: string;
  status: 'active' | 'review' | 'archived';
  evidence: EvidenceItem[];
  history: HistoryEntry[];
  downloads: DownloadEntry[];
  searches: SearchEntry[];
  auditLogs: AuditLogEntry[];
}

export type ActiveView =
  | 'overview'
  | 'cases'
  | 'history'
  | 'analysis'
  | 'timeline'
  | 'correlation'
  | 'reports';

export interface AnalysisConfig {
  contamination: number; // 0.05 to 0.35
  numTrees: number; // 50 to 200
  sampleSize: number; // 32 to 256
  weightAnomaly: number;
  weightHeuristic: number;
  weightDownload: number;
}
