import type {
  AnomalyFinding,
  CaseRecord,
  CorrelatedChain,
  DomainActivitySummary,
  TimelineEvent,
} from '../types/forensics';

export function buildTimeline(
  activeCase: CaseRecord,
  findings: AnomalyFinding[],
): TimelineEvent[] {
  const findingByHistoryId = new Map<string, AnomalyFinding>();
  for (const f of findings) {
    findingByHistoryId.set(f.historyId, f);
  }

  const events: TimelineEvent[] = [];

  for (const h of activeCase.history) {
    const finding = findingByHistoryId.get(h.id);
    const isFlagged = finding && finding.priority !== 'low';
    events.push({
      id: `tl-h-${h.id}`,
      caseId: activeCase.id,
      evidenceId: h.evidenceId,
      sourceId: h.sourceRecordId,
      eventType: isFlagged ? 'alert' : 'visit',
      browser: h.browser,
      timestampUtc: h.timestampUtc,
      title: h.title || h.domain,
      detail: h.url,
      domain: h.domain,
      priority: finding?.priority ?? 'low',
      anomalyScore: finding?.combinedScore,
      relatedIds: [h.id],
    });
  }

  for (const s of activeCase.searches) {
    events.push({
      id: `tl-s-${s.id}`,
      caseId: activeCase.id,
      evidenceId: s.evidenceId,
      sourceId: `search:${s.engine}`,
      eventType: 'search',
      browser: s.browser,
      timestampUtc: s.timestampUtc,
      title: `Search: "${s.term}"`,
      detail: `${s.engine} · ${s.url}`,
      domain: s.engine.toLowerCase(),
      priority: 'low',
      relatedIds: [s.id],
    });
  }

  for (const d of activeCase.downloads) {
    const matchingDomainFinding = findings
      .filter((f) => f.domain === d.domain)
      .sort((a, b) => b.combinedScore - a.combinedScore)[0];
    events.push({
      id: `tl-d-${d.id}`,
      caseId: activeCase.id,
      evidenceId: d.evidenceId,
      sourceId: d.sourceRecordId,
      eventType: 'download',
      browser: d.browser,
      timestampUtc: d.timestampUtc,
      title: `Downloaded ${d.filename}`,
      detail: `${formatBytes(d.totalBytes)} · ${d.sourceUrl}`,
      domain: d.domain,
      priority: matchingDomainFinding?.priority ?? 'review',
      anomalyScore: matchingDomainFinding?.combinedScore,
      relatedIds: [d.id],
    });
  }

  events.sort((a, b) => new Date(a.timestampUtc).getTime() - new Date(b.timestampUtc).getTime());
  return events;
}

export function buildCorrelations(
  activeCase: CaseRecord,
  findings: AnomalyFinding[],
): CorrelatedChain[] {
  const findingByHistoryId = new Map<string, AnomalyFinding>();
  for (const f of findings) {
    findingByHistoryId.set(f.historyId, f);
  }

  const chains: CorrelatedChain[] = [];
  const windowMs = 6 * 60 * 60 * 1000; // 6-hour correlation window

  for (const dl of activeCase.downloads) {
    const dlMs = new Date(dl.timestampUtc).getTime();

    const exactVisits = activeCase.history.filter(
      (h) => h.url === dl.sourceUrl || dl.sourceUrl.startsWith(h.url),
    );
    const domainVisits = activeCase.history
      .filter((h) => h.domain === dl.domain)
      .filter((h) => Math.abs(new Date(h.timestampUtc).getTime() - dlMs) <= windowMs)
      .sort((a, b) => new Date(a.timestampUtc).getTime() - new Date(b.timestampUtc).getTime());

    const relatedVisits = exactVisits.length > 0 ? exactVisits : domainVisits;
    const matchBasis: CorrelatedChain['matchBasis'] =
      exactVisits.length > 0 ? 'exact_url' : 'same_domain_window';

    const relatedSearches = activeCase.searches.filter((s) => {
      const sMs = new Date(s.timestampUtc).getTime();
      return sMs <= dlMs && dlMs - sMs <= windowMs;
    }).slice(-3);

    const closestVisit = relatedVisits
      .map((v) => Math.abs(dlMs - new Date(v.timestampUtc).getTime()))
      .sort((a, b) => a - b)[0];
    const deltaSeconds = closestVisit !== undefined ? Math.round(closestVisit / 1000) : 0;

    let maxPriority: CorrelatedChain['maxPriority'] = 'low';
    for (const v of relatedVisits) {
      const f = findingByHistoryId.get(v.id);
      if (f?.priority === 'high') {
        maxPriority = 'high';
        break;
      }
      if (f?.priority === 'review') {
        maxPriority = 'review';
      }
    }

    chains.push({
      id: `corr-${dl.id}`,
      domain: dl.domain,
      downloadId: dl.id,
      filename: dl.filename,
      downloadTimeUtc: dl.timestampUtc,
      sourceUrl: dl.sourceUrl,
      mimeType: dl.mimeType,
      totalBytes: dl.totalBytes,
      relatedVisits: relatedVisits.slice(0, 6),
      relatedSearches,
      matchBasis,
      deltaSeconds,
      maxPriority,
      evidenceRefIds: [
        dl.sourceRecordId,
        ...relatedVisits.slice(0, 4).map((v) => v.sourceRecordId),
      ],
    });
  }

  const order = { high: 3, review: 2, low: 1 };
  chains.sort((a, b) => order[b.maxPriority] - order[a.maxPriority] || b.downloadTimeUtc.localeCompare(a.downloadTimeUtc));
  return chains;
}

export function buildDomainSummaries(
  activeCase: CaseRecord,
  findings: AnomalyFinding[],
): DomainActivitySummary[] {
  const map = new Map<
    string,
    {
      visits: number;
      urls: Set<string>;
      downloads: number;
      httpVisits: number;
      first: string;
      last: string;
      maxScore: number;
      timestamps: number[];
    }
  >();

  const findingByHistoryId = new Map<string, AnomalyFinding>();
  for (const f of findings) {
    findingByHistoryId.set(f.historyId, f);
  }

  for (const h of activeCase.history) {
    const rec = map.get(h.domain) ?? {
      visits: 0,
      urls: new Set<string>(),
      downloads: 0,
      httpVisits: 0,
      first: h.timestampUtc,
      last: h.timestampUtc,
      maxScore: 0,
      timestamps: [],
    };
    rec.visits += h.visitCount;
    rec.urls.add(h.url);
    if (h.url.toLowerCase().startsWith('http://')) rec.httpVisits += 1;
    if (h.timestampUtc < rec.first) rec.first = h.timestampUtc;
    if (h.timestampUtc > rec.last) rec.last = h.timestampUtc;
    const f = findingByHistoryId.get(h.id);
    if (f && f.combinedScore > rec.maxScore) rec.maxScore = f.combinedScore;
    rec.timestamps.push(new Date(h.timestampUtc).getTime());
    map.set(h.domain, rec);
  }

  for (const d of activeCase.downloads) {
    const rec = map.get(d.domain);
    if (rec) rec.downloads += 1;
  }

  const summaries: DomainActivitySummary[] = [];
  for (const [domain, rec] of map.entries()) {
    const sorted = rec.timestamps.sort((a, b) => a - b);
    let burstDetected = false;
    for (let i = 2; i < sorted.length; i++) {
      // 3+ visits within 10 minutes
      if (sorted[i] - sorted[i - 2] <= 10 * 60 * 1000) {
        burstDetected = true;
        break;
      }
    }
    summaries.push({
      domain,
      visitCount: rec.visits,
      uniqueUrls: rec.urls.size,
      downloadCount: rec.downloads,
      httpVisits: rec.httpVisits,
      firstSeenUtc: rec.first,
      lastSeenUtc: rec.last,
      maxScore: Number(rec.maxScore.toFixed(3)),
      burstDetected,
    });
  }

  summaries.sort((a, b) => b.visitCount - a.visitCount);
  return summaries;
}

export function formatBytes(bytes: number): string {
  if (!bytes || bytes <= 0) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB'];
  const exp = Math.min(units.length - 1, Math.floor(Math.log(bytes) / Math.log(1024)));
  const val = bytes / Math.pow(1024, exp);
  return `${val < 10 ? val.toFixed(1) : Math.round(val)} ${units[exp]}`;
}

export function formatUtc(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toISOString().replace('T', ' ').slice(0, 19) + ' UTC';
}

export function formatShortDate(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toISOString().slice(0, 10);
}
