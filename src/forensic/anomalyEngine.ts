/**
 * Explainable AI Anomaly Detection Engine
 * Implements:
 *  - Deterministic Isolation Forest (Liu et al., 2008) with path-length scoring
 *  - K-Means clustering on standardised browsing features
 *  - Weighted investigative review priority scoring + feature attribution
 *  - Ground-truth evaluation metrics (Precision, Recall, F1, Confusion Matrix, ROC-AUC)
 */
import type {
  AnalysisConfig,
  AnomalyFinding,
  ClusterSummary,
  DownloadEntry,
  FeatureContribution,
  HistoryEntry,
  ModelEvaluationMetrics,
  ReviewPriority,
  RocPoint,
} from '../types/forensics';
import { analyzeUrl } from './urlAnalyzer';

export const DEFAULT_ANALYSIS_CONFIG: AnalysisConfig = {
  contamination: 0.16,
  numTrees: 100,
  sampleSize: 64,
  weightAnomaly: 0.45,
  weightHeuristic: 0.4,
  weightDownload: 0.15,
};

interface FeatureMeta {
  key: keyof FeatureVector;
  label: string;
  format: (v: number) => string;
}

interface FeatureVector {
  urlLength: number;
  subdomainCount: number;
  domainFreq: number;
  visitCount: number;
  downloadCount: number;
  nightHourFlag: number;
  isHttp: number;
  entropy: number;
  heuristicScore: number;
  unfamiliarDomain: number;
}

const FEATURE_META: FeatureMeta[] = [
  { key: 'urlLength', label: 'URL length', format: (v) => `${Math.round(v)} chars` },
  { key: 'subdomainCount', label: 'Subdomain depth', format: (v) => `${Math.round(v)} levels` },
  { key: 'domainFreq', label: 'Domain frequency', format: (v) => `${Math.round(v)} visits` },
  { key: 'visitCount', label: 'Record visit count', format: (v) => `${Math.round(v)}` },
  { key: 'downloadCount', label: 'Linked downloads', format: (v) => `${Math.round(v)}` },
  { key: 'nightHourFlag', label: 'Off-hours (00–05 UTC)', format: (v) => (v > 0.5 ? 'Yes' : 'No') },
  { key: 'isHttp', label: 'Unencrypted HTTP', format: (v) => (v > 0.5 ? 'HTTP' : 'HTTPS') },
  { key: 'entropy', label: 'URL entropy', format: (v) => `${v.toFixed(2)} bits` },
  { key: 'heuristicScore', label: 'URL heuristic score', format: (v) => v.toFixed(2) },
  { key: 'unfamiliarDomain', label: 'Single-visit domain', format: (v) => (v > 0.5 ? 'Yes' : 'No') },
];

// Deterministic Mulberry32 PRNG for reproducible forensic runs
function mulberry32(seed: number): () => number {
  let a = seed >>> 0;
  return function () {
    a |= 0;
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

interface IsoNode {
  leaf: boolean;
  size: number;
  feature?: number;
  split?: number;
  left?: IsoNode;
  right?: IsoNode;
}

function cFactor(n: number): number {
  if (n <= 1) return 0;
  if (n === 2) return 1;
  return 2 * (Math.log(n - 1) + 0.5772156649) - (2 * (n - 1)) / n;
}

function buildIsoTree(
  data: number[][],
  height: number,
  maxHeight: number,
  rng: () => number,
): IsoNode {
  if (height >= maxHeight || data.length <= 1) {
    return { leaf: true, size: data.length };
  }
  const dims = data[0].length;
  // Pick a feature with non-zero variance
  const candidates: number[] = [];
  for (let d = 0; d < dims; d++) {
    let min = Infinity;
    let max = -Infinity;
    for (let i = 0; i < data.length; i++) {
      if (data[i][d] < min) min = data[i][d];
      if (data[i][d] > max) max = data[i][d];
    }
    if (max > min) candidates.push(d);
  }
  if (candidates.length === 0) {
    return { leaf: true, size: data.length };
  }
  const feature = candidates[Math.floor(rng() * candidates.length)];
  let min = Infinity;
  let max = -Infinity;
  for (let i = 0; i < data.length; i++) {
    const val = data[i][feature];
    if (val < min) min = val;
    if (val > max) max = val;
  }
  const split = min + rng() * (max - min);
  const left: number[][] = [];
  const right: number[][] = [];
  for (let i = 0; i < data.length; i++) {
    if (data[i][feature] < split) left.push(data[i]);
    else right.push(data[i]);
  }
  if (left.length === 0 || right.length === 0) {
    return { leaf: true, size: data.length };
  }
  return {
    leaf: false,
    size: data.length,
    feature,
    split,
    left: buildIsoTree(left, height + 1, maxHeight, rng),
    right: buildIsoTree(right, height + 1, maxHeight, rng),
  };
}

function pathLength(point: number[], node: IsoNode, height: number): number {
  if (node.leaf || node.feature === undefined || node.split === undefined) {
    return height + cFactor(node.size);
  }
  if (point[node.feature] < node.split && node.left) {
    return pathLength(point, node.left, height + 1);
  }
  if (node.right) {
    return pathLength(point, node.right, height + 1);
  }
  return height;
}

function runIsolationForest(matrix: number[][], numTrees: number, requestedSampleSize: number): number[] {
  const n = matrix.length;
  if (n === 0) return [];
  if (n < 4) return matrix.map(() => 0.25);

  const sampleSize = Math.min(requestedSampleSize, n);
  const maxHeight = Math.ceil(Math.log2(sampleSize));
  const rng = mulberry32(4219);
  const trees: IsoNode[] = [];

  for (let t = 0; t < numTrees; t++) {
    const indices = Array.from({ length: n }, (_, i) => i);
    for (let i = n - 1; i > 0; i--) {
      const j = Math.floor(rng() * (i + 1));
      [indices[i], indices[j]] = [indices[j], indices[i]];
    }
    const sample = indices.slice(0, sampleSize).map((idx) => matrix[idx]);
    trees.push(buildIsoTree(sample, 0, maxHeight, rng));
  }

  const cn = cFactor(sampleSize) || 1;
  return matrix.map((point) => {
    let total = 0;
    for (let t = 0; t < trees.length; t++) {
      total += pathLength(point, trees[t], 0);
    }
    const avgPath = total / trees.length;
    const score = Math.pow(2, -avgPath / cn);
    return Number(Math.max(0, Math.min(1, score)).toFixed(4));
  });
}

function runKMeans(points: number[][], k = 3): number[] {
  const n = points.length;
  if (n === 0) return [];
  const effectiveK = Math.min(k, n);
  const dims = points[0].length;
  const rng = mulberry32(9021);

  // Pick initial centroids spread deterministically
  const centroids: number[][] = [];
  const firstIdx = 0;
  centroids.push([...points[firstIdx]]);
  while (centroids.length < effectiveK) {
    const idx = Math.floor(rng() * n);
    centroids.push([...points[idx]]);
  }

  const assignments = new Array(n).fill(0);
  for (let iter = 0; iter < 15; iter++) {
    let changed = false;
    for (let i = 0; i < n; i++) {
      let best = 0;
      let bestDist = Infinity;
      for (let c = 0; c < effectiveK; c++) {
        let dist = 0;
        for (let d = 0; d < dims; d++) {
          const diff = points[i][d] - centroids[c][d];
          dist += diff * diff;
        }
        if (dist < bestDist) {
          bestDist = dist;
          best = c;
        }
      }
      if (assignments[i] !== best) {
        assignments[i] = best;
        changed = true;
      }
    }
    if (!changed) break;
    const sums = Array.from({ length: effectiveK }, () => new Array(dims).fill(0));
    const counts = new Array(effectiveK).fill(0);
    for (let i = 0; i < n; i++) {
      const c = assignments[i];
      counts[c] += 1;
      for (let d = 0; d < dims; d++) {
        sums[c][d] += points[i][d];
      }
    }
    for (let c = 0; c < effectiveK; c++) {
      if (counts[c] === 0) continue;
      for (let d = 0; d < dims; d++) {
        centroids[c][d] = sums[c][d] / counts[c];
      }
    }
  }
  return assignments;
}

export interface AnomalyEngineOutput {
  findings: AnomalyFinding[];
  clusters: ClusterSummary[];
  evaluation: ModelEvaluationMetrics | null;
}

export function analyzeCaseAnomalies(
  history: HistoryEntry[],
  downloads: DownloadEntry[],
  config: AnalysisConfig = DEFAULT_ANALYSIS_CONFIG,
): AnomalyEngineOutput {
  if (history.length === 0) {
    return { findings: [], clusters: [], evaluation: null };
  }

  const domainCounts = new Map<string, number>();
  const domainDownloads = new Map<string, number>();
  for (const h of history) {
    domainCounts.set(h.domain, (domainCounts.get(h.domain) ?? 0) + 1);
  }
  for (const d of downloads) {
    domainDownloads.set(d.domain, (domainDownloads.get(d.domain) ?? 0) + 1);
  }

  const urlAnalyses = history.map((h) => analyzeUrl(h.url));
  const rawFeatures: FeatureVector[] = history.map((h, i) => {
    const ua = urlAnalyses[i];
    const hour = new Date(h.timestampUtc).getUTCHours();
    const domFreq = domainCounts.get(h.domain) ?? 1;
    const dlCount = domainDownloads.get(h.domain) ?? 0;
    return {
      urlLength: ua.urlLength,
      subdomainCount: ua.subdomainCount,
      domainFreq: domFreq,
      visitCount: h.visitCount,
      downloadCount: dlCount,
      nightHourFlag: hour >= 0 && hour < 6 ? 1 : 0,
      isHttp: ua.isHttp ? 1 : 0,
      entropy: ua.entropy,
      heuristicScore: ua.heuristicScore,
      unfamiliarDomain: domFreq === 1 ? 1 : 0,
    };
  });

  // Standardise matrix (z-score)
  const keys = FEATURE_META.map((m) => m.key);
  const means: number[] = [];
  const stds: number[] = [];
  for (const key of keys) {
    const vals = rawFeatures.map((f) => f[key]);
    const mean = vals.reduce((a, b) => a + b, 0) / vals.length;
    const variance = vals.reduce((a, b) => a + (b - mean) ** 2, 0) / vals.length;
    means.push(mean);
    stds.push(Math.sqrt(variance) || 1);
  }

  const rawMatrix = rawFeatures.map((f) => keys.map((k) => f[k]));
  const scaledMatrix = rawMatrix.map((row) => row.map((v, d) => (v - means[d]) / stds[d]));

  const isoScores = runIsolationForest(scaledMatrix, config.numTrees, config.sampleSize);
  const clusterIds = runKMeans(scaledMatrix, Math.min(3, Math.max(1, Math.floor(history.length / 4))));

  // Normalize weights
  const wSum = config.weightAnomaly + config.weightHeuristic + config.weightDownload || 1;
  const wA = config.weightAnomaly / wSum;
  const wH = config.weightHeuristic / wSum;
  const wD = config.weightDownload / wSum;

  // Name clusters descriptively based on average anomaly score
  const uniqueClusters = Array.from(new Set(clusterIds));
  const clusterStats = uniqueClusters.map((cid) => {
    const idxs = clusterIds.map((c, i) => (c === cid ? i : -1)).filter((i) => i >= 0);
    const avgIso = idxs.reduce((s, i) => s + isoScores[i], 0) / idxs.length;
    const avgLen = idxs.reduce((s, i) => s + rawFeatures[i].urlLength, 0) / idxs.length;
    const httpRatio = idxs.reduce((s, i) => s + rawFeatures[i].isHttp, 0) / idxs.length;
    const nightRatio = idxs.reduce((s, i) => s + rawFeatures[i].nightHourFlag, 0) / idxs.length;
    return { cid, count: idxs.length, avgIso, avgLen, httpRatio, nightRatio };
  });

  clusterStats.sort((a, b) => a.avgIso - b.avgIso);
  const clusterLabelMap = new Map<number, string>();
  clusterStats.forEach((cs, idx) => {
    if (clusterStats.length === 1) clusterLabelMap.set(cs.cid, 'General browsing');
    else if (idx === 0) clusterLabelMap.set(cs.cid, 'Routine browsing');
    else if (idx === clusterStats.length - 1) clusterLabelMap.set(cs.cid, 'Outlier / review cluster');
    else clusterLabelMap.set(cs.cid, 'Mixed activity');
  });

  const clusters: ClusterSummary[] = clusterStats.map((cs) => ({
    clusterId: cs.cid,
    label: clusterLabelMap.get(cs.cid) ?? `Cluster ${cs.cid + 1}`,
    count: cs.count,
    avgAnomalyScore: Number(cs.avgIso.toFixed(3)),
    avgUrlLength: Math.round(cs.avgLen),
    httpRatio: Number(cs.httpRatio.toFixed(2)),
    nightActivityRatio: Number(cs.nightRatio.toFixed(2)),
  }));

  // Compute combined scores and contamination-based quantile threshold
  const combinedScores = history.map((_, i) => {
    const dlFactor = Math.min(1, rawFeatures[i].downloadCount * 0.5);
    return Number((wA * isoScores[i] + wH * urlAnalyses[i].heuristicScore + wD * dlFactor).toFixed(4));
  });

  const sortedDesc = [...combinedScores].sort((a, b) => b - a);
  const highIdx = Math.max(0, Math.floor(sortedDesc.length * Math.min(0.12, config.contamination * 0.6)) - 1);
  const reviewIdx = Math.max(0, Math.floor(sortedDesc.length * config.contamination) - 1);
  const highCutoff = Math.max(0.58, sortedDesc[highIdx] ?? 0.72);
  const reviewCutoff = Math.max(0.42, sortedDesc[reviewIdx] ?? 0.52);

  const findings: AnomalyFinding[] = history.map((h, i) => {
    const ua = urlAnalyses[i];
    const combined = combinedScores[i];
    const priority: ReviewPriority =
      combined >= highCutoff || ua.heuristicScore >= 0.7
        ? 'high'
        : combined >= reviewCutoff || ua.heuristicScore >= 0.38
          ? 'review'
          : 'low';

    // Build top feature contributions (positive deviation toward risk)
    const contributions: FeatureContribution[] = FEATURE_META.map((meta, d) => {
      const z = scaledMatrix[i][d];
      // Lower domainFreq / visitCount is more anomalous; others higher is more anomalous
      const directed = meta.key === 'domainFreq' || meta.key === 'visitCount' ? -z : z;
      return {
        feature: meta.key,
        label: meta.label,
        value: meta.format(rawFeatures[i][meta.key]),
        zScore: Number(z.toFixed(2)),
        contribution: Math.max(0, directed),
      };
    })
      .sort((a, b) => b.contribution - a.contribution)
      .slice(0, 4);

    const maxContrib = Math.max(...contributions.map((c) => c.contribution), 1);
    const normalizedContribs = contributions.map((c) => ({
      ...c,
      contribution: Number((c.contribution / maxContrib).toFixed(2)),
    }));

    const parts: string[] = [];
    if (ua.flags.length > 0) {
      parts.push(ua.flags.slice(0, 2).map((f) => f.label).join(' and '));
    }
    if (rawFeatures[i].nightHourFlag === 1) {
      parts.push('off-hours access (00:00–05:59 UTC)');
    }
    if (rawFeatures[i].downloadCount > 0) {
      parts.push(`${rawFeatures[i].downloadCount} associated download(s) on domain`);
    }
    if (parts.length === 0) {
      parts.push(`Isolation score ${isoScores[i].toFixed(2)} within baseline profile behaviour`);
    }

    const explanation =
      priority === 'low'
        ? `${parts.join('; ')}. Consistent with ordinary browsing patterns; no escalation indicated.`
        : `${parts.join('; ')}. Flagged for human investigator verification — automated scores do not establish malicious intent.`;

    return {
      id: `fnd-${h.id}`,
      evidenceId: h.evidenceId,
      historyId: h.id,
      url: h.url,
      title: h.title,
      domain: h.domain,
      browser: h.browser,
      timestampUtc: h.timestampUtc,
      anomalyScore: isoScores[i],
      heuristicScore: ua.heuristicScore,
      combinedScore: combined,
      priority,
      clusterId: clusterIds[i],
      clusterLabel: clusterLabelMap.get(clusterIds[i]) ?? 'General',
      flags: ua.flags,
      contributions: normalizedContribs,
      explanation,
      correlatedDownloadCount: rawFeatures[i].downloadCount,
      groundTruthLabel: h.groundTruthLabel,
    };
  });

  findings.sort((a, b) => b.combinedScore - a.combinedScore);

  const labelled = findings.filter((f) => f.groundTruthLabel === 0 || f.groundTruthLabel === 1);
  const evaluation =
    labelled.length >= 8 ? computeEvaluationMetrics(labelled, reviewCutoff) : null;

  return { findings, clusters, evaluation };
}

function computeEvaluationMetrics(
  labelled: AnomalyFinding[],
  threshold: number,
): ModelEvaluationMetrics {
  let tp = 0;
  let fp = 0;
  let tn = 0;
  let fn = 0;
  const positives = labelled.filter((f) => f.groundTruthLabel === 1).length;
  const negatives = labelled.length - positives;

  for (const f of labelled) {
    const pred = f.combinedScore >= threshold ? 1 : 0;
    const actual = f.groundTruthLabel ?? 0;
    if (pred === 1 && actual === 1) tp++;
    else if (pred === 1 && actual === 0) fp++;
    else if (pred === 0 && actual === 0) tn++;
    else fn++;
  }

  const precision = tp + fp > 0 ? tp / (tp + fp) : 0;
  const recall = tp + fn > 0 ? tp / (tp + fn) : 0;
  const f1Score = precision + recall > 0 ? (2 * precision * recall) / (precision + recall) : 0;
  const falsePositiveRate = fp + tn > 0 ? fp / (fp + tn) : 0;
  const accuracy = labelled.length > 0 ? (tp + tn) / labelled.length : 0;

  // Build ROC curve across thresholds
  const thresholds = Array.from({ length: 21 }, (_, i) => i * 0.05);
  const rocCurve: RocPoint[] = thresholds
    .map((th) => {
      let cTp = 0;
      let cFp = 0;
      for (const f of labelled) {
        const pred = f.combinedScore >= th ? 1 : 0;
        if (pred === 1 && f.groundTruthLabel === 1) cTp++;
        if (pred === 1 && f.groundTruthLabel === 0) cFp++;
      }
      return {
        threshold: Number(th.toFixed(2)),
        tpr: positives > 0 ? Number((cTp / positives).toFixed(3)) : 0,
        fpr: negatives > 0 ? Number((cFp / negatives).toFixed(3)) : 0,
      };
    })
    .sort((a, b) => a.fpr - b.fpr || a.tpr - b.tpr);

  let rocAuc = 0;
  for (let i = 1; i < rocCurve.length; i++) {
    const dx = rocCurve[i].fpr - rocCurve[i - 1].fpr;
    const avgY = (rocCurve[i].tpr + rocCurve[i - 1].tpr) / 2;
    rocAuc += dx * avgY;
  }

  return {
    sampleCount: labelled.length,
    positives,
    negatives,
    threshold: Number(threshold.toFixed(3)),
    tp,
    fp,
    tn,
    fn,
    precision: Number(precision.toFixed(3)),
    recall: Number(recall.toFixed(3)),
    f1Score: Number(f1Score.toFixed(3)),
    falsePositiveRate: Number(falsePositiveRate.toFixed(3)),
    accuracy: Number(accuracy.toFixed(3)),
    rocAuc: Number(Math.max(0, Math.min(1, rocAuc)).toFixed(3)),
    rocCurve,
    splitMethod: 'Controlled labelled profile holdout (NIST-style evaluation)',
  };
}
