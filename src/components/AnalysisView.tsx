import { useMemo, useState } from 'react';
import {
  Area,
  AreaChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import type {
  AnalysisConfig,
  AnomalyFinding,
  ClusterSummary,
  ModelEvaluationMetrics,
} from '../types/forensics';
import { analyzeUrl } from '../forensic/urlAnalyzer';
import { formatUtc } from '../forensic/timelineAndCorrelation';

interface AnalysisViewProps {
  findings: AnomalyFinding[];
  clusters: ClusterSummary[];
  evaluation: ModelEvaluationMetrics | null;
  config: AnalysisConfig;
  isDark: boolean;
  selectedFindingId: string | null;
  onSelectFinding: (id: string) => void;
  onUpdateConfig: (next: AnalysisConfig) => void;
}

const EXAMPLE_URLS = [
  'https://www.wikipedia.org',
  'http://login-example.test/auth',
  'http://192.0.2.10/account/verify',
  'https://secure-example.test.verify.invalid/reset',
];

export function AnalysisView({
  findings,
  clusters,
  evaluation,
  config,
  isDark,
  selectedFindingId,
  onSelectFinding,
  onUpdateConfig,
}: AnalysisViewProps) {
  const [priorityFilter, setPriorityFilter] = useState<'all' | 'high' | 'review' | 'low'>('all');
  const [testUrl, setTestUrl] = useState('http://192.0.2.10/account/login?session=a83f91b7c2');

  const urlResult = useMemo(() => analyzeUrl(testUrl.trim() || 'https://example.org'), [testUrl]);

  const filtered = useMemo(
    () =>
      findings.filter((f) => (priorityFilter === 'all' ? true : f.priority === priorityFilter)),
    [findings, priorityFilter],
  );

  const activeFinding =
    findings.find((f) => f.id === selectedFindingId) ?? filtered[0] ?? findings[0] ?? null;

  const rocStroke = isDark ? '#2DD4BF' : '#1D4ED8';
  const gridStroke = isDark ? '#1E293B' : '#E2E8F0';
  const axisStroke = isDark ? '#94A3B8' : '#64748B';

  return (
    <div className="space-y-6">
      {/* Model controls */}
      <div className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#141B26] rounded-lg p-5 flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            Isolation Forest settings
          </h2>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
            Changes update anomaly scores, review tiers, and groups automatically
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-6 text-xs text-slate-700 dark:text-slate-300">
          <label className="flex items-center gap-3">
            <span>Expected outliers</span>
            <input
              type="range"
              min={0.05}
              max={0.35}
              step={0.01}
              value={config.contamination}
              onChange={(e) =>
                onUpdateConfig({ ...config, contamination: Number(e.target.value) })
              }
              className="w-24 accent-blue-700 dark:accent-teal-400"
            />
            <span className="font-mono tabular-nums text-slate-900 dark:text-slate-100 w-9 text-right">
              {Math.round(config.contamination * 100)}%
            </span>
          </label>
          <label className="flex items-center gap-2">
            <span>Trees</span>
            <select
              value={config.numTrees}
              onChange={(e) => onUpdateConfig({ ...config, numTrees: Number(e.target.value) })}
              className="px-2 py-1 bg-white dark:bg-[#0E131B] border border-slate-300 dark:border-slate-700 rounded text-slate-900 dark:text-slate-100 font-mono text-xs"
            >
              <option value={50}>50</option>
              <option value={100}>100</option>
              <option value={150}>150</option>
              <option value={200}>200</option>
            </select>
          </label>
        </div>
      </div>

      {/* Findings table + detail panel */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        <div className="lg:col-span-7 border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#141B26] rounded-lg overflow-hidden">
          <div className="px-5 py-3.5 border-b border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-3">
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Scored URLs
            </h3>
            <div className="flex items-center gap-1 text-xs">
              {(['all', 'high', 'review', 'low'] as const).map((tier) => (
                <button
                  key={tier}
                  onClick={() => setPriorityFilter(tier)}
                  className={`px-2.5 py-1 rounded transition-colors capitalize whitespace-nowrap shrink-0 cursor-pointer ${
                    priorityFilter === tier
                      ? 'bg-slate-100 dark:bg-slate-800 text-slate-900 dark:text-slate-100 font-medium border border-slate-300 dark:border-slate-700'
                      : 'text-slate-500 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
                  }`}
                >
                  {tier === 'all' ? `All (${findings.length})` : tier}
                </button>
              ))}
            </div>
          </div>
          <div className="overflow-x-auto max-h-[450px] overflow-y-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead className="sticky top-0 bg-slate-50 dark:bg-slate-900 z-10 border-b border-slate-200 dark:border-slate-800">
                <tr className="text-slate-600 dark:text-slate-400 font-medium">
                  <th className="py-2.5 px-4">Domain / URL</th>
                  <th className="py-2.5 px-2.5 text-right">IF</th>
                  <th className="py-2.5 px-2.5 text-right">URL</th>
                  <th className="py-2.5 px-2.5 text-right">Score</th>
                  <th className="py-2.5 px-4 text-right">Priority</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                {filtered.map((f) => {
                  const selected = activeFinding?.id === f.id;
                  return (
                    <tr
                      key={f.id}
                      onClick={() => onSelectFinding(f.id)}
                      className={`cursor-pointer transition-colors ${
                        selected
                          ? 'bg-blue-50 dark:bg-teal-500/10'
                          : 'hover:bg-slate-50 dark:hover:bg-slate-800/40'
                      }`}
                    >
                      <td className="py-2.5 px-4 max-w-[290px]">
                        <p className="font-mono text-slate-900 dark:text-slate-100 truncate">
                          {f.domain}
                        </p>
                        <p className="text-[11px] text-slate-500 truncate mt-0.5">{f.url}</p>
                      </td>
                      <td className="py-2.5 px-2.5 text-right font-mono tabular-nums text-slate-600 dark:text-slate-400">
                        {f.anomalyScore.toFixed(2)}
                      </td>
                      <td className="py-2.5 px-2.5 text-right font-mono tabular-nums text-slate-600 dark:text-slate-400">
                        {f.heuristicScore.toFixed(2)}
                      </td>
                      <td className="py-2.5 px-2.5 text-right font-mono tabular-nums font-medium text-slate-900 dark:text-slate-100">
                        {f.combinedScore.toFixed(2)}
                      </td>
                      <td className="py-2.5 px-4 text-right whitespace-nowrap">
                        <span
                          className={
                            f.priority === 'high'
                              ? 'text-rose-700 dark:text-rose-400 font-medium'
                              : f.priority === 'review'
                                ? 'text-amber-700 dark:text-amber-400 font-medium'
                                : 'text-slate-500'
                          }
                        >
                          {f.priority === 'high'
                            ? 'High'
                            : f.priority === 'review'
                              ? 'Review'
                              : 'Low'}
                        </span>
                      </td>
                    </tr>
                  );
                })}
                {filtered.length === 0 && (
                  <tr>
                    <td colSpan={5} className="py-8 text-center text-sm text-slate-500">
                      No matching records.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </div>

        {/* Selected finding explanation */}
        <div className="lg:col-span-5 border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#141B26] rounded-lg p-5">
          {activeFinding ? (
            <div className="space-y-4">
              <div>
                <div className="flex items-baseline justify-between gap-2 text-xs">
                  <span
                    className={
                      activeFinding.priority === 'high'
                        ? 'text-rose-700 dark:text-rose-400 font-medium'
                        : activeFinding.priority === 'review'
                          ? 'text-amber-700 dark:text-amber-400 font-medium'
                          : 'text-emerald-700 dark:text-emerald-400 font-medium'
                    }
                  >
                    {activeFinding.priority === 'high'
                      ? 'High review priority'
                      : activeFinding.priority === 'review'
                        ? 'Flagged for review'
                        : 'Low anomaly'}
                  </span>
                  <span className="text-slate-500 dark:text-slate-400">
                    {activeFinding.clusterLabel}
                  </span>
                </div>
                <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100 mt-1.5 break-all font-mono">
                  {activeFinding.domain}
                </h3>
                <p className="text-xs text-slate-600 dark:text-slate-400 break-all mt-1">
                  {activeFinding.url}
                </p>
                <p className="text-[11px] text-slate-500 mt-1 font-mono">
                  {activeFinding.browser} · {formatUtc(activeFinding.timestampUtc)}
                </p>
              </div>

              <div className="grid grid-cols-3 border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#0E131B] rounded-md divide-x divide-slate-200 dark:divide-slate-800">
                <div className="px-3 py-2.5 text-center">
                  <p className="text-[11px] text-slate-500">IF score</p>
                  <p className="text-base font-mono font-semibold tabular-nums text-slate-900 dark:text-slate-100 mt-0.5">
                    {activeFinding.anomalyScore.toFixed(2)}
                  </p>
                </div>
                <div className="px-3 py-2.5 text-center">
                  <p className="text-[11px] text-slate-500">URL check</p>
                  <p className="text-base font-mono font-semibold tabular-nums text-slate-900 dark:text-slate-100 mt-0.5">
                    {activeFinding.heuristicScore.toFixed(2)}
                  </p>
                </div>
                <div className="px-3 py-2.5 text-center">
                  <p className="text-[11px] text-slate-500">Combined</p>
                  <p className="text-base font-mono font-semibold tabular-nums text-blue-700 dark:text-teal-400 mt-0.5">
                    {activeFinding.combinedScore.toFixed(2)}
                  </p>
                </div>
              </div>

              <div>
                <h4 className="text-xs font-medium text-slate-700 dark:text-slate-300 mb-2">
                  Main factors
                </h4>
                <div className="space-y-2.5">
                  {activeFinding.contributions.map((c) => (
                    <div key={c.feature}>
                      <div className="flex items-center justify-between text-xs mb-1">
                        <span className="text-slate-700 dark:text-slate-300">{c.label}</span>
                        <span className="font-mono text-slate-500 dark:text-slate-400 tabular-nums">
                          {c.value}
                        </span>
                      </div>
                      <div className="h-1.5 bg-slate-200 dark:bg-slate-800 rounded-full overflow-hidden">
                        <div
                          className="h-full bg-blue-700 dark:bg-teal-400 rounded-full"
                          style={{ width: `${Math.max(6, Math.round(c.contribution * 100))}%` }}
                        />
                      </div>
                    </div>
                  ))}
                </div>
              </div>

              {activeFinding.flags.length > 0 && (
                <div className="pt-2 border-t border-slate-200 dark:border-slate-800">
                  <h4 className="text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                    URL notes
                  </h4>
                  <ul className="space-y-1 text-xs text-slate-600 dark:text-slate-400">
                    {activeFinding.flags.map((fl) => (
                      <li key={fl.code}>
                        <span className="text-slate-900 dark:text-slate-100 font-medium">
                          {fl.label}:
                        </span>{' '}
                        {fl.detail}
                      </li>
                    ))}
                  </ul>
                </div>
              )}

              <p className="text-xs text-slate-600 dark:text-slate-400 pt-2 border-t border-slate-200 dark:border-slate-800 leading-relaxed">
                {activeFinding.explanation}
              </p>
            </div>
          ) : (
            <p className="text-sm text-slate-500 py-8 text-center">
              Select a row to view its score breakdown.
            </p>
          )}
        </div>
      </div>

      {/* Live URL checker */}
      <div className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#141B26] rounded-lg p-5">
        <div className="flex flex-wrap items-baseline justify-between gap-2 mb-3">
          <div>
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              URL checker
            </h3>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              Test any URL structure locally without visiting the website
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-3 text-xs">
            {EXAMPLE_URLS.map((ex) => (
              <button
                key={ex}
                onClick={() => setTestUrl(ex)}
                className="text-blue-700 dark:text-teal-400 hover:underline cursor-pointer"
              >
                {ex.replace(/^https?:\/\//, '').slice(0, 22)}
              </button>
            ))}
          </div>
        </div>
        <input
          type="text"
          value={testUrl}
          onChange={(e) => setTestUrl(e.target.value)}
          placeholder="Paste a URL to check..."
          className="w-full px-3.5 py-2 text-sm font-mono bg-white dark:bg-[#0E131B] border border-slate-300 dark:border-slate-700 rounded-md text-slate-900 dark:text-slate-100 focus:outline-none focus:border-blue-600 dark:focus:border-teal-500"
        />
        <div className="mt-4 grid grid-cols-2 sm:grid-cols-5 gap-4 text-xs">
          <div>
            <p className="text-slate-500 dark:text-slate-400">Protocol</p>
            <p
              className={`font-mono mt-0.5 font-medium ${
                urlResult.isHttp
                  ? 'text-amber-700 dark:text-amber-400'
                  : 'text-emerald-700 dark:text-emerald-400'
              }`}
            >
              {urlResult.protocol.toUpperCase()}
            </p>
          </div>
          <div>
            <p className="text-slate-500 dark:text-slate-400">Subdomains</p>
            <p className="font-mono tabular-nums text-slate-900 dark:text-slate-100 mt-0.5">
              {urlResult.subdomainCount}
            </p>
          </div>
          <div>
            <p className="text-slate-500 dark:text-slate-400">Length</p>
            <p className="font-mono tabular-nums text-slate-900 dark:text-slate-100 mt-0.5">
              {urlResult.urlLength} chars
            </p>
          </div>
          <div>
            <p className="text-slate-500 dark:text-slate-400">Entropy</p>
            <p className="font-mono tabular-nums text-slate-900 dark:text-slate-100 mt-0.5">
              {urlResult.entropy.toFixed(2)} bits
            </p>
          </div>
          <div>
            <p className="text-slate-500 dark:text-slate-400">Result</p>
            <p
              className={`font-mono tabular-nums font-semibold mt-0.5 ${
                urlResult.classification === 'flagged'
                  ? 'text-rose-700 dark:text-rose-400'
                  : urlResult.classification === 'unusual'
                    ? 'text-amber-700 dark:text-amber-400'
                    : 'text-emerald-700 dark:text-emerald-400'
              }`}
            >
              {urlResult.heuristicScore.toFixed(2)} ({urlResult.classification})
            </p>
          </div>
        </div>
        {urlResult.flags.length > 0 && (
          <p className="mt-3 pt-3 border-t border-slate-200 dark:border-slate-800 text-xs text-slate-600 dark:text-slate-400">
            Notes: {urlResult.flags.map((f) => f.label).join(' · ')}
          </p>
        )}
      </div>

      {/* Clusters & evaluation */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        <div className="lg:col-span-5 border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#141B26] rounded-lg overflow-hidden">
          <div className="px-5 py-4 border-b border-slate-200 dark:border-slate-800">
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Browsing groups (K-Means)
            </h3>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              Automatic clustering based on URL and visit features
            </p>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-900/50 text-slate-600 dark:text-slate-400 font-medium">
                  <th className="py-2.5 px-5">Group</th>
                  <th className="py-2.5 px-3 text-right">Records</th>
                  <th className="py-2.5 px-3 text-right">Avg IF</th>
                  <th className="py-2.5 px-5 text-right">HTTP %</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                {clusters.map((c) => (
                  <tr key={c.clusterId}>
                    <td className="py-3 px-5 text-slate-900 dark:text-slate-100 font-medium">
                      {c.label}
                    </td>
                    <td className="py-3 px-3 text-right font-mono tabular-nums text-slate-700 dark:text-slate-300">
                      {c.count}
                    </td>
                    <td className="py-3 px-3 text-right font-mono tabular-nums text-slate-700 dark:text-slate-300">
                      {c.avgAnomalyScore.toFixed(2)}
                    </td>
                    <td className="py-3 px-5 text-right font-mono tabular-nums text-slate-700 dark:text-slate-300">
                      {Math.round(c.httpRatio * 100)}%
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>

        <div className="lg:col-span-7 border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#141B26] rounded-lg p-5">
          <div className="flex items-baseline justify-between gap-2 mb-4">
            <div>
              <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Model accuracy metrics
              </h3>
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                {evaluation
                  ? `Evaluated on ${evaluation.sampleCount} labelled sample records`
                  : 'Shown when ground-truth labels are included in the dataset.'}
              </p>
            </div>
            {evaluation && (
              <span className="font-mono text-xs text-blue-700 dark:text-teal-400 font-medium tabular-nums shrink-0">
                ROC-AUC {evaluation.rocAuc.toFixed(3)}
              </span>
            )}
          </div>

          {evaluation ? (
            <div className="grid grid-cols-1 sm:grid-cols-12 gap-5 items-center">
              <div className="sm:col-span-6 space-y-3">
                <div className="grid grid-cols-2 gap-3 text-xs">
                  <div className="border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#0E131B] rounded p-3">
                    <p className="text-slate-500 dark:text-slate-400">Precision</p>
                    <p className="font-mono text-lg font-semibold text-slate-900 dark:text-slate-100 tabular-nums mt-0.5">
                      {(evaluation.precision * 100).toFixed(1)}%
                    </p>
                  </div>
                  <div className="border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#0E131B] rounded p-3">
                    <p className="text-slate-500 dark:text-slate-400">Recall</p>
                    <p className="font-mono text-lg font-semibold text-slate-900 dark:text-slate-100 tabular-nums mt-0.5">
                      {(evaluation.recall * 100).toFixed(1)}%
                    </p>
                  </div>
                  <div className="border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#0E131B] rounded p-3">
                    <p className="text-slate-500 dark:text-slate-400">F1-score</p>
                    <p className="font-mono text-lg font-semibold text-slate-900 dark:text-slate-100 tabular-nums mt-0.5">
                      {evaluation.f1Score.toFixed(3)}
                    </p>
                  </div>
                  <div className="border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#0E131B] rounded p-3">
                    <p className="text-slate-500 dark:text-slate-400">False positive</p>
                    <p className="font-mono text-lg font-semibold text-slate-900 dark:text-slate-100 tabular-nums mt-0.5">
                      {(evaluation.falsePositiveRate * 100).toFixed(1)}%
                    </p>
                  </div>
                </div>
                <table className="w-full text-center text-xs border border-slate-200 dark:border-slate-800">
                  <thead>
                    <tr className="bg-slate-50 dark:bg-slate-900/50 text-slate-600 dark:text-slate-400">
                      <th className="py-1.5 px-2 text-left">Matrix</th>
                      <th className="py-1.5 px-2">Pred +</th>
                      <th className="py-1.5 px-2">Pred −</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-200 dark:divide-slate-800 font-mono tabular-nums">
                    <tr>
                      <td className="py-1.5 px-2 text-left text-slate-600 dark:text-slate-400 font-sans">
                        Actual +
                      </td>
                      <td className="py-1.5 px-2 text-emerald-700 dark:text-emerald-400 font-medium">
                        TP {evaluation.tp}
                      </td>
                      <td className="py-1.5 px-2 text-amber-700 dark:text-amber-400">
                        FN {evaluation.fn}
                      </td>
                    </tr>
                    <tr>
                      <td className="py-1.5 px-2 text-left text-slate-600 dark:text-slate-400 font-sans">
                        Actual −
                      </td>
                      <td className="py-1.5 px-2 text-rose-700 dark:text-rose-400">
                        FP {evaluation.fp}
                      </td>
                      <td className="py-1.5 px-2 text-slate-800 dark:text-slate-200">
                        TN {evaluation.tn}
                      </td>
                    </tr>
                  </tbody>
                </table>
              </div>

              <div className="sm:col-span-6 h-[200px]">
                <ResponsiveContainer width="100%" height="100%">
                  <AreaChart
                    data={evaluation.rocCurve}
                    margin={{ top: 8, right: 8, left: -20, bottom: 0 }}
                  >
                    <CartesianGrid strokeDasharray="3 3" stroke={gridStroke} />
                    <XAxis
                      dataKey="fpr"
                      type="number"
                      domain={[0, 1]}
                      stroke={axisStroke}
                      fontSize={10}
                      tickLine={false}
                    />
                    <YAxis
                      type="number"
                      domain={[0, 1]}
                      stroke={axisStroke}
                      fontSize={10}
                      tickLine={false}
                    />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: isDark ? '#0F172A' : '#FFFFFF',
                        border: isDark ? '1px solid #334155' : '1px solid #CBD5E1',
                        borderRadius: '6px',
                        fontSize: '11px',
                        color: isDark ? '#E2E8F0' : '#0F172A',
                      }}
                    />
                    <Area
                      type="stepAfter"
                      dataKey="tpr"
                      name="TPR"
                      stroke={rocStroke}
                      fill={rocStroke}
                      fillOpacity={0.16}
                      strokeWidth={2}
                    />
                  </AreaChart>
                </ResponsiveContainer>
              </div>
            </div>
          ) : (
            <p className="text-sm text-slate-500 py-8 text-center">
              Upload a labelled dataset to view accuracy metrics.
            </p>
          )}
        </div>
      </div>
    </div>
  );
}
