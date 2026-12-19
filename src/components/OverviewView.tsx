import { useMemo } from 'react';
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { ArrowRight } from 'lucide-react';
import type {
  ActiveView,
  AnomalyFinding,
  CaseRecord,
  DomainActivitySummary,
} from '../types/forensics';
import { shortHash } from '../forensic/evidenceHash';
import { formatShortDate, formatUtc } from '../forensic/timelineAndCorrelation';

interface OverviewViewProps {
  activeCase: CaseRecord;
  findings: AnomalyFinding[];
  domainSummaries: DomainActivitySummary[];
  isDark: boolean;
  onNavigate: (view: ActiveView) => void;
  onInspectFinding: (findingId: string) => void;
}

export function OverviewView({
  activeCase,
  findings,
  domainSummaries,
  isDark,
  onNavigate,
  onInspectFinding,
}: OverviewViewProps) {
  const uniqueDomains = domainSummaries.length;
  const flaggedFindings = useMemo(
    () => findings.filter((f) => f.priority !== 'low'),
    [findings],
  );
  const highCount = findings.filter((f) => f.priority === 'high').length;
  const verifiedCount = activeCase.evidence.filter(
    (e) => e.integrityStatus === 'verified',
  ).length;

  const dailyData = useMemo(() => {
    const map = new Map<string, { date: string; routine: number; flagged: number }>();
    for (const f of findings) {
      const d = formatShortDate(f.timestampUtc);
      const entry = map.get(d) ?? { date: d, routine: 0, flagged: 0 };
      if (f.priority === 'low') entry.routine += 1;
      else entry.flagged += 1;
      map.set(d, entry);
    }
    return Array.from(map.values()).sort((a, b) => a.date.localeCompare(b.date));
  }, [findings]);

  const topDomains = useMemo(
    () =>
      domainSummaries.slice(0, 7).map((d) => ({
        domain: d.domain.length > 22 ? d.domain.slice(0, 20) + '…' : d.domain,
        visits: d.visitCount,
      })),
    [domainSummaries],
  );

  const gridStroke = isDark ? '#1E293B' : '#E2E8F0';
  const axisStroke = isDark ? '#94A3B8' : '#64748B';
  const primaryColor = isDark ? '#2DD4BF' : '#1D4ED8';
  const flaggedColor = isDark ? '#F59E0B' : '#D97706';
  const tooltipStyle = {
    backgroundColor: isDark ? '#0F172A' : '#FFFFFF',
    border: isDark ? '1px solid #334155' : '1px solid #CBD5E1',
    borderRadius: '6px',
    fontSize: '12px',
    color: isDark ? '#E2E8F0' : '#0F172A',
  };

  const metrics = [
    {
      label: 'History records',
      value: activeCase.history.length.toLocaleString(),
      sub: `${activeCase.searches.length} search queries`,
    },
    {
      label: 'Unique domains',
      value: uniqueDomains.toLocaleString(),
      sub: `${domainSummaries.filter((d) => d.httpVisits > 0).length} using HTTP`,
    },
    {
      label: 'Downloads',
      value: activeCase.downloads.length.toLocaleString(),
      sub: 'Extracted from profiles',
    },
    {
      label: 'Flagged items',
      value: flaggedFindings.length.toLocaleString(),
      sub: `${highCount} high priority`,
      accent: highCount > 0 ? 'text-rose-700 dark:text-rose-400' : undefined,
    },
    {
      label: 'SHA-256 verified',
      value: `${verifiedCount}/${activeCase.evidence.length}`,
      sub: 'Evidence files intact',
      accent:
        verifiedCount === activeCase.evidence.length && activeCase.evidence.length > 0
          ? 'text-emerald-700 dark:text-emerald-400'
          : 'text-amber-700 dark:text-amber-400',
    },
  ];

  return (
    <div className="space-y-6">
      {/* KPI row */}
      <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-5 border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#141B26] rounded-lg divide-y sm:divide-y-0 sm:divide-x divide-slate-200 dark:divide-slate-800">
        {metrics.map((m) => (
          <div key={m.label} className="px-5 py-4">
            <p className="text-xs text-slate-500 dark:text-slate-400">{m.label}</p>
            <p
              className={`mt-1 text-2xl font-semibold font-mono tabular-nums ${
                m.accent ?? 'text-slate-900 dark:text-slate-100'
              }`}
            >
              {m.value}
            </p>
            <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">{m.sub}</p>
          </div>
        ))}
      </div>

      {/* Charts */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        <div className="lg:col-span-7 border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#141B26] rounded-lg p-5">
          <div className="flex flex-wrap items-center justify-between gap-2 mb-4">
            <div>
              <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Daily browsing activity
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                Normal visits compared with items flagged for manual review
              </p>
            </div>
            <div className="flex items-center gap-4 text-xs text-slate-600 dark:text-slate-400">
              <span>
                <span className="inline-block w-2.5 h-2.5 bg-blue-600 dark:bg-teal-400 mr-1.5 align-middle rounded-xs" />
                Normal
              </span>
              <span>
                <span className="inline-block w-2.5 h-2.5 bg-amber-500 mr-1.5 align-middle rounded-xs" />
                Flagged
              </span>
            </div>
          </div>
          <div className="h-[250px]">
            {dailyData.length > 0 ? (
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={dailyData} margin={{ top: 8, right: 12, left: -16, bottom: 0 }}>
                  <defs>
                    <linearGradient id="routineFillTheme" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor={primaryColor} stopOpacity={0.24} />
                      <stop offset="95%" stopColor={primaryColor} stopOpacity={0} />
                    </linearGradient>
                    <linearGradient id="flaggedFillTheme" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor={flaggedColor} stopOpacity={0.24} />
                      <stop offset="95%" stopColor={flaggedColor} stopOpacity={0} />
                    </linearGradient>
                  </defs>
                  <CartesianGrid strokeDasharray="3 3" stroke={gridStroke} vertical={false} />
                  <XAxis
                    dataKey="date"
                    stroke={axisStroke}
                    fontSize={11}
                    tickLine={false}
                    axisLine={false}
                  />
                  <YAxis
                    stroke={axisStroke}
                    fontSize={11}
                    tickLine={false}
                    axisLine={false}
                    allowDecimals={false}
                  />
                  <Tooltip contentStyle={tooltipStyle} />
                  <Area
                    type="monotone"
                    dataKey="routine"
                    name="Normal visits"
                    stroke={primaryColor}
                    strokeWidth={2}
                    fillOpacity={1}
                    fill="url(#routineFillTheme)"
                  />
                  <Area
                    type="monotone"
                    dataKey="flagged"
                    name="Flagged"
                    stroke={flaggedColor}
                    strokeWidth={2}
                    fillOpacity={1}
                    fill="url(#flaggedFillTheme)"
                  />
                </AreaChart>
              </ResponsiveContainer>
            ) : (
              <div className="h-full flex items-center justify-center text-sm text-slate-500">
                Upload a browser file to see daily activity.
              </div>
            )}
          </div>
        </div>

        <div className="lg:col-span-5 border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#141B26] rounded-lg p-5">
          <div className="mb-4">
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Top visited domains
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              Total visit counts recorded across this case
            </p>
          </div>
          <div className="h-[250px]">
            {topDomains.length > 0 ? (
              <ResponsiveContainer width="100%" height="100%">
                <BarChart
                  data={topDomains}
                  layout="vertical"
                  margin={{ top: 4, right: 16, left: 4, bottom: 0 }}
                >
                  <CartesianGrid strokeDasharray="3 3" stroke={gridStroke} horizontal={false} />
                  <XAxis
                    type="number"
                    stroke={axisStroke}
                    fontSize={11}
                    tickLine={false}
                    axisLine={false}
                    allowDecimals={false}
                  />
                  <YAxis
                    type="category"
                    dataKey="domain"
                    width={126}
                    stroke={axisStroke}
                    fontSize={11}
                    tickLine={false}
                    axisLine={false}
                  />
                  <Tooltip contentStyle={tooltipStyle} />
                  <Bar dataKey="visits" name="Visits" fill={primaryColor} radius={[0, 3, 3, 0]} />
                </BarChart>
              </ResponsiveContainer>
            ) : (
              <div className="h-full flex items-center justify-center text-sm text-slate-500">
                No domains found yet.
              </div>
            )}
          </div>
        </div>
      </div>

      {/* Review queue + Evidence summary */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        <div className="lg:col-span-8 border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#141B26] rounded-lg overflow-hidden">
          <div className="px-5 py-4 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between gap-4">
            <div>
              <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                URLs flagged for review
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                Ranked using Isolation Forest anomaly scores and URL checks
              </p>
            </div>
            <button
              onClick={() => onNavigate('analysis')}
              className="inline-flex items-center gap-1 text-xs font-medium text-blue-700 dark:text-teal-400 hover:underline whitespace-nowrap shrink-0 cursor-pointer"
            >
              View all
              <ArrowRight className="w-3.5 h-3.5" />
            </button>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-900/50 text-xs text-slate-600 dark:text-slate-400 font-medium">
                  <th className="py-2.5 px-5">Domain</th>
                  <th className="py-2.5 px-3">Browser</th>
                  <th className="py-2.5 px-3 text-right">Score</th>
                  <th className="py-2.5 px-5 text-right">Priority</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800 text-sm">
                {flaggedFindings.slice(0, 6).map((f) => (
                  <tr
                    key={f.id}
                    onClick={() => {
                      onInspectFinding(f.id);
                      onNavigate('analysis');
                    }}
                    className="hover:bg-slate-50 dark:hover:bg-slate-800/40 cursor-pointer transition-colors"
                  >
                    <td className="py-2.5 px-5 max-w-[340px]">
                      <p className="font-mono text-xs text-slate-900 dark:text-slate-100 truncate">
                        {f.domain}
                      </p>
                      <p className="text-xs text-slate-500 dark:text-slate-400 truncate mt-0.5">
                        {f.flags.map((fl) => fl.label).join(' · ') || 'Unusual browsing pattern'}
                      </p>
                    </td>
                    <td className="py-2.5 px-3 text-xs text-slate-600 dark:text-slate-400 capitalize whitespace-nowrap">
                      {f.browser}
                    </td>
                    <td className="py-2.5 px-3 text-right font-mono text-xs tabular-nums text-slate-800 dark:text-slate-200">
                      {f.combinedScore.toFixed(2)}
                    </td>
                    <td className="py-2.5 px-5 text-right text-xs font-medium whitespace-nowrap">
                      <span
                        className={
                          f.priority === 'high'
                            ? 'text-rose-700 dark:text-rose-400'
                            : 'text-amber-700 dark:text-amber-400'
                        }
                      >
                        {f.priority === 'high' ? 'High' : 'Review'}
                      </span>
                    </td>
                  </tr>
                ))}
                {flaggedFindings.length === 0 && (
                  <tr>
                    <td colSpan={4} className="py-8 px-5 text-center text-sm text-slate-500">
                      No flagged items in this case.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </div>

        <div className="lg:col-span-4 border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#141B26] rounded-lg overflow-hidden">
          <div className="px-5 py-4 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
            <div>
              <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Evidence files
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                SHA-256 verification status
              </p>
            </div>
            <button
              onClick={() => onNavigate('cases')}
              className="text-xs font-medium text-blue-700 dark:text-teal-400 hover:underline whitespace-nowrap shrink-0 cursor-pointer"
            >
              Manage
            </button>
          </div>
          <div className="divide-y divide-slate-200 dark:divide-slate-800">
            {activeCase.evidence.map((ev) => (
              <div key={ev.id} className="px-5 py-3.5">
                <div className="flex items-baseline justify-between gap-2">
                  <p className="text-xs font-medium text-slate-900 dark:text-slate-100 truncate">
                    {ev.filename}
                  </p>
                  <span
                    className={`text-xs font-medium shrink-0 ${
                      ev.integrityStatus === 'verified'
                        ? 'text-emerald-700 dark:text-emerald-400'
                        : ev.integrityStatus === 'mismatch'
                          ? 'text-rose-700 dark:text-rose-400'
                          : 'text-amber-700 dark:text-amber-400'
                    }`}
                  >
                    {ev.integrityStatus === 'verified'
                      ? 'Verified'
                      : ev.integrityStatus === 'mismatch'
                        ? 'Mismatch'
                        : 'Pending'}
                  </span>
                </div>
                <p className="mt-1 font-mono text-[11px] text-slate-500 dark:text-slate-400 tabular-nums">
                  {shortHash(ev.sha256Initial, 14, 10)}
                </p>
                <p className="mt-1 text-[11px] text-slate-500">
                  {ev.sourceType.toUpperCase()} · {ev.historyCount} visits ·{' '}
                  {formatUtc(ev.lastVerifiedAtUtc).slice(0, 16)}
                </p>
              </div>
            ))}
            {activeCase.evidence.length === 0 && (
              <div className="px-5 py-8 text-center text-sm text-slate-500">
                No evidence files uploaded yet.
              </div>
            )}
          </div>
        </div>
      </div>

      {/* Quick links */}
      <div className="flex flex-wrap items-center gap-6 pt-1 text-xs">
        <button
          onClick={() => onNavigate('timeline')}
          className="text-blue-700 dark:text-teal-400 hover:underline cursor-pointer"
        >
          Open activity timeline →
        </button>
        <button
          onClick={() => onNavigate('correlation')}
          className="text-blue-700 dark:text-teal-400 hover:underline cursor-pointer"
        >
          View download correlations →
        </button>
        <button
          onClick={() => onNavigate('reports')}
          className="text-blue-700 dark:text-teal-400 hover:underline cursor-pointer"
        >
          Export PDF report or Python code →
        </button>
      </div>
    </div>
  );
}
