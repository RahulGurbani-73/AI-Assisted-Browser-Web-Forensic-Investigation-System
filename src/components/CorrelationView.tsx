import type { CorrelatedChain, DomainActivitySummary } from '../types/forensics';
import { formatBytes, formatUtc } from '../forensic/timelineAndCorrelation';

interface CorrelationViewProps {
  correlations: CorrelatedChain[];
  domainSummaries: DomainActivitySummary[];
}

export function CorrelationView({ correlations, domainSummaries }: CorrelationViewProps) {
  return (
    <div className="space-y-6">
      <div className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#141B26] rounded-lg overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-200 dark:border-slate-800">
          <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            Downloads linked to website visits
          </h2>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
            Matches downloaded files with their source URLs and visits within a 6-hour window
          </p>
        </div>

        <div className="divide-y divide-slate-200 dark:divide-slate-800">
          {correlations.map((chain) => (
            <div key={chain.id} className="p-5 space-y-3">
              <div className="flex flex-wrap items-baseline justify-between gap-3">
                <div>
                  <div className="flex items-center gap-2 text-xs">
                    <span
                      className={
                        chain.maxPriority === 'high'
                          ? 'text-rose-700 dark:text-rose-400 font-medium'
                          : chain.maxPriority === 'review'
                            ? 'text-amber-700 dark:text-amber-400 font-medium'
                            : 'text-emerald-700 dark:text-emerald-400 font-medium'
                      }
                    >
                      {chain.maxPriority === 'high'
                        ? 'High priority'
                        : chain.maxPriority === 'review'
                          ? 'Needs review'
                          : 'Normal'}
                    </span>
                    <span className="text-slate-300 dark:text-slate-700">·</span>
                    <span className="text-slate-600 dark:text-slate-400">
                      {chain.matchBasis === 'exact_url' ? 'Exact URL match' : 'Same domain'}
                    </span>
                    <span className="text-slate-300 dark:text-slate-700">·</span>
                    <span className="font-mono text-slate-500 dark:text-slate-400 tabular-nums">
                      Δ {chain.deltaSeconds}s
                    </span>
                  </div>
                  <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100 mt-1">
                    {chain.filename}
                  </h3>
                  <p className="font-mono text-xs text-slate-600 dark:text-slate-400 break-all mt-0.5">
                    {chain.sourceUrl}
                  </p>
                </div>
                <div className="text-right font-mono text-xs text-slate-600 dark:text-slate-400 tabular-nums shrink-0">
                  <p>{formatUtc(chain.downloadTimeUtc)}</p>
                  <p className="text-slate-500 mt-0.5">
                    {formatBytes(chain.totalBytes)} · {chain.mimeType}
                  </p>
                </div>
              </div>

              {chain.relatedVisits.length > 0 && (
                <div className="border-t border-slate-100 dark:border-slate-800/80 pt-3">
                  <p className="text-[11px] font-medium text-slate-500 dark:text-slate-400 mb-1.5">
                    Related visits ({chain.relatedVisits.length})
                  </p>
                  <div className="space-y-1">
                    {chain.relatedVisits.map((v) => (
                      <div
                        key={v.id}
                        className="flex flex-wrap items-baseline justify-between gap-2 text-xs"
                      >
                        <span className="font-mono text-slate-700 dark:text-slate-300 truncate max-w-[540px]">
                          {v.url}
                        </span>
                        <span className="font-mono text-[11px] text-slate-500 tabular-nums shrink-0">
                          {formatUtc(v.timestampUtc).replace(' UTC', '')}
                        </span>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>
          ))}
          {correlations.length === 0 && (
            <div className="py-10 px-5 text-center text-sm text-slate-500">
              No downloads available to correlate.
            </div>
          )}
        </div>
      </div>

      <div className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#141B26] rounded-lg overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-200 dark:border-slate-800">
          <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            Domain summary &amp; bursts
          </h2>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
            Highlights domains visited 3 or more times within 10 minutes
          </p>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-900/50 text-slate-600 dark:text-slate-400 font-medium">
                <th className="py-2.5 px-5">Domain</th>
                <th className="py-2.5 px-3 text-right">Visits</th>
                <th className="py-2.5 px-3 text-right">Unique URLs</th>
                <th className="py-2.5 px-3 text-right">Downloads</th>
                <th className="py-2.5 px-3 text-right">HTTP</th>
                <th className="py-2.5 px-3">Last seen (UTC)</th>
                <th className="py-2.5 px-5 text-right">Pattern</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
              {domainSummaries.map((d) => (
                <tr key={d.domain} className="hover:bg-slate-50 dark:hover:bg-slate-800/40">
                  <td className="py-2.5 px-5 font-mono text-slate-900 dark:text-slate-100">
                    {d.domain}
                  </td>
                  <td className="py-2.5 px-3 text-right font-mono tabular-nums text-slate-700 dark:text-slate-300">
                    {d.visitCount}
                  </td>
                  <td className="py-2.5 px-3 text-right font-mono tabular-nums text-slate-700 dark:text-slate-300">
                    {d.uniqueUrls}
                  </td>
                  <td className="py-2.5 px-3 text-right font-mono tabular-nums text-slate-700 dark:text-slate-300">
                    {d.downloadCount}
                  </td>
                  <td className="py-2.5 px-3 text-right font-mono tabular-nums text-slate-500">
                    {d.httpVisits}
                  </td>
                  <td className="py-2.5 px-3 font-mono text-[11px] text-slate-500 tabular-nums whitespace-nowrap">
                    {formatUtc(d.lastSeenUtc).replace(' UTC', '')}
                  </td>
                  <td className="py-2.5 px-5 text-right whitespace-nowrap">
                    {d.burstDetected ? (
                      <span className="text-amber-700 dark:text-amber-400 font-medium">
                        Burst detected
                      </span>
                    ) : (
                      <span className="text-slate-500">Normal</span>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
