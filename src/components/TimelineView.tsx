import { useMemo, useState } from 'react';
import { Search } from 'lucide-react';
import type { TimelineEvent } from '../types/forensics';
import { formatShortDate, formatUtc } from '../forensic/timelineAndCorrelation';

interface TimelineViewProps {
  events: TimelineEvent[];
}

export function TimelineView({ events }: TimelineViewProps) {
  const [typeFilter, setTypeFilter] = useState<'all' | 'visit' | 'search' | 'download' | 'alert'>(
    'all',
  );
  const [dateFilter, setDateFilter] = useState<string>('all');
  const [query, setQuery] = useState('');
  const [selectedId, setSelectedId] = useState<string | null>(null);

  const uniqueDates = useMemo(() => {
    const set = new Set<string>();
    for (const ev of events) set.add(formatShortDate(ev.timestampUtc));
    return Array.from(set).sort();
  }, [events]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return events.filter((ev) => {
      if (typeFilter !== 'all' && ev.eventType !== typeFilter) return false;
      if (dateFilter !== 'all' && formatShortDate(ev.timestampUtc) !== dateFilter) return false;
      if (q) {
        return (
          ev.title.toLowerCase().includes(q) ||
          ev.detail.toLowerCase().includes(q) ||
          ev.domain.toLowerCase().includes(q)
        );
      }
      return true;
    });
  }, [events, typeFilter, dateFilter, query]);

  const selected = filtered.find((e) => e.id === selectedId) ?? filtered[0] ?? null;

  const typeLabel = (t: TimelineEvent['eventType']) => {
    if (t === 'alert') return 'Flagged visit';
    if (t === 'download') return 'Download';
    if (t === 'search') return 'Search';
    return 'Visit';
  };

  const typeColor = (t: TimelineEvent['eventType'], priority: TimelineEvent['priority']) => {
    if (t === 'alert' || priority === 'high') return 'text-rose-700 dark:text-rose-400';
    if (t === 'download') return 'text-blue-700 dark:text-teal-400';
    if (t === 'search') return 'text-emerald-700 dark:text-emerald-400';
    return 'text-slate-500 dark:text-slate-400';
  };

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-1 text-xs overflow-x-auto">
          {(
            [
              { id: 'all', label: `All (${events.length})` },
              { id: 'visit', label: 'Visits' },
              { id: 'search', label: 'Searches' },
              { id: 'download', label: 'Downloads' },
              { id: 'alert', label: 'Flagged' },
            ] as const
          ).map((t) => (
            <button
              key={t.id}
              onClick={() => setTypeFilter(t.id)}
              className={`px-3 py-1.5 rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                typeFilter === t.id
                  ? 'bg-white dark:bg-slate-800 border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-slate-100 font-medium'
                  : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
              }`}
            >
              {t.label}
            </button>
          ))}
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div className="relative">
            <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Filter events…"
              className="pl-8 pr-3 py-1.5 w-48 text-xs bg-white dark:bg-[#141B26] border border-slate-300 dark:border-slate-700 rounded-md text-slate-900 dark:text-slate-100 placeholder:text-slate-400 dark:placeholder:text-slate-500 focus:outline-none focus:border-blue-600 dark:focus:border-teal-500"
            />
          </div>

          <select
            value={dateFilter}
            onChange={(e) => setDateFilter(e.target.value)}
            aria-label="Filter by date"
            className="px-2.5 py-1.5 text-xs bg-white dark:bg-[#141B26] border border-slate-300 dark:border-slate-700 rounded-md text-slate-800 dark:text-slate-200 font-mono"
          >
            <option value="all">All dates</option>
            {uniqueDates.map((d) => (
              <option key={d} value={d}>
                {d}
              </option>
            ))}
          </select>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        <div className="lg:col-span-8 border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#141B26] rounded-lg overflow-hidden">
          <div className="divide-y divide-slate-200 dark:divide-slate-800 max-h-[560px] overflow-y-auto">
            {filtered.map((ev) => {
              const isSelected = selected?.id === ev.id;
              return (
                <button
                  key={ev.id}
                  type="button"
                  onClick={() => setSelectedId(ev.id)}
                  className={`w-full text-left px-5 py-3 flex flex-col sm:flex-row sm:items-start gap-2 sm:gap-5 transition-colors cursor-pointer ${
                    isSelected
                      ? 'bg-blue-50 dark:bg-teal-500/10'
                      : 'hover:bg-slate-50 dark:hover:bg-slate-800/40'
                  }`}
                >
                  <div className="sm:w-36 shrink-0">
                    <p className="font-mono text-xs text-slate-700 dark:text-slate-300 tabular-nums">
                      {formatUtc(ev.timestampUtc).replace(' UTC', '')}
                    </p>
                    <p className="text-[11px] text-slate-500 mt-0.5 capitalize">
                      {ev.browser} · {ev.evidenceId}
                    </p>
                  </div>
                  <div className="min-w-0 flex-1">
                    <div className="flex items-baseline justify-between gap-2">
                      <span
                        className={`text-xs font-medium ${typeColor(ev.eventType, ev.priority)}`}
                      >
                        {typeLabel(ev.eventType)}
                      </span>
                      {ev.anomalyScore !== undefined && ev.priority !== 'low' && (
                        <span className="font-mono text-[11px] text-slate-500 dark:text-slate-400 tabular-nums">
                          Score {ev.anomalyScore.toFixed(2)}
                        </span>
                      )}
                    </div>
                    <p className="text-sm text-slate-900 dark:text-slate-100 font-medium truncate mt-0.5">
                      {ev.title}
                    </p>
                    <p className="font-mono text-[11px] text-slate-500 truncate mt-0.5">
                      {ev.detail}
                    </p>
                  </div>
                </button>
              );
            })}
            {filtered.length === 0 && (
              <div className="py-10 px-5 text-center text-sm text-slate-500">
                No events match your filter.
              </div>
            )}
          </div>
        </div>

        <div className="lg:col-span-4 border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#141B26] rounded-lg p-5">
          {selected ? (
            <div className="space-y-3 text-xs">
              <p className="font-medium text-slate-500 dark:text-slate-400">Event details</p>
              <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100 break-words">
                {selected.title}
              </h3>
              <dl className="divide-y divide-slate-200 dark:divide-slate-800 border-t border-slate-200 dark:border-slate-800">
                <div className="py-2 flex justify-between gap-3">
                  <dt className="text-slate-500 dark:text-slate-400">Time</dt>
                  <dd className="font-mono text-slate-800 dark:text-slate-200 tabular-nums text-right">
                    {formatUtc(selected.timestampUtc)}
                  </dd>
                </div>
                <div className="py-2 flex justify-between gap-3">
                  <dt className="text-slate-500 dark:text-slate-400">Type</dt>
                  <dd className={`font-medium ${typeColor(selected.eventType, selected.priority)}`}>
                    {typeLabel(selected.eventType)}
                  </dd>
                </div>
                <div className="py-2 flex justify-between gap-3">
                  <dt className="text-slate-500 dark:text-slate-400">Browser</dt>
                  <dd className="text-slate-800 dark:text-slate-200 capitalize">
                    {selected.browser}
                  </dd>
                </div>
                <div className="py-2 flex justify-between gap-3">
                  <dt className="text-slate-500 dark:text-slate-400">Evidence ID</dt>
                  <dd className="font-mono text-slate-700 dark:text-slate-300">
                    {selected.evidenceId}
                  </dd>
                </div>
                {selected.anomalyScore !== undefined && (
                  <div className="py-2 flex justify-between gap-3">
                    <dt className="text-slate-500 dark:text-slate-400">Score</dt>
                    <dd className="font-mono text-slate-900 dark:text-slate-100 tabular-nums">
                      {selected.anomalyScore.toFixed(2)} ({selected.priority})
                    </dd>
                  </div>
                )}
              </dl>
              <div className="pt-2 border-t border-slate-200 dark:border-slate-800">
                <p className="text-slate-500 dark:text-slate-400 mb-1">URL / note</p>
                <p className="font-mono text-[11px] text-slate-700 dark:text-slate-300 break-all">
                  {selected.detail}
                </p>
              </div>
            </div>
          ) : (
            <p className="text-sm text-slate-500 py-8 text-center">
              Select an event to view details.
            </p>
          )}
        </div>
      </div>
    </div>
  );
}
