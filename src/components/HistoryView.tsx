import { useMemo, useState } from 'react';
import { ArrowUpDown, Download, Search } from 'lucide-react';
import type { AnomalyFinding, CaseRecord } from '../types/forensics';
import { formatBytes, formatUtc } from '../forensic/timelineAndCorrelation';

interface HistoryViewProps {
  activeCase: CaseRecord;
  findings: AnomalyFinding[];
}

type Tab = 'history' | 'downloads' | 'searches';

export function HistoryView({ activeCase, findings }: HistoryViewProps) {
  const [tab, setTab] = useState<Tab>('history');
  const [query, setQuery] = useState('');
  const [browserFilter, setBrowserFilter] = useState<'all' | 'chrome' | 'firefox'>('all');
  const [protocolFilter, setProtocolFilter] = useState<'all' | 'http' | 'https'>('all');
  const [sortBy, setSortBy] = useState<'time' | 'visits' | 'domain'>('time');
  const [sortDir, setSortDir] = useState<'asc' | 'desc'>('desc');

  const findingByHistoryId = useMemo(() => {
    const map = new Map<string, AnomalyFinding>();
    for (const f of findings) map.set(f.historyId, f);
    return map;
  }, [findings]);

  const filteredHistory = useMemo(() => {
    const q = query.trim().toLowerCase();
    const list = activeCase.history.filter((h) => {
      if (browserFilter !== 'all' && h.browser !== browserFilter) return false;
      if (protocolFilter === 'http' && !h.url.toLowerCase().startsWith('http://')) return false;
      if (protocolFilter === 'https' && !h.url.toLowerCase().startsWith('https://')) return false;
      if (q) {
        return (
          h.url.toLowerCase().includes(q) ||
          h.title.toLowerCase().includes(q) ||
          h.domain.toLowerCase().includes(q)
        );
      }
      return true;
    });
    list.sort((a, b) => {
      let cmp = 0;
      if (sortBy === 'time') cmp = a.timestampUtc.localeCompare(b.timestampUtc);
      else if (sortBy === 'visits') cmp = a.visitCount - b.visitCount;
      else cmp = a.domain.localeCompare(b.domain);
      return sortDir === 'asc' ? cmp : -cmp;
    });
    return list;
  }, [activeCase.history, query, browserFilter, protocolFilter, sortBy, sortDir]);

  const filteredDownloads = useMemo(() => {
    const q = query.trim().toLowerCase();
    return activeCase.downloads.filter((d) => {
      if (browserFilter !== 'all' && d.browser !== browserFilter) return false;
      if (!q) return true;
      return (
        d.filename.toLowerCase().includes(q) ||
        d.sourceUrl.toLowerCase().includes(q) ||
        d.domain.toLowerCase().includes(q)
      );
    });
  }, [activeCase.downloads, query, browserFilter]);

  const filteredSearches = useMemo(() => {
    const q = query.trim().toLowerCase();
    return activeCase.searches.filter((s) => {
      if (browserFilter !== 'all' && s.browser !== browserFilter) return false;
      if (!q) return true;
      return s.term.toLowerCase().includes(q) || s.engine.toLowerCase().includes(q);
    });
  }, [activeCase.searches, query, browserFilter]);

  const toggleSort = (field: 'time' | 'visits' | 'domain') => {
    if (sortBy === field) setSortDir((d) => (d === 'asc' ? 'desc' : 'asc'));
    else {
      setSortBy(field);
      setSortDir(field === 'domain' ? 'asc' : 'desc');
    }
  };

  const exportCsv = () => {
    const escape = (v: string | number) => `"${String(v).replace(/"/g, '""')}"`;
    let csv = '';
    if (tab === 'history') {
      csv = 'timestamp_utc,browser,domain,title,url,visit_count,original_timestamp\n';
      csv += filteredHistory
        .map((h) =>
          [h.timestampUtc, h.browser, h.domain, h.title, h.url, h.visitCount, h.originalTimestamp]
            .map(escape)
            .join(','),
        )
        .join('\n');
    } else if (tab === 'downloads') {
      csv = 'timestamp_utc,browser,filename,domain,total_bytes,state,source_url,target_path\n';
      csv += filteredDownloads
        .map((d) =>
          [
            d.timestampUtc,
            d.browser,
            d.filename,
            d.domain,
            d.totalBytes,
            d.state,
            d.sourceUrl,
            d.targetPath,
          ]
            .map(escape)
            .join(','),
        )
        .join('\n');
    } else {
      csv = 'timestamp_utc,browser,engine,term,url\n';
      csv += filteredSearches
        .map((s) => [s.timestampUtc, s.browser, s.engine, s.term, s.url].map(escape).join(','))
        .join('\n');
    }
    const blob = new Blob([csv], { type: 'text/csv;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${activeCase.id}_${tab}.csv`;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-1 text-xs">
          {(
            [
              { id: 'history', label: `Browsing history (${activeCase.history.length})` },
              { id: 'downloads', label: `Downloads (${activeCase.downloads.length})` },
              { id: 'searches', label: `Searches (${activeCase.searches.length})` },
            ] as const
          ).map((t) => (
            <button
              key={t.id}
              onClick={() => setTab(t.id)}
              className={`px-3 py-1.5 rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                tab === t.id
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
              placeholder="Search URL or title…"
              className="pl-8 pr-3 py-1.5 w-52 text-xs bg-white dark:bg-[#141B26] border border-slate-300 dark:border-slate-700 rounded-md text-slate-900 dark:text-slate-100 placeholder:text-slate-400 dark:placeholder:text-slate-500 focus:outline-none focus:border-blue-600 dark:focus:border-teal-500"
            />
          </div>

          <select
            value={browserFilter}
            onChange={(e) => setBrowserFilter(e.target.value as 'all' | 'chrome' | 'firefox')}
            aria-label="Filter by browser"
            className="px-2.5 py-1.5 text-xs bg-white dark:bg-[#141B26] border border-slate-300 dark:border-slate-700 rounded-md text-slate-800 dark:text-slate-200"
          >
            <option value="all">All browsers</option>
            <option value="chrome">Chrome</option>
            <option value="firefox">Firefox</option>
          </select>

          {tab === 'history' && (
            <select
              value={protocolFilter}
              onChange={(e) => setProtocolFilter(e.target.value as 'all' | 'http' | 'https')}
              aria-label="Filter by protocol"
              className="px-2.5 py-1.5 text-xs bg-white dark:bg-[#141B26] border border-slate-300 dark:border-slate-700 rounded-md text-slate-800 dark:text-slate-200"
            >
              <option value="all">All protocols</option>
              <option value="http">HTTP only</option>
              <option value="https">HTTPS only</option>
            </select>
          )}

          <button
            onClick={exportCsv}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium bg-white dark:bg-[#141B26] border border-slate-300 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800 text-slate-700 dark:text-slate-200 rounded-md whitespace-nowrap shrink-0 cursor-pointer"
          >
            <Download className="w-3.5 h-3.5" />
            Export CSV
          </button>
        </div>
      </div>

      <div className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#141B26] rounded-lg overflow-hidden">
        <div className="overflow-x-auto">
          {tab === 'history' && (
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-900/50 text-slate-600 dark:text-slate-400 font-medium">
                  <th className="py-2.5 px-4">
                    <button
                      onClick={() => toggleSort('time')}
                      className="inline-flex items-center gap-1 hover:text-slate-900 dark:hover:text-slate-100 cursor-pointer"
                    >
                      Date (UTC)
                      <ArrowUpDown className="w-3 h-3" />
                    </button>
                  </th>
                  <th className="py-2.5 px-3">Browser</th>
                  <th className="py-2.5 px-3">
                    <button
                      onClick={() => toggleSort('domain')}
                      className="inline-flex items-center gap-1 hover:text-slate-900 dark:hover:text-slate-100 cursor-pointer"
                    >
                      Domain
                      <ArrowUpDown className="w-3 h-3" />
                    </button>
                  </th>
                  <th className="py-2.5 px-3">Page title &amp; URL</th>
                  <th className="py-2.5 px-3 text-right">
                    <button
                      onClick={() => toggleSort('visits')}
                      className="inline-flex items-center gap-1 hover:text-slate-900 dark:hover:text-slate-100 cursor-pointer"
                    >
                      Visits
                      <ArrowUpDown className="w-3 h-3" />
                    </button>
                  </th>
                  <th className="py-2.5 px-4 text-right">Review</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                {filteredHistory.map((h) => {
                  const finding = findingByHistoryId.get(h.id);
                  const isHttp = h.url.toLowerCase().startsWith('http://');
                  return (
                    <tr key={h.id} className="hover:bg-slate-50 dark:hover:bg-slate-800/40">
                      <td
                        className="py-2.5 px-4 font-mono text-[11px] text-slate-600 dark:text-slate-400 tabular-nums whitespace-nowrap"
                        title={`${h.originalFormat}: ${h.originalTimestamp}`}
                      >
                        {formatUtc(h.timestampUtc).replace(' UTC', '')}
                      </td>
                      <td className="py-2.5 px-3 text-slate-600 dark:text-slate-400 capitalize whitespace-nowrap">
                        {h.browser}
                      </td>
                      <td className="py-2.5 px-3 font-mono text-slate-900 dark:text-slate-100 whitespace-nowrap">
                        {h.domain}
                        {isHttp && (
                          <span className="ml-1.5 text-[10px] text-amber-700 dark:text-amber-400">
                            HTTP
                          </span>
                        )}
                      </td>
                      <td className="py-2.5 px-3 max-w-[400px]">
                        <p className="text-slate-900 dark:text-slate-100 truncate">{h.title}</p>
                        <p className="font-mono text-[11px] text-slate-500 truncate mt-0.5">
                          {h.url}
                        </p>
                      </td>
                      <td className="py-2.5 px-3 text-right font-mono tabular-nums text-slate-700 dark:text-slate-300">
                        {h.visitCount}
                      </td>
                      <td className="py-2.5 px-4 text-right whitespace-nowrap">
                        <span
                          className={
                            finding?.priority === 'high'
                              ? 'text-rose-700 dark:text-rose-400 font-medium'
                              : finding?.priority === 'review'
                                ? 'text-amber-700 dark:text-amber-400 font-medium'
                                : 'text-slate-500'
                          }
                        >
                          {finding?.priority === 'high'
                            ? 'High'
                            : finding?.priority === 'review'
                              ? 'Review'
                              : 'Low'}
                        </span>
                      </td>
                    </tr>
                  );
                })}
                {filteredHistory.length === 0 && (
                  <tr>
                    <td colSpan={6} className="py-10 text-center text-sm text-slate-500">
                      No matching history records found.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          )}

          {tab === 'downloads' && (
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-900/50 text-slate-600 dark:text-slate-400 font-medium">
                  <th className="py-2.5 px-4">Date (UTC)</th>
                  <th className="py-2.5 px-3">Browser</th>
                  <th className="py-2.5 px-3">Filename &amp; path</th>
                  <th className="py-2.5 px-3">Source URL</th>
                  <th className="py-2.5 px-3 text-right">Size</th>
                  <th className="py-2.5 px-4 text-right">State</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                {filteredDownloads.map((d) => (
                  <tr key={d.id} className="hover:bg-slate-50 dark:hover:bg-slate-800/40">
                    <td className="py-2.5 px-4 font-mono text-[11px] text-slate-600 dark:text-slate-400 tabular-nums whitespace-nowrap">
                      {formatUtc(d.timestampUtc).replace(' UTC', '')}
                    </td>
                    <td className="py-2.5 px-3 text-slate-600 dark:text-slate-400 capitalize whitespace-nowrap">
                      {d.browser}
                    </td>
                    <td className="py-2.5 px-3 max-w-[260px]">
                      <p className="font-medium text-slate-900 dark:text-slate-100 truncate">
                        {d.filename}
                      </p>
                      <p className="font-mono text-[11px] text-slate-500 truncate mt-0.5">
                        {d.targetPath}
                      </p>
                    </td>
                    <td className="py-2.5 px-3 max-w-[320px]">
                      <p className="font-mono text-[11px] text-slate-700 dark:text-slate-300 truncate">
                        {d.sourceUrl}
                      </p>
                      <p className="text-[11px] text-slate-500 mt-0.5">{d.mimeType}</p>
                    </td>
                    <td className="py-2.5 px-3 text-right font-mono tabular-nums text-slate-700 dark:text-slate-300 whitespace-nowrap">
                      {formatBytes(d.totalBytes)}
                    </td>
                    <td className="py-2.5 px-4 text-right capitalize text-slate-700 dark:text-slate-300 whitespace-nowrap">
                      {d.state}
                    </td>
                  </tr>
                ))}
                {filteredDownloads.length === 0 && (
                  <tr>
                    <td colSpan={6} className="py-10 text-center text-sm text-slate-500">
                      No download records found.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          )}

          {tab === 'searches' && (
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-900/50 text-slate-600 dark:text-slate-400 font-medium">
                  <th className="py-2.5 px-4">Date (UTC)</th>
                  <th className="py-2.5 px-3">Browser</th>
                  <th className="py-2.5 px-3">Engine</th>
                  <th className="py-2.5 px-3">Search term</th>
                  <th className="py-2.5 px-4">URL</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                {filteredSearches.map((s) => (
                  <tr key={s.id} className="hover:bg-slate-50 dark:hover:bg-slate-800/40">
                    <td className="py-2.5 px-4 font-mono text-[11px] text-slate-600 dark:text-slate-400 tabular-nums whitespace-nowrap">
                      {formatUtc(s.timestampUtc).replace(' UTC', '')}
                    </td>
                    <td className="py-2.5 px-3 text-slate-600 dark:text-slate-400 capitalize whitespace-nowrap">
                      {s.browser}
                    </td>
                    <td className="py-2.5 px-3 text-slate-700 dark:text-slate-300 whitespace-nowrap">
                      {s.engine}
                    </td>
                    <td className="py-2.5 px-3 font-medium text-slate-900 dark:text-slate-100">
                      {s.term}
                    </td>
                    <td className="py-2.5 px-4 font-mono text-[11px] text-slate-500 max-w-[320px] truncate">
                      {s.url}
                    </td>
                  </tr>
                ))}
                {filteredSearches.length === 0 && (
                  <tr>
                    <td colSpan={5} className="py-10 text-center text-sm text-slate-500">
                      No search queries found.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          )}
        </div>
      </div>
    </div>
  );
}
