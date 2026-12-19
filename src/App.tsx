import { useEffect, useMemo, useState } from 'react';
import { Menu, Moon, Sun, X } from 'lucide-react';
import type {
  ActiveView,
  AnalysisConfig,
  CaseRecord,
  EvidenceItem,
} from './types/forensics';
import { REFERENCE_CASES } from './data/referenceDatasets';
import {
  analyzeCaseAnomalies,
  DEFAULT_ANALYSIS_CONFIG,
} from './forensic/anomalyEngine';
import {
  buildCorrelations,
  buildDomainSummaries,
  buildTimeline,
} from './forensic/timelineAndCorrelation';
import { OverviewView } from './components/OverviewView';
import { CasesEvidenceView } from './components/CasesEvidenceView';
import { HistoryView } from './components/HistoryView';
import { AnalysisView } from './components/AnalysisView';
import { TimelineView } from './components/TimelineView';
import { CorrelationView } from './components/CorrelationView';
import { ReportsView } from './components/ReportsView';

const STORAGE_KEY = 'webtrace_forensics_cases_v1';
const THEME_KEY = 'webtrace_forensics_theme_v1';

type TopTab = 'overview' | 'cases' | 'history' | 'analysis' | 'reports';
type HistorySubTab = 'records' | 'timeline' | 'correlation';

const NAV_LINKS: Array<{ id: TopTab; label: string }> = [
  { id: 'overview', label: 'Overview' },
  { id: 'cases', label: 'Evidence' },
  { id: 'history', label: 'History' },
  { id: 'analysis', label: 'Analysis' },
  { id: 'reports', label: 'Reports' },
];

function loadInitialCases(): CaseRecord[] {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    if (!raw) return REFERENCE_CASES;
    const parsed = JSON.parse(raw) as CaseRecord[];
    if (Array.isArray(parsed) && parsed.length > 0) return parsed;
  } catch {
    // ignore corrupt localStorage
  }
  return REFERENCE_CASES;
}

function loadInitialDark(): boolean {
  try {
    const raw = localStorage.getItem(THEME_KEY);
    if (raw === 'light') return false;
  } catch {
    // ignore
  }
  return true; // Default to clean normal cyber (dark slate) theme
}

export default function App() {
  const [cases, setCases] = useState<CaseRecord[]>(loadInitialCases);
  const [activeCaseId, setActiveCaseId] = useState<string>(() => loadInitialCases()[0].id);
  const [topTab, setTopTab] = useState<TopTab>('overview');
  const [historySubTab, setHistorySubTab] = useState<HistorySubTab>('records');
  const [analysisConfig, setAnalysisConfig] = useState<AnalysisConfig>(DEFAULT_ANALYSIS_CONFIG);
  const [selectedFindingId, setSelectedFindingId] = useState<string | null>(null);
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [isDark, setIsDark] = useState<boolean>(loadInitialDark);

  useEffect(() => {
    document.documentElement.classList.toggle('dark', isDark);
    try {
      localStorage.setItem(THEME_KEY, isDark ? 'cyber' : 'light');
    } catch {
      // ignore
    }
  }, [isDark]);

  useEffect(() => {
    try {
      localStorage.setItem(STORAGE_KEY, JSON.stringify(cases));
    } catch {
      // ignore quota limits on large uploaded files
    }
  }, [cases]);

  const activeCase = useMemo(
    () => cases.find((c) => c.id === activeCaseId) ?? cases[0],
    [cases, activeCaseId],
  );

  const anomalyResult = useMemo(
    () => analyzeCaseAnomalies(activeCase.history, activeCase.downloads, analysisConfig),
    [activeCase.history, activeCase.downloads, analysisConfig],
  );

  const timeline = useMemo(
    () => buildTimeline(activeCase, anomalyResult.findings),
    [activeCase, anomalyResult.findings],
  );

  const correlations = useMemo(
    () => buildCorrelations(activeCase, anomalyResult.findings),
    [activeCase, anomalyResult.findings],
  );

  const domainSummaries = useMemo(
    () => buildDomainSummaries(activeCase, anomalyResult.findings),
    [activeCase, anomalyResult.findings],
  );

  const handleNavigate = (view: ActiveView) => {
    if (view === 'timeline') {
      setTopTab('history');
      setHistorySubTab('timeline');
    } else if (view === 'correlation') {
      setTopTab('history');
      setHistorySubTab('correlation');
    } else if (view === 'history') {
      setTopTab('history');
      setHistorySubTab('records');
    } else {
      setTopTab(view);
    }
    setMobileMenuOpen(false);
  };

  const appendAudit = (caseId: string, action: string, details: string) => {
    setCases((prev) =>
      prev.map((c) =>
        c.id === caseId
          ? {
              ...c,
              auditLogs: [
                ...c.auditLogs,
                {
                  id: `AUD-${Date.now()}-${Math.floor(Math.random() * 999)}`,
                  caseId,
                  action,
                  actor: c.investigator,
                  timestampUtc: new Date().toISOString(),
                  details,
                },
              ],
            }
          : c,
      ),
    );
  };

  const handleCreateCase = (name: string, investigator: string, description: string) => {
    const newId = `CASE-2026-${String(cases.length + 1).padStart(2, '0')}`;
    const now = new Date().toISOString();
    const record: CaseRecord = {
      id: newId,
      name,
      investigator,
      description,
      datasetSource: 'User-uploaded browser evidence',
      createdAtUtc: now,
      status: 'active',
      evidence: [],
      history: [],
      downloads: [],
      searches: [],
      auditLogs: [
        {
          id: `AUD-${Date.now()}`,
          caseId: newId,
          action: 'Case created',
          actor: investigator,
          timestampUtc: now,
          details: `Created case ${newId}: ${name}.`,
        },
      ],
    };
    setCases((prev) => [record, ...prev]);
    setActiveCaseId(newId);
  };

  const handleAddEvidence = (
    evidence: EvidenceItem,
    history: CaseRecord['history'],
    downloads: CaseRecord['downloads'],
    searches: CaseRecord['searches'],
    warnings: string[],
  ) => {
    setCases((prev) =>
      prev.map((c) => {
        if (c.id !== activeCase.id) return c;
        return {
          ...c,
          status: 'review',
          evidence: [...c.evidence, evidence],
          history: [...c.history, ...history],
          downloads: [...c.downloads, ...downloads],
          searches: [...c.searches, ...searches],
          auditLogs: [
            ...c.auditLogs,
            {
              id: `AUD-${Date.now()}`,
              caseId: c.id,
              action: 'File uploaded and parsed',
              actor: 'Browser parser',
              timestampUtc: new Date().toISOString(),
              details: `${evidence.filename} (SHA-256 ${evidence.sha256Initial.slice(0, 12)}…) yielded ${history.length} visits, ${downloads.length} downloads, ${searches.length} searches.${warnings.length ? ' Note: ' + warnings[0] : ''}`,
            },
          ],
        };
      }),
    );
  };

  const handleVerifyEvidence = (evidenceId: string) => {
    const now = new Date().toISOString();
    setCases((prev) =>
      prev.map((c) => {
        if (c.id !== activeCase.id) return c;
        const target = c.evidence.find((e) => e.id === evidenceId);
        if (!target) return c;
        const matches = target.sha256Initial === target.sha256Current;
        return {
          ...c,
          evidence: c.evidence.map((e) =>
            e.id === evidenceId
              ? {
                  ...e,
                  lastVerifiedAtUtc: now,
                  integrityStatus: matches ? 'verified' : 'mismatch',
                }
              : e,
          ),
          auditLogs: [
            ...c.auditLogs,
            {
              id: `AUD-${Date.now()}`,
              caseId: c.id,
              action: 'Integrity checked',
              actor: c.investigator,
              timestampUtc: now,
              details: `SHA-256 hash for ${target.filename} ${matches ? 'matched original record.' : 'did not match.'}`,
            },
          ],
        };
      }),
    );
  };

  const handleDeleteEvidence = (evidenceId: string) => {
    setCases((prev) =>
      prev.map((c) => {
        if (c.id !== activeCase.id) return c;
        const target = c.evidence.find((e) => e.id === evidenceId);
        return {
          ...c,
          evidence: c.evidence.filter((e) => e.id !== evidenceId),
          history: c.history.filter((h) => h.evidenceId !== evidenceId),
          downloads: c.downloads.filter((d) => d.evidenceId !== evidenceId),
          searches: c.searches.filter((s) => s.evidenceId !== evidenceId),
          auditLogs: [
            ...c.auditLogs,
            {
              id: `AUD-${Date.now()}`,
              caseId: c.id,
              action: 'File removed',
              actor: c.investigator,
              timestampUtc: new Date().toISOString(),
              details: `Removed ${target?.filename ?? evidenceId} from this case.`,
            },
          ],
        };
      }),
    );
  };

  const handleResetDemo = () => {
    localStorage.removeItem(STORAGE_KEY);
    setCases(REFERENCE_CASES);
    setActiveCaseId(REFERENCE_CASES[0].id);
    setSelectedFindingId(null);
  };

  return (
    <div className="min-h-screen flex flex-col bg-[#F8FAFC] dark:bg-[#0E131B] text-slate-800 dark:text-slate-200 transition-colors">
      {/* Clean 3-zone top bar */}
      <header className="sticky top-0 z-30 bg-white dark:bg-[#141B26] border-b border-slate-200 dark:border-slate-800 no-print">
        <div className="max-w-[1160px] mx-auto px-4 sm:px-6 h-16 flex items-center justify-between gap-8">
          <a
            href="#overview"
            onClick={(e) => {
              e.preventDefault();
              handleNavigate('overview');
            }}
            className="text-base font-semibold tracking-tight text-slate-900 dark:text-slate-100 whitespace-nowrap shrink-0"
          >
            WebTrace Forensics
          </a>

          <nav className="hidden md:flex items-center gap-7 text-sm">
            {NAV_LINKS.map((link) => {
              const active = topTab === link.id;
              return (
                <button
                  key={link.id}
                  onClick={() => handleNavigate(link.id)}
                  className={`py-1 border-b-2 transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                    active
                      ? 'border-blue-700 dark:border-teal-400 text-slate-900 dark:text-slate-100 font-medium'
                      : 'border-transparent text-slate-500 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
                  }`}
                >
                  {link.label}
                </button>
              );
            })}
          </nav>

          <div className="flex items-center gap-3 shrink-0">
            <button
              onClick={() => handleNavigate('cases')}
              className="hidden sm:inline-flex px-4 py-2 text-xs font-medium bg-blue-700 hover:bg-blue-800 dark:bg-teal-600 dark:hover:bg-teal-500 text-white rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              Upload evidence
            </button>
            <button
              onClick={() => setMobileMenuOpen((v) => !v)}
              aria-label="Toggle menu"
              className="md:hidden p-2 text-slate-600 dark:text-slate-300 hover:text-slate-900 dark:hover:text-white cursor-pointer"
            >
              {mobileMenuOpen ? <X className="w-5 h-5" /> : <Menu className="w-5 h-5" />}
            </button>
          </div>
        </div>

        {mobileMenuOpen && (
          <div className="md:hidden border-t border-slate-200 dark:border-slate-800 bg-white dark:bg-[#141B26] px-4 py-3 space-y-1">
            {NAV_LINKS.map((link) => (
              <button
                key={link.id}
                onClick={() => handleNavigate(link.id)}
                className={`block w-full text-left px-3 py-2 text-sm rounded-md cursor-pointer ${
                  topTab === link.id
                    ? 'bg-slate-100 dark:bg-slate-800 text-slate-900 dark:text-slate-100 font-medium'
                    : 'text-slate-600 dark:text-slate-400 hover:bg-slate-50 dark:hover:bg-slate-800/60'
                }`}
              >
                {link.label}
              </button>
            ))}
          </div>
        )}
      </header>

      {/* Main page container */}
      <main className="flex-1 max-w-[1160px] w-full mx-auto px-4 sm:px-6 py-7 space-y-6">
        {/* Quiet case context & theme row */}
        <div className="flex flex-wrap items-center justify-between gap-4 pb-4 border-b border-slate-200 dark:border-slate-800 no-print">
          <div className="min-w-0">
            <h1 className="text-xl font-semibold text-slate-900 dark:text-slate-100 truncate">
              {activeCase.name}
            </h1>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">
              {activeCase.id} · {activeCase.evidence.length} evidence file(s) ·{' '}
              {activeCase.history.length} visits · {activeCase.downloads.length} downloads
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-3 shrink-0">
            <div className="flex items-center gap-2">
              <label htmlFor="case-switch" className="text-xs text-slate-500 dark:text-slate-400">
                Case:
              </label>
              <select
                id="case-switch"
                value={activeCase.id}
                onChange={(e) => {
                  setActiveCaseId(e.target.value);
                  setSelectedFindingId(null);
                }}
                className="px-3 py-1.5 text-xs bg-white dark:bg-[#141B26] border border-slate-300 dark:border-slate-700 rounded-md text-slate-800 dark:text-slate-200 focus:outline-none focus:border-blue-600 dark:focus:border-teal-500"
              >
                {cases.map((c) => (
                  <option key={c.id} value={c.id}>
                    {c.id} — {c.name.slice(0, 28)}
                  </option>
                ))}
              </select>
            </div>

            <button
              onClick={() => setIsDark((d) => !d)}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium bg-white dark:bg-[#141B26] border border-slate-300 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800 text-slate-700 dark:text-slate-200 rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              title="Switch between Cyber dark and Light theme"
            >
              {isDark ? <Sun className="w-3.5 h-3.5" /> : <Moon className="w-3.5 h-3.5" />}
              {isDark ? 'Light theme' : 'Cyber theme'}
            </button>
          </div>
        </div>

        {topTab === 'overview' && (
          <OverviewView
            activeCase={activeCase}
            findings={anomalyResult.findings}
            domainSummaries={domainSummaries}
            isDark={isDark}
            onNavigate={handleNavigate}
            onInspectFinding={(id) => setSelectedFindingId(id)}
          />
        )}

        {topTab === 'cases' && (
          <CasesEvidenceView
            cases={cases}
            activeCase={activeCase}
            onSelectCase={(id) => {
              setActiveCaseId(id);
              setSelectedFindingId(null);
            }}
            onCreateCase={handleCreateCase}
            onAddEvidence={handleAddEvidence}
            onVerifyEvidence={handleVerifyEvidence}
            onDeleteEvidence={handleDeleteEvidence}
          />
        )}

        {topTab === 'history' && (
          <div className="space-y-5">
            <div className="flex items-center gap-1 p-1 bg-slate-200/70 dark:bg-[#141B26] border border-transparent dark:border-slate-800 rounded-md w-fit">
              {(
                [
                  { id: 'records', label: 'Records' },
                  { id: 'timeline', label: 'Timeline' },
                  { id: 'correlation', label: 'Correlations' },
                ] as const
              ).map((sub) => (
                <button
                  key={sub.id}
                  onClick={() => setHistorySubTab(sub.id)}
                  className={`px-3.5 py-1.5 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                    historySubTab === sub.id
                      ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100 shadow-xs'
                      : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
                  }`}
                >
                  {sub.label}
                </button>
              ))}
            </div>

            {historySubTab === 'records' && (
              <HistoryView activeCase={activeCase} findings={anomalyResult.findings} />
            )}
            {historySubTab === 'timeline' && <TimelineView events={timeline} />}
            {historySubTab === 'correlation' && (
              <CorrelationView correlations={correlations} domainSummaries={domainSummaries} />
            )}
          </div>
        )}

        {topTab === 'analysis' && (
          <AnalysisView
            findings={anomalyResult.findings}
            clusters={anomalyResult.clusters}
            evaluation={anomalyResult.evaluation}
            config={analysisConfig}
            isDark={isDark}
            selectedFindingId={selectedFindingId}
            onSelectFinding={setSelectedFindingId}
            onUpdateConfig={setAnalysisConfig}
          />
        )}

        {topTab === 'reports' && (
          <ReportsView
            activeCase={activeCase}
            findings={anomalyResult.findings}
            timeline={timeline}
            correlations={correlations}
            evaluation={anomalyResult.evaluation}
            onLogReportExport={(fmt) =>
              appendAudit(activeCase.id, 'Report exported', `Downloaded ${fmt}.`)
            }
          />
        )}
      </main>

      {/* Simple human footer */}
      <footer className="border-t border-slate-200 dark:border-slate-800 bg-white dark:bg-[#141B26] mt-8 no-print">
        <div className="max-w-[1160px] mx-auto px-4 sm:px-6 py-4 flex flex-wrap items-center justify-between gap-3 text-xs text-slate-500 dark:text-slate-400">
          <span>
            WebTrace Forensics · Automated findings support human review and do not establish intent.
          </span>
          <button
            onClick={handleResetDemo}
            className="text-slate-500 dark:text-slate-400 hover:text-slate-800 dark:hover:text-slate-100 underline underline-offset-2 cursor-pointer"
          >
            Reset sample data
          </button>
        </div>
      </footer>
    </div>
  );
}
