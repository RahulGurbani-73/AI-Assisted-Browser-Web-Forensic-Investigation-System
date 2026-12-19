import { useState } from 'react';
import { Download, FileCode2, FileText, Printer } from 'lucide-react';
import type {
  AnomalyFinding,
  CaseRecord,
  CorrelatedChain,
  ModelEvaluationMetrics,
  TimelineEvent,
} from '../types/forensics';
import { generateInvestigationPdf } from '../forensic/pdfReport';
import { downloadPythonFlaskBundle } from '../forensic/pythonBundle';
import { shortHash } from '../forensic/evidenceHash';
import { formatUtc } from '../forensic/timelineAndCorrelation';

interface ReportsViewProps {
  activeCase: CaseRecord;
  findings: AnomalyFinding[];
  timeline: TimelineEvent[];
  correlations: CorrelatedChain[];
  evaluation: ModelEvaluationMetrics | null;
  onLogReportExport: (format: string) => void;
}

export function ReportsView({
  activeCase,
  findings,
  timeline,
  correlations,
  evaluation,
  onLogReportExport,
}: ReportsViewProps) {
  const [downloadingPy, setDownloadingPy] = useState(false);
  const [statusMessage, setStatusMessage] = useState<string | null>(null);

  const uniqueDomains = new Set(activeCase.history.map((h) => h.domain)).size;
  const highCount = findings.filter((f) => f.priority === 'high').length;
  const reviewCount = findings.filter((f) => f.priority === 'review').length;

  const handleExportPdf = () => {
    generateInvestigationPdf({
      activeCase,
      findings,
      timeline,
      correlations,
      evaluation,
    });
    onLogReportExport('PDF report');
    setStatusMessage(`Downloaded ${activeCase.id}_forensic_report.pdf.`);
  };

  const handleExportJson = () => {
    const payload = {
      generatedAtUtc: new Date().toISOString(),
      case: {
        id: activeCase.id,
        name: activeCase.name,
        investigator: activeCase.investigator,
        datasetSource: activeCase.datasetSource,
      },
      evidenceInventory: activeCase.evidence,
      summary: {
        historyRecords: activeCase.history.length,
        uniqueDomains,
        downloads: activeCase.downloads.length,
        searches: activeCase.searches.length,
        flaggedHigh: highCount,
        flaggedReview: reviewCount,
      },
      topFindings: findings.filter((f) => f.priority !== 'low'),
      correlations,
      evaluation,
    };
    const blob = new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${activeCase.id}_forensic_summary.json`;
    a.click();
    URL.revokeObjectURL(url);
    onLogReportExport('JSON summary');
    setStatusMessage(`Downloaded ${activeCase.id}_forensic_summary.json.`);
  };

  const handleDownloadPython = async () => {
    setDownloadingPy(true);
    try {
      await downloadPythonFlaskBundle();
      setStatusMessage('Downloaded AI_Browser_Forensics_Python_Flask.zip.');
    } finally {
      setDownloadingPy(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#141B26] rounded-lg p-5 flex flex-wrap items-center justify-between gap-4 no-print">
        <div>
          <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            Investigation report
          </h2>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
            Download a formatted PDF report containing case details, SHA-256 hashes, findings, and timeline
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <button
            onClick={handleExportPdf}
            className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium bg-blue-700 hover:bg-blue-800 dark:bg-teal-600 dark:hover:bg-teal-500 text-white rounded-md whitespace-nowrap shrink-0 cursor-pointer"
          >
            <Download className="w-3.5 h-3.5" />
            Download PDF
          </button>
          <button
            onClick={handleExportJson}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium bg-white dark:bg-[#0E131B] border border-slate-300 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800 text-slate-700 dark:text-slate-200 rounded-md whitespace-nowrap shrink-0 cursor-pointer"
          >
            <FileText className="w-3.5 h-3.5" />
            Export JSON
          </button>
          <button
            onClick={() => window.print()}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium bg-white dark:bg-[#0E131B] border border-slate-300 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800 text-slate-700 dark:text-slate-200 rounded-md whitespace-nowrap shrink-0 cursor-pointer"
          >
            <Printer className="w-3.5 h-3.5" />
            Print
          </button>
        </div>
      </div>

      {statusMessage && (
        <p className="text-xs text-emerald-700 dark:text-emerald-400 no-print">{statusMessage}</p>
      )}

      {/* Report preview */}
      <div className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#141B26] rounded-lg p-6 space-y-6">
        <div className="border-b border-slate-200 dark:border-slate-800 pb-4">
          <p className="text-xs font-mono text-slate-500 dark:text-slate-400">
            {activeCase.id} · Preview generated {formatUtc(new Date().toISOString())}
          </p>
          <h3 className="text-lg font-semibold text-slate-900 dark:text-slate-100 mt-1">
            {activeCase.name}
          </h3>
          <p className="text-xs text-slate-600 dark:text-slate-400 mt-1">
            {activeCase.description}
          </p>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-6 text-xs">
          <section className="space-y-2">
            <h4 className="font-semibold text-slate-900 dark:text-slate-100">
              Case &amp; evidence hashes
            </h4>
            <p className="text-slate-600 dark:text-slate-400">
              Investigator:{' '}
              <span className="text-slate-900 dark:text-slate-100">{activeCase.investigator}</span>
            </p>
            <p className="text-slate-600 dark:text-slate-400">
              Source:{' '}
              <span className="text-slate-900 dark:text-slate-100">{activeCase.datasetSource}</span>
            </p>
            <div className="divide-y divide-slate-200 dark:divide-slate-800 border-t border-slate-200 dark:border-slate-800 mt-2">
              {activeCase.evidence.map((ev) => (
                <div key={ev.id} className="py-2 flex items-baseline justify-between gap-3">
                  <span className="text-slate-700 dark:text-slate-300 truncate">{ev.filename}</span>
                  <span className="font-mono text-[11px] text-emerald-700 dark:text-emerald-400 shrink-0">
                    {shortHash(ev.sha256Initial, 8, 6)}
                  </span>
                </div>
              ))}
            </div>
          </section>

          <section className="space-y-2">
            <h4 className="font-semibold text-slate-900 dark:text-slate-100">Summary figures</h4>
            <dl className="divide-y divide-slate-200 dark:divide-slate-800 border-t border-slate-200 dark:border-slate-800">
              <div className="py-1.5 flex justify-between">
                <dt className="text-slate-600 dark:text-slate-400">History records</dt>
                <dd className="font-mono tabular-nums text-slate-900 dark:text-slate-100">
                  {activeCase.history.length}
                </dd>
              </div>
              <div className="py-1.5 flex justify-between">
                <dt className="text-slate-600 dark:text-slate-400">Unique domains</dt>
                <dd className="font-mono tabular-nums text-slate-900 dark:text-slate-100">
                  {uniqueDomains}
                </dd>
              </div>
              <div className="py-1.5 flex justify-between">
                <dt className="text-slate-600 dark:text-slate-400">Downloads</dt>
                <dd className="font-mono tabular-nums text-slate-900 dark:text-slate-100">
                  {activeCase.downloads.length}
                </dd>
              </div>
              <div className="py-1.5 flex justify-between">
                <dt className="text-slate-600 dark:text-slate-400">Flagged (High / Review)</dt>
                <dd className="font-mono tabular-nums text-amber-700 dark:text-amber-400 font-medium">
                  {highCount} / {reviewCount}
                </dd>
              </div>
              {evaluation && (
                <div className="py-1.5 flex justify-between">
                  <dt className="text-slate-600 dark:text-slate-400">F1-score / ROC-AUC</dt>
                  <dd className="font-mono tabular-nums text-blue-700 dark:text-teal-400 font-medium">
                    {evaluation.f1Score.toFixed(3)} / {evaluation.rocAuc.toFixed(3)}
                  </dd>
                </div>
              )}
            </dl>
          </section>
        </div>

        <section className="border-t border-slate-200 dark:border-slate-800 pt-4 text-xs">
          <h4 className="font-semibold text-slate-900 dark:text-slate-100 mb-1.5">
            Notes &amp; limitations
          </h4>
          <p className="text-slate-600 dark:text-slate-400 leading-relaxed max-w-[82ch]">
            SHA-256 hashes verify that evidence files match their upload state. Anomaly scores
            highlight unusual records inside this case for manual checking and do not prove a site
            is malicious or who used the computer.
          </p>
        </section>
      </div>

      {/* Vercel deployment & Python starter ZIP */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-6 no-print">
        <div className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#141B26] rounded-lg p-5 space-y-3">
          <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            Deploy to Vercel
          </h3>
          <p className="text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
            This project includes{' '}
            <span className="font-mono text-slate-900 dark:text-slate-100">vercel.json</span> so it
            deploys directly as a static Vite web app with zero backend setup required.
          </p>
          <ol className="list-decimal list-inside text-xs text-slate-700 dark:text-slate-300 space-y-1.5">
            <li>Push this project folder to a GitHub repository.</li>
            <li>Import the repository on Vercel (Framework: Vite).</li>
            <li>
              Build command: <span className="font-mono">npm run build</span> · Output:{' '}
              <span className="font-mono">dist</span>
            </li>
            <li>Click Deploy — SQLite parsing and ML run cleanly in the browser.</li>
          </ol>
        </div>

        <div className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#141B26] rounded-lg p-5 flex flex-col justify-between gap-4">
          <div>
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100 inline-flex items-center gap-2">
              <FileCode2 className="w-4 h-4 text-blue-700 dark:text-teal-400" />
              Python + Flask starter code
            </h3>
            <p className="text-xs text-slate-600 dark:text-slate-400 mt-1.5 leading-relaxed">
              Need the matching Python version for your academic submission? Download the ZIP with{' '}
              <span className="font-mono text-slate-800 dark:text-slate-200">app.py</span>,
              Chrome/Firefox SQLite parsers, SHA-256 helper, Isolation Forest script, ReportLab PDF
              builder, and tests.
            </p>
          </div>
          <button
            onClick={handleDownloadPython}
            disabled={downloadingPy}
            className="w-fit inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium bg-white dark:bg-[#0E131B] border border-slate-300 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800 text-slate-800 dark:text-slate-100 rounded-md whitespace-nowrap shrink-0 cursor-pointer disabled:opacity-50"
          >
            <Download className="w-3.5 h-3.5" />
            {downloadingPy ? 'Preparing ZIP…' : 'Download Python/Flask ZIP'}
          </button>
        </div>
      </div>
    </div>
  );
}
