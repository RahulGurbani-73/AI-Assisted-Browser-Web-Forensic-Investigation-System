import { useRef, useState } from 'react';
import { Download, FileUp, Plus, RefreshCw, Trash2 } from 'lucide-react';
import type { CaseRecord, EvidenceItem } from '../types/forensics';
import {
  generateSampleChromeSqlite,
  generateSampleFirefoxSqlite,
  PARSER_VERSION,
  parseEvidenceBuffer,
} from '../forensic/browserParsers';
import { sha256FromBuffer, shortHash } from '../forensic/evidenceHash';
import { formatBytes, formatUtc } from '../forensic/timelineAndCorrelation';

interface CasesEvidenceViewProps {
  cases: CaseRecord[];
  activeCase: CaseRecord;
  onSelectCase: (caseId: string) => void;
  onCreateCase: (name: string, investigator: string, description: string) => void;
  onAddEvidence: (
    evidence: EvidenceItem,
    history: CaseRecord['history'],
    downloads: CaseRecord['downloads'],
    searches: CaseRecord['searches'],
    warnings: string[],
  ) => void;
  onVerifyEvidence: (evidenceId: string) => void;
  onDeleteEvidence: (evidenceId: string) => void;
}

export function CasesEvidenceView({
  cases,
  activeCase,
  onSelectCase,
  onCreateCase,
  onAddEvidence,
  onVerifyEvidence,
  onDeleteEvidence,
}: CasesEvidenceViewProps) {
  const fileInputRef = useRef<HTMLInputElement>(null);
  const [dragging, setDragging] = useState(false);
  const [uploading, setUploading] = useState(false);
  const [feedback, setFeedback] = useState<{ type: 'ok' | 'warn' | 'err'; text: string } | null>(
    null,
  );
  const [showNewCase, setShowNewCase] = useState(false);
  const [newName, setNewName] = useState('');
  const [newInvestigator, setNewInvestigator] = useState('Student Researcher');
  const [newDesc, setNewDesc] = useState('');
  const [busyFixture, setBusyFixture] = useState<string | null>(null);

  const handleFiles = async (fileList: FileList | null) => {
    if (!fileList || fileList.length === 0) return;
    setUploading(true);
    setFeedback(null);
    try {
      for (const file of Array.from(fileList)) {
        const buffer = await file.arrayBuffer();
        const hash = await sha256FromBuffer(buffer);
        const evId = `EV-${String(Date.now()).slice(-4)}-${Math.floor(Math.random() * 90 + 10)}`;
        const parsed = await parseEvidenceBuffer(file.name, buffer, evId);
        const now = new Date().toISOString();

        const item: EvidenceItem = {
          id: evId,
          caseId: activeCase.id,
          filename: file.name,
          sourceType: parsed.sourceType,
          sizeBytes: file.size,
          sha256Initial: hash,
          sha256Current: hash,
          integrityStatus: 'verified',
          parserVersion: PARSER_VERSION,
          uploadedAtUtc: now,
          lastVerifiedAtUtc: now,
          notes:
            parsed.warnings.length > 0
              ? parsed.warnings.join(' ')
              : `Parsed via ${PARSER_VERSION}.`,
          historyCount: parsed.history.length,
          downloadCount: parsed.downloads.length,
          searchCount: parsed.searches.length,
        };

        onAddEvidence(item, parsed.history, parsed.downloads, parsed.searches, parsed.warnings);

        if (parsed.warnings.length > 0 && parsed.history.length === 0) {
          setFeedback({
            type: 'warn',
            text: `Uploaded ${file.name} (SHA-256 ${shortHash(hash)}), note: ${parsed.warnings[0]}`,
          });
        } else {
          setFeedback({
            type: 'ok',
            text: `Read ${parsed.history.length} visits, ${parsed.downloads.length} downloads, and ${parsed.searches.length} searches from ${file.name}. SHA-256: ${shortHash(hash)}.`,
          });
        }
      }
    } catch (err) {
      setFeedback({
        type: 'err',
        text: `Could not read file: ${(err as Error).message}`,
      });
    } finally {
      setUploading(false);
      if (fileInputRef.current) fileInputRef.current.value = '';
    }
  };

  const handleDownloadSample = async (browser: 'chrome' | 'firefox') => {
    setBusyFixture(browser);
    try {
      const subsetHist = activeCase.history.filter((h) => h.browser === browser).slice(0, 20);
      const fallbackHist = subsetHist.length > 0 ? subsetHist : activeCase.history.slice(0, 15);
      const subsetDl = activeCase.downloads.filter((d) => d.browser === browser);

      const bytes =
        browser === 'chrome'
          ? await generateSampleChromeSqlite(fallbackHist, subsetDl)
          : await generateSampleFirefoxSqlite(fallbackHist, subsetDl);

      const blob = new Blob(
        [bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) as ArrayBuffer],
        { type: 'application/x-sqlite3' },
      );
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download =
        browser === 'chrome' ? 'sample_chrome_History.sqlite' : 'sample_firefox_places.sqlite';
      a.click();
      URL.revokeObjectURL(url);
    } finally {
      setBusyFixture(null);
    }
  };

  const submitNewCase = (e: React.FormEvent) => {
    e.preventDefault();
    if (!newName.trim()) return;
    onCreateCase(
      newName.trim(),
      newInvestigator.trim() || 'Student Researcher',
      newDesc.trim() || 'Case created for browser history analysis.',
    );
    setNewName('');
    setNewDesc('');
    setShowNewCase(false);
  };

  return (
    <div className="space-y-6">
      {/* Upload box */}
      <div className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#141B26] rounded-lg p-5">
        <div className="flex flex-wrap items-center justify-between gap-4 mb-4">
          <div>
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Upload browser evidence
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              Accepts Chrome History SQLite, Firefox places.sqlite, ZIP, CSV, or JSON files. Files are hashed locally with SHA-256.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <button
              onClick={() => handleDownloadSample('chrome')}
              disabled={busyFixture !== null}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 bg-white dark:bg-[#0E131B] border border-slate-300 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800 rounded-md whitespace-nowrap shrink-0 cursor-pointer disabled:opacity-50"
            >
              <Download className="w-3.5 h-3.5" />
              {busyFixture === 'chrome' ? 'Creating…' : 'Sample Chrome DB'}
            </button>
            <button
              onClick={() => handleDownloadSample('firefox')}
              disabled={busyFixture !== null}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 bg-white dark:bg-[#0E131B] border border-slate-300 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800 rounded-md whitespace-nowrap shrink-0 cursor-pointer disabled:opacity-50"
            >
              <Download className="w-3.5 h-3.5" />
              {busyFixture === 'firefox' ? 'Creating…' : 'Sample Firefox DB'}
            </button>
          </div>
        </div>

        <div
          onDragOver={(e) => {
            e.preventDefault();
            setDragging(true);
          }}
          onDragLeave={() => setDragging(false)}
          onDrop={(e) => {
            e.preventDefault();
            setDragging(false);
            handleFiles(e.dataTransfer.files);
          }}
          className={`border border-dashed rounded-md px-6 py-8 text-center transition-colors ${
            dragging
              ? 'border-blue-600 dark:border-teal-400 bg-blue-50 dark:bg-teal-500/10'
              : 'border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#0E131B] hover:border-slate-400 dark:hover:border-slate-500'
          }`}
        >
          <FileUp className="w-6 h-6 text-slate-400 mx-auto mb-2" />
          <p className="text-sm text-slate-800 dark:text-slate-100 font-medium">
            {uploading
              ? 'Reading file and computing SHA-256…'
              : 'Drop a browser database, ZIP, CSV, or JSON file here'}
          </p>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">
            Files stay on your computer — nothing is uploaded to an external server
          </p>
          <input
            ref={fileInputRef}
            type="file"
            multiple
            accept=".sqlite,.db,.zip,.csv,.json,*"
            className="hidden"
            onChange={(e) => handleFiles(e.target.files)}
          />
          <button
            type="button"
            onClick={() => fileInputRef.current?.click()}
            disabled={uploading}
            className="mt-4 px-4 py-2 text-xs font-medium bg-blue-700 hover:bg-blue-800 dark:bg-teal-600 dark:hover:bg-teal-500 text-white rounded-md transition-colors cursor-pointer disabled:opacity-50"
          >
            Choose file
          </button>
        </div>

        {feedback && (
          <p
            className={`mt-3 text-xs ${
              feedback.type === 'ok'
                ? 'text-emerald-700 dark:text-emerald-400'
                : feedback.type === 'warn'
                  ? 'text-amber-700 dark:text-amber-400'
                  : 'text-rose-700 dark:text-rose-400'
            }`}
          >
            {feedback.text}
          </p>
        )}
      </div>

      {/* Cases list */}
      <div className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#141B26] rounded-lg p-5">
        <div className="flex flex-wrap items-center justify-between gap-4 mb-4">
          <div>
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Investigation cases
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              Keep each dataset in its own case folder
            </p>
          </div>
          <button
            onClick={() => setShowNewCase((prev) => !prev)}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 border border-slate-300 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800 rounded-md whitespace-nowrap shrink-0 cursor-pointer"
          >
            <Plus className="w-3.5 h-3.5" />
            New case
          </button>
        </div>

        {showNewCase && (
          <form
            onSubmit={submitNewCase}
            className="mb-4 p-4 border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-[#0E131B] rounded-md grid grid-cols-1 md:grid-cols-3 gap-4"
          >
            <div>
              <label className="block text-xs text-slate-600 dark:text-slate-400 mb-1">
                Case name
              </label>
              <input
                type="text"
                required
                value={newName}
                onChange={(e) => setNewName(e.target.value)}
                placeholder="e.g. Chrome Test Profile 02"
                className="w-full px-3 py-2 text-sm bg-white dark:bg-[#141B26] border border-slate-300 dark:border-slate-700 rounded-md text-slate-900 dark:text-slate-100 focus:outline-none focus:border-blue-600 dark:focus:border-teal-500"
              />
            </div>
            <div>
              <label className="block text-xs text-slate-600 dark:text-slate-400 mb-1">
                Investigator
              </label>
              <input
                type="text"
                value={newInvestigator}
                onChange={(e) => setNewInvestigator(e.target.value)}
                className="w-full px-3 py-2 text-sm bg-white dark:bg-[#141B26] border border-slate-300 dark:border-slate-700 rounded-md text-slate-900 dark:text-slate-100 focus:outline-none focus:border-blue-600 dark:focus:border-teal-500"
              />
            </div>
            <div>
              <label className="block text-xs text-slate-600 dark:text-slate-400 mb-1">Notes</label>
              <input
                type="text"
                value={newDesc}
                onChange={(e) => setNewDesc(e.target.value)}
                placeholder="Optional description"
                className="w-full px-3 py-2 text-sm bg-white dark:bg-[#141B26] border border-slate-300 dark:border-slate-700 rounded-md text-slate-900 dark:text-slate-100 focus:outline-none focus:border-blue-600 dark:focus:border-teal-500"
              />
            </div>
            <div className="md:col-span-3 flex items-center justify-end gap-2">
              <button
                type="button"
                onClick={() => setShowNewCase(false)}
                className="px-3 py-1.5 text-xs text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white cursor-pointer"
              >
                Cancel
              </button>
              <button
                type="submit"
                className="px-4 py-1.5 text-xs font-medium bg-blue-700 hover:bg-blue-800 dark:bg-teal-600 dark:hover:bg-teal-500 text-white rounded-md cursor-pointer"
              >
                Create case
              </button>
            </div>
          </form>
        )}

        <div className="divide-y divide-slate-200 dark:divide-slate-800 border-t border-slate-200 dark:border-slate-800">
          {cases.map((c) => {
            const isSelected = c.id === activeCase.id;
            return (
              <button
                key={c.id}
                type="button"
                onClick={() => onSelectCase(c.id)}
                className={`w-full text-left py-3 px-3 flex flex-wrap items-center justify-between gap-3 transition-colors cursor-pointer ${
                  isSelected
                    ? 'bg-blue-50 dark:bg-teal-500/10'
                    : 'hover:bg-slate-50 dark:hover:bg-slate-800/40'
                }`}
              >
                <div className="min-w-0">
                  <div className="flex items-center gap-2 text-xs">
                    <span className="font-mono text-slate-500 dark:text-slate-400">{c.id}</span>
                    <span className="text-slate-300 dark:text-slate-700">·</span>
                    <span
                      className={
                        isSelected
                          ? 'text-blue-700 dark:text-teal-400 font-medium'
                          : 'text-slate-500'
                      }
                    >
                      {isSelected ? 'Selected' : c.status}
                    </span>
                  </div>
                  <p className="text-sm font-medium text-slate-900 dark:text-slate-100 mt-0.5 truncate">
                    {c.name}
                  </p>
                </div>
                <div className="flex items-center gap-4 text-xs text-slate-500 dark:text-slate-400 font-mono tabular-nums shrink-0">
                  <span>{c.evidence.length} files</span>
                  <span>{c.history.length} visits</span>
                  <span>{c.downloads.length} downloads</span>
                </div>
              </button>
            );
          })}
        </div>
      </div>

      {/* Evidence table */}
      <div className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#141B26] rounded-lg overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-200 dark:border-slate-800">
          <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            Evidence inventory
          </h2>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
            Recorded SHA-256 digests and extracted item counts for {activeCase.id}
          </p>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-900/50 text-slate-600 dark:text-slate-400 font-medium">
                <th className="py-2.5 px-5">File</th>
                <th className="py-2.5 px-3">Type</th>
                <th className="py-2.5 px-3 text-right">Size</th>
                <th className="py-2.5 px-3">SHA-256</th>
                <th className="py-2.5 px-3 text-right">Extracted</th>
                <th className="py-2.5 px-3">Status</th>
                <th className="py-2.5 px-5 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
              {activeCase.evidence.map((ev) => (
                <tr key={ev.id} className="hover:bg-slate-50 dark:hover:bg-slate-800/40">
                  <td className="py-3 px-5">
                    <p className="text-slate-900 dark:text-slate-100 font-medium">{ev.filename}</p>
                    <p className="text-slate-500 font-mono text-[11px]">{ev.id}</p>
                  </td>
                  <td className="py-3 px-3 text-slate-600 dark:text-slate-400 uppercase">
                    {ev.sourceType}
                  </td>
                  <td className="py-3 px-3 text-right font-mono tabular-nums text-slate-700 dark:text-slate-300 whitespace-nowrap">
                    {formatBytes(ev.sizeBytes)}
                  </td>
                  <td
                    className="py-3 px-3 font-mono text-slate-600 dark:text-slate-400 tabular-nums whitespace-nowrap"
                    title={ev.sha256Initial}
                  >
                    {shortHash(ev.sha256Initial, 10, 8)}
                  </td>
                  <td className="py-3 px-3 text-right font-mono tabular-nums text-slate-700 dark:text-slate-300 whitespace-nowrap">
                    {ev.historyCount}v · {ev.downloadCount}d · {ev.searchCount}s
                  </td>
                  <td className="py-3 px-3 whitespace-nowrap">
                    <span
                      className={
                        ev.integrityStatus === 'verified'
                          ? 'text-emerald-700 dark:text-emerald-400 font-medium'
                          : ev.integrityStatus === 'mismatch'
                            ? 'text-rose-700 dark:text-rose-400 font-medium'
                            : 'text-amber-700 dark:text-amber-400 font-medium'
                      }
                    >
                      {ev.integrityStatus === 'verified'
                        ? 'Verified'
                        : ev.integrityStatus === 'mismatch'
                          ? 'Mismatch'
                          : 'Pending'}
                    </span>
                  </td>
                  <td className="py-3 px-5 text-right whitespace-nowrap">
                    <div className="inline-flex items-center gap-2">
                      <button
                        onClick={() => onVerifyEvidence(ev.id)}
                        title="Check SHA-256 hash"
                        className="p-1.5 text-slate-500 dark:text-slate-400 hover:text-emerald-700 dark:hover:text-emerald-400 cursor-pointer"
                      >
                        <RefreshCw className="w-3.5 h-3.5" />
                      </button>
                      <button
                        onClick={() => onDeleteEvidence(ev.id)}
                        title="Remove file"
                        className="p-1.5 text-slate-500 dark:text-slate-400 hover:text-rose-700 dark:hover:text-rose-400 cursor-pointer"
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                      </button>
                    </div>
                  </td>
                </tr>
              ))}
              {activeCase.evidence.length === 0 && (
                <tr>
                  <td colSpan={7} className="py-8 px-5 text-center text-sm text-slate-500">
                    No files uploaded to this case yet.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Audit log */}
      <div className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#141B26] rounded-lg overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-200 dark:border-slate-800">
          <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            Activity log
          </h2>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
            Record of uploads, integrity checks, and report exports
          </p>
        </div>
        <div className="divide-y divide-slate-200 dark:divide-slate-800 max-h-56 overflow-y-auto">
          {[...activeCase.auditLogs].reverse().map((log) => (
            <div
              key={log.id}
              className="px-5 py-2.5 flex flex-wrap items-baseline justify-between gap-2 text-xs"
            >
              <div className="min-w-0">
                <span className="font-medium text-slate-900 dark:text-slate-100">
                  {log.action}
                </span>
                <span className="text-slate-300 dark:text-slate-700 mx-2">·</span>
                <span className="text-slate-600 dark:text-slate-400">{log.details}</span>
              </div>
              <span className="font-mono text-[11px] text-slate-500 tabular-nums shrink-0">
                {formatUtc(log.timestampUtc)}
              </span>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
