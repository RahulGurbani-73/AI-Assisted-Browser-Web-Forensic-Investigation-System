import jsPDF from 'jspdf';
import autoTable from 'jspdf-autotable';
import type {
  AnomalyFinding,
  CaseRecord,
  CorrelatedChain,
  ModelEvaluationMetrics,
  TimelineEvent,
} from '../types/forensics';
import { formatBytes, formatUtc } from './timelineAndCorrelation';

/**
 * Generates an organised 10-section PDF Forensic Investigation Report
 * matching the academic ReportLab blueprint specification.
 */
export function generateInvestigationPdf(params: {
  activeCase: CaseRecord;
  findings: AnomalyFinding[];
  timeline: TimelineEvent[];
  correlations: CorrelatedChain[];
  evaluation: ModelEvaluationMetrics | null;
}) {
  const { activeCase, findings, timeline, correlations, evaluation } = params;
  const doc = new jsPDF({ orientation: 'portrait', unit: 'pt', format: 'a4' });
  const pageWidth = doc.internal.pageSize.getWidth();
  const margin = 42;

  const uniqueDomains = new Set(activeCase.history.map((h) => h.domain)).size;
  const flaggedCount = findings.filter((f) => f.priority !== 'low').length;
  const highCount = findings.filter((f) => f.priority === 'high').length;

  // Header band
  doc.setFillColor(11, 15, 23);
  doc.rect(0, 0, pageWidth, 88, 'F');
  doc.setTextColor(255, 255, 255);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(17);
  doc.text('Browser & Web Forensic Investigation Report', margin, 38);
  doc.setFont('helvetica', 'normal');
  doc.setFontSize(9.5);
  doc.setTextColor(148, 163, 184);
  doc.text(
    `Case ID: ${activeCase.id}  |  Generated: ${formatUtc(new Date().toISOString())}  |  WebTrace Forensics`,
    margin,
    58,
  );
  doc.text(
    'Academic investigative support output — AI findings require human forensic verification.',
    margin,
    73,
  );

  let y = 114;

  const sectionTitle = (title: string) => {
    if (y > 720) {
      doc.addPage();
      y = 48;
    }
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(11.5);
    doc.setTextColor(15, 23, 42);
    doc.text(title, margin, y);
    doc.setDrawColor(203, 213, 225);
    doc.line(margin, y + 5, pageWidth - margin, y + 5);
    y += 18;
  };

  // 1. Investigation Case Information
  sectionTitle('1. Investigation Case Information');
  autoTable(doc, {
    startY: y,
    margin: { left: margin, right: margin },
    theme: 'grid',
    styles: { fontSize: 8.5, cellPadding: 5 },
    headStyles: { fillColor: [30, 41, 59] },
    head: [['Field', 'Recorded Value']],
    body: [
      ['Case ID', activeCase.id],
      ['Case Title', activeCase.name],
      ['Lead Investigator', activeCase.investigator],
      ['Dataset / Reference Source', activeCase.datasetSource],
      ['Case Created (UTC)', formatUtc(activeCase.createdAtUtc)],
      ['Case Description', activeCase.description],
    ],
  });
  y = (doc as unknown as { lastAutoTable: { finalY: number } }).lastAutoTable.finalY + 20;

  // 2 & 3. Evidence Inventory & SHA-256 Integrity Hashes
  sectionTitle('2. Evidence Inventory & 3. SHA-256 Integrity Verification');
  autoTable(doc, {
    startY: y,
    margin: { left: margin, right: margin },
    theme: 'striped',
    styles: { fontSize: 7.5, cellPadding: 4 },
    headStyles: { fillColor: [30, 41, 59] },
    head: [['Evidence ID', 'Filename', 'Source', 'Size', 'SHA-256 Digest', 'Status']],
    body: activeCase.evidence.map((ev) => [
      ev.id,
      ev.filename,
      ev.sourceType.toUpperCase(),
      formatBytes(ev.sizeBytes),
      `${ev.sha256Initial.slice(0, 22)}…${ev.sha256Initial.slice(-10)}`,
      ev.integrityStatus.toUpperCase(),
    ]),
  });
  y = (doc as unknown as { lastAutoTable: { finalY: number } }).lastAutoTable.finalY + 20;

  // 4. Browser Artefact Extraction Summary
  sectionTitle('4. Browser Artefact Extraction Summary');
  autoTable(doc, {
    startY: y,
    margin: { left: margin, right: margin },
    theme: 'grid',
    styles: { fontSize: 8.5, cellPadding: 5 },
    headStyles: { fillColor: [30, 41, 59] },
    head: [['Metric', 'Count', 'Metric', 'Count']],
    body: [
      ['Total history records', String(activeCase.history.length), 'Unique domains', String(uniqueDomains)],
      ['Download records', String(activeCase.downloads.length), 'Search queries extracted', String(activeCase.searches.length)],
      ['Flagged for review', String(flaggedCount), 'High review priority', String(highCount)],
      ['Correlated download chains', String(correlations.length), 'Evidence files indexed', String(activeCase.evidence.length)],
    ],
  });
  y = (doc as unknown as { lastAutoTable: { finalY: number } }).lastAutoTable.finalY + 20;

  // 5. Browsing History Analysis (Top 15 recent)
  sectionTitle('5. Browsing History Sample (Most Recent Records)');
  autoTable(doc, {
    startY: y,
    margin: { left: margin, right: margin },
    theme: 'striped',
    styles: { fontSize: 7.5, cellPadding: 4 },
    headStyles: { fillColor: [30, 41, 59] },
    head: [['UTC Timestamp', 'Browser', 'Domain', 'Title / URL']],
    body: activeCase.history.slice(0, 15).map((h) => [
      formatUtc(h.timestampUtc).replace(' UTC', ''),
      h.browser,
      h.domain,
      (h.title || h.url).slice(0, 52),
    ]),
  });
  y = (doc as unknown as { lastAutoTable: { finalY: number } }).lastAutoTable.finalY + 20;

  // 6. Download Analysis
  sectionTitle('6. Download Artefact Analysis');
  autoTable(doc, {
    startY: y,
    margin: { left: margin, right: margin },
    theme: 'striped',
    styles: { fontSize: 7.5, cellPadding: 4 },
    headStyles: { fillColor: [30, 41, 59] },
    head: [['UTC Timestamp', 'Filename', 'Size', 'Source Domain', 'State']],
    body:
      activeCase.downloads.length > 0
        ? activeCase.downloads.map((d) => [
            formatUtc(d.timestampUtc).replace(' UTC', ''),
            d.filename,
            formatBytes(d.totalBytes),
            d.domain,
            d.state,
          ])
        : [['—', 'No download records present in case evidence', '—', '—', '—']],
  });
  y = (doc as unknown as { lastAutoTable: { finalY: number } }).lastAutoTable.finalY + 20;

  // 7. Suspicious URL Findings & 8. Machine Learning Results
  sectionTitle('7. Suspicious URL Findings & 8. Isolation Forest Results');
  const topFindings = findings.filter((f) => f.priority !== 'low').slice(0, 15);
  autoTable(doc, {
    startY: y,
    margin: { left: margin, right: margin },
    theme: 'striped',
    styles: { fontSize: 7.2, cellPadding: 4 },
    headStyles: { fillColor: [30, 41, 59] },
    head: [['Priority', 'IF Score', 'URL Score', 'Combined', 'Domain', 'Indicators']],
    body:
      topFindings.length > 0
        ? topFindings.map((f) => [
            f.priority.toUpperCase(),
            f.anomalyScore.toFixed(2),
            f.heuristicScore.toFixed(2),
            f.combinedScore.toFixed(2),
            f.domain,
            (f.flags.map((fl) => fl.label).join(', ') || 'Behavioural outlier').slice(0, 42),
          ])
        : [['LOW', '—', '—', '—', '—', 'No records exceeded review threshold']],
  });
  y = (doc as unknown as { lastAutoTable: { finalY: number } }).lastAutoTable.finalY + 14;

  if (evaluation) {
    doc.setFont('helvetica', 'normal');
    doc.setFontSize(8.5);
    doc.setTextColor(51, 65, 85);
    doc.text(
      `Model Evaluation (n=${evaluation.sampleCount}): Precision ${evaluation.precision.toFixed(2)}  |  Recall ${evaluation.recall.toFixed(2)}  |  F1-Score ${evaluation.f1Score.toFixed(2)}  |  ROC-AUC ${evaluation.rocAuc.toFixed(2)}  |  FPR ${evaluation.falsePositiveRate.toFixed(2)}`,
      margin,
      y,
    );
    y += 18;
  }

  // 9. Timeline Reconstruction
  sectionTitle('9. Chronological Activity Timeline (Key Events)');
  autoTable(doc, {
    startY: y,
    margin: { left: margin, right: margin },
    theme: 'striped',
    styles: { fontSize: 7.2, cellPadding: 4 },
    headStyles: { fillColor: [30, 41, 59] },
    head: [['UTC Timestamp', 'Type', 'Browser', 'Event Summary', 'Priority']],
    body: timeline.slice(0, 20).map((ev) => [
      formatUtc(ev.timestampUtc).replace(' UTC', ''),
      ev.eventType.toUpperCase(),
      ev.browser,
      ev.title.slice(0, 48),
      ev.priority.toUpperCase(),
    ]),
  });
  y = (doc as unknown as { lastAutoTable: { finalY: number } }).lastAutoTable.finalY + 20;

  // 10. Conclusion and Limitations
  sectionTitle('10. Investigation Conclusion and Limitations');
  doc.setFont('helvetica', 'normal');
  doc.setFontSize(8.5);
  doc.setTextColor(51, 65, 85);
  const disclaimer =
    'This report summarises extracted browser artefacts, SHA-256 verification digests, URL structural heuristics, and Isolation Forest anomaly scores computed over working copies of the uploaded evidence. Anomaly scores measure statistical deviation from baseline browsing behaviour inside the case dataset and do not establish malicious intent or proof of compromise. Browser history records alone cannot attribute activity to a specific individual without corroborating forensic evidence (such as OS logs, authentication records, or network captures). All automated findings require independent verification by a qualified digital forensic investigator.';
  const lines = doc.splitTextToSize(disclaimer, pageWidth - margin * 2);
  doc.text(lines, margin, y);

  // Page footers
  const pageCount = doc.getNumberOfPages();
  for (let i = 1; i <= pageCount; i++) {
    doc.setPage(i);
    doc.setFontSize(7.5);
    doc.setTextColor(148, 163, 184);
    doc.text(
      `WebTrace Forensics · Case ${activeCase.id} · Page ${i} of ${pageCount}`,
      pageWidth / 2,
      doc.internal.pageSize.getHeight() - 18,
      { align: 'center' },
    );
  }

  doc.save(`${activeCase.id}_forensic_report.pdf`);
}
