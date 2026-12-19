/**
 * Browser Artefact Extraction Engine
 * Handles Chrome History SQLite, Firefox places.sqlite, ZIP archives, CSV, and JSON.
 * Preserves original timestamps and normalises all records to ISO-8601 UTC.
 */
import initSqlJs, { type Database, type SqlJsStatic } from 'sql.js';
import sqlWasmUrl from 'sql.js/dist/sql-wasm-browser.wasm?url';
import JSZip from 'jszip';
import type {
  BrowserSource,
  DownloadEntry,
  HistoryEntry,
  SearchEntry,
} from '../types/forensics';
import { extractDomain } from './urlAnalyzer';

export const PARSER_VERSION = 'webtrace-parser-1.0.0';

let sqlPromise: Promise<SqlJsStatic> | null = null;

async function getSql(): Promise<SqlJsStatic> {
  if (!sqlPromise) {
    sqlPromise = initSqlJs({
      locateFile: () => sqlWasmUrl,
    });
  }
  return sqlPromise;
}

/** Chrome WebKit epoch: microseconds since 1601-01-01 00:00:00 UTC */
export function chromeTimeToIso(chromeMicros: number): string {
  if (!chromeMicros || !Number.isFinite(chromeMicros)) {
    return new Date().toISOString();
  }
  const unixMs = chromeMicros / 1000 - 11644473600000;
  const date = new Date(unixMs);
  if (Number.isNaN(date.getTime()) || date.getUTCFullYear() < 1995 || date.getUTCFullYear() > 2100) {
    return new Date().toISOString();
  }
  return date.toISOString();
}

export function isoToChromeTime(iso: string): number {
  const ms = new Date(iso).getTime();
  return Math.round((ms + 11644473600000) * 1000);
}

/** Firefox PRTime epoch: microseconds since 1970-01-01 00:00:00 UTC */
export function firefoxTimeToIso(firefoxMicros: number): string {
  if (!firefoxMicros || !Number.isFinite(firefoxMicros)) {
    return new Date().toISOString();
  }
  const unixMs = firefoxMicros / 1000;
  const date = new Date(unixMs);
  if (Number.isNaN(date.getTime()) || date.getUTCFullYear() < 1995 || date.getUTCFullYear() > 2100) {
    return new Date().toISOString();
  }
  return date.toISOString();
}

export function isoToFirefoxTime(iso: string): number {
  return Math.round(new Date(iso).getTime() * 1000);
}

function getSearchInfo(url: string): { term: string; engine: string } | null {
  try {
    const parsed = new URL(url);
    const host = parsed.hostname.toLowerCase();
    const q = parsed.searchParams.get('q') || parsed.searchParams.get('p') || parsed.searchParams.get('query');
    if (!q || !q.trim()) return null;
    if (host.includes('google.')) return { term: q.trim(), engine: 'Google' };
    if (host.includes('bing.')) return { term: q.trim(), engine: 'Bing' };
    if (host.includes('duckduckgo.')) return { term: q.trim(), engine: 'DuckDuckGo' };
    if (host.includes('yahoo.')) return { term: q.trim(), engine: 'Yahoo' };
    if (host.includes('github.')) return { term: q.trim(), engine: 'GitHub' };
    return { term: q.trim(), engine: host };
  } catch {
    return null;
  }
}

function tableNames(db: Database): Set<string> {
  const res = db.exec("SELECT name FROM sqlite_master WHERE type='table'");
  const names = new Set<string>();
  if (res[0]?.values) {
    for (const row of res[0].values) {
      if (row[0]) names.add(String(row[0]).toLowerCase());
    }
  }
  return names;
}

function filenameFromPath(filePath: string): string {
  const cleaned = filePath.replace(/^file:\/\//i, '');
  const parts = cleaned.split(/[/\\]/);
  return parts[parts.length - 1] || 'unknown_file';
}

export interface ParsedArtefacts {
  sourceType: BrowserSource;
  history: HistoryEntry[];
  downloads: DownloadEntry[];
  searches: SearchEntry[];
  warnings: string[];
}

export function parseChromeDatabase(db: Database, evidenceId: string): ParsedArtefacts {
  const tables = tableNames(db);
  const history: HistoryEntry[] = [];
  const downloads: DownloadEntry[] = [];
  const searches: SearchEntry[] = [];
  const warnings: string[] = [];

  if (tables.has('urls')) {
    const query = tables.has('visits')
      ? `SELECT u.id, u.url, u.title, u.visit_count, COALESCE(v.visit_time, u.last_visit_time), v.id, v.transition
         FROM urls u LEFT JOIN visits v ON v.url = u.id
         ORDER BY COALESCE(v.visit_time, u.last_visit_time) ASC LIMIT 5000`
      : `SELECT id, url, title, visit_count, last_visit_time, id, 0 FROM urls ORDER BY last_visit_time ASC LIMIT 5000`;

    const res = db.exec(query);
    if (res[0]?.values) {
      res[0].values.forEach((row, idx) => {
        const url = String(row[1] ?? '');
        if (!url) return;
        const rawTime = Number(row[4] ?? 0);
        const utc = chromeTimeToIso(rawTime);
        const entryId = `${evidenceId}-ch-${idx + 1}`;
        history.push({
          id: entryId,
          evidenceId,
          sourceRecordId: `chrome:urls:${row[0]}:visit:${row[5] ?? idx}`,
          browser: 'chrome',
          url,
          title: String(row[2] || url),
          domain: extractDomain(url),
          visitCount: Number(row[3] ?? 1),
          originalTimestamp: String(rawTime),
          originalFormat: 'WebKit microseconds (1601-01-01)',
          timestampUtc: utc,
          transitionType: row[6] !== undefined ? String(row[6]) : undefined,
        });

        const search = getSearchInfo(url);
        if (search) {
          searches.push({
            id: `${evidenceId}-cs-${idx + 1}`,
            evidenceId,
            browser: 'chrome',
            term: search.term,
            engine: search.engine,
            url,
            timestampUtc: utc,
          });
        }
      });
    }
  } else {
    warnings.push('No "urls" table found in Chrome database.');
  }

  if (tables.has('keyword_search_terms') && tables.has('urls')) {
    const res = db.exec(
      `SELECT k.term, u.url, u.last_visit_time
       FROM keyword_search_terms k JOIN urls u ON k.url_id = u.id LIMIT 1000`,
    );
    if (res[0]?.values) {
      res[0].values.forEach((row, idx) => {
        const term = String(row[0] ?? '').trim();
        const url = String(row[1] ?? '');
        if (!term) return;
        if (!searches.some((s) => s.term.toLowerCase() === term.toLowerCase())) {
          searches.push({
            id: `${evidenceId}-ckt-${idx + 1}`,
            evidenceId,
            browser: 'chrome',
            term,
            engine: extractDomain(url),
            url,
            timestampUtc: chromeTimeToIso(Number(row[2] ?? 0)),
          });
        }
      });
    }
  }

  if (tables.has('downloads')) {
    const hasChains = tables.has('downloads_url_chains');
    const query = hasChains
      ? `SELECT d.id, d.target_path, d.current_path, d.start_time, d.total_bytes, d.state, d.mime_type,
                (SELECT url FROM downloads_url_chains c WHERE c.id = d.id ORDER BY c.chain_index DESC LIMIT 1)
         FROM downloads d ORDER BY d.start_time ASC LIMIT 1000`
      : `SELECT id, target_path, current_path, start_time, total_bytes, state, mime_type, tab_url
         FROM downloads ORDER BY start_time ASC LIMIT 1000`;

    try {
      const res = db.exec(query);
      if (res[0]?.values) {
        res[0].values.forEach((row, idx) => {
          const targetPath = String(row[1] || row[2] || 'unknown');
          const sourceUrl = String(row[7] || '');
          const rawTime = Number(row[3] ?? 0);
          const stateCode = Number(row[5] ?? -1);
          const state: DownloadEntry['state'] =
            stateCode === 1 ? 'complete' : stateCode === 2 ? 'interrupted' : stateCode === 0 ? 'in_progress' : 'unknown';

          downloads.push({
            id: `${evidenceId}-cdl-${idx + 1}`,
            evidenceId,
            sourceRecordId: `chrome:downloads:${row[0]}`,
            browser: 'chrome',
            filename: filenameFromPath(targetPath),
            sourceUrl,
            domain: sourceUrl ? extractDomain(sourceUrl) : 'unknown',
            targetPath,
            mimeType: String(row[6] || 'application/octet-stream'),
            totalBytes: Number(row[4] ?? 0),
            state,
            originalTimestamp: String(rawTime),
            timestampUtc: chromeTimeToIso(rawTime),
          });
        });
      }
    } catch {
      warnings.push('Chrome downloads table schema differed slightly; some download columns skipped.');
    }
  }

  return { sourceType: 'chrome', history, downloads, searches, warnings };
}

export function parseFirefoxDatabase(db: Database, evidenceId: string): ParsedArtefacts {
  const tables = tableNames(db);
  const history: HistoryEntry[] = [];
  const downloads: DownloadEntry[] = [];
  const searches: SearchEntry[] = [];
  const warnings: string[] = [];

  if (tables.has('moz_places')) {
    const query = tables.has('moz_historyvisits')
      ? `SELECT p.id, p.url, p.title, p.visit_count, COALESCE(v.visit_date, p.last_visit_date), v.id, v.visit_type
         FROM moz_places p LEFT JOIN moz_historyvisits v ON v.place_id = p.id
         ORDER BY COALESCE(v.visit_date, p.last_visit_date) ASC LIMIT 5000`
      : `SELECT id, url, title, visit_count, last_visit_date, id, 0 FROM moz_places ORDER BY last_visit_date ASC LIMIT 5000`;

    const res = db.exec(query);
    if (res[0]?.values) {
      res[0].values.forEach((row, idx) => {
        const url = String(row[1] ?? '');
        if (!url) return;
        const rawTime = Number(row[4] ?? 0);
        const utc = firefoxTimeToIso(rawTime);
        history.push({
          id: `${evidenceId}-ff-${idx + 1}`,
          evidenceId,
          sourceRecordId: `firefox:moz_places:${row[0]}:visit:${row[5] ?? idx}`,
          browser: 'firefox',
          url,
          title: String(row[2] || url),
          domain: extractDomain(url),
          visitCount: Number(row[3] ?? 1),
          originalTimestamp: String(rawTime),
          originalFormat: 'PRTime microseconds (1970-01-01)',
          timestampUtc: utc,
          transitionType: row[6] !== undefined ? String(row[6]) : undefined,
        });

        const search = getSearchInfo(url);
        if (search) {
          searches.push({
            id: `${evidenceId}-ffs-${idx + 1}`,
            evidenceId,
            browser: 'firefox',
            term: search.term,
            engine: search.engine,
            url,
            timestampUtc: utc,
          });
        }
      });
    }
  } else {
    warnings.push('No "moz_places" table found in Firefox database.');
  }

  if (tables.has('moz_annos') && tables.has('moz_anno_attributes') && tables.has('moz_places')) {
    try {
      const res = db.exec(`
        SELECT p.id, p.url, a.name, an.content, an.dateAdded
        FROM moz_annos an
        JOIN moz_anno_attributes a ON an.anno_attribute_id = a.id
        JOIN moz_places p ON an.place_id = p.id
        WHERE a.name IN ('downloads/destinationFileURI', 'downloads/metaData')
        ORDER BY an.dateAdded ASC
      `);
      const grouped = new Map<
        number,
        { url: string; dest: string; meta: Record<string, unknown>; time: number }
      >();
      if (res[0]?.values) {
        for (const row of res[0].values) {
          const pid = Number(row[0]);
          const rec = grouped.get(pid) ?? {
            url: String(row[1] ?? ''),
            dest: '',
            meta: {},
            time: Number(row[4] ?? 0),
          };
          const attr = String(row[2]);
          const content = String(row[3] ?? '');
          if (attr === 'downloads/destinationFileURI') {
            rec.dest = content;
          } else if (attr === 'downloads/metaData') {
            try {
              rec.meta = JSON.parse(content);
            } catch {
              // ignore non-JSON metadata
            }
          }
          if (Number(row[4] ?? 0) > rec.time) rec.time = Number(row[4]);
          grouped.set(pid, rec);
        }
      }
      let idx = 0;
      for (const [pid, rec] of grouped.entries()) {
        idx += 1;
        const sizeVal = Number(rec.meta.fileSize ?? 0);
        const stateCode = Number(rec.meta.state ?? 1);
        const state: DownloadEntry['state'] =
          stateCode === 1 ? 'complete' : stateCode === 2 ? 'interrupted' : 'unknown';
        downloads.push({
          id: `${evidenceId}-ffdl-${idx}`,
          evidenceId,
          sourceRecordId: `firefox:moz_annos:${pid}`,
          browser: 'firefox',
          filename: filenameFromPath(rec.dest || rec.url),
          sourceUrl: rec.url,
          domain: extractDomain(rec.url),
          targetPath: rec.dest.replace(/^file:\/\//i, ''),
          mimeType: String(rec.meta.contentType ?? 'application/octet-stream'),
          totalBytes: sizeVal,
          state,
          originalTimestamp: String(rec.time),
          timestampUtc: firefoxTimeToIso(rec.time),
        });
      }
    } catch {
      warnings.push('Firefox download annotations could not be parsed cleanly.');
    }
  }

  return { sourceType: 'firefox', history, downloads, searches, warnings };
}

function parseCsvLine(line: string): string[] {
  const result: string[] = [];
  let current = '';
  let inQuotes = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (ch === '"') {
      if (inQuotes && line[i + 1] === '"') {
        current += '"';
        i++;
      } else {
        inQuotes = !inQuotes;
      }
    } else if (ch === ',' && !inQuotes) {
      result.push(current.trim());
      current = '';
    } else {
      current += ch;
    }
  }
  result.push(current.trim());
  return result;
}

export function parseCsvContent(text: string, evidenceId: string): ParsedArtefacts {
  const lines = text.split(/\r?\n/).filter((l) => l.trim().length > 0);
  if (lines.length < 2) {
    return {
      sourceType: 'csv',
      history: [],
      downloads: [],
      searches: [],
      warnings: ['CSV file must contain a header row and at least one record.'],
    };
  }
  const headers = parseCsvLine(lines[0]).map((h) => h.toLowerCase());
  const col = (nameOptions: string[]) => headers.findIndex((h) => nameOptions.includes(h));

  const urlIdx = col(['url', 'source_url', 'link', 'address']);
  const titleIdx = col(['title', 'page_title', 'name']);
  const timeIdx = col(['timestamp', 'timestamp_utc', 'visit_time', 'time', 'date']);
  const visitCountIdx = col(['visit_count', 'visits', 'count']);
  const browserIdx = col(['browser', 'source']);
  const fileIdx = col(['filename', 'file', 'target_path']);

  const history: HistoryEntry[] = [];
  const downloads: DownloadEntry[] = [];
  const searches: SearchEntry[] = [];
  const warnings: string[] = [];

  for (let i = 1; i < lines.length; i++) {
    const row = parseCsvLine(lines[i]);
    const url = urlIdx >= 0 ? row[urlIdx] ?? '' : '';
    if (!url) continue;
    const rawTime = timeIdx >= 0 ? row[timeIdx] ?? '' : '';
    const parsedDate = rawTime ? new Date(rawTime) : new Date();
    const utc = Number.isNaN(parsedDate.getTime()) ? new Date().toISOString() : parsedDate.toISOString();
    const browserVal = (browserIdx >= 0 ? row[browserIdx] ?? 'chrome' : 'chrome').toLowerCase();
    const browser: 'chrome' | 'firefox' = browserVal.includes('fire') ? 'firefox' : 'chrome';

    const filename = fileIdx >= 0 ? row[fileIdx] ?? '' : '';
    if (filename) {
      downloads.push({
        id: `${evidenceId}-csvdl-${i}`,
        evidenceId,
        sourceRecordId: `csv:row:${i + 1}`,
        browser,
        filename,
        sourceUrl: url,
        domain: extractDomain(url),
        targetPath: filename,
        mimeType: 'application/octet-stream',
        totalBytes: 0,
        state: 'complete',
        originalTimestamp: rawTime || utc,
        timestampUtc: utc,
      });
    } else {
      history.push({
        id: `${evidenceId}-csv-${i}`,
        evidenceId,
        sourceRecordId: `csv:row:${i + 1}`,
        browser,
        url,
        title: (titleIdx >= 0 ? row[titleIdx] : '') || url,
        domain: extractDomain(url),
        visitCount: Math.max(1, Number((visitCountIdx >= 0 ? row[visitCountIdx] : 1) || 1)),
        originalTimestamp: rawTime || utc,
        originalFormat: 'CSV timestamp string',
        timestampUtc: utc,
      });

      const search = getSearchInfo(url);
      if (search) {
        searches.push({
          id: `${evidenceId}-csvs-${i}`,
          evidenceId,
          browser,
          term: search.term,
          engine: search.engine,
          url,
          timestampUtc: utc,
        });
      }
    }
  }

  if (history.length === 0 && downloads.length === 0) {
    warnings.push('No URL column records could be extracted from this CSV.');
  }

  return { sourceType: 'csv', history, downloads, searches, warnings };
}

export function parseJsonContent(text: string, evidenceId: string): ParsedArtefacts {
  const history: HistoryEntry[] = [];
  const downloads: DownloadEntry[] = [];
  const searches: SearchEntry[] = [];
  const warnings: string[] = [];

  try {
    const parsed = JSON.parse(text);
    const items: Array<Record<string, unknown>> = Array.isArray(parsed)
      ? parsed
      : Array.isArray(parsed.history)
        ? parsed.history
        : [];
    const dlItems: Array<Record<string, unknown>> =
      !Array.isArray(parsed) && Array.isArray(parsed.downloads) ? parsed.downloads : [];

    items.forEach((item, idx) => {
      const url = String(item.url ?? item.sourceUrl ?? '');
      if (!url) return;
      const rawTime = String(item.timestampUtc ?? item.timestamp ?? item.visit_time ?? new Date().toISOString());
      const dt = new Date(rawTime);
      const utc = Number.isNaN(dt.getTime()) ? new Date().toISOString() : dt.toISOString();
      const browser: 'chrome' | 'firefox' = String(item.browser ?? 'chrome').toLowerCase().includes('fire')
        ? 'firefox'
        : 'chrome';
      history.push({
        id: `${evidenceId}-js-${idx + 1}`,
        evidenceId,
        sourceRecordId: `json:item:${idx + 1}`,
        browser,
        url,
        title: String(item.title ?? url),
        domain: extractDomain(url),
        visitCount: Math.max(1, Number(item.visitCount ?? item.visit_count ?? 1)),
        originalTimestamp: rawTime,
        originalFormat: 'JSON ISO-8601',
        timestampUtc: utc,
      });

      const search = getSearchInfo(url);
      if (search) {
        searches.push({
          id: `${evidenceId}-jss-${idx + 1}`,
          evidenceId,
          browser,
          term: search.term,
          engine: search.engine,
          url,
          timestampUtc: utc,
        });
      }
    });

    dlItems.forEach((dl, idx) => {
      const sourceUrl = String(dl.sourceUrl ?? dl.source_url ?? dl.url ?? '');
      const rawTime = String(dl.timestampUtc ?? dl.download_time ?? new Date().toISOString());
      const dt = new Date(rawTime);
      const utc = Number.isNaN(dt.getTime()) ? new Date().toISOString() : dt.toISOString();
      const browser: 'chrome' | 'firefox' = String(dl.browser ?? 'chrome').toLowerCase().includes('fire')
        ? 'firefox'
        : 'chrome';
      downloads.push({
        id: `${evidenceId}-jsdl-${idx + 1}`,
        evidenceId,
        sourceRecordId: `json:download:${idx + 1}`,
        browser,
        filename: String(dl.filename ?? 'download.bin'),
        sourceUrl,
        domain: extractDomain(sourceUrl),
        targetPath: String(dl.targetPath ?? dl.target_path ?? dl.filename ?? ''),
        mimeType: String(dl.mimeType ?? 'application/octet-stream'),
        totalBytes: Number(dl.totalBytes ?? dl.bytes ?? 0),
        state: 'complete',
        originalTimestamp: rawTime,
        timestampUtc: utc,
      });
    });
  } catch (err) {
    warnings.push(`Invalid JSON file: ${(err as Error).message}`);
  }

  return { sourceType: 'json', history, downloads, searches, warnings };
}

export async function parseEvidenceBuffer(
  filename: string,
  buffer: ArrayBuffer,
  evidenceId: string,
): Promise<ParsedArtefacts> {
  const lower = filename.toLowerCase();

  if (lower.endsWith('.zip')) {
    const zip = await JSZip.loadAsync(buffer);
    const merged: ParsedArtefacts = {
      sourceType: 'zip',
      history: [],
      downloads: [],
      searches: [],
      warnings: [],
    };
    let parsedFiles = 0;
    const entries = Object.values(zip.files).filter((f) => !f.dir);
    for (const file of entries) {
      const innerLower = file.name.toLowerCase();
      if (
        innerLower.endsWith('.sqlite') ||
        innerLower.endsWith('.db') ||
        innerLower.endsWith('/history') ||
        innerLower === 'history' ||
        innerLower.endsWith('.csv') ||
        innerLower.endsWith('.json')
      ) {
        const innerBuf = await file.async('arraybuffer');
        const sub = await parseEvidenceBuffer(file.name, innerBuf, `${evidenceId}-z${parsedFiles}`);
        merged.history.push(...sub.history);
        merged.downloads.push(...sub.downloads);
        merged.searches.push(...sub.searches);
        merged.warnings.push(...sub.warnings);
        parsedFiles += 1;
      }
    }
    if (parsedFiles === 0) {
      merged.warnings.push('ZIP archive contained no supported SQLite, CSV, or JSON browser artefact files.');
    }
    return merged;
  }

  if (lower.endsWith('.csv')) {
    const text = new TextDecoder().decode(buffer);
    return parseCsvContent(text, evidenceId);
  }

  if (lower.endsWith('.json')) {
    const text = new TextDecoder().decode(buffer);
    return parseJsonContent(text, evidenceId);
  }

  // Attempt SQLite parsing (Chrome History or Firefox places.sqlite)
  const SQL = await getSql();
  const db = new SQL.Database(new Uint8Array(buffer));
  try {
    const tables = tableNames(db);
    if (tables.has('moz_places')) {
      return parseFirefoxDatabase(db, evidenceId);
    }
    if (tables.has('urls')) {
      return parseChromeDatabase(db, evidenceId);
    }
    return {
      sourceType: 'chrome',
      history: [],
      downloads: [],
      searches: [],
      warnings: [
        'SQLite database opened, but neither Chrome "urls" nor Firefox "moz_places" tables were detected.',
      ],
    };
  } finally {
    db.close();
  }
}

/**
 * Generates a real downloadable Chrome History SQLite binary file for testing and academic validation.
 */
export async function generateSampleChromeSqlite(
  history: HistoryEntry[],
  downloads: DownloadEntry[],
): Promise<Uint8Array> {
  const SQL = await getSql();
  const db = new SQL.Database();
  db.run(`
    CREATE TABLE urls (id INTEGER PRIMARY KEY, url TEXT, title TEXT, visit_count INTEGER, typed_count INTEGER, last_visit_time INTEGER);
    CREATE TABLE visits (id INTEGER PRIMARY KEY, url INTEGER, visit_time INTEGER, transition INTEGER);
    CREATE TABLE downloads (id INTEGER PRIMARY KEY, current_path TEXT, target_path TEXT, start_time INTEGER, total_bytes INTEGER, state INTEGER, mime_type TEXT);
    CREATE TABLE downloads_url_chains (id INTEGER, chain_index INTEGER, url TEXT);
  `);

  history.forEach((h, i) => {
    const id = i + 1;
    const ct = isoToChromeTime(h.timestampUtc);
    db.run('INSERT INTO urls VALUES (?, ?, ?, ?, ?, ?)', [id, h.url, h.title, h.visitCount, 0, ct]);
    db.run('INSERT INTO visits VALUES (?, ?, ?, ?)', [id, id, ct, 805306368]);
  });

  downloads.forEach((d, i) => {
    const id = i + 1;
    const ct = isoToChromeTime(d.timestampUtc);
    db.run('INSERT INTO downloads VALUES (?, ?, ?, ?, ?, ?, ?)', [
      id,
      d.targetPath,
      d.targetPath,
      ct,
      d.totalBytes,
      d.state === 'complete' ? 1 : 2,
      d.mimeType,
    ]);
    db.run('INSERT INTO downloads_url_chains VALUES (?, ?, ?)', [id, 0, d.sourceUrl]);
  });

  const data = db.export();
  db.close();
  return data;
}

/**
 * Generates a real downloadable Firefox places.sqlite binary file for testing and academic validation.
 */
export async function generateSampleFirefoxSqlite(
  history: HistoryEntry[],
  downloads: DownloadEntry[],
): Promise<Uint8Array> {
  const SQL = await getSql();
  const db = new SQL.Database();
  db.run(`
    CREATE TABLE moz_places (id INTEGER PRIMARY KEY, url TEXT, title TEXT, visit_count INTEGER, last_visit_date INTEGER);
    CREATE TABLE moz_historyvisits (id INTEGER PRIMARY KEY, place_id INTEGER, visit_date INTEGER, visit_type INTEGER);
    CREATE TABLE moz_anno_attributes (id INTEGER PRIMARY KEY, name TEXT);
    CREATE TABLE moz_annos (id INTEGER PRIMARY KEY, place_id INTEGER, anno_attribute_id INTEGER, content TEXT, dateAdded INTEGER);
  `);
  db.run("INSERT INTO moz_anno_attributes VALUES (1, 'downloads/destinationFileURI')");
  db.run("INSERT INTO moz_anno_attributes VALUES (2, 'downloads/metaData')");

  history.forEach((h, i) => {
    const id = i + 1;
    const ft = isoToFirefoxTime(h.timestampUtc);
    db.run('INSERT INTO moz_places VALUES (?, ?, ?, ?, ?)', [id, h.url, h.title, h.visitCount, ft]);
    db.run('INSERT INTO moz_historyvisits VALUES (?, ?, ?, ?)', [id, id, ft, 1]);
  });

  let annoId = 1;
  downloads.forEach((d, i) => {
    const pid = history.length + i + 1;
    const ft = isoToFirefoxTime(d.timestampUtc);
    db.run('INSERT INTO moz_places VALUES (?, ?, ?, ?, ?)', [pid, d.sourceUrl, d.filename, 1, ft]);
    db.run('INSERT INTO moz_annos VALUES (?, ?, 1, ?, ?)', [annoId++, pid, `file://${d.targetPath}`, ft]);
    db.run('INSERT INTO moz_annos VALUES (?, ?, 2, ?, ?)', [
      annoId++,
      pid,
      JSON.stringify({ fileSize: d.totalBytes, state: 1, contentType: d.mimeType }),
      ft,
    ]);
  });

  const data = db.export();
  db.close();
  return data;
}
