/**
 * Generates a downloadable Python + Flask project starter archive matching the
 * academic project folder structure (AI_Browser_Forensics/) specified in the brief.
 */
import JSZip from 'jszip';

const FILES: Record<string, string> = {
  'README.md': `# AI-Assisted Browser & Web Forensic Investigation System (Python + Flask)

Starter implementation matching the 8-module academic architecture:
- Module 1: Evidence Upload & SHA-256 Verification
- Module 2: Chrome History & Firefox places.sqlite Extraction
- Module 3: URL Structure & Heuristic Analysis
- Module 4: Isolation Forest Anomaly Detection (Scikit-learn)
- Module 5: Chronological Activity Timeline Reconstruction
- Module 6: Evidence Correlation (URL-to-download)
- Module 7: Flask Dashboard & SQLite Persistence
- Module 8: Automated PDF Investigation Report (ReportLab)

## Quick Start
\`\`\`bash
python -m venv venv
source venv/bin/activate  # Windows: venv\\Scripts\\activate
pip install -r requirements.txt
python app.py
\`\`\`

Open http://127.0.0.1:5000 in your browser.
Run unit tests with: \`pytest\`
`,

  'requirements.txt': `Flask==3.1.0
pandas==2.2.3
numpy==2.1.3
scikit-learn==1.6.0
reportlab==4.2.5
tldextract==5.1.3
pytest==8.3.4
`,

  'config.py': `import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
UPLOAD_FOLDER = BASE_DIR / "uploads"
DB_PATH = BASE_DIR / "database" / "forensics.db"
MAX_CONTENT_LENGTH = 50 * 1024 * 1024  # 50 MB upload cap

UPLOAD_FOLDER.mkdir(parents=True, exist_ok=True)
DB_PATH.parent.mkdir(parents=True, exist_ok=True)

SECRET_KEY = os.environ.get("FLASK_SECRET_KEY", "change-me-in-production")
`,

  'database/schema.sql': `CREATE TABLE IF NOT EXISTS cases (
    case_id TEXT PRIMARY KEY,
    case_name TEXT NOT NULL,
    description TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS evidence (
    evidence_id TEXT PRIMARY KEY,
    case_id TEXT NOT NULL,
    filename TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    source_type TEXT NOT NULL,
    parser_version TEXT NOT NULL,
    uploaded_at TEXT NOT NULL,
    FOREIGN KEY (case_id) REFERENCES cases(case_id)
);

CREATE TABLE IF NOT EXISTS browser_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    evidence_id TEXT NOT NULL,
    source_record_id TEXT,
    url TEXT NOT NULL,
    title TEXT,
    domain TEXT,
    visit_count INTEGER DEFAULT 1,
    original_timestamp TEXT,
    visit_time_utc TEXT NOT NULL,
    FOREIGN KEY (evidence_id) REFERENCES evidence(evidence_id)
);

CREATE TABLE IF NOT EXISTS downloads (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    evidence_id TEXT NOT NULL,
    filename TEXT,
    source_url TEXT,
    target_path TEXT,
    total_bytes INTEGER,
    download_time_utc TEXT,
    FOREIGN KEY (evidence_id) REFERENCES evidence(evidence_id)
);

CREATE TABLE IF NOT EXISTS findings (
    finding_id INTEGER PRIMARY KEY AUTOINCREMENT,
    evidence_id TEXT NOT NULL,
    history_id INTEGER,
    finding_type TEXT,
    anomaly_score REAL,
    heuristic_score REAL,
    explanation TEXT,
    FOREIGN KEY (evidence_id) REFERENCES evidence(evidence_id)
);

CREATE TABLE IF NOT EXISTS audit_logs (
    log_id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id TEXT,
    action TEXT NOT NULL,
    timestamp_utc TEXT NOT NULL,
    details TEXT
);
`,

  'forensic_engine/evidence_hash.py': `import hashlib
from pathlib import Path


def compute_sha256(file_path: str | Path, chunk_size: int = 65536) -> str:
    """Compute SHA-256 digest without modifying the original evidence file."""
    digest = hashlib.sha256()
    with open(file_path, "rb") as fh:
        for chunk in iter(lambda: fh.read(chunk_size), b""):
            digest.update(chunk)
    return digest.hexdigest()


def verify_integrity(file_path: str | Path, expected_sha256: str) -> bool:
    return compute_sha256(file_path).lower() == expected_sha256.lower()
`,

  'forensic_engine/chrome_parser.py': `import shutil
import sqlite3
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlparse

CHROME_EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)


def chrome_time_to_utc(chrome_micros: int | None) -> str | None:
    if not chrome_micros or chrome_micros <= 0:
        return None
    dt = CHROME_EPOCH + timedelta(microseconds=chrome_micros)
    return dt.isoformat()


def parse_chrome_history(db_path: str | Path) -> dict:
    """Parse a working copy of a Chrome History SQLite database."""
    with tempfile.NamedTemporaryFile(suffix=".sqlite", delete=True) as tmp:
        shutil.copy2(db_path, tmp.name)
        conn = sqlite3.connect(tmp.name)
        conn.row_factory = sqlite3.Row
        cur = conn.cursor()

        cur.execute("""
            SELECT u.id, u.url, u.title, u.visit_count,
                   COALESCE(v.visit_time, u.last_visit_time) AS raw_time
            FROM urls u
            LEFT JOIN visits v ON v.url = u.id
            ORDER BY raw_time ASC
        """)
        history = []
        for row in cur.fetchall():
            history.append({
                "source_record_id": f"chrome:urls:{row['id']}",
                "url": row["url"],
                "title": row["title"] or row["url"],
                "domain": urlparse(row["url"]).hostname or "unknown",
                "visit_count": row["visit_count"] or 1,
                "original_timestamp": str(row["raw_time"]),
                "visit_time_utc": chrome_time_to_utc(row["raw_time"]),
            })

        downloads = []
        try:
            cur.execute("""
                SELECT d.id, d.target_path, d.start_time, d.total_bytes, d.state,
                       (SELECT url FROM downloads_url_chains c WHERE c.id = d.id ORDER BY c.chain_index DESC LIMIT 1) AS source_url
                FROM downloads d
            """)
            for row in cur.fetchall():
                downloads.append({
                    "filename": Path(row["target_path"] or "unknown").name,
                    "source_url": row["source_url"] or "",
                    "target_path": row["target_path"] or "",
                    "total_bytes": row["total_bytes"] or 0,
                    "download_time_utc": chrome_time_to_utc(row["start_time"]),
                })
        except sqlite3.OperationalError:
            pass

        conn.close()
        return {"browser": "chrome", "history": history, "downloads": downloads}
`,

  'forensic_engine/firefox_parser.py': `import json
import shutil
import sqlite3
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse


def firefox_time_to_utc(prtime_micros: int | None) -> str | None:
    if not prtime_micros or prtime_micros <= 0:
        return None
    dt = datetime.fromtimestamp(prtime_micros / 1_000_000, tz=timezone.utc)
    return dt.isoformat()


def parse_firefox_places(db_path: str | Path) -> dict:
    """Parse a working copy of a Firefox places.sqlite database."""
    with tempfile.NamedTemporaryFile(suffix=".sqlite", delete=True) as tmp:
        shutil.copy2(db_path, tmp.name)
        conn = sqlite3.connect(tmp.name)
        conn.row_factory = sqlite3.Row
        cur = conn.cursor()

        cur.execute("""
            SELECT p.id, p.url, p.title, p.visit_count,
                   COALESCE(v.visit_date, p.last_visit_date) AS raw_time
            FROM moz_places p
            LEFT JOIN moz_historyvisits v ON v.place_id = p.id
            ORDER BY raw_time ASC
        """)
        history = []
        for row in cur.fetchall():
            history.append({
                "source_record_id": f"firefox:moz_places:{row['id']}",
                "url": row["url"],
                "title": row["title"] or row["url"],
                "domain": urlparse(row["url"]).hostname or "unknown",
                "visit_count": row["visit_count"] or 1,
                "original_timestamp": str(row["raw_time"]),
                "visit_time_utc": firefox_time_to_utc(row["raw_time"]),
            })

        downloads = []
        try:
            cur.execute("""
                SELECT p.url, a.name, an.content, an.dateAdded
                FROM moz_annos an
                JOIN moz_anno_attributes a ON an.anno_attribute_id = a.id
                JOIN moz_places p ON an.place_id = p.id
                WHERE a.name IN ('downloads/destinationFileURI', 'downloads/metaData')
            """)
            for row in cur.fetchall():
                if row["name"] == "downloads/destinationFileURI":
                    downloads.append({
                        "filename": Path((row["content"] or "").replace("file://", "")).name,
                        "source_url": row["url"],
                        "download_time_utc": firefox_time_to_utc(row["dateAdded"]),
                    })
        except sqlite3.OperationalError:
            pass

        conn.close()
        return {"browser": "firefox", "history": history, "downloads": downloads}
`,

  'forensic_engine/url_analyzer.py': `import ipaddress
import math
from urllib.parse import urlparse

SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd"}
KEYWORDS = {"login", "verify", "secure", "account", "update", "confirm", "wallet", "reset", "payload"}


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = {ch: text.count(ch) for ch in set(text)}
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def analyze_url(url: str) -> dict:
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    flags = []
    score = 0.0

    try:
        ipaddress.ip_address(host)
        flags.append("IP-address host")
        score += 0.36
    except ValueError:
        pass

    if parsed.scheme == "http":
        flags.append("Unencrypted HTTP")
        score += 0.18

    if host in SHORTENERS:
        flags.append("URL shortener")
        score += 0.22

    parts = [p for p in host.split(".") if p]
    subdomains = max(0, len(parts) - 2)
    if subdomains >= 2:
        flags.append("Nested subdomains")
        score += 0.20

    matched = [k for k in KEYWORDS if k in url.lower()]
    if matched:
        flags.append(f"Keywords: {', '.join(matched)}")
        score += min(0.28, 0.09 * len(matched))

    if len(url) > 100:
        flags.append("Extended URL length")
        score += 0.12

    return {
        "url": url,
        "domain": host,
        "subdomain_count": subdomains,
        "url_length": len(url),
        "entropy": round(shannon_entropy(url), 3),
        "is_http": parsed.scheme == "http",
        "flags": flags,
        "heuristic_score": round(min(1.0, score), 3),
    }
`,

  'ai_engine/anomaly_detection.py': `import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler

from forensic_engine.url_analyzer import analyze_url


def run_isolation_forest(history_records: list[dict], contamination: float = 0.15) -> list[dict]:
    """Extract numerical browsing features and score anomalies with Isolation Forest."""
    if not history_records:
        return []

    rows = []
    domain_counts = {}
    for rec in history_records:
        domain_counts[rec["domain"]] = domain_counts.get(rec["domain"], 0) + 1

    for rec in history_records:
        ua = analyze_url(rec["url"])
        ts = pd.to_datetime(rec.get("visit_time_utc"), utc=True, errors="coerce")
        hour = int(ts.hour) if pd.notna(ts) else 12
        rows.append({
            "url_length": ua["url_length"],
            "subdomain_count": ua["subdomain_count"],
            "domain_freq": domain_counts.get(rec["domain"], 1),
            "visit_count": rec.get("visit_count", 1),
            "night_hour": 1 if 0 <= hour < 6 else 0,
            "is_http": 1 if ua["is_http"] else 0,
            "entropy": ua["entropy"],
            "heuristic_score": ua["heuristic_score"],
        })

    df = pd.DataFrame(rows)
    scaler = StandardScaler()
    X_scaled = scaler.fit_transform(df)

    model = IsolationForest(n_estimators=100, contamination=contamination, random_state=42)
    preds = model.fit_predict(X_scaled)
    # Convert decision_function into a 0..1 review score (higher = more anomalous)
    raw_scores = -model.decision_function(X_scaled)
    s_min, s_max = float(raw_scores.min()), float(raw_scores.max())
    denom = (s_max - s_min) or 1.0

    results = []
    for rec, pred, raw, row in zip(history_records, preds, raw_scores, rows):
        norm = round(float((raw - s_min) / denom), 3)
        results.append({
            "url": rec["url"],
            "domain": rec["domain"],
            "anomaly_score": norm,
            "flagged": bool(pred == -1),
            "heuristic_score": row["heuristic_score"],
            "explanation": "Statistical outlier for review — requires human verification.",
        })

    return sorted(results, key=lambda x: x["anomaly_score"], reverse=True)
`,

  'reports/pdf_generator.py': `from pathlib import Path
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer


def generate_pdf_report(output_path: str | Path, case_id: str, summary_lines: list[str]) -> Path:
    doc = SimpleDocTemplate(str(output_path), pagesize=A4)
    styles = getSampleStyleSheet()
    story = [
        Paragraph(f"Browser Forensic Investigation Report — {case_id}", styles["Title"]),
        Spacer(1, 14),
    ]
    for line in summary_lines:
        story.append(Paragraph(line, styles["BodyText"]))
        story.append(Spacer(1, 6))
    story.append(Spacer(1, 18))
    story.append(Paragraph(
        "Limitation: AI-generated anomaly scores assist investigation triage and require human forensic verification.",
        styles["Italic"],
    ))
    doc.build(story)
    return Path(output_path)
`,

  'app.py': `from flask import Flask, jsonify, request
from werkzeug.utils import secure_filename
import config
from forensic_engine.evidence_hash import compute_sha256
from forensic_engine.chrome_parser import parse_chrome_history
from forensic_engine.firefox_parser import parse_firefox_places
from ai_engine.anomaly_detection import run_isolation_forest

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = config.MAX_CONTENT_LENGTH
app.secret_key = config.SECRET_KEY


@app.route("/api/health")
def health():
    return jsonify({"status": "ok", "service": "AI Browser Forensics"})


@app.route("/api/upload", methods=["POST"])
def upload_evidence():
    file = request.files.get("evidence")
    if not file or not file.filename:
        return jsonify({"error": "No evidence file provided"}), 400

    filename = secure_filename(file.filename)
    saved_path = config.UPLOAD_FOLDER / filename
    file.save(saved_path)

    sha256_hash = compute_sha256(saved_path)
    lower = filename.lower()
    if "places" in lower or lower.endswith(".sqlite"):
        parsed = parse_firefox_places(saved_path)
    else:
        parsed = parse_chrome_history(saved_path)

    anomalies = run_isolation_forest(parsed["history"])
    return jsonify({
        "filename": filename,
        "sha256": sha256_hash,
        "browser": parsed["browser"],
        "history_count": len(parsed["history"]),
        "download_count": len(parsed["downloads"]),
        "top_findings": anomalies[:10],
    })


if __name__ == "__main__":
    app.run(debug=False, port=5000)
`,

  'tests/test_forensic_engine.py': `from forensic_engine.chrome_parser import chrome_time_to_utc
from forensic_engine.firefox_parser import firefox_time_to_utc
from forensic_engine.url_analyzer import analyze_url


def test_chrome_epoch_conversion():
    iso = chrome_time_to_utc(13375000000000000)
    assert iso is not None and iso.startswith("2024-")


def test_firefox_epoch_conversion():
    iso = firefox_time_to_utc(1730000000000000)
    assert iso is not None and iso.startswith("2024-")


def test_ip_url_flagged():
    res = analyze_url("http://192.0.2.10/account/login")
    assert res["heuristic_score"] >= 0.5
    assert "IP-address host" in res["flags"]
`,
};

export async function downloadPythonFlaskBundle(): Promise<void> {
  const zip = new JSZip();
  const root = zip.folder('AI_Browser_Forensics');
  if (!root) return;
  for (const [path, content] of Object.entries(FILES)) {
    root.file(path, content);
  }
  const blob = await zip.generateAsync({ type: 'blob' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = 'AI_Browser_Forensics_Python_Flask.zip';
  a.click();
  URL.revokeObjectURL(url);
}
