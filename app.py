import hashlib
import json
import os
import re
import sqlite3
from datetime import datetime, timezone
from typing import Any, Dict, List, Tuple

import streamlit as st

try:
    from google import genai as google_genai
except Exception:
    google_genai = None

try:
    from pymongo import MongoClient
except Exception:
    MongoClient = None

st.set_page_config(
    page_title="TrustLens — Privacy Firewall",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# ---------------------------------------------------------------------------
# Styling
# ---------------------------------------------------------------------------
st.markdown(
    """
    <style>
        .block-container { padding-top: 1.5rem; padding-bottom: 2rem; }
        .tl-hero {
            background: linear-gradient(135deg, #0f172a 0%, #1e293b 60%, #0f766e 100%);
            border: 1px solid rgba(148, 163, 184, 0.25);
            border-radius: 16px;
            padding: 1.35rem 1.6rem;
            color: #f8fafc;
            margin-bottom: 1.1rem;
        }
        .tl-hero h1 { margin: 0; font-size: 1.65rem; font-weight: 700; }
        .tl-hero p { margin: 0.35rem 0 0; color: #cbd5e1; font-size: 0.95rem; }
        .tl-badge {
            display: inline-block;
            padding: 0.22rem 0.65rem;
            border-radius: 999px;
            font-size: 0.78rem;
            font-weight: 700;
            letter-spacing: 0.04em;
        }
        .badge-high { background: rgba(239, 68, 68, 0.18); color: #fca5a5; border: 1px solid #ef4444; }
        .badge-medium { background: rgba(245, 158, 11, 0.18); color: #fcd34d; border: 1px solid #f59e0b; }
        .badge-low { background: rgba(16, 185, 129, 0.18); color: #6ee7b7; border: 1px solid #10b981; }
        .tl-box {
            background: rgba(15, 23, 42, 0.55);
            border: 1px solid rgba(148, 163, 184, 0.22);
            border-radius: 12px;
            padding: 0.9rem 1rem;
            white-space: pre-wrap;
            font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
            font-size: 0.88rem;
            line-height: 1.45;
        }
    </style>
    """,
    unsafe_allow_html=True,
)

# ---------------------------------------------------------------------------
# Server-side configuration (never rendered as editable inputs in UI)
# ---------------------------------------------------------------------------
def get_secret(name: str, default: str = "") -> str:
    try:
        if name in st.secrets:
            val = str(st.secrets[name] or "").strip()
            if val:
                return val
    except Exception:
        pass
    return str(os.getenv(name, default) or "").strip()


GEMINI_API_KEY = get_secret("GEMINI_API_KEY")
MONGO_URI = get_secret("MONGO_URI")
MONGO_DB_NAME = get_secret("MONGO_DB_NAME", "trustlens")
SQLITE_PATH = os.getenv("TRUSTLENS_DB_PATH", "trustlens_audit.db")

SAMPLE_PROMPT = (
    "Draft a customer onboarding email for john@gmail.com. "
    "Temporary portal password is Admin@123 and staging key is AIzaSyTestKey123456."
)

# ---------------------------------------------------------------------------
# Session state defaults
# ---------------------------------------------------------------------------
st.session_state.setdefault("user", None)
st.session_state.setdefault("gemini_model", "gemini-2.5-flash")
st.session_state.setdefault("redaction_mode", "Mask + Token")
st.session_state.setdefault("block_high_risk", False)
st.session_state.setdefault("last_result", None)
st.session_state.setdefault("prompt_draft", SAMPLE_PROMPT)

# ---------------------------------------------------------------------------
# Detection, redaction & risk scoring
# ---------------------------------------------------------------------------
PATTERNS: List[Tuple[str, str, str]] = [
    ("API_KEY", r"\bAIza[0-9A-Za-z\-_]{10,}\b", "HIGH"),
    ("BEARER_TOKEN", r"\b(?:sk-|AQ\.|ghp_|xoxb-)[0-9A-Za-z\-_.]{8,}\b", "HIGH"),
    ("PASSWORD", r"(?i)\b(?:password|passwd|pwd)\s*(?:is|=|:)\s*\S+", "HIGH"),
    ("EMAIL", r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b", "MEDIUM"),
    ("PHONE", r"\b(?:\+?\d{1,3}[\s-]?)?(?:\d{3}[\s-]?){2}\d{4}\b", "MEDIUM"),
    ("SSN_CARD", r"\b(?:\d{4}[-\s]?){3}\d{4}\b", "HIGH"),
]


def scan_and_redact(text: str, mode: str = "Mask + Token") -> Dict[str, Any]:
    findings: List[Dict[str, str]] = []
    redacted = text
    counters: Dict[str, int] = {}

    for label, pattern, severity in PATTERNS:
        def _repl(match: re.Match) -> str:
            val = match.group(0)
            counters[label] = counters.get(label, 0) + 1
            findings.append({"type": label, "severity": severity, "value": val})
            if mode == "Strict Block":
                return f"[BLOCKED_{label}]"
            if mode == "Asterisks":
                return "*" * min(len(val), 12)
            return f"[{label}_{counters[label]}]"

        redacted = re.sub(pattern, _repl, redacted)

    severities = {f["severity"] for f in findings}
    if "HIGH" in severities:
        risk_level = "HIGH"
        risk_score = min(100, 65 + 12 * len(findings))
    elif "MEDIUM" in severities:
        risk_level = "MEDIUM"
        risk_score = min(64, 35 + 10 * len(findings))
    else:
        risk_level = "LOW"
        risk_score = 5

    return {
        "original": text,
        "redacted": redacted,
        "findings": findings,
        "threat_level": risk_level,
        "risk_score": risk_score,
    }


# ---------------------------------------------------------------------------
# Gemini call
# ---------------------------------------------------------------------------
def call_gemini(prompt: str, model: str, api_key: str) -> Tuple[str, str]:
    if not api_key:
        return (
            "Demo mode: `GEMINI_API_KEY` is not configured in Secrets. "
            "Your prompt was still scanned and redacted locally.",
            "local-fallback",
        )

    if google_genai is not None:
        try:
            client = google_genai.Client(api_key=api_key)
            resp = client.models.generate_content(model=model, contents=prompt)
            text = getattr(resp, "text", None) or str(resp)
            return text, f"gemini:{model}"
        except Exception as exc:
            return f"Gemini API error ({type(exc).__name__}): {exc}", f"error:{model}"

    return "google-genai package not installed in this environment.", "unavailable"


# ---------------------------------------------------------------------------
# Storage: SQLite + optional MongoDB Atlas
# ---------------------------------------------------------------------------
def init_sqlite() -> sqlite3.Connection:
    conn = sqlite3.connect(SQLITE_PATH, check_same_thread=False)
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS audit_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            user_email TEXT NOT NULL,
            threat_level TEXT NOT NULL,
            risk_score INTEGER NOT NULL,
            findings_count INTEGER NOT NULL,
            model_used TEXT NOT NULL,
            prompt_hash TEXT NOT NULL,
            redacted_prompt TEXT NOT NULL,
            response_preview TEXT NOT NULL,
            synced_mongo INTEGER DEFAULT 0
        )
        """
    )
    conn.commit()
    return conn


SQLITE_CONN = init_sqlite()


@st.cache_resource(show_spinner=False)
def get_mongo_collection(uri: str, db_name: str):
    if not uri or MongoClient is None:
        return None
    try:
        client = MongoClient(uri, serverSelectionTimeoutMS=4000)
        client.admin.command("ping")
        return client[db_name]["audit_logs"]
    except Exception:
        return None


def save_audit_log(record: Dict[str, Any]) -> str:
    mongo_col = get_mongo_collection(MONGO_URI, MONGO_DB_NAME)
    synced = 0
    storage_label = "SQLite"

    if mongo_col is not None:
        try:
            mongo_col.insert_one({**record})
            synced = 1
            storage_label = "SQLite + MongoDB Atlas"
        except Exception:
            synced = 0

    SQLITE_CONN.execute(
        """
        INSERT INTO audit_logs (
            timestamp, user_email, threat_level, risk_score, findings_count,
            model_used, prompt_hash, redacted_prompt, response_preview, synced_mongo
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            record["timestamp"],
            record["user_email"],
            record["threat_level"],
            record["risk_score"],
            record["findings_count"],
            record["model_used"],
            record["prompt_hash"],
            record["redacted_prompt"],
            record["response_preview"],
            synced,
        ),
    )
    SQLITE_CONN.commit()
    return storage_label


def load_audit_logs(user_email: str, scope_all: bool = False) -> List[Dict[str, Any]]:
    if scope_all:
        rows = SQLITE_CONN.execute(
            """
            SELECT timestamp, user_email, threat_level, risk_score, findings_count,
                   model_used, prompt_hash, redacted_prompt, response_preview, synced_mongo
            FROM audit_logs ORDER BY id DESC LIMIT 200
            """
        ).fetchall()
    else:
        rows = SQLITE_CONN.execute(
            """
            SELECT timestamp, user_email, threat_level, risk_score, findings_count,
                   model_used, prompt_hash, redacted_prompt, response_preview, synced_mongo
            FROM audit_logs WHERE user_email = ? ORDER BY id DESC LIMIT 200
            """,
            (user_email,),
        ).fetchall()

    cols = [
        "timestamp", "user_email", "threat_level", "risk_score", "findings_count",
        "model_used", "prompt_hash", "redacted_prompt", "response_preview", "synced_mongo",
    ]
    return [dict(zip(cols, r)) for r in rows]


# ---------------------------------------------------------------------------
# Auth view (no API keys or DB URIs exposed)
# ---------------------------------------------------------------------------
def render_login() -> None:
    col_l, col_c, col_r = st.columns([1, 1.35, 1])
    with col_c:
        st.markdown(
            """
            <div class="tl-hero">
                <h1>🛡️ TrustLens</h1>
                <p>AI Privacy Firewall · Sign in to scan prompts, redact PII, and inspect audit logs.</p>
            </div>
            """,
            unsafe_allow_html=True,
        )
        with st.container(border=True):
            with st.form("auth_form"):
                email = st.text_input("Work Email", placeholder="analyst@company.com")
                role = st.selectbox("Workspace Role", ["Security Analyst", "Compliance Reviewer", "Admin"])
                _ = st.text_input("Access Passcode", type="password", placeholder="Optional for workspace demo")
                submitted = st.form_submit_button("Sign In", use_container_width=True, type="primary")
            if submitted:
                cleaned = (email or "").strip().lower()
                if "@" not in cleaned:
                    st.error("Please enter a valid email address.")
                else:
                    st.session_state["user"] = {"email": cleaned, "role": role}
                    st.rerun()


if not st.session_state["user"]:
    render_login()
    st.stop()

user = st.session_state["user"]

# ---------------------------------------------------------------------------
# Sidebar: Account + Settings + Sign Out (no config inputs)
# ----------------------------------------------------------------
