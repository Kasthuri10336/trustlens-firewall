import json
import os
import re
import sqlite3
from datetime import datetime, timezone
from typing import Any

import pandas as pd
import streamlit as st

try:
    from google import genai
    from google.genai import types
except Exception:
    genai = None
    types = None

try:
    from pymongo import MongoClient
except Exception:
    MongoClient = None

DB_PATH = "trustlens_audit.db"

REDACTION_RULES = [
    ("API_KEY", re.compile(r"\bAIza[0-9A-Za-z\-_]{10,}\b|\b(?:sk|ghp|xox[baprs])-[0-9A-Za-z\-_]{8,}\b")),
    ("EMAIL", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    ("PHONE", re.compile(r"(?:\+?\d{1,3}[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}\b")),
    ("CREDIT_CARD", re.compile(r"\b(?:\d[ -]*?){13,16}\b")),
    ("PASSWORD", re.compile(r"(?i)\b(?:password|passwd|pwd)\s*[:=]\s*\S+")),
]


def init_sqlite() -> None:
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                threat_level TEXT NOT NULL,
                detected_items TEXT NOT NULL,
                redacted_prompt TEXT NOT NULL,
                ai_response TEXT NOT NULL,
                mode TEXT NOT NULL
            )
            """
        )
        conn.commit()


def get_mongo_collection(mongo_uri: str):
    if not mongo_uri or MongoClient is None:
        return None
    try:
        client = MongoClient(mongo_uri, serverSelectionTimeoutMS=3000)
        client.admin.command("ping")
        return client["trustlens"]["audit_logs"]
    except Exception:
        return None


def save_audit_log(entry: dict[str, Any], mongo_uri: str) -> str:
    init_sqlite()
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(
            """
            INSERT INTO audit_logs
            (timestamp, threat_level, detected_items, redacted_prompt, ai_response, mode)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                entry["timestamp"],
                entry["threat_level"],
                json.dumps(entry["detected_items"]),
                entry["redacted_prompt"],
                entry["ai_response"],
                entry["mode"],
            ),
        )
        conn.commit()

    col = get_mongo_collection(mongo_uri)
    if col is not None:
        col.insert_one(dict(entry))
        return "SQLite + MongoDB Atlas"
    return "SQLite (local)"


def load_audit_logs(mongo_uri: str) -> pd.DataFrame:
    col = get_mongo_collection(mongo_uri)
    if col is not None:
        docs = list(col.find({}, {"_id": 0}).sort("timestamp", -1).limit(100))
        if docs:
            df = pd.DataFrame(docs)
            df["detected_items"] = df["detected_items"].apply(
                lambda x: ", ".join(x) if isinstance(x, list) else str(x)
            )
            return df

    init_sqlite()
    with sqlite3.connect(DB_PATH) as conn:
        df = pd.read_sql_query(
            "SELECT timestamp, threat_level, detected_items, redacted_prompt, ai_response, mode "
            "FROM audit_logs ORDER BY id DESC LIMIT 100",
            conn,
        )
    if not df.empty:
        def fmt_items(raw: str) -> str:
            try:
                parsed = json.loads(raw)
                return ", ".join(parsed) if isinstance(parsed, list) else str(parsed)
            except Exception:
                return raw
        df["detected_items"] = df["detected_items"].apply(fmt_items)
    return df


def fallback_redact(prompt: str) -> tuple[str, list[str], str]:
    redacted = prompt
    detected: list[str] = []
    for label, pattern in REDACTION_RULES:
        if pattern.search(redacted):
            detected.append(label)
            if label == "PASSWORD":
                redacted = pattern.sub("Password: [REDACTED_PASSWORD]", redacted)
            else:
                redacted = pattern.sub(f"[REDACTED_{label}]", redacted)

    if any(k in detected for k in ("API_KEY", "PASSWORD", "CREDIT_CARD")):
        threat = "HIGH"
    elif detected:
        threat = "MEDIUM"
    else:
        threat = "LOW"
    return redacted, detected, threat


def inspect_and_run_gemini(prompt: str, api_key: str, model_name: str) -> dict[str, Any]:
    fallback_redacted, fallback_items, fallback_threat = fallback_redact(prompt)

    if not api_key or genai is None or types is None:
        return {
            "threat_level": fallback_threat,
            "detected_items": fallback_items,
            "redacted_prompt": fallback_redacted,
            "ai_response": (
                "Demo mode (no Gemini API key provided): showing sanitized prompt only.\n\n"
                f"Sanitized input: {fallback_redacted}"
            ),
            "mode": "regex-fallback",
        }

    client = genai.Client(api_key=api_key)

    firewall_instruction = (
        "You are TrustLens, a privacy firewall. Inspect the user's prompt for PII, "
        "API keys, passwords, emails, phone numbers, credit cards, or confidential secrets. "
        "Return STRICT JSON with keys: "
        "'threat_level' ('LOW'|'MEDIUM'|'HIGH'), 'detected_items' (list of strings), "
        "'redacted_prompt' (string with secrets replaced by [REDACTED_*])."
    )
    analysis = client.models.generate_content(
        model=model_name,
        contents=prompt,
        config=types.GenerateContentConfig(
            system_instruction=firewall_instruction,
            response_mime_type="application/json",
            temperature=0.1,
        ),
    )

    try:
        parsed = json.loads(analysis.text or "{}")
        threat = str(parsed.get("threat_level", fallback_threat)).upper()
        if threat not in {"LOW", "MEDIUM", "HIGH"}:
            threat = fallback_threat
        items = parsed.get("detected_items")
        if not isinstance(items, list):
            items = fallback_items
        redacted_prompt = str(parsed.get("redacted_prompt") or fallback_redacted)
    except Exception:
        threat, items, redacted_prompt = fallback_threat, fallback_items, fallback_redacted

    safe_reply = client.models.generate_content(
        model=model_name,
        contents=redacted_prompt,
        config=types.GenerateContentConfig(
            system_instruction="Answer helpfully and concisely. Never ask for secrets.",
            temperature=0.4,
        ),
    )

    return {
        "threat_level": threat,
        "detected_items": [str(i) for i in items],
        "redacted_prompt": redacted_prompt,
        "ai_response": safe_reply.text or "",
        "mode": f"gemini:{model_name}",
    }


def render_threat_badge(level: str) -> None:
    colors = {
        "HIGH": ("#FEE2E2", "#991B1B", "HIGH RISK"),
        "MEDIUM": ("#FEF3C7", "#92400E", "MEDIUM RISK"),
        "LOW": ("#DCFCE7", "#166534", "LOW RISK"),
    }
    bg, fg, label = colors.get(level.upper(), ("#E5E7EB", "#111827", level.upper()))
    st.markdown(
        f'<span style="background:{bg};color:{fg};padding:4px 10px;'
        f'border-radius:999px;font-weight:700;font-size:0.85rem;">{label}</span>',
        unsafe_allow_html=True,
    )


st.set_page_config(page_title="TrustLens — Privacy Firewall", page_icon="🛡️", layout="wide")
st.title("🛡️ TrustLens — AI Privacy Firewall (Streamlit)")
st.caption("Detects PII, redacts secrets, classifies risk, and logs scans before forwarding to Gemini.")

with st.sidebar:
    st.header("Configuration")
    gemini_key = st.text_input(
        "GEMINI_API_KEY",
        value=os.getenv("GEMINI_API_KEY", st.secrets.get("GEMINI_API_KEY", "") if hasattr(st, "secrets") else ""),
        type="password",
    )
    model_name = st.selectbox("Gemini Model", ["gemini-2.5-flash", "gemini-2.5-pro"], index=0)
    mongo_uri = st.text_input(
        "MONGO_URI (optional)",
        value=os.getenv("MONGO_URI", st.secrets.get("MONGO_URI", "") if hasattr(st, "secrets") else ""),
        type="password",
        help="Leave blank to use local SQLite audit logs.",
    )

sample_prompt = (
    "Hi Gemini, my email is john@gmail.com, Password: Admin@123, "
    "API Key: AIzaSyTestKey123456. Help me debug my React form."
)

col_input, col_output = st.columns([1, 1], gap="large")

with col_input:
    st.subheader("1. Intercept Prompt")
    prompt = st.text_area("User Prompt", value=sample_prompt, height=190)
    scan_clicked = st.button("Scan, Redact & Send", type="primary", use_container_width=True)

with col_output:
    st.subheader("2. Firewall Result")
    if scan_clicked:
        if not prompt.strip():
            st.warning("Enter a prompt first.")
        else:
            with st.spinner("Inspecting prompt and consulting Gemini..."):
                result = inspect_and_run_gemini(prompt, gemini_key.strip(), model_name)
                entry = {
                    "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                    **result,
                }
                storage_used = save_audit_log(entry, mongo_uri.strip())

            render_threat_badge(result["threat_level"])
            st.write(f"**Storage:** {storage_used} · **Mode:** `{result['mode']}`")
            st.write("**Detected Items:**", ", ".join(result["detected_items"]) or "None")
            st.code(result["redacted_prompt"], language="text")
            st.markdown("**Sanitized AI Response**")
            st.write(result["ai_response"])

st.divider()
st.subheader("3. Privacy Analytics & Audit Logs")
logs_df = load_audit_logs(mongo_uri.strip())

if logs_df.empty:
    st.info("No audit logs yet. Run a scan above to populate the dashboard.")
else:
    m1, m2, m3 = st.columns(3)
    m1.metric("Total Scans", len(logs_df))
    m2.metric("High Risk Scans", int((logs_df["threat_level"] == "HIGH").sum()))
    m3.metric("Medium Risk Scans", int((logs_df["threat_level"] == "MEDIUM").sum()))

    st.bar_chart(logs_df["threat_level"].value_counts())
    st.dataframe(logs_df, use_container_width=True, hide_index=True)
