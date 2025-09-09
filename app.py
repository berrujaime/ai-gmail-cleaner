#!/usr/bin/env python3
# -*- coding: utf-8 -*-

from __future__ import annotations

import os
import re
import csv
import json
import time
import base64
import queue
import threading
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Tuple
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime

import requests
import yaml  # PyYAML

from tkinter import *
from tkinter import ttk, messagebox, filedialog

from google.oauth2.credentials import Credentials
from google_auth_oauthlib.flow import InstalledAppFlow
from googleapiclient.discovery import build
from google.auth.transport.requests import Request as GAuthRequest


# ============================ Configuration ============================

@dataclass
class AppConfig:
    """Runtime configuration loaded from config.yaml with safe defaults."""
    gmail_credentials_path: str = "credentials/credentials.json"
    gmail_token_path: str = "credentials/token.json"
    gmail_scopes: List[str] = field(default_factory=lambda: [
        "https://www.googleapis.com/auth/gmail.readonly",
        "https://www.googleapis.com/auth/gmail.modify",
    ])
    ollama_chat_url: str = "http://localhost:11434/api/chat"
    ollama_generate_url: str = "http://localhost:11434/api/generate"
    ollama_model: str = "llama3.1"
    newsletter_days: int = 15
    risk_confidence_threshold: float = 0.7
    enable_guardrails: bool = False
    ui_debounce_ms: int = 300
    ui_risk_row_bg: str = "#FFF4CC"  # soft amber
    batch_fetch_size: int = 50       # Gmail fetch batch size
    max_parallel_fetchers: int = 2   # number of Gmail fetcher threads
    csv_default_filename: str = "gmail_cleaner_export.csv"
    cache_file: str = "cache_classification.json"

    @staticmethod
    def load_from_yaml(path: str = "config.yaml") -> "AppConfig":
        if not os.path.exists(path):
            return AppConfig()
        with open(path, "r", encoding="utf-8") as f:
            data = yaml.safe_load(f) or {}
        gmail = data.get("gmail", {})
        ollama = data.get("ollama", {})
        rules = data.get("rules", {})
        ui = data.get("ui", {})
        perf = data.get("performance", {})
        csv_section = data.get("csv", {})
        cache_section = data.get("cache", {})

        return AppConfig(
            gmail_credentials_path=gmail.get("credentials_path", "credentials/credentials.json"),
            gmail_token_path=gmail.get("token_path", "credentials/token.json"),
            gmail_scopes=gmail.get("scopes", [
                "https://www.googleapis.com/auth/gmail.readonly",
                "https://www.googleapis.com/auth/gmail.modify",
            ]),
            ollama_chat_url=ollama.get("url_chat", "http://localhost:11434/api/chat"),
            ollama_generate_url=ollama.get("url_generate", "http://localhost:11434/api/generate"),
            ollama_model=ollama.get("model", "llama3.1"),
            newsletter_days=rules.get("newsletter_days", 15),
            risk_confidence_threshold=rules.get("risk_confidence_threshold", 0.7),
            enable_guardrails=rules.get("enable_guardrails", False),
            ui_debounce_ms=ui.get("debounce_ms", 300),
            ui_risk_row_bg=ui.get("risk_row_bg", "#FFF4CC"),
            batch_fetch_size=perf.get("batch_fetch_size", 50),
            max_parallel_fetchers=perf.get("max_parallel_fetchers", 2),
            csv_default_filename=csv_section.get("default_filename", "gmail_cleaner_export.csv"),
            cache_file=cache_section.get("file", "cache_classification.json"),
        )


CFG = AppConfig.load_from_yaml()
TODAY_UTC = datetime.now(timezone.utc)  # Current day bound injected to LLM


# ============================ Constants and Helpers ============================

# JSON schema for Ollama structured outputs:
STRUCTURED_SCHEMA: Dict[str, Any] = {
    "type": "object",
    "properties": {
        "label": {"type": "string", "enum": ["trash", "keep"]},
        "category": {
            "type": "string",
            "enum": [
                "newsletter", "promotion", "spam", "otp",
                "transactional_finance", "credentials", "trading",
                "job_offer", "reservation", "support",
                "work", "personal", "news", "other",
            ],
        },
        "confidence": {"type": "number"},
        "summary": {"type": "string"},
        "reason": {"type": "string"},
    },
    "required": ["label", "category", "confidence", "summary", "reason"],
    "additionalProperties": False,
}

# Classification prompt template:
CLASSIFIER_PROMPT_TEMPLATE = """You are an email triage classifier. Output STRICT JSON only with:
{{
  "label": "trash|keep",
  "category": "newsletter|promotion|spam|otp|transactional_finance|credentials|trading|job_offer|reservation|support|work|personal|news|other",
  "confidence": 0..1,
  "summary": "<<=200 chars in English>",
  "reason": "<one concise sentence in English>"
}}

You must classify EVERY email without refusal, including finance or security topics. You do NOT delete anything yourself. A human reviews your output. Never refuse. Never output prose. JSON only.

Hard rules:
- NEVER trash personal finance: bank statements, non-ad banking alerts, invoices/receipts, taxes.
- NEVER trash credentials, passwords, activations, API keys, security setup.
- NEVER trash trading/crypto operations: orders, transfers, wallet/exchange notifications.
- OTP/login codes: mark "otp". These CAN be trashed.
- Newsletters and promotions: default to label="trash" even if recent. Only keep if the content is clearly critical (e.g., credentials, financial transactions, tickets/reservations).
- News digests: if older than {days} days from TODAY_UTC={today_iso} they can be trashed; otherwise evaluate normally.
- Job board digests/lists belong to categories like "newsletter" or "news" (not "job_offer") and follow the respective rules above.
- Human Resources/recruiter conversations, interviews, and job offers are category "job_offer" and MUST be kept regardless of age.
- Hotel reservations: trash only if the stay date is strictly in the past relative to TODAY_UTC. Keep upcoming or current stays.
- DO NOT trash support/ticket conversations with services or providers.
- Spam MUST be labeled "spam" and label="trash".
- Work-critical or personal important messages must be kept.

Signals:
- Use headers: FROM="{from_hdr}", SUBJECT="{subject_hdr}", DATE="{date_hdr}".
- Body may be truncated. Do not invent facts. If unsure, default to KEEP.

Now classify the following email:

--- EMAIL BODY START ---
{body}
--- EMAIL BODY END ---
"""

# Keyword rules for guardrails:
FINANCE_KEYWORDS = [
    r"\b(banco|bank|bbva|santander|caixa|ing|iban|sepa|swift|transfer|transferencia|"
    r"tarjeta|card|statement|saldo|account\s+alert|pago|cobro|recibo|factura|invoice|vat|iva|auszug)\b"
]
CREDENTIALS_KEYWORDS = [
    r"\b(credentials?|credenciales|usuario|username|contraseña|password|temporary password|api key|token de acceso)\b"
]
TRADING_KEYWORDS = [
    r"\b(binance|coinbase|kraken|bitstamp|metamask|wallet|txid|hash|order executed|filled|"
    r"compra|venta|orden ejecutada|exchange|broker|degiro|interactive brokers|ibkr|"
    r"transfer executed|deposit|withdrawal|retiro|ingreso)\b"
]
OTP_KEYWORDS = [
    r"\b(one[-\s]?time|otp|verification code|security code|two[-\s]?factor|2fa|código de verificación|código de seguridad)\b"
]


def looks_like(patterns: Iterable[str], text: str) -> bool:
    t = (text or "").lower()
    return any(re.search(p, t) for p in patterns)


# ============================ Gmail Client ============================

class GmailClient:
    """Encapsulates Gmail API interactions with thread-safe service creation."""
    def __init__(self, credentials_path: str, token_path: str, scopes: List[str]):
        self.credentials_path = credentials_path
        self.token_path = token_path
        self.scopes = scopes
        self._svc = None  # main-thread use only

    @property
    def service(self):
        """Non-thread-safe shared service for single-threaded calls (e.g., listing IDs)."""
        if self._svc is None:
            self._svc = self._build_service()
        return self._svc

    def new_service(self):
        """
        Create a fresh Gmail service. Use this in worker threads.
        googleapiclient's HTTP transport is not thread-safe.
        """
        return self._build_service()

    def _build_service(self):
        creds = None
        if os.path.exists(self.token_path):
            creds = Credentials.from_authorized_user_file(self.token_path, self.scopes)
        if not creds or not creds.valid:
            if creds and creds.expired and creds.refresh_token:
                creds.refresh(GAuthRequest())
            else:
                if not os.path.exists(self.credentials_path):
                    raise FileNotFoundError(f"credentials.json not found: {self.credentials_path}")
                flow = InstalledAppFlow.from_client_secrets_file(self.credentials_path, self.scopes)
                creds = flow.run_local_server(port=0)
            with open(self.token_path, "w") as token:
                token.write(creds.to_json())
        return build("gmail", "v1", credentials=creds, cache_discovery=False)

    def list_messages(self, q: Optional[str], max_total: int) -> List[Dict[str, str]]:
        """Return list of dicts: [{'id':..., 'threadId':...}, ...] with built-in retries."""
        ids: List[Dict[str, str]] = []
        page_token = None
        while True:
            resp = self.service.users().messages().list(
                userId="me", q=q, maxResults=500, pageToken=page_token
            ).execute(num_retries=5)
            ids.extend(resp.get("messages", []))
            page_token = resp.get("nextPageToken")
            if not page_token or len(ids) >= max_total:
                break
        return ids[:max_total]

    def get_message_full(self, msg_id: str, svc=None, num_retries: int = 5, backoff_base: float = 0.4) -> Dict[str, Any]:
        """
        Thread-safe fetch with retries:
        - `svc`: pass a thread-local service (from new_service()) in worker threads.
        - Retries network/SSL glitches with exponential backoff.
        """
        s = svc or self.service
        last_err = None
        for attempt in range(num_retries):
            try:
                return s.users().messages().get(userId="me", id=msg_id, format="full").execute(num_retries=3)
            except Exception as ex:
                last_err = ex
                time.sleep(backoff_base * (2 ** attempt))
        # Propagate the last error after exhausting retries
        raise last_err

    @staticmethod
    def get_header(payload: Dict[str, Any], name: str) -> str:
        for h in payload.get("headers", []):
            if h.get("name", "").lower() == name.lower():
                return h.get("value", "")
        return ""

    @staticmethod
    def decode_body(payload: Dict[str, Any]) -> str:
        """Return text/plain; fallback to text/html stripped to text."""
        parts = [payload] + (payload.get("parts") or [])
        for p in parts:
            if p.get("mimeType", "").startswith("text/plain") and p.get("body", {}).get("data"):
                data = p["body"]["data"]
                return base64.urlsafe_b64decode(data.encode()).decode(errors="ignore")
        for p in parts:
            if p.get("mimeType", "").startswith("text/html") and p.get("body", {}).get("data"):
                data = p["body"]["data"]
                html = base64.urlsafe_b64decode(data.encode()).decode(errors="ignore")
                txt = re.sub(r"<(script|style).*?>.*?</\1>", "", html, flags=re.S | re.I)
                txt = re.sub(r"<br\s*/?>", "\n", txt, flags=re.I)
                txt = re.sub(r"<[^>]+>", " ", txt)
                return re.sub(r"\s+\n", "\n", txt)
        return ""


# ============================ Cache Manager ============================

class CacheManager:
    """Simple JSON file cache. Key format stabilized by app logic."""

    def __init__(self, path: str):
        self.path = path
        self._data: Dict[str, Any] = {}
        self._load()

    def _load(self):
        if not os.path.exists(self.path):
            self._data = {}
            return
        try:
            with open(self.path, "r", encoding="utf-8") as f:
                self._data = json.load(f)
        except Exception:
            self._data = {}

    def save(self):
        tmp = self.path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(self._data, f)
        os.replace(tmp, self.path)

    def get(self, key: str) -> Optional[Dict[str, Any]]:
        return self._data.get(key)

    def set(self, key: str, value: Dict[str, Any]):
        self._data[key] = value


# ============================ LLM Client and Guards ============================

def normalize_llm_output(d: Dict[str, Any]) -> Dict[str, Any]:
    """Normalize LLM JSON to expected fields and ranges."""
    label = "trash" if str(d.get("label", "")).lower().startswith("trash") else "keep"
    cat = d.get("category", "other")
    summary = str(d.get("summary", ""))[:200]
    reason = str(d.get("reason", ""))[:300]
    try:
        conf = float(d.get("confidence", 0.5))
    except Exception:
        conf = 0.5
    return {"label": label, "category": cat, "confidence": conf, "summary": summary, "reason": reason}


def build_prompt(from_hdr: str, subject_hdr: str, date_hdr: str, body: str) -> str:
    return CLASSIFIER_PROMPT_TEMPLATE.format(
        days=CFG.newsletter_days,
        today_iso=TODAY_UTC.strftime("%Y-%m-%dT%H:%M:%SZ"),
        from_hdr=(from_hdr or "")[:300],
        subject_hdr=(subject_hdr or "")[:300],
        date_hdr=(date_hdr or "")[:300],
        body=(body or "")[:8000],
    )


def _is_sensitive_content(headers_joined: str, body: str) -> bool:
    text = f"{headers_joined}\n{body}".lower()
    return (
        looks_like(FINANCE_KEYWORDS, text)
        or looks_like(CREDENTIALS_KEYWORDS, text)
        or looks_like(TRADING_KEYWORDS, text)
    )


def _is_otp(headers_joined: str, body: str, llm_out: Dict[str, Any]) -> bool:
    if llm_out.get("category") == "otp":
        return True
    text = f"{headers_joined}\n{body}".lower()
    return looks_like(OTP_KEYWORDS, text)


def _final_label_without_guard(llm_out: Dict[str, Any]) -> Dict[str, str]:
    return {"label": llm_out.get("label", "keep"), "reason_append": ""}


def _final_label_with_guard(headers_joined: str, body: str, llm_out: Dict[str, Any], email_dt: Optional[datetime]) -> Dict[str, str]:
    if _is_otp(headers_joined, body, llm_out):
        return {"label": "trash", "reason_append": "OTP code."}

    if _is_sensitive_content(headers_joined, body):
        return {"label": "keep", "reason_append": "Safeguard: sensitive content detected."}

    cat = llm_out.get("category")
    age_days = (TODAY_UTC - email_dt).days if email_dt else 9_999

    if cat in ("newsletter", "promotion"):
        return {"label": "trash", "reason_append": "Bulk content (newsletter/promotion)."}
    if cat == "news":
        if age_days > CFG.newsletter_days:
            return {"label": "trash", "reason_append": f"Old news (> {CFG.newsletter_days}d)."}
        return {"label": llm_out.get("label", "keep"), "reason_append": "Recent news."}
    if cat == "job_offer":
        return {"label": "keep", "reason_append": "HR/recruiter conversation."}

    if cat == "support":
        return {"label": "keep", "reason_append": "Support conversation."}
    if cat == "spam":
        return {"label": "trash", "reason_append": "Spam."}
    if cat == "reservation":
        return {"label": llm_out.get("label", "keep"), "reason_append": ""}

    return {"label": llm_out.get("label", "keep"), "reason_append": ""}


def post_rules_guard(headers_joined: str, body: str, llm_out: Dict[str, Any], email_dt: Optional[datetime]) -> Dict[str, str]:
    """Return the final label and an optional reason_append.

    Behavior is controlled by configuration:
    - Guardrails disabled: return the LLM decision as-is.
    - Guardrails enabled: apply deterministic safety rules.
    """
    if not CFG.enable_guardrails:
        return _final_label_without_guard(llm_out)
    return _final_label_with_guard(headers_joined, body, llm_out, email_dt)


def _compute_risk_flag_without_guard() -> bool:
    return False


def _compute_risk_flag_with_guard(llm_out: Dict[str, Any], headers_joined: str, body: str) -> bool:
    if llm_out.get("category") in ("otp", "spam"):
        return False
    low_conf = float(llm_out.get("confidence", 0.5)) < CFG.risk_confidence_threshold
    sens = _is_sensitive_content(headers_joined, body)
    return (llm_out.get("label") == "trash" and sens) or low_conf


def compute_risk_flag(llm_out: Dict[str, Any], headers_joined: str, body: str) -> bool:
    """Return True when the row should be visually flagged as risky."""
    if not CFG.enable_guardrails:
        return _compute_risk_flag_without_guard()
    return _compute_risk_flag_with_guard(llm_out, headers_joined, body)


# === The exact Ollama function the user requested to restore (chat + generate) ===
def classify_with_ollama(from_hdr, subject_hdr, date_hdr, body):
    """
    Structured Outputs first (schema). If it fails, retry with JSON mode (/api/generate).
    Up to 5 attempts in total. Returns normalized output.
    """
    prompt = build_prompt(from_hdr, subject_hdr, date_hdr, body)

    last_err = None
    for attempt in range(1, 6):
        # Structured Outputs via /api/chat with JSON Schema
        try:
            resp = requests.post(
                CFG.ollama_chat_url,
                json={
                    "model": CFG.ollama_model,
                    "messages": [{"role": "user", "content": prompt}],
                    "stream": False,
                    "format": STRUCTURED_SCHEMA,
                },
                timeout=120,
            )
            resp.raise_for_status()
            jr = resp.json()
            raw = (jr.get("message") or {}).get("content")
            data = raw if isinstance(raw, dict) else json.loads(raw)
            return normalize_llm_output(data)
        except Exception as ex:
            last_err = ex
            # Fallback within same attempt: /api/generate with format:"json"
            try:
                r = requests.post(
                    CFG.ollama_generate_url,
                    json={
                        "model": CFG.ollama_model,
                        "prompt": prompt,
                        "stream": False,
                        "format": "json",
                        "options": {"temperature": 0.1},
                    },
                    timeout=120,
                )
                r.raise_for_status()
                raw_text = r.json().get("response", "").strip()
                data = json.loads(raw_text)
                return normalize_llm_output(data)
            except Exception as ex2:
                last_err = ex2
                time.sleep(0.3 * attempt)

    print("Persistent LLM error:", last_err)
    return {
        "label": "keep",
        "category": "other",
        "confidence": 0.0,
        "summary": "No parseable JSON after retries. Kept.",
        "reason": "non_json",
    }


# ============================ UI Models and Utilities ============================

@dataclass
class EmailItem:
    id: str
    thread_id: str
    from_hdr: str
    subject: str
    date_iso: str
    age_days: int
    labels: str
    body: str
    category: str
    confidence: float
    summary: str
    final_label: str  # "trash" | "keep"
    reason: str
    risk: bool
    selected: bool


def to_datetime(date_hdr: str) -> Optional[datetime]:
    if not date_hdr:
        return None
    try:
        return parsedate_to_datetime(date_hdr).astimezone(timezone.utc)
    except Exception:
        return None


def iso_or_empty(dt: Optional[datetime]) -> str:
    return dt.isoformat() if dt else ""


# ============================ Main App ============================

class App(ttk.Frame):
    """
    Tkinter application coordinating:
      - Gmail fetching (producer threads)
      - LLM classification (single consumer)
      - UI presentation and interactivity
    """

    # Tree columns in both tabs
    COLS = ("select", "risk", "from", "subject", "date", "age", "category", "confidence", "reason")

    def __init__(self, master):
        super().__init__(master)
        self.gmail = GmailClient(CFG.gmail_credentials_path, CFG.gmail_token_path, CFG.gmail_scopes)
        self.cache = CacheManager(CFG.cache_file)

        # Data stores
        self.items_all: List[EmailItem] = []
        self.items_trash: List[EmailItem] = []
        self.items_keep: List[EmailItem] = []
        self.filtered_trash: List[EmailItem] = []
        self.filtered_keep: List[EmailItem] = []

        # Selections by message id
        self.selected_ids_trash: set[str] = set()
        self.selected_ids_keep: set[str] = set()

        # Threading
        self._start_time: Optional[float] = None
        self._total: int = 0
        self._processed: int = 0
        self._stop_event = threading.Event()

        # Sorting shared across tabs
        self._sort_by: Optional[str] = None
        self._sort_rev: bool = False

        # Filters shared across tabs with debounce
        self.filter_from_var = StringVar()
        self.filter_subject_var = StringVar()
        self.filter_age_var = StringVar()
        self.filter_label_var = StringVar()
        self.filter_category_var = StringVar(value="")
        self.only_flagged_var = BooleanVar(value=False)
        self._debounce_job_id: Optional[str] = None

        # Header base texts
        self._header_texts = {
            "select": "✓",
            "risk": "Risk",
            "from": "From",
            "subject": "Subject",
            "date": "Date",
            "age": "Age(d)",
            "category": "Category",
            "confidence": "Conf",
            "reason": "Reason",
        }

        # UI setup
        master.title("Gmail Cleaner IA")
        master.geometry("1280x780")
        master.minsize(1100, 660)
        self._build_layout()
        self._bind_events()
        self.pack(fill=BOTH, expand=True)

        # Resume/pause state
        self._ids: list[dict] = []     # holds [{'id':..., 'threadId':...}, ...]
        self._index: int = 0           # next index to process
        self._worker_thread = None     # current worker thread
        self._paused: bool = False     # pause flag (UI state)

    # --------------------------- UI Construction ---------------------------

    def _build_layout(self):
        # Top bar
        top = ttk.Frame(self); top.pack(fill=X, padx=8, pady=6); self.topbar = top

        ttk.Label(top, text="Gmail search (q):").pack(side=LEFT)
        self.q_entry = ttk.Entry(top, width=50); self.q_entry.insert(0, ""); self.q_entry.pack(side=LEFT, padx=6)

        ttk.Label(top, text="Max:").pack(side=LEFT)
        self.max_entry = ttk.Entry(top, width=6); self.max_entry.insert(0, "2000"); self.max_entry.pack(side=LEFT, padx=6)

        self.btn_load = ttk.Button(top, text="Load and classify", command=self.load_and_classify)
        self.btn_load.pack(side=LEFT, padx=4)

        self.btn_load_cache = ttk.Button(top, text="Load from cache", command=self.load_from_cache_only)
        self.btn_load_cache.pack(side=LEFT, padx=4)

        self.btn_import_csv = ttk.Button(top, text="Load from CSV…", command=self.load_from_csv_dialog)
        self.btn_import_csv.pack(side=LEFT, padx=4)

        self.btn_export = ttk.Button(top, text="Export CSV…", command=self.export_csv)
        self.btn_export.pack(side=LEFT, padx=4)

        self.btn_clear_cache = ttk.Button(top, text="Clear cache", command=self.clear_cache)
        self.btn_clear_cache.pack(side=LEFT, padx=4)

        self.topbar.bind("<Configure>", self._on_top_resize)

        # Notebook tabs
        self.notebook = ttk.Notebook(self); self.notebook.pack(fill=BOTH, expand=True, padx=8, pady=(0, 8))
        self.tab_trash = ttk.Frame(self.notebook); self.tab_keep = ttk.Frame(self.notebook)
        self.notebook.add(self.tab_trash, text="to delete"); self.notebook.add(self.tab_keep, text="keep")

        self._build_tab(self.tab_trash, trash=True)
        self._build_tab(self.tab_keep, trash=False)

        # Bottom bar
        bottom = ttk.Frame(self); bottom.pack(fill=X, padx=8, pady=(0, 8))
        left_actions = ttk.Frame(bottom); left_actions.pack(side=LEFT, fill=X, expand=True)

        self.btn_delete_selected = ttk.Button(left_actions, text="Delete selected", command=self.delete_selected_commit)
        self.btn_delete_selected.pack(side=LEFT, padx=4)

        self.btn_move_to_keep = ttk.Button(left_actions, text="Move selected to keep", command=self.move_delete_to_keep_view)
        self.btn_move_to_delete = ttk.Button(left_actions, text="Move selected to to delete", command=self.move_keep_to_delete_view)

        # Selection counters only
        self.status = StringVar(value="to delete selected=0 | keep selected=0")
        ttk.Label(left_actions, textvariable=self.status).pack(side=LEFT, padx=12)

        # Progress area at bottom-right
        right_progress = ttk.Frame(bottom); right_progress.pack(side=RIGHT)
        self.progress_text = StringVar(value="0% | ETA --:--:--")
        ttk.Label(right_progress, textvariable=self.progress_text).pack(side=TOP, anchor=E)
        self.progress = ttk.Progressbar(right_progress, mode="determinate", length=280, maximum=100)
        self.progress.pack(side=TOP, anchor=E)

        self.btn_cancel = ttk.Button(right_progress, text="Stop", command=self.cancel_processing, state=DISABLED)
        self.btn_cancel.pack(side=TOP, anchor=E, pady=(6, 0))


        self._update_move_buttons_visibility()
        self._refresh_headings()

    def _build_tab(self, tab: ttk.Frame, trash: bool):
        # Filters row
        filt = ttk.Frame(tab); filt.pack(fill=X, padx=6, pady=6)

        ttk.Label(filt, text="From contains:").pack(side=LEFT, padx=(0, 4))
        ent_from = ttk.Entry(filt, width=20, textvariable=self.filter_from_var)
        ent_from.pack(side=LEFT, padx=(0, 8))
        ent_from.bind("<Return>", lambda e: self.apply_filters())
        ent_from.bind("<KeyRelease>", self._debounced_filters)

        ttk.Label(filt, text="Subject contains:").pack(side=LEFT, padx=(0, 4))
        ent_subject = ttk.Entry(filt, width=24, textvariable=self.filter_subject_var)
        ent_subject.pack(side=LEFT, padx=(0, 8))
        ent_subject.bind("<Return>", lambda e: self.apply_filters())
        ent_subject.bind("<KeyRelease>", self._debounced_filters)

        ttk.Label(filt, text="Age ≥ days:").pack(side=LEFT, padx=(0, 4))
        ent_age = ttk.Entry(filt, width=8, textvariable=self.filter_age_var)
        ent_age.pack(side=LEFT, padx=(0, 8))
        ent_age.bind("<Return>", lambda e: self.apply_filters())
        ent_age.bind("<KeyRelease>", self._debounced_filters)

        ttk.Label(filt, text="Label contains:").pack(side=LEFT, padx=(0, 4))
        ent_label = ttk.Entry(filt, width=16, textvariable=self.filter_label_var)
        ent_label.pack(side=LEFT, padx=(0, 8))
        ent_label.bind("<Return>", lambda e: self.apply_filters())
        ent_label.bind("<KeyRelease>", self._debounced_filters)

        ttk.Label(filt, text="Category:").pack(side=LEFT, padx=(0, 4))
        combo = ttk.Combobox(filt, width=18, state="readonly", values=["(All)"])
        combo.set("(All)")
        combo.pack(side=LEFT, padx=(0, 8))
        combo.bind("<<ComboboxSelected>>", lambda e: self._on_category_selected(combo))

        chk = ttk.Checkbutton(filt, text="Only flagged", variable=self.only_flagged_var, command=self.apply_filters)
        chk.pack(side=LEFT, padx=8)

        # Main split (tree + preview)
        main = ttk.Panedwindow(tab, orient=HORIZONTAL); main.pack(fill=BOTH, expand=True, padx=6, pady=(0, 6))
        left = ttk.Frame(main); right = ttk.Frame(main); main.add(left, weight=3); main.add(right, weight=2)

        tree = ttk.Treeview(left, columns=self.COLS, show="headings", selectmode="extended")
        # First col: checkbox; second col: risk; others as metadata
        tree.heading("select", text=self._header_texts["select"], command=(lambda tr=trash: self._on_heading_select_all(tr)))
        tree.column("select", width=30, anchor=CENTER)
        tree.heading("risk", text=self._header_texts["risk"], command=(lambda c="risk": self._on_heading_sort(c)))
        tree.column("risk", width=46, anchor=CENTER)

        def _h(col_id):
            tree.heading(col_id, text=self._header_texts[col_id], command=(lambda c=col_id: self._on_heading_sort(c)))

        for cid in ("from", "subject", "date", "age", "category", "confidence", "reason"):
            tree.column(cid, width={"from": 220, "subject": 360, "date": 150, "age": 60,
                                    "category": 120, "confidence": 70, "reason": 420}.get(cid, 120),
                        anchor=E if cid in ("age", "confidence") else W)
            _h(cid)

        vsb = ttk.Scrollbar(left, orient=VERTICAL, command=tree.yview)
        hsb = ttk.Scrollbar(left, orient=HORIZONTAL, command=tree.xview)
        tree.configure(yscroll=vsb.set, xscroll=hsb.set)
        tree.grid(row=0, column=0, sticky="nsew")
        vsb.grid(row=0, column=1, sticky="ns")
        hsb.grid(row=1, column=0, sticky="ew")
        left.rowconfigure(0, weight=1); left.columnconfigure(0, weight=1)

        # Row highlight tag for risk
        style_tag = "risk_tag"
        tree.tag_configure(style_tag, background=CFG.ui_risk_row_bg)

        ttk.Label(right, text="Email preview").pack(anchor="w")
        txt = Text(right, wrap="word"); txt.pack(fill=BOTH, expand=True)
        ysb = ttk.Scrollbar(right, orient=VERTICAL, command=txt.yview); txt.configure(yscrollcommand=ysb.set)
        ysb.place(relx=1.0, rely=0, relheight=1.0, anchor="ne")

        if trash:
            self.tree_trash, self.preview_trash = tree, txt
            self.category_combo_trash = combo
        else:
            self.tree_keep, self.preview_keep = tree, txt
            self.category_combo_keep = combo

    def _bind_events(self):
        self.tree_trash.bind("<<TreeviewSelect>>", lambda e: self._on_select(e, trash=True))
        self.tree_keep.bind("<<TreeviewSelect>>", lambda e: self._on_select(e, trash=False))
        self.tree_trash.bind("<Double-1>", lambda e: self._toggle_check(e, trash=True))
        self.tree_keep.bind("<Double-1>", lambda e: self._toggle_check(e, trash=False))
        self.tree_trash.bind("<Button-1>", lambda e: self._on_click(e, trash=True))
        self.tree_keep.bind("<Button-1>", lambda e: self._on_click(e, trash=False))
        self.notebook.bind("<<NotebookTabChanged>>", lambda e: self._update_move_buttons_visibility())

    # --------------------------- Responsive topbar ---------------------------

    def _on_top_resize(self, event=None):
        """Shrink search entry width when buttons overflow."""
        try:
            total_w = self.topbar.winfo_width()
            children = [w for w in self.topbar.winfo_children() if w is not self.q_entry]
            used = sum(w.winfo_reqwidth() for w in children) + 40
            avail = max(80, total_w - used)
            chars = max(10, min(60, avail // 8))
            self.q_entry.configure(width=chars)
        except Exception:
            pass

    # =========================== Pipeline: Load and Classify ===========================

    def load_and_classify(self):
        """Sequential processing with pause/resume support."""
        q = self.q_entry.get().strip() or None
        try:
            max_total = int(self.max_entry.get().strip())
        except Exception:
            max_total = 2000

        # Guard: do not start a second run while one is active
        if self._worker_thread and getattr(self._worker_thread, "is_alive", lambda: False)():
            messagebox.showwarning("Busy", "Processing is already running.")
            return

        for b in (self.btn_load, self.btn_load_cache, self.btn_import_csv):
            b.config(state=DISABLED)
        self.btn_cancel.config(state=NORMAL, text="Stop")

        # Reset session state
        self._stop_event.clear()
        self._paused = False
        self._start_time = time.time()
        self._processed = 0
        self._index = 0
        self.items_all.clear()
        self.items_trash.clear()
        self.items_keep.clear()
        self.filtered_trash.clear()
        self.filtered_keep.clear()
        self.selected_ids_trash.clear()
        self.selected_ids_keep.clear()
        self.apply_filters()

        # Pre-list IDs so we know the total and support resume
        self._ids = self.gmail.list_messages(q=q, max_total=max_total)
        self._total = len(self._ids)

        self.progress.configure(mode="determinate", maximum=100, value=0)
        self.progress_text.set(f"0 of {self._total} (0%) | ETA --:--:--")
        self.status.set("to delete selected=0 | keep selected=0")

        if self._total == 0:
            for b in (self.btn_load, self.btn_load_cache, self.btn_import_csv):
                b.config(state=NORMAL)
            self.btn_cancel.config(state=DISABLED, text="Stop")
            return

        # Start worker from the beginning
        self._start_worker()

    def _start_worker(self):
        """Spawn the background worker that processes emails from self._index onward."""
        self._worker_thread = threading.Thread(target=self._worker_run, daemon=True)
        self._worker_thread.start()

    def _worker_run(self):
        """
        Process one email at a time, honoring pause via self._stop_event and resume via self._index.
        This function is idempotent: it continues from self._index until done or paused.
        """
        # Single thread → shared service is fine; if you kept new_service(), you can use it too.
        svc = getattr(self.gmail, "new_service", None)
        local_svc = svc() if svc else self.gmail.service

        total = self._total
        # Continue from where we left off
        for pos in range(self._index, total):
            if self._stop_event.is_set():
                # Persist current position and exit so we can resume later
                self._index = pos
                break

            meta = self._ids[pos]
            msg_id = meta["id"]
            try:
                raw = self.gmail.get_message_full(msg_id, svc=local_svc, num_retries=5)
                payload = raw.get("payload", {})
                hdr_from = self.gmail.get_header(payload, "From")
                hdr_subject = self.gmail.get_header(payload, "Subject")
                hdr_date = self.gmail.get_header(payload, "Date")
                dt = to_datetime(hdr_date)
                body = self.gmail.decode_body(payload) or (raw.get("snippet", "") or "")
                labels_list = raw.get("labelIds", [])

                # Exclude messages sent by the user
                if any(lbl.upper() == "SENT" for lbl in labels_list):
                    continue

                cache_key = f"{msg_id}:{hash(hdr_subject or '') % 10_000}:{len(body)}"
                cached = self.cache.get(cache_key)
                if cached:
                    llm_out = cached
                else:
                    llm_out = classify_with_ollama(hdr_from or "", hdr_subject or "", hdr_date or "", body)
                    self.cache.set(cache_key, llm_out)

                headers_joined = f"{hdr_from} {hdr_subject} {hdr_date}"
                guard = post_rules_guard(headers_joined, body, llm_out, dt or TODAY_UTC)
                final_label = guard["label"]
                reason = (llm_out.get("reason", "") + " " + guard.get("reason_append", "")).strip()
                risk = compute_risk_flag(llm_out, headers_joined, body)

                item = EmailItem(
                    id=msg_id,
                    thread_id=raw.get("threadId", msg_id),
                    from_hdr=hdr_from or "",
                    subject=hdr_subject or "",
                    date_iso=iso_or_empty(dt),
                    age_days=(TODAY_UTC - (dt or TODAY_UTC)).days,
                    labels=",".join(labels_list),
                    body=body,
                    category=llm_out.get("category", "other"),
                    confidence=float(llm_out.get("confidence", 0.5)),
                    summary=llm_out.get("summary", ""),
                    final_label=final_label,
                    reason=reason,
                    risk=risk,
                    selected=(final_label == "trash" and not risk),
                )

                # Advance counters and reflect UI
                self._processed = pos + 1
                self._index = pos + 1   # next item to process on resume
                self.after(0, self._on_item_classified, item, self._processed, total)

            except Exception as ex:
                print("Fetch/Classify error", msg_id, ex)
                # Even on error, advance counters to avoid stalls
                self._processed = pos + 1
                self._index = pos + 1
                self.after(0, self._update_progress, self._processed, total)

        # Save cache at the end of a run segment
        self.cache.save()

        # If finished fully, reset controls; if paused, keep 'Resume'
        finished = (self._index >= total) and not self._stop_event.is_set()
        if finished:
            self.after(0, self._enable_top_buttons)
            self.after(0, lambda: self.btn_cancel.config(state=DISABLED, text="Stop"))
            self.after(0, self.apply_filters)

    def _on_item_classified(self, item: EmailItem, processed: int, total: int):
        """Runs on Tk thread. Append item, update tables incrementally, progress and headers."""
        self.items_all.append(item)
        if item.final_label == "trash":
            self.items_trash.append(item)
            if item.selected:
                self.selected_ids_trash.add(item.id)
        else:
            self.items_keep.append(item)

        self._refresh_category_filter_options()
        self._insert_item_into_tree(item)  # incremental insert
        self._update_progress(processed, total)
        self._update_counts()
        self._refresh_headings()

    def _insert_item_into_tree(self, item: EmailItem):
        """Insert a single flat row into the corresponding tab tree."""
        if not self._passes_filters(item, "trash" if item.final_label == "trash" else "keep"):
            return

        tree = self.tree_trash if item.final_label == "trash" else self.tree_keep
        tabname = "trash" if item.final_label == "trash" else "keep"
        iid = f"{tabname}:msg:{item.id}"

        checked = "✓" if (item.id in (self.selected_ids_trash if tabname == "trash" else self.selected_ids_keep)) else ""
        risk_text = "⚠" if item.risk else ""
        tags = ("risk_tag",) if item.risk else ()

        tree.insert(
            "",
            "end",
            iid=iid,
            values=(
                checked,
                risk_text,
                item.from_hdr[:120],
                item.subject[:200],
                (item.date_iso[:19].replace("T", " ") if item.date_iso else ""),
                item.age_days,
                item.category,
                f"{item.confidence:.2f}",
                item.reason[:240],
            ),
            tags=tags
        )

    def _enable_top_buttons(self):
        for b in (self.btn_load, self.btn_load_cache, self.btn_import_csv):
            b.config(state=NORMAL)

    # --------------------------- Progress and Counts ---------------------------

    def _update_progress(self, processed: int, total: int):
        pct = int((processed / max(1, total)) * 100)
        elapsed = max(0.001, time.time() - (self._start_time or time.time()))
        rate = elapsed / max(1, processed)
        remaining = max(0.0, (total - processed) * rate)
        eta = time.strftime("%H:%M:%S", time.gmtime(remaining))
        self.progress.configure(value=pct)
        self.progress_text.set(f"{processed} of {total} ({pct}%) | ETA {eta}")

    def _update_counts(self):
        td_sel = len(self.selected_ids_trash)
        kp_sel = len(self.selected_ids_keep)
        self.status.set(f"to delete selected={td_sel} | keep selected={kp_sel}")

    # --------------------------- Filters and Sorting ---------------------------

    def _debounced_filters(self, event=None):
        """Apply filters after UI-debounce timeout."""
        if self._debounce_job_id:
            try:
                self.after_cancel(self._debounce_job_id)
            except Exception:
                pass
        self._debounce_job_id = self.after(CFG.ui_debounce_ms, self.apply_filters)

    def _on_category_selected(self, combo: ttk.Combobox):
        val = combo.get()
        self.filter_category_var.set("" if val == "(All)" else val)
        # Keep both combos visually in sync
        target = val
        for cb in (getattr(self, "category_combo_trash", None), getattr(self, "category_combo_keep", None)):
            if cb is not None and cb is not combo:
                cb.set(target)
        self.apply_filters()

    def apply_filters(self):
        """Re-render both tables honoring filters and sorting."""
        self._refresh_category_filter_options()
        self._render_table_for_tab("trash")
        self._render_table_for_tab("keep")
        self._update_counts()

    def _passes_filters(self, item: EmailItem, tab: str) -> bool:
        if self.only_flagged_var.get() and not item.risk:
            return False
        f_from = self.filter_from_var.get().lower().strip()
        f_subj = self.filter_subject_var.get().lower().strip()
        f_age = self.filter_age_var.get().strip()
        f_label = self.filter_label_var.get().lower().strip()
        f_cat = self.filter_category_var.get().strip()
        if f_from and f_from not in item.from_hdr.lower(): return False
        if f_subj and f_subj not in item.subject.lower(): return False
        if f_label and f_label not in item.labels.lower(): return False
        if f_cat and item.category != f_cat: return False
        if f_age:
            try:
                if item.age_days < int(f_age):
                    return False
            except Exception:
                pass
        return True

    def _on_heading_sort(self, col: str):
        if self._sort_by == col:
            self._sort_rev = not self._sort_rev
        else:
            self._sort_by = col
            self._sort_rev = False
        self._refresh_headings()
        self.apply_filters()

    def _sort_key(self, item: EmailItem, col: str):
        if col == "risk":   return 0 if item.risk else 1  # risk first if ascending
        if col == "from":   return item.from_hdr.casefold()
        if col == "subject":return item.subject.casefold()
        if col == "date":   return item.date_iso or ""
        if col == "age":    return int(item.age_days)
        if col == "category": return item.category
        if col == "confidence":
            try: return float(item.confidence)
            except: return 0.0
        if col == "reason": return item.reason.casefold()
        return item.id

    def _refresh_headings(self):
        arrow = ""
        if self._sort_by:
            arrow = " ▲" if not self._sort_rev else " ▼"

        def set_headers(tree):
            for cid, base in self._header_texts.items():
                text = base + (arrow if cid == self._sort_by else "")
                tree.heading(cid, text=text)

        if hasattr(self, "tree_trash"):
            set_headers(self.tree_trash)
        if hasattr(self, "tree_keep"):
            set_headers(self.tree_keep)

    def _render_table_for_tab(self, tabname: str):
        tree = self.tree_trash if tabname == "trash" else self.tree_keep
        data_src = self.items_trash if tabname == "trash" else self.items_keep

        tree.delete(*tree.get_children(""))

        rows = [it for it in data_src if self._passes_filters(it, tabname)]
        if tabname == "trash":
            self.filtered_trash = rows
        else:
            self.filtered_keep = rows
        if self._sort_by:
            rows.sort(key=lambda it: self._sort_key(it, self._sort_by), reverse=self._sort_rev)

        for it in rows:
            checked = "✓" if (it.id in (self.selected_ids_trash if tabname == "trash" else self.selected_ids_keep)) else ""
            risk_text = "⚠" if it.risk else ""
            tags = ("risk_tag",) if it.risk else ()
            tree.insert(
                "",
                "end",
                iid=f"{tabname}:msg:{it.id}",
                values=(
                    checked,
                    risk_text,
                    it.from_hdr[:120],
                    it.subject[:200],
                    (it.date_iso[:19].replace("T", " ") if it.date_iso else ""),
                    it.age_days,
                    it.category,
                    f"{it.confidence:.2f}",
                    it.reason[:240],
                ),
                tags=tags
            )

    def _refresh_category_filter_options(self):
        cats = sorted({it.category for it in self.items_all if it.category})
        values = ["(All)"] + cats
        for combo in (getattr(self, "category_combo_trash", None), getattr(self, "category_combo_keep", None)):
            if combo is not None:
                current = combo.get()
                combo.configure(values=values)
                # Keep current selection if still present, otherwise reset to (All)
                if current not in values:
                    combo.set("(All)")

    # --------------------------- Table interactions ---------------------------

    def _on_click(self, event, trash: bool = True):
        tree = self.tree_trash if trash else self.tree_keep
        if tree.identify("region", event.x, event.y) != "cell":
            return
        col = tree.identify_column(event.x)
        row = tree.identify_row(event.y)
        if not row or ":msg:" not in row:
            return
        if col == "#1":  # checkbox column
            _, _, msg_id = row.partition(":msg:")
            self._toggle_ids([msg_id], trash)


    def _toggle_ids(self, ids: List[str], trash: bool):
        if trash:
            for msg_id in ids:
                if msg_id in self.selected_ids_trash:
                    self.selected_ids_trash.remove(msg_id)
                else:
                    self.selected_ids_trash.add(msg_id)
        else:
            for msg_id in ids:
                if msg_id in self.selected_ids_keep:
                    self.selected_ids_keep.remove(msg_id)
                else:
                    self.selected_ids_keep.add(msg_id)
        self.apply_filters()  # re-render quickly
        self._update_counts()

    def _on_select(self, event, trash: bool = True):
        tree = self.tree_trash if trash else self.tree_keep
        preview = self.preview_trash if trash else self.preview_keep
        sel = tree.selection()
        if not sel:
            return
        iid = sel[0]
        if ":msg:" not in iid:
            return  # only show preview for message rows
        _, _, msg_id = iid.partition(":msg:")
        source = self.items_trash if trash else self.items_keep
        item = next((i for i in source if i.id == msg_id), None)
        preview.delete("1.0", END)
        if item:
            header = (
                f"From: {item.from_hdr}\nSubject: {item.subject}\nDate: {item.date_iso}\n"
                f"Labels: {item.labels}\nCategory: {item.category} | Conf: {item.confidence:.2f} | Risk: {item.risk}\n"
                f"Reason: {item.reason}\n\n"
            )
            preview.insert("1.0", header + item.body)

    def _toggle_check(self, event, trash: bool = True):
        # Double-click toggles single message checkbox
        tree = self.tree_trash if trash else self.tree_keep
        row = tree.identify_row(event.y)
        if not row or ":msg:" not in row:
            return
        _, _, msg_id = row.partition(":msg:")
        self._toggle_ids([msg_id], trash)

    def _on_heading_select_all(self, trash: bool):
        tree = self.tree_trash if trash else self.tree_keep
        ids = [iid.split(":msg:")[1] for iid in tree.get_children("") if ":msg:" in iid]
        selset = self.selected_ids_trash if trash else self.selected_ids_keep
        all_selected = ids and all(i in selset for i in ids)
        if all_selected:
            for i in ids: selset.discard(i)
        else:
            for i in ids: selset.add(i)
        self.apply_filters()
        self._update_counts()

    def _update_move_buttons_visibility(self):
        current = self.notebook.select()
        tab_text = self.notebook.tab(current, "text")
        try: self.btn_move_to_keep.pack_forget()
        except Exception: pass
        try: self.btn_move_to_delete.pack_forget()
        except Exception: pass

        if tab_text == "to delete":
            self.btn_move_to_keep.pack(side=LEFT, padx=4)
        else:
            self.btn_move_to_delete.pack(side=LEFT, padx=4)

    # --------------------------- Actions ---------------------------

    def delete_selected_commit(self):
        ids = list(self.selected_ids_trash)
        if not ids:
            messagebox.showinfo("Nothing selected", "No messages selected in 'to delete'.")
            return

        # Final confirmation summary
        flagged_cnt = sum(1 for it in self.items_trash if it.id in ids and it.risk)
        conf_text = (
            f"You are about to move {len(ids)} messages to Trash.\n"
            f"Flagged among selected: {flagged_cnt}\n\n"
            f"Proceed?"
        )
        if not messagebox.askyesno("Confirm deletion", conf_text):
            return

        def work():
            self.btn_delete_selected.config(state=DISABLED)
            # Use Gmail batchModify
            batch = 1000
            for i in range(0, len(ids), batch):
                chunk = ids[i:i + batch]
                self.gmail.service.users().messages().batchModify(
                    userId="me", body={"ids": chunk, "addLabelIds": ["TRASH"]}
                ).execute()

            ids_set = set(ids)
            self.items_trash = [it for it in self.items_trash if it.id not in ids_set]
            self.items_all = [it for it in self.items_all if it.id not in ids_set]
            self.selected_ids_trash.clear()
            self.selected_ids_keep.clear()
            self.after(0, self.apply_filters)
            self.after(0, self._update_counts)
            self.btn_delete_selected.config(state=NORMAL)

        threading.Thread(target=work, daemon=True).start()

    def move_keep_to_delete_view(self):
        ids = list(self.selected_ids_keep)
        if not ids:
            return
        moved = []
        for mid in ids:
            it = next((x for x in self.items_keep if x.id == mid), None)
            if it:
                it.final_label = "trash"
                it.selected = not it.risk  # risk rows remain unselected
                self.items_trash.append(it); moved.append(mid)
        self.items_keep = [x for x in self.items_keep if x.id not in moved]
        self.selected_ids_keep.clear(); self.selected_ids_trash.clear()
        self.apply_filters()

    def move_delete_to_keep_view(self):
        ids = list(self.selected_ids_trash)
        if not ids:
            return
        moved = []
        for mid in ids:
            it = next((x for x in self.items_trash if x.id == mid), None)
            if it:
                it.final_label = "keep"
                it.selected = False
                self.items_keep.append(it); moved.append(mid)
        self.items_trash = [x for x in self.items_trash if x.id not in moved]
        self.selected_ids_trash.clear(); self.selected_ids_keep.clear()
        self.apply_filters()

    def cancel_processing(self):
        """
        Toggle processing:
        - If running: pause → set stop flag, enable top buttons, switch text to 'Resume'.
        - If paused: resume → clear stop flag, disable top buttons, switch text to 'Stop', restart worker
            continuing at self._index.
        """
        current = self.btn_cancel.cget("text")
        if current == "Stop":
            # Pause
            self._stop_event.set()
            self._paused = True
            # Let current in-flight item finish; worker will exit its loop shortly.
            self.btn_cancel.config(text="Resume", state=NORMAL)
            # Allow other actions while paused
            for b in (self.btn_load, self.btn_load_cache, self.btn_import_csv):
                b.config(state=NORMAL)
        else:
            # Resume
            if self._worker_thread and getattr(self._worker_thread, "is_alive", lambda: False)():
                return  # already running
            self._stop_event.clear()
            self._paused = False
            self.btn_cancel.config(text="Stop", state=NORMAL)
            for b in (self.btn_load, self.btn_load_cache, self.btn_import_csv):
                b.config(state=DISABLED)
            self._start_worker()  # continue where we left off

    # --------------------------- Import/Export/Cache ---------------------------

    def load_from_cache_only(self):
        """Rebuild tables using only items that exist in local cache; no LLM calls."""
        q = self.q_entry.get().strip() or None
        try:
            max_total = int(self.max_entry.get().strip())
        except Exception:
            max_total = 2000

        for b in (self.btn_load, self.btn_load_cache, self.btn_import_csv):
            b.config(state=DISABLED)

        def work():
            ids = self.gmail.list_messages(q=q, max_total=max_total)
            self._start_time = time.time()
            total = len(ids); processed = 0
            self.items_all.clear(); self.items_trash.clear(); self.items_keep.clear()
            self.selected_ids_trash.clear(); self.selected_ids_keep.clear()

            for meta in ids:
                msg_id = meta["id"]
                try:
                    raw = self.gmail.get_message_full(msg_id)
                    payload = raw.get("payload", {})
                    hdr_from = self.gmail.get_header(payload, "From")
                    hdr_subject = self.gmail.get_header(payload, "Subject")
                    hdr_date = self.gmail.get_header(payload, "Date")
                    dt = to_datetime(hdr_date)
                    body = self.gmail.decode_body(payload)
                    labels_list = raw.get("labelIds", [])

                    # Exclude messages sent by the user
                    if any(lbl.upper() == "SENT" for lbl in labels_list):
                        processed += 1
                        self.after(0, self._update_progress, processed, total)
                        continue
                    snippet = raw.get("snippet", "") or ""

                    cache_key = f"{msg_id}:{hash(hdr_subject) % 10_000}:{len(body)}"
                    llm_out = self.cache.get(cache_key)
                    if not llm_out:
                        # not present, skip
                        pass
                    else:
                        headers_joined = f"{hdr_from} {hdr_subject} {hdr_date}"
                        guard = post_rules_guard(headers_joined, body or snippet, llm_out, dt or TODAY_UTC)
                        final_label = guard["label"]
                        reason = (llm_out.get("reason", "") + " " + guard.get("reason_append", "")).strip()
                        risk = compute_risk_flag(llm_out, headers_joined, body or snippet)

                        it = EmailItem(
                            id=msg_id, thread_id=raw.get("threadId", msg_id),
                            from_hdr=hdr_from or "", subject=hdr_subject or "",
                            date_iso=iso_or_empty(dt), age_days=(TODAY_UTC - (dt or TODAY_UTC)).days,
                            labels=",".join(labels_list), body=body or snippet,
                            category=llm_out.get("category", "other"), confidence=float(llm_out.get("confidence", 0.5)),
                            summary=llm_out.get("summary", ""), final_label=final_label, reason=reason,
                            risk=risk, selected=(final_label == "trash" and not risk),
                        )
                        self.items_all.append(it)
                        (self.items_trash if final_label == "trash" else self.items_keep).append(it)

                except Exception as ex:
                    print("Cache-only error", msg_id, ex)

                processed += 1
                self.after(0, self._update_progress, processed, total)

            self.after(0, self.apply_filters)
            self.after(0, self._enable_top_buttons)

        threading.Thread(target=work, daemon=True).start()

    def load_from_csv_dialog(self):
        """Import from CSV export. `risk` column optional; default False."""
        path = filedialog.askopenfilename(filetypes=[("CSV", "*.csv")], title="Import CSV")
        if not path:
            return

        for b in (self.btn_load, self.btn_load_cache, self.btn_import_csv):
            b.config(state=DISABLED)

        def work():
            rows = []
            with open(path, "r", encoding="utf-8") as f:
                r = csv.DictReader(f)
                for row in r:
                    rows.append(row)
            total = len(rows); processed = 0

            self.items_all.clear(); self.items_trash.clear(); self.items_keep.clear()
            self.selected_ids_trash.clear(); self.selected_ids_keep.clear()

            for row in rows:
                try:
                    view = (row.get("view") or "").strip().lower()
                    mid = row.get("id") or ""
                    age = int(row.get("age") or 0)
                    conf = float(row.get("confidence") or 0.5)
                    risk = str(row.get("risk")).lower() == "true" if ("risk" in row and row.get("risk") != "") else False
                    it = EmailItem(
                        id=mid, thread_id=f"thread:{mid}",
                        from_hdr=row.get("from") or "", subject=row.get("subject") or "",
                        date_iso=row.get("date") or "", age_days=age,
                        labels=row.get("labels") or "", body="",
                        category=row.get("category") or "other", confidence=conf,
                        summary="", final_label=("trash" if view == "to delete" else "keep"),
                        reason=row.get("reason") or "", risk=risk, selected=(view == "to delete" and not risk),
                    )
                    self.items_all.append(it)
                    (self.items_trash if it.final_label == "trash" else self.items_keep).append(it)
                except Exception as ex:
                    print("CSV row error:", ex)
                processed += 1
                self.after(0, self._update_progress, processed, total)

            self.after(0, self.apply_filters)
            self.after(0, self._enable_top_buttons)

        threading.Thread(target=work, daemon=True).start()

    def export_csv(self):
        path = filedialog.asksaveasfilename(
            defaultextension=".csv",
            filetypes=[("CSV", "*.csv")],
            initialfile=CFG.csv_default_filename,
        )
        if not path:
            return
        rows = [("view", "id", "from", "subject", "date", "age", "category", "confidence", "reason", "labels", "risk")]
        for it in self.filtered_trash:
            rows.append(("to delete", it.id, it.from_hdr, it.subject, it.date_iso, it.age_days, it.category, it.confidence, it.reason, it.labels, it.risk))
        for it in self.filtered_keep:
            rows.append(("keep", it.id, it.from_hdr, it.subject, it.date_iso, it.age_days, it.category, it.confidence, it.reason, it.labels, it.risk))
        with open(path, "w", newline="", encoding="utf-8") as f:
            w = csv.writer(f); w.writerows(rows)
        messagebox.showinfo("Export", f"Exported {len(rows) - 1} rows.")

    def clear_cache(self):
        if messagebox.askyesno("Confirm", "Clear local classification cache?"):
            try:
                if os.path.exists(CFG.cache_file):
                    os.remove(CFG.cache_file)
            except Exception:
                pass
            self.cache = CacheManager(CFG.cache_file)
            self.selected_ids_trash.clear(); self.selected_ids_keep.clear()
            self.apply_filters()
            messagebox.showinfo("Cache", "Cache cleared.")


# ============================ main ============================

def main():
    root = Tk()
    try:
        root.call("tk", "scaling", 1.2)
        style = ttk.Style()
        if "vista" in style.theme_names():
            style.theme_use("vista")
        elif "clam" in style.theme_names():
            style.theme_use("clam")
    except Exception:
        pass
    App(root)
    root.mainloop()


if __name__ == "__main__":
    main()
