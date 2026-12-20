"""Central configuration, loaded from environment / .env."""
from __future__ import annotations

import os
from pathlib import Path

from dotenv import load_dotenv

ROOT = Path(__file__).resolve().parents[2]          # repo root
BACKEND = ROOT / "backend"
DATA = BACKEND / "data"
CACHE = DATA / "cache"
DATA.mkdir(parents=True, exist_ok=True)
CACHE.mkdir(parents=True, exist_ok=True)

load_dotenv(ROOT / ".env")


def _f(name: str, default: float) -> float:
    try:
        return float(os.getenv(name, default))
    except ValueError:
        return default


GEMINI_API_KEY = os.getenv("GEMINI_API_KEY", "").strip()
DECISION_MODEL = os.getenv("PZ_DECISION_MODEL", "gemini-decision-2").strip()
GEN_MODEL = os.getenv("PZ_GEN_MODEL", "gemini-4-hydrogen").strip()
NVD_API_KEY = os.getenv("NVD_API_KEY", "").strip()

GLOBAL_RPS = _f("PZ_GLOBAL_RPS", 2)
PER_HOST_RPS = _f("PZ_PER_HOST_RPS", 1)
MAX_CONCURRENCY = int(_f("PZ_MAX_CONCURRENCY", 3))

SCOPE_FILE = Path(os.getenv("PZ_SCOPE_FILE", ROOT / "scope.yaml"))
DB_PATH = Path(os.getenv("PZ_DB", DATA / "perimeterzero.db"))
AUDIT_PATH = Path(os.getenv("PZ_AUDIT", DATA / "audit.jsonl"))
STOP_FILE = DATA / "STOP"

# Triage bands (calibrated-probability thresholds)
CONFIRM_AT = _f("PZ_CONFIRM_AT", 0.70)
SUPPRESS_BELOW = _f("PZ_SUPPRESS_BELOW", 0.30)

# LLM guardrails
GEN_MAX_OUTPUT_TOKENS = int(_f("PZ_GEN_MAX_OUTPUT_TOKENS", 1200))
GEN_CALLS_PER_SCAN = int(_f("PZ_GEN_CALLS_PER_SCAN", 25))
DECISION_TOKEN_BUDGET = int(_f("PZ_DECISION_TOKEN_BUDGET", 2_000_000))

USER_AGENT = "PerimeterZero-EASM/1.0 (authorised AU Bank hackathon assessment; passive-first; contact: hackathon organisers)"


def ai_enabled() -> bool:
    return bool(GEMINI_API_KEY)
