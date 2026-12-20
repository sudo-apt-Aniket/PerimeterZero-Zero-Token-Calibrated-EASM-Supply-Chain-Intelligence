"""Tier-2 Calibrated Decision Gate - Gemini Decisions API (v1beta), with deterministic fallback.

One `POST /v1beta/decisions` per asset bundles every question (attribution, shadow, environment,
criticality, blast radius, every candidate CVE...) against a single shared evidence input:
calibrated probabilities back, zero output tokens, no free-text to parse or hallucinate.

If no GEMINI_API_KEY is configured (or the API fails), the rule-based baseline answers instead and
every answer is labelled with its `source`, so the dashboard never overstates what the AI did.
"""
from __future__ import annotations

import hashlib
import json
import time
from typing import Callable

from .. import config
from ..guardrails.audit import AUDIT
from ..guardrails.http import SafeHTTP
from ..guardrails.redact import redact

DECISIONS_URL = "https://generativelanguage.googleapis.com/v1beta/decisions"
MAX_Q_PER_CALL = 1000
MAX_INPUT_CHARS = 400_000   # well under the 262k-token context


def band(p: float) -> str:
    if p >= config.CONFIRM_AT:
        return "confirmed"
    if p < config.SUPPRESS_BELOW:
        return "suppressed"
    return "verify"


class DecisionGate:
    def __init__(self, http: SafeHTTP):
        self.http = http
        self.model = config.DECISION_MODEL
        self.enabled = config.ai_enabled()
        self.calls = 0
        self.failures = 0
        self.questions_asked = 0
        self.input_tokens = 0
        self.cache_hits = 0
        self.last_error = ""
        self._cache: dict[str, dict] = {}
        self.redactions: dict[str, int] = {}

    def stats(self) -> dict:
        return {
            "model": self.model if self.enabled else "rule-baseline (no GEMINI_API_KEY)",
            "enabled": self.enabled,
            "calls": self.calls,
            "failures": self.failures,
            "questions_asked": self.questions_asked,
            "input_tokens": self.input_tokens,
            "output_tokens": 0,
            "est_cost_usd": round(self.input_tokens / 1e6 * 0.10, 4),
            "cache_hits": self.cache_hits,
            "redactions": self.redactions,
            "last_error": self.last_error,
        }

    async def ask(self, input_obj, questions: dict[str, dict], baseline: Callable[[], dict[str, dict]],
                  label: str = "") -> dict[str, dict]:
        """Returns {key: {type, p|choice|score, probabilities, confidence, source}}."""
        base = baseline()
        if not self.enabled or not questions:
            return {k: {**v, "source": "baseline"} for k, v in base.items()}
        text = input_obj if isinstance(input_obj, str) else json.dumps(input_obj, default=str, indent=1)
        text, red = redact(text[:MAX_INPUT_CHARS])
        for k, v in red.items():
            self.redactions[k] = self.redactions.get(k, 0) + v
        if self.input_tokens > config.DECISION_TOKEN_BUDGET:
            self.last_error = "token-budget-exhausted"
            return {k: {**v, "source": "baseline(budget)"} for k, v in base.items()}

        ck = hashlib.sha256((self.model + text + json.dumps(questions, sort_keys=True)).encode()).hexdigest()
        if ck in self._cache:
            self.cache_hits += 1
            return self._cache[ck]

        answers: dict[str, dict] = {}
        keys = list(questions.keys())
        for i in range(0, len(keys), MAX_Q_PER_CALL):
            chunk = {k: questions[k] for k in keys[i:i + MAX_Q_PER_CALL]}
            body = {"model": self.model, "input": text, "questions": chunk}
            t0 = time.time()
            r = await self.http.osint(DECISIONS_URL, method="POST", json_body=body,
                                      headers={"x-goog-api-key": config.GEMINI_API_KEY, "Content-Type": "application/json"},
                                      purpose=f"gemini-decisions:{label}", retries=2, timeout=60)
            self.calls += 1
            if r.status != 200:
                self.failures += 1
                self.last_error = f"HTTP {r.status}: {r.text[:300]}"
                AUDIT.write("ai.decision", label, policy="allow", model=self.model, questions=len(chunk),
                            status=r.status, error=self.last_error[:200])
                for k in chunk:
                    answers[k] = {**base.get(k, {}), "source": "baseline(api-error)"}
                continue
            try:
                d = json.loads(r.text)
            except json.JSONDecodeError:
                self.failures += 1
                for k in chunk:
                    answers[k] = {**base.get(k, {}), "source": "baseline(api-error)"}
                continue
            usage = d.get("usage", {}) or {}
            self.input_tokens += int(usage.get("total_input_tokens", 0) or 0)
            self.questions_asked += len(chunk)
            AUDIT.write("ai.decision", label, policy="allow", model=self.model, questions=len(chunk),
                        input_tokens=usage.get("total_input_tokens"), output_tokens=usage.get("total_output_tokens", 0),
                        ms=int((time.time() - t0) * 1000), redactions=red)
            got = d.get("answers", {}) or {}
            for k in chunk:
                a = got.get(k)
                if not a:
                    answers[k] = {**base.get(k, {}), "source": "baseline(missing)"}
                    continue
                t = a.get("type")
                norm = {"type": t, "confidence": a.get("confidence"), "probabilities": a.get("probabilities"), "source": self.model}
                if t == "noul":
                    norm["p"] = float(a.get("noul"))
                elif t == "choice":
                    norm["choice"] = a.get("choice")
                elif t == "score":
                    norm["score"] = float(a.get("score"))
                    norm["legend"] = a.get("legend")
                answers[k] = norm
        self._cache[ck] = answers
        return answers


# ------------------------------------------------------------------ question builders
def noul(instructions: str) -> dict:
    return {"type": "noul", "instructions": instructions}


def choice(instructions: str, criteria: dict[str, str]) -> dict:
    return {"type": "choice", "instructions": instructions, "criteria": criteria}


def score(instructions: str, levels: list[str]) -> dict:
    return {"type": "score", "instructions": instructions, "criteria": levels}


ENV_CRITERIA = {
    "production": "Live customer- or business-facing production system.",
    "uat": "User acceptance testing / pre-production / staging (uat, preprod, stg, beta-preview).",
    "qa": "Quality assurance / system integration testing (qa, sit).",
    "development": "Developer environment (dev, local builds, debug enabled).",
    "testing": "Generic test system or test instance (test, demo, poc).",
    "sandbox": "Sandbox / partner integration playground / CUG (closed user group) testing.",
    "other": "Cannot be determined or none of the above.",
}

VENDOR_CRITERIA = {
    "cloud": "Cloud / hosting / PaaS provider.",
    "cdn": "CDN, WAF, edge network or static asset delivery.",
    "dns": "DNS provider.",
    "email": "Email delivery / security / workspace provider.",
    "payments": "Payment gateway, UPI, card or settlement provider.",
    "analytics": "Analytics, marketing, advertising, monitoring or tag management.",
    "crm": "CRM, customer engagement, chat, support or notification provider.",
    "identity": "Identity, authentication, KYC, captcha or verification provider.",
    "hr": "HR / recruitment / payroll platform.",
    "other": "Other or unknown third party.",
}

CRIT_LEVELS = [
    "Negligible: static marketing/brochure content, no data or transactions.",
    "Low: informational portal, minor internal tool, no customer data.",
    "Moderate: authenticated portal or API with limited business data.",
    "High: customer-facing banking, lending, payments or partner integration with customer data.",
    "Crown jewel: core internet/mobile banking, payments/UPI rails, identity/SSO or admin of such systems.",
]

BLAST_LEVELS = [
    "Isolated: compromise affects only this asset.",
    "Limited: affects a few related assets.",
    "Moderate: shared component (cookie scope, SSO, gateway) affecting a group of services.",
    "Broad: shared infrastructure/vendor fronting many production services.",
    "Systemic: compromise would cascade across most of the bank's internet-facing estate.",
]


def host_questions(cves: list[dict]) -> dict[str, dict]:
    q = {
        "belongs_to_au": noul(
            "Using the asset evidence in the input, is this internet asset owned or operated by AU Small Finance Bank "
            "(AU Bank; domains aubank.in and au.bank.in)? Weigh TLS certificate organisation and SANs, CNAME targets, IP/ASN holder, "
            "page title/content, analytics IDs and how it was discovered. An AU-branded service hosted by a vendor on an AU domain counts as yes."),
        "is_shadow": noul(
            "Is this asset likely a shadow, forgotten or unmanaged internet exposure - e.g. a legacy/old system, default or error page, "
            "expired/self-signed/mismatched certificate, only seen in historical records, exposed non-production, or an interface that a bank "
            "would normally not expose publicly?"),
        "environment": choice("Which deployment environment does this asset most likely belong to? Use hostname tokens, certificates, "
                              "headers, page content and API documentation exposure.", ENV_CRITERIA),
        "exposed_admin": noul("Does this asset expose an administrative, management, developer, monitoring or internal-only interface "
                              "(admin console, API docs/swagger, login for staff/partners, debug endpoints) to the public internet?"),
        "criticality": score("How business-critical is this asset to the bank?", CRIT_LEVELS),
        "blast_radius": score("If this asset were compromised, how far could the impact spread across the bank's estate?", BLAST_LEVELS),
    }
    for c in cves:
        key = ("cve_" + c["id"].replace("-", "_"))[:64]
        q[key] = noul(
            f"Does {c['id']} genuinely apply to this asset and is it plausibly exploitable from the internet? "
            f"Matched technology: {c['product']} version '{c.get('version') or 'unknown'}' (version precision: {c.get('version_precision')}, "
            f"evidence: {c.get('evidence', '')[:160]}). Deterministic NVD range check: '{c.get('range_check')}' "
            f"(in = version inside an affected range, out = outside all ranges, unbounded = NVD lists no version bounds). "
            f"CVE published {str(c.get('published'))[:10]}. CVSS {c.get('cvss')} vector {c.get('cvss_vector')}. "
            f"Description: {c.get('description', '')[:700]} "
            "Answer yes only if the detected version is affected AND the vulnerable feature/component is plausibly reachable "
            "externally given the evidence (open ports, WAF/CDN in front, client-side vs server-side, required non-default configuration, "
            "possible vendor backports).")
    return q


def cve_key(cve_id: str) -> str:
    return ("cve_" + cve_id.replace("-", "_"))[:64]
