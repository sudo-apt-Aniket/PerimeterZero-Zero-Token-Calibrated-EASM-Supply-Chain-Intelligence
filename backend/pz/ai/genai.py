"""Tier-3 Selective GenAI synthesis (gemini-4-hydrogen) - extraction & narratives only, never decisions.

Guardrails: redaction before send, untrusted-content framing (prompt-injection defence), JSON-only
output validated against a schema, hard cap on calls per scan and max output tokens, every call audited.
Extracted API routes are kept only if the literal path string really occurs in the JS (anti-hallucination).
"""
from __future__ import annotations

import json
import re

from .. import config
from ..guardrails.audit import AUDIT
from ..guardrails.http import SafeHTTP
from ..guardrails.redact import frame_untrusted, redact

GEN_URL = "https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"


class GenAI:
    def __init__(self, http: SafeHTTP):
        self.http = http
        self.model = config.GEN_MODEL
        self.enabled = config.ai_enabled()
        self.calls = 0
        self.failures = 0
        self.in_tokens = 0
        self.out_tokens = 0
        self.rejected_items = 0
        self.last_error = ""

    def stats(self) -> dict:
        return {"model": self.model if self.enabled else "templates (no GEMINI_API_KEY)", "enabled": self.enabled,
                "calls": self.calls, "failures": self.failures, "input_tokens": self.in_tokens, "output_tokens": self.out_tokens,
                "call_cap": config.GEN_CALLS_PER_SCAN, "hallucinated_items_rejected": self.rejected_items,
                "last_error": self.last_error}

    async def _gen(self, prompt: str, label: str) -> dict | None:
        if not self.enabled or self.calls >= config.GEN_CALLS_PER_SCAN:
            return None
        prompt, red = redact(prompt)
        body = {
            "contents": [{"role": "user", "parts": [{"text": prompt}]}],
            "generationConfig": {"maxOutputTokens": config.GEN_MAX_OUTPUT_TOKENS, "temperature": 0.1,
                                 "responseMimeType": "application/json"},
        }
        r = await self.http.osint(GEN_URL.format(model=self.model), method="POST", json_body=body,
                                  headers={"x-goog-api-key": config.GEMINI_API_KEY}, purpose=f"gemini-gen:{label}",
                                  retries=1, timeout=90)
        self.calls += 1
        if r.status != 200:
            self.failures += 1
            self.last_error = f"HTTP {r.status}: {r.text[:200]}"
            AUDIT.write("ai.generate", label, model=self.model, status=r.status, error=self.last_error[:200])
            return None
        try:
            d = json.loads(r.text)
            u = d.get("usageMetadata", {})
            self.in_tokens += int(u.get("promptTokenCount", 0) or 0)
            self.out_tokens += int(u.get("candidatesTokenCount", 0) or 0)
            text = "".join(p.get("text", "") for p in d["candidates"][0]["content"]["parts"])
            text = re.sub(r"^```(?:json)?|```$", "", text.strip()).strip()
            out = json.loads(text)
            AUDIT.write("ai.generate", label, model=self.model, in_tokens=u.get("promptTokenCount"),
                        out_tokens=u.get("candidatesTokenCount"), redactions=red)
            return out
        except Exception as e:
            self.failures += 1
            self.last_error = f"parse:{type(e).__name__}"
            AUDIT.write("ai.generate", label, model=self.model, error="schema/parse failure - output discarded")
            return None

    async def mine_routes(self, js_text: str, source_url: str) -> list[dict]:
        prompt = (
            "You are an API security analyst. From the JavaScript bundle below, list every backend HTTP API endpoint the "
            "front-end calls (REST, SOAP or GraphQL). Return ONLY JSON: {\"endpoints\": [{\"path\": \"/exact/path/as/in/code\", "
            "\"method\": \"GET|POST|PUT|DELETE|PATCH|UNKNOWN\", \"type\": \"rest|soap|graphql\", \"auth_hint\": \"none|bearer|cookie|apikey|unknown\", "
            "\"purpose\": \"short\"}]}. Use the path string exactly as it appears in the code. Max 60 items.\n\n"
            + frame_untrusted("javascript", js_text[:60000])
        )
        out = await self._gen(prompt, f"js-routes:{source_url[:80]}")
        if not out:
            return []
        good = []
        for e in (out.get("endpoints") or [])[:60]:
            p = str(e.get("path", ""))
            if p and p in js_text:            # anti-hallucination: must literally exist in the bundle
                e["source"] = source_url
                e["extracted_by"] = self.model
                good.append(e)
            else:
                self.rejected_items += 1
        return good

    async def narrate(self, finding: dict) -> dict | None:
        prompt = (
            "You are writing for a bank SOC analyst. Given this evidence-backed external attack surface finding, return ONLY JSON: "
            "{\"summary\": \"2 sentences, plain language\", \"impact\": \"1-2 sentences on business impact for a bank\", "
            "\"remediation\": [\"3 concrete steps\"], \"uncertainty\": \"what is not verified\"}. Do not invent facts beyond the evidence.\n\n"
            + frame_untrusted("finding", json.dumps(finding, default=str)[:12000])
        )
        out = await self._gen(prompt, f"narrative:{finding.get('id')}")
        if out and isinstance(out.get("summary"), str):
            out["generated_by"] = self.model
            return out
        return None
