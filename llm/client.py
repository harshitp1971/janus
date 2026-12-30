"""Multi-provider LLM wrapper for the agent layer (Anthropic, OpenAI-compatible,
Gemini, and local Ollama). Completely optional — deterministic detectors and
strategy ladders still run smoothly when no API key is configured."""
from __future__ import annotations

import json
import os
import re
import sys
from typing import Optional

import httpx

try:
    import anthropic
    _HAVE_ANTHROPIC = True
except Exception:
    _HAVE_ANTHROPIC = False

_DOTENV_LOADED = False
_KEY_QUERY_REDACT_RE = re.compile(r"([?&]key=)[^&\s\"']+", re.I)


def load_dotenv(path: Optional[str] = None, *, override: bool = False, force: bool = False) -> bool:
    """Load key=value pairs from `.env` using stdlib only. Never overwrites existing
    environment variables unless `override=True`."""
    global _DOTENV_LOADED
    if _DOTENV_LOADED and not force and path is None:
        return False
    target = path or os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), ".env")
    if not os.path.isfile(target):
        return False
    try:
        with open(target, encoding="utf-8", errors="replace") as fh:
            for raw_line in fh:
                line = raw_line.strip()
                if not line or line.startswith("#"):
                    continue
                if line.startswith("export "):
                    line = line[7:].strip()
                if "=" not in line:
                    continue
                k, v = line.split("=", 1)
                k = k.strip()
                v = v.strip()
                if len(v) >= 2 and ((v[0] == v[-1] == '"') or (v[0] == v[-1] == "'")):
                    v = v[1:-1]
                if k and (override or k not in os.environ):
                    os.environ[k] = v
        if path is None:
            _DOTENV_LOADED = True
        return True
    except Exception:
        return False


def _parse_json_text(text: str) -> dict:
    try:
        obj = json.loads(text)
        return obj if isinstance(obj, dict) else {"raw": text}
    except Exception:
        t = (text or "").strip().strip("`")
        if t.startswith("json"):
            t = t[4:].strip()
        try:
            obj = json.loads(t)
            return obj if isinstance(obj, dict) else {"raw": text}
        except Exception:
            return {"raw": text}


class LLM:
    def __init__(
        self,
        model: Optional[str] = None,
        provider: str | None = None,
        *,
        enabled: bool = True,
        env_file: Optional[str] = None,
    ):
        # Auto-load `.env` once outside pytest runs so CLI/library invocations see `.env` keys
        if env_file:
            load_dotenv(env_file, force=True)
        elif "pytest" not in sys.modules and "PYTEST_CURRENT_TEST" not in os.environ:
            load_dotenv()

        self.model = model or "claude-sonnet-4-5"
        chosen = (provider or os.environ.get("JANUS_LLM_PROVIDER") or "auto").lower()
        self.provider = ""
        self._client = None
        self._api_key = ""
        self._base_url = ""
        self.enabled = False
        self.last_error = ""
        self.call_count = 0
        self.error_count = 0

        if not enabled:
            return

        if chosen in ("auto", "anthropic") and _HAVE_ANTHROPIC and os.environ.get("ANTHROPIC_API_KEY"):
            self.provider = "anthropic"
            self._client = anthropic.Anthropic()
            self.model = os.environ.get("ANTHROPIC_MODEL") or self.model
            self.enabled = True
        elif chosen in ("auto", "openai") and os.environ.get("OPENAI_API_KEY"):
            self.provider = "openai"
            self._api_key = os.environ["OPENAI_API_KEY"]
            self._base_url = (os.environ.get("OPENAI_BASE_URL") or "https://api.openai.com/v1").rstrip("/")
            env_model = os.environ.get("OPENAI_MODEL")
            if env_model:
                self.model = env_model
            elif "claude" in self.model:
                self.model = "gpt-4o-mini"
            self.enabled = True
        elif chosen in ("auto", "gemini") and os.environ.get("GEMINI_API_KEY"):
            self.provider = "gemini"
            self._api_key = os.environ["GEMINI_API_KEY"]
            env_model = os.environ.get("GEMINI_MODEL")
            if env_model:
                self.model = env_model
            elif "claude" in self.model or self.model.startswith("openai/"):
                self.model = "gemini-2.5-flash"
            self.enabled = True
        elif chosen == "ollama" or os.environ.get("OLLAMA_HOST"):
            self.provider = "ollama"
            self._base_url = (os.environ.get("OLLAMA_HOST") or "http://127.0.0.1:11434").rstrip("/")
            env_model = os.environ.get("OLLAMA_MODEL")
            if env_model:
                self.model = env_model
            elif "claude" in self.model or self.model.startswith("openai/"):
                self.model = "llama3.1"
            self.enabled = True

    def available(self) -> bool:
        return self.enabled

    def _chat(self, system: str, user: str, *, max_tokens: int = 1024, json_mode: bool = False) -> Optional[str]:
        if not self.enabled:
            return None
        self.call_count += 1
        try:
            if self.provider == "anthropic":
                resp = self._client.messages.create(
                    model=self.model, max_tokens=max_tokens, system=system,
                    messages=[{"role": "user", "content": user}],
                )
                return resp.content[0].text
            if self.provider == "openai":
                r = httpx.post(
                    f"{self._base_url}/chat/completions",
                    headers={"Authorization": f"Bearer {self._api_key}", "Content-Type": "application/json"},
                    json={
                        "model": self.model,
                        "max_tokens": max_tokens,
                        "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
                    },
                    timeout=30.0,
                )
                r.raise_for_status()
                return r.json()["choices"][0]["message"]["content"]
            if self.provider == "gemini":
                url = f"https://generativelanguage.googleapis.com/v1beta/models/{self.model}:generateContent?key={self._api_key}"
                gen_cfg: dict = {"maxOutputTokens": max_tokens}
                if json_mode:
                    gen_cfg["responseMimeType"] = "application/json"
                r = httpx.post(
                    url,
                    json={
                        "systemInstruction": {"parts": [{"text": system}]},
                        "contents": [{"parts": [{"text": user}]}],
                        "generationConfig": gen_cfg,
                    },
                    timeout=30.0,
                )
                r.raise_for_status()
                return r.json()["candidates"][0]["content"]["parts"][0]["text"]
            if self.provider == "ollama":
                payload: dict = {
                    "model": self.model,
                    "stream": False,
                    "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
                }
                if json_mode:
                    payload["format"] = "json"
                r = httpx.post(
                    f"{self._base_url}/api/chat",
                    json=payload,
                    timeout=30.0,
                )
                r.raise_for_status()
                return r.json()["message"]["content"]
        except Exception as exc:
            self.error_count += 1
            safe_msg = _KEY_QUERY_REDACT_RE.sub(r"\1***", str(exc))
            self.last_error = f"{type(exc).__name__}: {safe_msg[:200]}"
            return None
        return None

    def text(self, system: str, user: str, max_tokens: int = 1500) -> Optional[str]:
        """Generate plain-text / code output across Anthropic, OpenAI, Gemini, or Ollama."""
        return self._chat(system, user, max_tokens=max_tokens, json_mode=False)

    def json(self, system: str, user: str, max_tokens: int = 1024) -> Optional[dict]:
        raw = self._chat(system, user, max_tokens=max_tokens, json_mode=True)
        if raw is None:
            return None
        return _parse_json_text(raw)
