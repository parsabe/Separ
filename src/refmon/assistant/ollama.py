"""Ollama client restricted to a literal local address and digest-pinned models."""

from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass
from http.client import HTTPException
from typing import Any
from urllib.error import URLError
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

from .config import Generation, ModelSpec, RuntimeSettings, local_tag


class OllamaError(RuntimeError):
    """The runtime is unreachable or a model failed verification."""


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


@dataclass(frozen=True)
class Completion:
    text: str
    first_token_s: float | None = None
    wall_s: float = 0
    load_s: float | None = None
    tokens_s: float | None = None
    loaded_bytes: int | None = None
    vram_bytes: int | None = None


def normalize_digest(digest: str) -> str:
    return digest if digest.startswith("sha256:") else f"sha256:{digest}"


def _remote(value: Any) -> bool:
    if isinstance(value, dict):
        for key, entry in value.items():
            name = re.sub(r"[^a-z]", "", key.lower())
            if name in {"remotehost", "remotemodel", "remoteurl", "cloudurl"} and entry:
                return True
            if name == "capabilities" and isinstance(entry, list) and "cloud" in entry:
                return True
            if _remote(entry):
                return True
    if isinstance(value, list):
        return any(_remote(entry) for entry in value)
    return False


class Ollama:
    def __init__(self, runtime: RuntimeSettings, generation: Generation):
        self.runtime = RuntimeSettings.model_validate(runtime.model_dump())
        self.generation = generation
        self.opener = build_opener(ProxyHandler({}), _NoRedirect())

    def _open(self, path: str, body: dict | None = None, timeout: float | None = None):
        request = Request(
            self.runtime.endpoint + path,
            None if body is None else json.dumps(body).encode("utf-8"),
            {"Content-Type": "application/json"},
        )
        return self.opener.open(request, timeout=timeout or self.generation.timeout_s)

    def json(self, path: str, body: dict | None = None, *, timeout: float | None = None) -> dict:
        try:
            with self._open(path, body, timeout) as response:
                obj = json.load(response)
            if not isinstance(obj, dict) or obj.get("error"):
                raise OllamaError("Ollama returned an error")
            return obj
        except (URLError, OSError, HTTPException, ValueError) as err:
            raise OllamaError("Ollama request failed") from err

    def installed(self) -> dict[str, dict]:
        body = self.json("/api/tags", timeout=min(self.generation.timeout_s, 2))
        return {
            entry["name"]: entry
            for entry in body.get("models", [])
            if isinstance(entry, dict) and isinstance(entry.get("name"), str)
        }

    def loaded(self) -> dict[str, dict]:
        return {
            entry["name"]: entry
            for entry in self.json("/api/ps").get("models", [])
            if isinstance(entry, dict) and isinstance(entry.get("name"), str)
        }

    def verify(self, model: ModelSpec, installed: dict[str, dict] | None = None) -> dict:
        local_tag(model.tag)
        if installed is None:
            installed = self.installed()
        entry = installed.get(model.tag)
        if not entry:
            raise OllamaError(f"{model.tag} is not installed")
        if _remote(entry) or normalize_digest(str(entry.get("digest", ""))) != model.digest:
            raise OllamaError(f"{model.tag} is remote or differs from its signed digest")
        info = self.json("/api/show", {"model": model.tag})
        modelfile = str(info.get("modelfile", ""))
        references = re.findall(r"^\s*FROM\s+([^\r\n]+)", modelfile, re.IGNORECASE | re.MULTILINE)
        if _remote(info) or any(
            re.search(r":\s*cloud\b|\bhttps?://", ref, re.IGNORECASE)
            or re.match(r"[\w.-]+\.[a-z]{2,}(?::\d+)?/", ref, re.IGNORECASE)
            for ref in references
        ):
            raise OllamaError(f"{model.tag} has a remote manifest")
        return info

    def pull(self, model: ModelSpec) -> None:
        local_tag(model.tag)
        self.json(
            "/api/pull",
            {"model": model.tag, "stream": False},
            timeout=max(3600, self.generation.timeout_s),
        )
        self.verify(model)

    def generate(
        self,
        model: ModelSpec,
        messages: list[dict[str, str]],
        schema: dict,
        *,
        think: bool | None = None,
        measure: bool = False,
    ) -> Completion:
        started = time.monotonic()
        self.verify(model)
        gen = self.generation
        thought = gen.think if think is None else think
        options = {
            "temperature": gen.temperature,
            "seed": gen.seed,
            "num_ctx": min(gen.num_ctx, model.context_length),
            "num_predict": gen.num_predict,
            "num_thread": gen.num_thread,
        }
        request = {
            "model": model.tag,
            "messages": messages,
            "options": options,
            "format": schema,
            "stream": True,
        }
        if model.thinking:
            request["think"] = (
                ("low" if model.thinking_required else True)
                if thought or model.thinking_required
                else False
            )
        first = None
        parts: list[str] = []
        final: dict = {}
        try:
            remaining = gen.timeout_s - (time.monotonic() - started)
            if remaining <= 0:
                raise TimeoutError
            with self._open("/api/chat", request, remaining) as response:
                for line in response:
                    elapsed = time.monotonic() - started
                    if elapsed > gen.timeout_s:
                        raise TimeoutError
                    item = json.loads(line)
                    if (
                        item.get("error")
                        or _remote(item)
                        or item.get("model", model.tag) != model.tag
                    ):
                        raise OllamaError("unexpected Ollama response")
                    message = item.get("message", {})
                    if message.get("tool_calls"):
                        raise OllamaError("tool calls are disabled")
                    content = message.get("content", "")
                    if first is None and (content or message.get("thinking")):
                        first = elapsed
                    parts.append(content)
                    if item.get("done"):
                        final = item
                        break
            if not final or final.get("done_reason") not in (None, "stop"):
                raise OllamaError("Ollama did not complete the explanation")
        except (URLError, OSError, HTTPException, ValueError, TypeError, AttributeError) as err:
            raise OllamaError("Ollama generation failed") from err
        wall = time.monotonic() - started
        loaded = {}
        if measure:
            loaded = self.loaded().get(model.tag, {})
        duration = final.get("eval_duration") or 0
        return Completion(
            "".join(parts),
            first,
            wall,
            (final["load_duration"] / 1e9) if "load_duration" in final else None,
            (final.get("eval_count", 0) * 1e9 / duration) if duration else None,
            loaded.get("size"),
            loaded.get("size_vram"),
        )
