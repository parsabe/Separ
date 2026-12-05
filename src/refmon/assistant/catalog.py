"""Catalog presentation and signed recommendations."""

from __future__ import annotations

import hashlib
import json
from importlib.resources import files
from pathlib import Path

import yaml

from .. import signing
from .config import AgentSpec, AssistantSettings, ModelSpec
from .ollama import Ollama, OllamaError


def template_settings() -> AssistantSettings:
    resource = files(__package__).joinpath("catalog.yaml")
    return AssistantSettings.model_validate(yaml.safe_load(resource.read_text(encoding="utf-8")))


def settings_digest(settings: AssistantSettings) -> str:
    evaluation = settings.model_dump(mode="json")
    for agent in evaluation["agents"]:
        del agent["model"]  # An operator's chosen default does not change benchmark inputs.
    return hashlib.sha256(signing.canonical_bytes(evaluation)).hexdigest()


def recommendations(path: Path, public_key: str, settings: AssistantSettings) -> dict:
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
        if (
            document.get("catalog_digest") == settings_digest(settings)
            and signing.verify(document, [public_key])
            and isinstance(document.get("choices"), dict)
        ):
            return document["choices"]
    except (OSError, ValueError, TypeError, AttributeError):
        pass
    return {}


def _choice(choices: dict, tier: str, agent: str) -> dict:
    option = choices.get(tier, {})
    if not isinstance(option, dict):
        return {}
    picked = option.get(agent, {})
    return picked if isinstance(picked, dict) else {}


def choose_agent(settings: AssistantSettings, profile: str, agent: str) -> AgentSpec | None:
    return next((a for a in settings.agents if a.id == agent and profile in a.profiles), None)


def choose_model(
    settings: AssistantSettings,
    agent: AgentSpec,
    requested: str,
    choices: dict,
    tier: str,
) -> ModelSpec | None:
    tag = requested if requested != "auto" else agent.model
    if tag == "auto":
        tag = _choice(choices, tier, agent.id).get("recommended")
    return next((m for m in settings.models if m.id == tag), None)


def catalog_view(
    settings: AssistantSettings | None, profile: str, tier: str, choices: dict
) -> dict:
    if settings is None or not settings.enabled:
        return {"enabled": False, "ollama_reachable": False, "models": [], "agents": []}
    models = []
    runtime = Ollama(settings.runtime, settings.generation)
    try:
        installed = runtime.installed()
        loaded = runtime.loaded()
        reachable = True
    except OllamaError:
        installed, loaded, reachable = {}, {}, False
    agents = []
    badges = {}
    for agent in settings.agents:
        if profile not in agent.profiles:
            continue
        choice = _choice(choices, tier, agent.id)
        recommended, suggested = choice.get("recommended"), choice.get("suggested")
        if recommended:
            badges[recommended] = "recommended"
        if suggested:
            badges.setdefault(suggested, "suggested")
        agents.append(
            {
                **agent.model_dump(mode="json"),
                "recommended_model": recommended,
                "suggested_model": suggested,
            }
        )
    for model in settings.models:
        status = "missing"
        if model.tag in installed:
            try:
                runtime.verify(model, installed)
                status = "loaded" if model.tag in loaded else "available"
            except OllamaError:
                status = "mismatch"
        models.append(
            {
                **model.model_dump(mode="json"),
                "installed": model.tag in installed,
                "digest_verified": status in {"available", "loaded"},
                "status": status,
                "badge": badges.get(model.id, "unbenchmarked"),
            }
        )
    return {
        "enabled": settings.enabled,
        "ollama_reachable": reachable,
        "endpoint": settings.runtime.endpoint,
        "models": models,
        "agents": agents,
    }
