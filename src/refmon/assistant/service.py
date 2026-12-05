"""Adapt live post-Observe state to the assistant's read-only interface."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import TYPE_CHECKING

from .catalog import catalog_view, choose_agent, choose_model, recommendations
from .chat import ChatRequest, VerdictFacts, explain, save_conversation
from .config import AssistantSettings
from .docs import search

if TYPE_CHECKING:
    from ..live import LiveBarrier


def profile_for(barrier: LiveBarrier) -> str:
    return (
        "server"
        if barrier.ingest_runners
        or any(item.name == "campus" for item in barrier.policy.destinations)
        else "laptop"
    )


def runtime_tier(profile: str) -> str:
    if profile == "server":
        return profile
    try:
        import os

        ram_gib = os.sysconf("SC_PHYS_PAGES") * os.sysconf("SC_PAGE_SIZE") / 2**30
    except (AttributeError, OSError, ValueError):
        return profile
    return "mid" if ram_gib >= 16 else profile


def recommendations_path(policy_path: Path) -> Path:
    return policy_path.with_name("recommendations.json")


def _recommendations(barrier: LiveBarrier, settings: AssistantSettings | None) -> dict:
    if settings is None:
        return {}
    return recommendations(
        recommendations_path(barrier.policy_path), barrier._public_key(), settings
    )


def catalog(barrier: LiveBarrier) -> dict:
    profile = profile_for(barrier)
    settings = barrier.policy.assistant
    return catalog_view(
        settings, profile, runtime_tier(profile), _recommendations(barrier, settings)
    )


def _record_facts(barrier: LiveBarrier, record) -> tuple:
    judgement = barrier.pipeline.judge(record)
    facts = VerdictFacts.from_story(
        {
            "decision": judgement.decision,
            "failed": judgement.failed,
            "origins": {event.attrs.get("source_class") for event in record.events},
            "roles": {event.actor.role for event in record.events},
            "signals": sorted({signal.name for signal in judgement.signals}),
            "override": judgement.override,
            "effects": judgement.effects,
        }
    )
    return facts, judgement


def chat(barrier: LiveBarrier, request: ChatRequest) -> dict:
    card = None
    facts = None
    sections = []
    records: dict = {}
    with barrier._lock:
        profile = profile_for(barrier)
        settings = barrier.policy.assistant
        if request.check_command:
            card = barrier.guard_command(request.message, dry_run=True).to_dict()
            facts = VerdictFacts.from_story(card)
        elif request.story_id:
            record = barrier.pipeline.linker.records.get(request.story_id)
            if record is not None:
                facts, judgement = _record_facts(barrier, record)
                from .chat import template

                card = {
                    "story_id": request.story_id,
                    "decision": facts.decision.value,
                    "log_odds": float(judgement.log_odds or 0),
                    "failed": dict(judgement.failed),
                    "signals": facts.signals,
                    "override": facts.override,
                    "explanation": template(facts, [], request.locale).summary,
                }
        if any(word in request.message.casefold() for word in ("health", "schutz", "healthy")):
            health = barrier.health.snapshot() if barrier.health is not None else None
            records["health"] = {
                "heartbeat": bool(health and health["last_heartbeat"]),
                "degraded": sys.platform.startswith("win")
                or not health
                or bool(health["problems"]),
            }
        agent = (
            choose_agent(settings, profile, request.agent)
            if settings and settings.enabled
            else None
        )
        if agent and ("list_stories" in agent.tools or "query_verdicts" in agent.tools):
            records["verdicts"] = [
                _record_facts(barrier, barrier.pipeline.linker.records[key])[0].model_dump(
                    mode="json"
                )
                for key in list(reversed(barrier.pipeline.linker.records))[:12]
            ]
        if agent and "get_proposal" in agent.tools and request.proposal_id:
            records["proposals"] = [
                {
                    "change_count": len(p["changes"]),
                    "approved": bool(p["approved_by"]),
                    "relaxation_count": sum(c["relax"] for c in p["changes"]),
                }
                for p in barrier._list_learning_proposals()
                if p["file"] == request.proposal_id
            ]
        choice = _recommendations(barrier, settings)
    if not request.check_command and (not agent or "search_docs" in agent.tools):
        sections = search(request.message)
    model = (
        choose_model(settings, agent, request.model, choice, runtime_tier(profile))
        if settings and agent
        else None
    )
    if settings and agent and request.model not in {"auto", "template"} and model is None:
        raise ValueError("the requested model is absent from the signed catalog")
    result = explain(
        settings,
        request,
        agent,
        model,
        facts,
        sections,
        verdict_card=card,
        read_only_context=records,
    )
    with barrier._lock:
        save_conversation(barrier.conversation_dir, request, result)
    return result
