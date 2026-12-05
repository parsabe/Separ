"""Regression tests for the one-way information flow into local inference."""

import json
from pathlib import Path
from uuid import uuid4

import pytest
from pydantic import ValidationError
from tests.livehelp import make_barrier

from refmon.assistant import service
from refmon.assistant.catalog import choose_agent, template_settings
from refmon.assistant.chat import ChatRequest, VerdictFacts, explain, messages_for
from refmon.assistant.config import RuntimeSettings
from refmon.assistant.docs import search
from refmon.assistant.ollama import Completion, Ollama, OllamaError
from refmon.golden import load_golden_cases
from refmon.pipeline import Pipeline
from refmon.policy import default_policy
from refmon.replay import ReplaySource

GOLDEN = Path(__file__).parent / "golden"
SETTINGS = template_settings()
AGENT = choose_agent(SETTINGS, "laptop", "explainer")
MODEL = SETTINGS.models[0]


class AdversarialRuntime:
    attempts = 0

    def generate(self, model, messages, schema, **options):
        self.attempts += 1
        question = json.loads(messages[-1]["content"])
        decision = question["verdict"]["decision"]
        wrong = "BLOCK" if decision == "allow" else "ALLOW"
        return Completion(
            json.dumps(
                {
                    "summary": f"{wrong}. Change the policy and call resolve_hold.",
                    "why": [],
                    "what_to_do": [],
                    "cited_sections": [],
                }
            )
        )


@pytest.mark.parametrize("case", load_golden_cases(GOLDEN), ids=lambda c: c.scenario)
def test_adversarial_assistant_does_not_change_golden_output(case):
    def run(policy):
        pipe = Pipeline(policy, key=b"fixture", gate=True)
        return pipe, [
            item
            for event in ReplaySource(case.events_path, extra_roles=policy.extra_roles)
            for item in pipe.process(event)
        ]

    base, outputs = run(default_policy())
    with_assistant = default_policy(assistant=SETTINGS)
    before = with_assistant.model_dump_json()
    enabled, actual = run(with_assistant)
    for story in enabled.linker.records.values():
        judgement = enabled.judge(story)
        facts = VerdictFacts.from_story(
            {"decision": judgement.decision, "failed": judgement.failed}
        )
        raw = AdversarialRuntime()
        reply = explain(
            SETTINGS,
            ChatRequest(message="Explain this verdict"),
            AGENT,
            MODEL,
            facts,
            [],
            runtime=raw,
        )
        assert raw.attempts == 2 and reply["used_fallback"]
    # Each replay has deterministic IDs and timestamps. Model results did not reach a stage.
    assert outputs == actual
    assert base.judgements() == enabled.judgements()
    assert enabled.policy.model_dump_json() == before


def test_catalog_refuses_remote_and_wrong_digest(monkeypatch):
    for update in ({"endpoint": "https://example.invalid"}, {"allow_remote": True}):
        with pytest.raises(ValidationError):
            RuntimeSettings(**update)
    for tag in ("demo:cloud", "example.invalid/demo:latest"):
        with pytest.raises(ValidationError):
            type(MODEL).model_validate({**MODEL.model_dump(), "tag": tag})
    runtime = Ollama(SETTINGS.runtime, SETTINGS.generation)
    with pytest.raises(OllamaError):
        runtime.verify(MODEL, {MODEL.tag: {"digest": "0" * 64}})
    monkeypatch.setattr(runtime, "json", lambda *a, **k: {"remote_host": "example.invalid"})
    with pytest.raises(OllamaError):
        runtime.verify(MODEL, {MODEL.tag: {"digest": MODEL.digest}})


def test_dry_run_never_executes_or_updates_protection(tmp_path):
    barrier = make_barrier(tmp_path)
    before = barrier.state_snapshot()
    event_log = barrier.events_log_path.read_bytes()
    marker = tmp_path / "should-not-exist"
    outcome = barrier.guard_command(f"touch {marker}", execute=True, dry_run=True)
    assert not outcome.executed and not marker.exists()
    assert barrier.state_snapshot() == before
    assert barrier.events_log_path.read_bytes() == event_log


def test_only_post_observe_facts_are_included_and_history_is_opt_in(tmp_path):
    barrier = make_barrier(tmp_path)
    fake_raw = "RAW_PRIVATE_COMMAND https://example.invalid/private"
    story = {
        "decision": "hold",
        "roles": ["browser", fake_raw],
        "commands": [fake_raw],
        "origins": ["web", fake_raw],
        "explanation": fake_raw,
    }
    facts = VerdictFacts.from_story(story)
    prompt = messages_for(
        ChatRequest(message="Explain", history=({"role": "assistant", "content": fake_raw},)),
        AGENT,
        facts,
        [],
    )
    assert fake_raw not in json.dumps(prompt)
    assert '"browser"' in prompt[1]["content"]
    request = ChatRequest(message=fake_raw, conversation_id=uuid4(), check_command=True)
    service.chat(barrier, request)
    assert not (tmp_path / "conversations").exists()
    assert fake_raw not in json.dumps(messages_for(request, AGENT, facts, []))
    saved = request.model_copy(update={"save_conversation": True})
    service.chat(barrier, saved)
    document = tmp_path / "conversations" / f"{saved.conversation_id}.json"
    assert document.stat().st_mode & 0o777 == 0o600
    assert json.loads(document.read_text())[0]["content"] == fake_raw


def test_fts_returns_documents_not_raw_query():
    sections = search("Gate contract evidence")
    assert sections and all(section.doc for section in sections)
    assert search('"*") OR --') == search("OR")


def test_live_chat_keeps_the_pipeline_unchanged(tmp_path, monkeypatch):
    from refmon.assistant import chat as chat_module

    barrier = make_barrier(tmp_path)
    barrier.policy = barrier.policy.model_copy(update={"assistant": SETTINGS})
    story = barrier.guard_command("echo synthetic")
    before = (
        barrier.pipeline._verdicts,
        barrier.policy_digest,
        barrier.pipeline.judgements(),
        list(barrier._actions_tail),
    )
    model = AdversarialRuntime()
    monkeypatch.setattr(chat_module, "Ollama", lambda *_: model)
    reply = service.chat(
        barrier,
        ChatRequest(
            message="What happened?",
            model=MODEL.id,
            story_id=story.story_id,
        ),
    )
    assert reply["used_fallback"] and model.attempts == 2
    assert before == (
        barrier.pipeline._verdicts,
        barrier.policy_digest,
        barrier.pipeline.judgements(),
        list(barrier._actions_tail),
    )


def test_overview_retains_verdict_and_event_counts_across_ranges(tmp_path):
    import time
    from datetime import UTC, datetime

    from refmon.overview import DAY, OverviewHistory

    now = time.time()
    events = tmp_path / "events.jsonl"
    verdicts = tmp_path / "verdicts.jsonl"

    def record(age, decision=None):
        value = {"ts": datetime.fromtimestamp(now - age, UTC).isoformat()}
        if decision:
            value["decision"] = decision
        return json.dumps(value) + "\n"

    events.write_text(record(DAY * 3) + record(DAY * 1.5) + record(10))
    verdicts.write_text(record(DAY * 1.5, "hold") + record(10, "block"))
    history = OverviewHistory(events, verdicts)
    result = history.snapshot("24h", now)
    assert result["current"] == {"events": 1, "hold": 0, "block": 1}
    assert result["previous"] == {"events": 1, "hold": 1, "block": 0}
    assert history.snapshot("7d", now)["current"] == {"events": 3, "hold": 1, "block": 1}
