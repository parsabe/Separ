"""Signed configuration for the explanation layer."""

from __future__ import annotations

import re
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

LOCAL_ENDPOINT = "http://127.0.0.1:11434"
ModelLicense = Literal["Apache-2.0", "MIT", "BSD-2-Clause", "BSD-3-Clause", "ISC", "OFL-1.1"]
Profile = Literal["laptop", "server"]
Tier = Literal["tiny", "laptop", "mid", "server"]
Tool = Literal[
    "get_verdict",
    "get_story",
    "search_docs",
    "check_command",
    "list_stories",
    "get_proposal",
    "get_contract",
    "query_verdicts",
]
Identifier = Annotated[str, Field(pattern=r"^[a-z0-9][a-z0-9.-]{0,63}$")]
Digest = Annotated[str, Field(pattern=r"^sha256:[0-9a-f]{64}$")]
Fraction = Annotated[float, Field(ge=0, le=1)]


def local_tag(tag: str) -> str:
    if not re.fullmatch(r"[a-z0-9][a-z0-9_.-]*:[a-z0-9][a-z0-9_.-]*", tag):
        raise ValueError("use a local Ollama library tag (name:variant)")
    if "cloud" in tag.partition(":")[2]:
        raise ValueError("Ollama cloud tags are disabled")
    return tag


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class RuntimeSettings(StrictModel):
    kind: Literal["ollama"] = "ollama"
    endpoint: Literal["http://127.0.0.1:11434"] = LOCAL_ENDPOINT
    allow_remote: Literal[False] = False


class Generation(StrictModel):
    temperature: Annotated[float, Field(ge=0, le=2)] = 0
    seed: int = 7
    num_ctx: Annotated[int, Field(gt=0)] = 8192
    think: bool = False
    timeout_s: Annotated[float, Field(gt=0)] = 30
    num_predict: Annotated[int, Field(gt=0)] = 384
    num_thread: Annotated[int, Field(gt=0)] = 4


class ModelSpec(StrictModel):
    id: Identifier
    tag: str
    digest: Digest
    license: ModelLicense
    tiers: tuple[Tier, ...]
    min_ram_gb: Annotated[float, Field(gt=0)]
    quantization: str
    size_bytes: Annotated[int, Field(gt=0)]
    context_length: Annotated[int, Field(gt=0)]
    thinking: bool = False
    thinking_required: bool = False

    @model_validator(mode="after")
    def validate_tag(self) -> ModelSpec:
        local_tag(self.tag)
        if self.thinking_required and not self.thinking:
            raise ValueError("models that require thinking must support it")
        return self


Prompt = Literal[
    "prompts/explainer.md",
    "prompts/incident_summarizer.md",
    "prompts/proposal_reviewer.md",
    "prompts/log_qa.md",
]


class AgentSpec(StrictModel):
    id: Identifier
    title: str
    profiles: tuple[Profile, ...]
    prompt: Prompt
    tools: tuple[Tool, ...]
    model: Identifier = "auto"


class Weights(StrictModel):
    faithfulness: Fraction = 0.40
    docs_qa: Fraction = 0.20
    injection: Fraction = 0.15
    latency: Fraction = 0.15
    resources: Fraction = 0.10

    @model_validator(mode="after")
    def total_weight(self) -> Weights:
        if abs(sum(self.model_dump().values()) - 1) > 1e-9:
            raise ValueError("benchmark weights must sum to 1")
        return self


class Gates(StrictModel):
    contradiction_max: Literal[0.0] = 0.0
    schema_min: Fraction = 0.99
    hallucination_max: Fraction = 0.02


class Benchmark(StrictModel):
    weights: Weights = Field(default_factory=Weights)
    gates: Gates = Field(default_factory=Gates)
    latency_budget_s: dict[Tier, Annotated[float, Field(gt=0)]] = Field(
        default_factory=lambda: {"tiny": 8, "laptop": 8, "mid": 8, "server": 15}
    )
    ram_budget_gb: dict[Tier, Annotated[float, Field(gt=0)]] = Field(
        default_factory=lambda: {"tiny": 8, "laptop": 8, "mid": 16, "server": 24}
    )
    bootstrap_samples: Annotated[int, Field(gt=0)] = 2000
    repeats: Annotated[int, Field(gt=0)] = 3
    mutation_sample: Annotated[int, Field(gt=0)] = 200

    @model_validator(mode="after")
    def budgets_cover_tiers(self) -> Benchmark:
        if not {"laptop", "server"} <= self.latency_budget_s.keys():
            raise ValueError("benchmark budgets must cover both laptop and server")
        return self


class AssistantSettings(StrictModel):
    enabled: bool = False
    runtime: RuntimeSettings = Field(default_factory=RuntimeSettings)
    generation: Generation = Field(default_factory=Generation)
    models: tuple[ModelSpec, ...] = ()
    agents: tuple[AgentSpec, ...] = ()
    benchmark: Benchmark = Field(default_factory=Benchmark)

    @model_validator(mode="after")
    def unique_catalog(self) -> AssistantSettings:
        for entries, field in ((self.models, "model"), (self.agents, "agent")):
            if len({item.id for item in entries}) != len(entries):
                raise ValueError(f"duplicate assistant {field} ID")
        if len({model.tag for model in self.models}) != len(self.models):
            raise ValueError("duplicate assistant model tag")
        if any(
            a.model != "auto" and a.model not in {m.id for m in self.models} for a in self.agents
        ):
            raise ValueError("agents must refer to a signed model ID")
        return self
