"""Administrator model setup and terminal access to the local explain-only API."""

from __future__ import annotations

import argparse
import json
import sys
import urllib.request
from pathlib import Path

from ..config import default_admin_key, default_workdir, resolve_policy_paths
from ..policy_io import load_policy_data
from .catalog import catalog_view, recommendations, template_settings
from .ollama import Ollama, OllamaError
from .service import recommendations_path, runtime_tier


def add_commands(sub) -> None:
    models = sub.add_parser("models", help="manage locally verified assistant models")
    models.add_argument("--policy")
    models.add_argument("--public-key")
    model_sub = models.add_subparsers(dest="model_command", required=True)
    model_sub.add_parser("list")
    model_sub.add_parser("pull").add_argument("id")
    model_sub.add_parser("verify")
    bench = model_sub.add_parser("bench", help="measure local models against synthetic workloads")
    bench.add_argument("--tier", choices=("tiny", "laptop", "mid", "server"), default="laptop")
    bench.add_argument("--models", nargs="+")
    bench.add_argument("--repeats", type=int)
    bench.add_argument("--seed", type=int)
    bench.add_argument(
        "--smoke",
        action="store_true",
        help="run a reduced corpus without selecting recommendations",
    )
    bench.add_argument("--out", type=Path, default=Path("build"))
    bench.add_argument("--report-dir", type=Path, default=Path("docs/evaluation"))
    recommend = model_sub.add_parser("recommend")
    recommend.add_argument(
        "--results", type=Path, nargs="+", default=[Path("build/model-bench.json")]
    )
    recommend.add_argument("--key", type=Path, default=default_admin_key())
    recommend.add_argument("--out", type=Path)
    chat = sub.add_parser("chat", help="ask Separ about its decisions using local inference")
    chat.add_argument("--agent", default="explainer")
    chat.add_argument("--model", default="auto")
    chat.add_argument("--locale", choices=("en", "de"), default="en")
    chat.add_argument("--workdir", type=Path)
    chat.add_argument("--port", type=int)
    chat.add_argument("--check-command", action="store_true")
    chat.add_argument(
        "message", nargs="?", help="omit to enter interactive chat without shell history"
    )


def configure(args: argparse.Namespace, profile: str, target: Path, public_key: str) -> dict | None:
    if getattr(args, "no_assistant", False):
        return None
    requested = getattr(args, "assistant_model", None)
    if not requested and not (sys.stdin.isatty() and sys.stdout.isatty()):
        return None
    settings = template_settings()
    tier = runtime_tier(profile)
    choices = recommendations(target / "recommendations.json", public_key, settings)
    choices = choices.get(tier, {}) if isinstance(choices, dict) else {}
    if not requested:
        from platform import processor

        print(f"Assistant setup · {processor() or 'CPU'} · {tier} model tier")
        eligible = [model for model in settings.models if tier in model.tiers]
        for agent in settings.agents:
            if profile in agent.profiles:
                result = choices.get(agent.id, {})
                print(
                    f"  {agent.title}  Recommended {result.get('recommended') or 'pending'}"
                    f"  Suggested {result.get('suggested') or 'pending'}"
                )
        for model in eligible:
            print(f"  {model.id}  {model.quantization}  minimum RAM {model.min_ram_gb:g} GB")
        choice = choices.get("explainer", {}).get("recommended")
        default = choice or "none"
        requested = input(f"Model ID or 'none' [default {default}]: ").strip() or default
        if requested == "none":
            return None
    model = next((model for model in settings.models if model.id == requested), None)
    if model is None:
        raise ValueError(f"{requested} is not in the model catalog")
    print(f"Downloading and verifying {model.tag} ({model.size_bytes:,} bytes)")
    try:
        runtime = Ollama(settings.runtime, settings.generation)
        try:
            runtime.verify(model)
        except OllamaError:
            runtime.pull(model)
    except OllamaError as err:
        raise ValueError(
            f"{err}. Start Ollama on 127.0.0.1:11434 and retry, or use --no-assistant."
        ) from err
    document = settings.model_dump(mode="json")
    for agent in document["agents"]:
        if profile in agent["profiles"]:
            agent["model"] = model.id
    return document


def models_command(args: argparse.Namespace) -> int:
    policy, public = resolve_policy_paths(args.policy, args.public_key)
    key = public.read_text(encoding="utf-8").strip()
    loaded = load_policy_data(policy, [key])
    settings = loaded.policy.assistant
    if settings is None or not settings.enabled:
        raise ValueError("assistant is disabled in this signed policy")
    runtime = Ollama(settings.runtime, settings.generation)
    try:
        if args.model_command == "list":
            choices = recommendations(recommendations_path(policy), key, settings)
            profile = (
                "server"
                if any(d.name == "campus" for d in loaded.policy.destinations)
                else "laptop"
            )
            data = catalog_view(settings, profile, runtime_tier(profile), choices)
            for row in data["models"]:
                print(
                    f"{row['id']:18} {row['tag']:18} {row['status']:10} "
                    f"{row['badge']:14} {row['digest']}"
                )
            return 0
        if args.model_command == "pull":
            model = next((model for model in settings.models if model.id == args.id), None)
            if model is None:
                raise ValueError("unlisted model ID")
            runtime.pull(model)
            print(f"Verified {model.tag} ({model.digest})")
            return 0
        if args.model_command == "verify":
            installed = runtime.installed()
            failed = False
            for model in settings.models:
                if model.tag not in installed:
                    continue
                try:
                    runtime.verify(model, installed)
                    print(f"Verified {model.tag} ({model.digest})")
                except OllamaError as err:
                    failed = True
                    print(str(err), file=sys.stderr)
            return int(failed)
        from .benchmark import recommend, run

        if args.model_command == "bench":
            run(settings, args)
        else:
            recommend(
                settings, args.results, args.key, key, args.out or recommendations_path(policy)
            )
        return 0
    except OllamaError as err:
        raise ValueError(str(err)) from err


def chat_command(args: argparse.Namespace) -> int:
    workdir = args.workdir or default_workdir()
    token = (workdir / "api.token").read_text(encoding="utf-8").strip()
    port = args.port or int((workdir / "daemon.port").read_text(encoding="utf-8").strip())
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    history = []

    def send(text: str) -> None:
        request = urllib.request.Request(
            f"http://127.0.0.1:{port}/api/assistant/chat",
            json.dumps(
                {
                    "agent": args.agent,
                    "model": args.model,
                    "message": text,
                    "locale": args.locale,
                    "history": history[-12:],
                    "check_command": args.check_command,
                }
            ).encode("utf-8"),
            {"Content-Type": "application/json", "X-Separ-Token": token},
        )
        with opener.open(request, timeout=90) as response:
            reply = json.load(response)
        if card := reply.get("verdict_card"):
            print(f"Separ's verdict: {card['decision'].upper()}")
        print(f"[{reply['model_tag']}] {reply['content']}")
        for reason in (*reply["why"], *reply["what_to_do"]):
            print(f"  • {reason}")
        for citation in reply["citations"]:
            print(f"  {citation['doc']} · {citation['section']}")
        history.extend(
            ({"role": "user", "content": text}, {"role": "assistant", "content": reply["content"]})
        )

    if args.message:
        send(args.message)
    else:
        while True:
            try:
                line = input("Separ > ").strip()
            except (EOFError, KeyboardInterrupt):
                break
            if line in {"/quit", "/exit"}:
                break
            if line:
                send(line)
    return 0
