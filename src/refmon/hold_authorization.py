"""Signed, boot-bound administrator authorization for a pending HOLD."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict

from . import signing
from .admin import read_private_key
from .config import write_public


class HoldAuthorization(BaseModel):
    model_config = ConfigDict(extra="forbid")
    purpose: Literal["separ-hold-answer"] = "separ-hold-answer"
    hold_id: str
    platform: Literal["endpoint", "server"]
    answer: Literal["stop", "continue", "confirm", "release"]
    boot: str
    policy_digest: str


def sign_hold(args) -> int:
    auth = HoldAuthorization(
        hold_id=args.hold_id,
        platform=args.platform,
        answer=args.answer,
        boot=args.boot,
        policy_digest=args.policy_digest,
    )
    document = signing.signed(auth.model_dump(), read_private_key(args.key))
    write_public(Path(args.out), json.dumps(document, indent=2) + "\n", 0o600)
    return 0
