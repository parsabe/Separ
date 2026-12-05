"""Unprivileged Windows desktop sidecar and bundled CLI entry point."""

from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path

from refmon.cli import main
from refmon.config import secure_dir
from refmon.live import LiveBarrier, make_http_server


def desktop() -> int:
    data = Path(os.environ["LOCALAPPDATA"]) / "Separ"
    secure_dir(data)
    assets = Path(getattr(sys, "_MEIPASS", Path(__file__).parent))
    policy, public = data / "policy.yaml", data / "admin.pub"
    if not policy.is_file() and not public.is_file():
        policy, public = assets / "policy.yaml", assets / "admin.pub"
    with tempfile.TemporaryDirectory(prefix="sidecar-", dir=data) as directory:
        barrier = LiveBarrier(workdir=directory, policy_path=policy, public_key_path=public)
        barrier.conversation_dir = data / "conversations"
        with make_http_server(barrier, port=0, diagnostics_only=True) as server:
            # The Rust parent gets only the random loopback port and the disposable token.
            print(f"{server.server_port} {barrier.api_token}", flush=True)
            server.serve_forever()
    return 0


if __name__ == "__main__":
    if sys.argv[1:] == ["--desktop-sidecar"]:
        raise SystemExit(desktop())
    raise SystemExit(main())
