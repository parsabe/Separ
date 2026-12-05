"""Create the sidecar shipped with the Windows Tauri installer."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

from refmon import signing
from refmon.policy import default_policy_dict
from refmon.policy_io import write_signed

ROOT = Path(__file__).resolve().parents[1]


def main() -> None:
    if sys.platform != "win32":
        raise SystemExit("build the Windows sidecar on a Windows runner")
    with TemporaryDirectory(prefix="separ-sidecar-") as directory:
        bundle = Path(directory)
        private, public = signing.generate_keypair()
        write_signed(default_policy_dict(), private, bundle / "policy.yaml")
        (bundle / "admin.pub").write_text(public, encoding="utf-8")
        target = ROOT / "app/src-tauri/binaries"
        target.mkdir(parents=True, exist_ok=True)
        cmd = [
            sys.executable,
            "-m",
            "PyInstaller",
            "--noconfirm",
            "--onefile",
            "--name",
            "separ-x86_64-pc-windows-msvc",
            "--distpath",
            str(target),
            "--workpath",
            str(bundle / "build"),
            "--specpath",
            str(bundle),
            "--collect-all",
            "refmon",
        ]
        for asset in ("policy.yaml", "admin.pub"):
            cmd.extend(("--add-data", f"{bundle / asset}:."))
        cmd.append(str(ROOT / "packaging/windows_sidecar.py"))
        subprocess.run(cmd, check=True, cwd=ROOT)


if __name__ == "__main__":
    main()
