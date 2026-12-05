"""Check that the repository can be published: no secrets, no personal data, no raw content, in the
working tree (tracked files) or in the history of any ref.

    python scripts/check_publishable.py            # exit 1 on a content finding
    python scripts/check_publishable.py --strict   # also exit 1 on an identity in the history
    python scripts/check_publishable.py --published-ref origin/master   # the default

A content finding fails in the working tree and in every commit NOT reachable from
`--published-ref` (anything new in a branch or a pull request). Findings in commits already on
that ref are reported as "already published, not failing", like identities: rewriting published
history is the owner's decision. Without that ref, every commit counts as new.

What it looks for:
  * secrets: private keys, cloud and chat tokens, `password = "..."` style assignments;
  * personal data in content: e-mail addresses (except synthetic example domains), home-directory
    paths, user and host names of the machines the work was done on, public IP addresses, URLs;
  * raw content: every `*.events.jsonl` must parse as post-Observe `Event`s (fingerprints only, an
    allowlist of attribute keys, no `content` field);
  * identities: the author and committer names and e-mail addresses recorded by git in any ref.
    These are not content, they are metadata; they are reported (masked) because publishing the
    history publishes them, and only the owner can decide that.
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

SECRET = re.compile(
    r"BEGIN (?:RSA |EC |OPENSSH |ED25519 |DSA |)PRIVATE KEY|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{30,}"
    r"|github_pat_[A-Za-z0-9_]{30,}|xox[baprs]-[A-Za-z0-9-]{10,}|sk-[A-Za-z0-9]{20,}"
    r"|AIza[0-9A-Za-z_-]{35}"
)
ASSIGNED = re.compile(
    r"(?i)\b(?:api[_-]?key|passwd|password|secret|token)\b\s*[:=]\s*['\"][A-Za-z0-9+/_=.-]{12,}['\"]"
)
EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
# the project contact (round 2, owner decision): exactly this address, nothing else at its domain
CONTACT_MAIL = "parsa@parsabe.com"
SYNTHETIC_MAIL = re.compile(
    r"@(?:[\w.-]*\.)?(?:example|invalid|test|localhost|github\.com)(?:\.\w+)?$"
    r"|@\dx\.(?:png|jpg|jpeg|webp|ico|svg)$",
    re.I,
)
HOME = re.compile(r"/home/[a-z][a-z0-9_-]*|/Users/[A-Za-z][\w-]*|/root/")
IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
PRIVATE_IP = re.compile(  # private, loopback, documentation, link-local and carrier-grade NAT
    r"^(?:10\.|127\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|0\.|203\.0\.113\.|198\.51\.100\.|"
    r"192\.0\.2\.|255\.|169\.254\.|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.)"
)
URL = re.compile(r"https?://[A-Za-z0-9./_?=&%#:@-]+")
OK_URL = re.compile(
    r"example\.|\.invalid|\.test\b|localhost|203\.0\.113\.|198\.51\.100\.|192\.0\.2\.|"
    r"^https?://(?:www\.)?github\.com/|pypi\.org|sh\.rustup\.rs|"
    r"claude\.(?:com|ai)|docs\.pytest|hypothesis|astral\.sh|keepachangelog|semver|json-schema|"
    r"w3\.org|"
    r"github\.com/(?:astral-sh|pytest|HypothesisWorks)|"
    # round 2, A2: the README's badges and the project's own repository (anchored at the start,
    # so a URL that merely contains these strings elsewhere is still a finding)
    r"^https?://img\.shields\.io/badge/|^https?://github\.com/parsabe/|"
    # round 2, owner decision: exactly the README's reference hosts, anchored the same way
    r"^https?://(?:www\.)?(?:docs\.pydantic\.dev|pyyaml\.org|cryptography\.io|tetragon\.io"
    r"|falco\.org|systemd\.io|shibboleth\.net|kubernetes\.io|postfix\.org|keycloak\.org"
    r"|matplotlib\.org|latex-project\.org|python\.org|docs\.pytest\.org"
    r"|hypothesis\.readthedocs\.io|docs\.astral\.sh)(?:[/?#:]|$)|"
    # owner request 2026-11-24: the links of the paper's references (each checked to resolve to
    # the cited work), anchored the same way
    r"^https?://(?:www\.)?(?:doi\.org|arxiv\.org|csrc\.nist\.gov|valgrind\.org|usenix\.org"
    r"|web\.archive\.org|linuxjournal\.com|attack\.mitre\.org|rkhunter\.sourceforge\.net"
    r"|chkrootkit\.org|lwn\.net|docs\.kernel\.org|learn\.microsoft\.com)(?:[/?#:]|$)|"
    # Falco's official package host, in the install steps of scripts/falco_baseline.sh
    r"^https?://download\.falco\.org(?:[/?#:]|$)|"
    # npm registry tarballs in app/package-lock.json and Tauri/Ollama/Vite official docs
    r"^https?://registry\.npmjs\.org/|^https?://(?:v2\.)?tauri\.app(?:[/?#:]|$)|"
    r"^https?://ollama\.com(?:[/?#:]|$)|^https?://echarts\.apache\.org(?:[/?#:]|$)|"
    r"^https?://lucide\.dev(?:[/?#:]|$)|"
    # Loopback native UI origins, official Tauri schema and locked npm funding metadata.
    r"^https?://127\.0\.0\.1(?:[/?#:]|$)|^https?://schema\.tauri\.app/config/2(?:[/?#]|$)|"
    r"^https?://opencollective\.com/(?:babel|csstools|tauri|vitest|postcss|browserslist)(?:[/?#]|$)|"
    r"^https?://tidelift\.com/funding/github/npm/(?:autoprefixer|browserslist|caniuse-lite|postcss)(?:[/?#]|$)|"
    r"^https?://(?:paulmillr\.com/funding|www\.patreon\.com/feross|feross\.org/support)(?:[/?#]|$)|"
    r"^http://schemas\.microsoft\.com/wix/2006/wi(?:[/?#]|$)|"
    # Primary references for the packaged desktop and local model catalog.
    r"^https?://(?:docs\.ollama\.com|gemma\.ai|serde\.rs|sqlite\.org)(?:[/?#:]|$)|"
    r"^https?://huggingface\.co/(?:Qwen/Qwen3\.5-4B|ibm-granite/granite-4\.1-3b)(?:[/?#:]|$)|"
    r"^https?://openai\.com/index/introducing-gpt-oss(?:[/?#:]|$)|"
    # owner request 2026-12-05: the project's documentation site and the paper's preprint host
    r"^https?://parsabe\.com/separ(?:[/?#]|$)|^https?://(?:www\.)?researchgate\.net(?:[/?#:]|$)|"
    # the verbatim GPL-3.0 text in LICENSE
    r"//fsf\.org/|//www\.gnu\.org/licenses/"
)
# Machine and account names of the places the work was done on; filled from the environment, so
# the script never contains them.
# Strings the privacy tests plant on purpose, to prove that nothing leaks them; they are made up and
# look like a secret only because the test variable is called `secret`.
SYNTHETIC_MARKERS = ("zz-secret-command-zz", "zx9lab-obfuscated-payload")
# This script and its test contain the patterns they look for, on purpose.
SELF = {"scripts/check_publishable.py", "tests/test_reproduce.py", "SEPAR_FIXES.md"}
# Folders skipped by both scans. The paper was skipped until its rewrite (round 2) and is scanned
# again; the tuple stays so a temporary skip is one visible line.
SKIPPED_DIRS: tuple[str, ...] = ()
SKIP_SUFFIXES = {".pyc", ".png", ".jpg", ".gif", ".ico", ".pdf", ".zip", ".gz"}


def git(*args: str) -> str:
    return subprocess.run(
        ["git", "-C", str(ROOT), *args],
        check=True,
        capture_output=True,
        text=True,
        errors="replace",
    ).stdout


def own_names() -> set[str]:
    """The login and host name of this machine, which must not appear in the repository. Skipped in
    CI, where they are generic words ("runner")."""
    import getpass
    import os
    import socket

    if os.environ.get("CI"):
        return set()
    names = {getpass.getuser(), socket.gethostname().split(".")[0]}
    generic_hosts = {"sandbox", "runner", "builder", "localhost", "container"}
    names -= generic_hosts
    return {n for n in names if len(n) >= 4}


def line_findings(line: str, names: set[str]) -> list[str]:
    if any(marker in line for marker in SYNTHETIC_MARKERS):
        return []
    out = []
    if SECRET.search(line) or ASSIGNED.search(line):
        out.append("secret")
    for m in EMAIL.finditer(line):
        if m.group(0) != CONTACT_MAIL and not SYNTHETIC_MAIL.search(m.group(0)):
            out.append(f"e-mail address {mask_email(m.group(0))}")
    if HOME.search(line):
        out.append("home path")
    for m in IPV4.finditer(line):
        if not PRIVATE_IP.match(m.group(0)):
            # masked, so a report that quotes this finding is not a finding itself
            out.append(f"public IP {'.'.join(m.group(0).split('.')[:2])}.x.x")
    for m in URL.finditer(line):
        if not OK_URL.search(m.group(0)):
            # without the scheme, so a report that quotes this finding is not a finding itself
            out.append(f"url {m.group(0).split('://', 1)[-1][:60]}")
    for name in names:
        if re.search(rf"\b{re.escape(name)}\b", line):
            out.append("a user or host name of this machine")
    return out


OWN_BLOCK = ("<!-- BEGIN GENERATED: publishable -->", "<!-- END GENERATED: publishable -->")


def scan_tree(names: set[str]) -> list[str]:
    findings = []
    for rel in git("ls-files").splitlines():
        path = ROOT / rel
        if (
            path.suffix in SKIP_SUFFIXES
            or not path.is_file()
            or rel in SELF
            or rel.startswith(SKIPPED_DIRS)
        ):
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        own_output = False  # docs/results.md embeds this script's earlier report: not new content
        for no, line in enumerate(text.splitlines(), 1):
            if line.strip() == OWN_BLOCK[0]:
                own_output = True
            elif line.strip() == OWN_BLOCK[1]:
                own_output = False
            if own_output:
                continue
            for kind in line_findings(line, names):
                findings.append(f"{rel}:{no}: {kind}")
    return findings


# Commits reachable from this ref are already published: their findings are reported, not
# failing (round 2, owner decision). Everything else (a branch, a pull request) must be clean.
PUBLISHED_REF = "origin/master"


def ref_exists(ref: str) -> bool:
    done = subprocess.run(
        ["git", "-C", str(ROOT), "rev-parse", "--verify", "--quiet", f"{ref}^{{commit}}"],
        capture_output=True,
        text=True,
        check=False,
    )
    return done.returncode == 0


def history_findings(names: set[str], published_ref: str = PUBLISHED_REF):
    """(new, published, base_found): findings in commits not reachable from `published_ref`, and
    in commits that are. Without that ref every commit counts as new."""
    if not ref_exists(published_ref):
        return scan_history(names, ["--all"]), [], False
    new = scan_history(names, ["--all", "--not", published_ref])
    return new, scan_history(names, [published_ref]), True


def scan_history(names: set[str], revs: list[str] | None = None) -> list[str]:
    findings: Counter[str] = Counter()
    log = git("log", *(revs or ["--all"]), "-p", "--no-color", "--format=commit %h")
    commit, skip = "", False
    for line in log.splitlines():
        if line.startswith("commit "):
            commit = line.split()[1]
        elif line.startswith("diff --git "):
            changed = line.split(" b/")[-1]
            skip = changed in SELF or changed.startswith(SKIPPED_DIRS)
        elif line.startswith("+") and not line.startswith("+++") and not skip:
            for kind in line_findings(line[1:], names):
                findings[f"{commit}: {kind}"] += 1
    return sorted(findings)


def scan_events() -> tuple[int, list[str]]:
    """Every replay file must be post-Observe events: fingerprints only, allowlisted attributes."""
    sys.path.insert(0, str(ROOT / "src"))
    from refmon.policy import default_policy
    from refmon.schemas import Event

    roles = tuple(default_policy().extra_roles)
    bad, count = [], 0
    for path in sorted(ROOT.glob("tests/**/*.events.jsonl")):
        for no, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if not line.strip():
                continue
            count += 1
            try:
                Event.from_json_line(line, extra_roles=roles)
            except Exception as error:  # a pydantic ValidationError names the offending field
                bad.append(f"{path.relative_to(ROOT)}:{no}: {str(error).splitlines()[0][:80]}")
    return count, bad


def mask_email(address: str) -> str:
    local, _, domain = address.partition("@")
    host, _, tld = domain.rpartition(".")
    return f"{local[:1]}***@{host[:1]}***.{tld}"


def mask(identity: str) -> str:
    """`Name <local@domain.tld>` -> `N***e <l***@d***.tld>`: enough to recognise, not to publish."""

    def part(text: str) -> str:
        return text if len(text) < 3 else f"{text[0]}***{text[-1] if len(text) > 4 else ''}"

    name, _, rest = identity.partition(" <")
    local, _, domain = rest.rstrip(">").partition("@")
    host, _, tld = domain.rpartition(".")
    return f"{part(name)} <{part(local)}@{part(host)}.{tld}>"


def identities() -> Counter[str]:
    out: Counter[str] = Counter()
    for line in git("log", "--all", "--format=%an <%ae>%n%cn <%ce>").splitlines():
        if line.strip():
            out[line.strip()] += 1
    return out


def main(argv=None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--strict", action="store_true", help="a person's identity is a failure")
    parser.add_argument(
        "--published-ref",
        default=PUBLISHED_REF,
        help="commits reachable from it are already published: reported, not failing",
    )
    args = parser.parse_args(argv)
    names = own_names()
    tree = scan_tree(names)
    history, published, base_found = history_findings(names, args.published_ref)
    events, bad_events = scan_events()
    who = identities()
    print(f"tracked files scanned: {len(git('ls-files').splitlines())}, history: every ref")
    print(f"findings in the working tree: {len(tree)}")
    for f in tree[:20]:
        print(f"  {f}")
    scope = f"not on {args.published_ref}" if base_found else f"every ref; no {args.published_ref}"
    print(f"findings in new commits ({scope}; failing): {len(history)}")
    for f in history[:20]:
        print(f"  {f}")
    print(
        f"findings already published on {args.published_ref} (reported, not failing): "
        f"{len(published)}"
    )
    for f in published[:20]:
        print(f"  {f}")
    print(f"replay events checked as post-Observe events: {events}, rejected: {len(bad_events)}")
    for f in bad_events[:20]:
        print(f"  {f}")
    print(
        f"identities recorded by git as author or committer: {len(who)} "
        "(masked here so that this output can be published)"
    )
    for name in sorted(who):
        print(f"  {mask(name)}")
    content_ok = not (tree or history or bad_events)
    print("content: " + ("CLEAN" if content_ok else "FINDINGS"))
    print(
        "identities: "
        + ("none" if not who else "present in the history, the owner decides before publishing")
    )
    if not content_ok:
        return 1
    return 1 if (args.strict and who) else 0


if __name__ == "__main__":
    raise SystemExit(main())
