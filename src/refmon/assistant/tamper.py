"""Map observed changes to the existing Separ self-tamper override."""

import re

# These locations are owned by the managed Ollama service. Unmanaged installs are out of scope.
MANAGED_MODELS = "/var/lib/ollama-separ/models"
_MODEL_PATH = re.escape(MANAGED_MODELS) + r"(?:/|[\s'\"]|$)"
_MUTATION = re.compile(
    r"\b(?:rm|mv|cp|chmod|chown|truncate|shred|tee|sed|ln)\b[^;&|]*"
    + _MODEL_PATH
    + r"|>\s*['\"]?"
    + _MODEL_PATH,
    re.IGNORECASE,
)
_STOP = re.compile(
    r"\bsystemctl\b[^;&|]*\b(?:stop|disable|mask)\b[^;&|]*\bollama(?:-separ)?(?:\.service)?\b"
    r"|\b(?:pkill|killall)\b[^;&|]*\bollama\b|\bollama\s+rm\b",
    re.IGNORECASE,
)


def is_managed_tamper(command: str) -> bool:
    return bool(_MUTATION.search(command) or _STOP.search(command))
