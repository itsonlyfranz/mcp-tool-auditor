"""Environment settings and a minimal .env loader (no extra dependency)."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

DEFAULT_MODEL = "claude-sonnet-5-5"


def load_dotenv(path: str | Path = ".env") -> None:
    p = Path(path)
    if not p.is_file():
        return
    for line in p.read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        os.environ.setdefault(key.strip(), value.strip().strip("'\""))


@dataclass(frozen=True)
class Settings:
    api_key: str | None
    model: str

    @classmethod
    def from_env(cls) -> "Settings":
        load_dotenv()
        return cls(api_key=os.environ.get("ANTHROPIC_API_KEY") or None, model=os.environ.get("MTA_MODEL", DEFAULT_MODEL))
