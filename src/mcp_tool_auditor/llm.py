"""The only seam between this project and an LLM provider."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Literal, Protocol, TypedDict


class Message(TypedDict):
    role: Literal["user", "assistant"]
    content: str


class ModelRefusal(Exception):
    """The model declined the request. Claude can refuse security-flavored prompts; this is an outcome, not a crash."""


class ProviderError(Exception):
    """The provider call failed (bad key, rate limit, overload, network). Reported per call, never fatal to a run."""


class LLMClient(Protocol):
    def complete(self, *, system: str, messages: Sequence[Message]) -> str:
        """Return the assistant's text reply, raise ModelRefusal, or raise ProviderError when the call fails."""
        ...


def _text_of(content: object) -> str:
    if isinstance(content, str):
        return content
    return "".join(
        b if isinstance(b, str) else b.get("text", "") for b in content if isinstance(b, str) or b.get("type") == "text"
    )  # type: ignore[union-attr]


class AnthropicClient:
    """LLMClient backed by Claude through langchain-anthropic's ChatAnthropic.

    `chat_model` may be injected (any LangChain chat model) for tests. A reply whose
    stop reason is `refusal` raises ModelRefusal.
    """

    def __init__(self, api_key: str | None, model: str, max_tokens: int = 1024, chat_model: object | None = None):
        if chat_model is None:
            from langchain_anthropic import ChatAnthropic

            if not api_key:
                raise RuntimeError("ANTHROPIC_API_KEY is not set (export it or put it in a gitignored .env)")
            chat_model = ChatAnthropic(model=model, api_key=api_key, max_tokens=max_tokens)
        self._chat = chat_model
        self.model = model

    def complete(self, *, system: str, messages: Sequence[Message]) -> str:
        try:
            reply = self._chat.invoke([("system", system), *((m["role"], m["content"]) for m in messages)])  # type: ignore[attr-defined]
        except Exception as exc:  # noqa: BLE001 - every SDK error type is reported the same way
            raise ProviderError(f"{type(exc).__name__}: {exc}"[:300]) from exc
        meta = getattr(reply, "response_metadata", None) or {}
        if meta.get("stop_reason") == "refusal":
            raise ModelRefusal(meta.get("stop_details") or "model refused")
        return _text_of(reply.content)
