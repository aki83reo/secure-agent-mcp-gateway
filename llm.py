"""Thin LLM client — reads provider/model/key from environment."""

from __future__ import annotations

import logging
import os

from openai import OpenAI

logger = logging.getLogger(__name__)


def get_model() -> str:
    return os.environ.get("LLM_MODEL", "gpt-4o-mini")


def get_client() -> OpenAI:
    """Configured OpenAI client using LLM_API_KEY from the environment."""
    provider = os.environ.get("LLM_PROVIDER", "openai").lower()
    if provider != "openai":
        raise ValueError(f"unsupported LLM_PROVIDER: {provider}")
    api_key = os.environ.get("LLM_API_KEY")
    if not api_key:
        raise RuntimeError("LLM_API_KEY is not set")
    return OpenAI(api_key=api_key)


def complete(system: str, user: str) -> str:
    """Send a chat completion and return the assistant text."""
    model = get_model()
    logger.info("llm.complete: provider=openai model=%s", model)
    logger.debug("llm.complete: system=%r user=%r", system, user)

    client = get_client()
    response = client.chat.completions.create(
        model=model,
        messages=[
            {"role": "system", "content": system},
            {"role": "user", "content": user},
        ],
        temperature=0.2,
    )
    content = response.choices[0].message.content
    if not content:
        logger.error("llm.complete: empty content from model=%s", model)
        raise RuntimeError("LLM returned empty content")

    text = content.strip()
    logger.info("llm.complete: received %d chars", len(text))
    logger.debug("llm.complete: response=%r", text)
    return text
