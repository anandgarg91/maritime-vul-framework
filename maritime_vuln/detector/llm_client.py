"""
llm_client.py -- optional LLM augmentation hook.

The framework's deterministic cross-checks (differential.py) do not
require an LLM to run. This module provides an *optional* wrapper
around the Anthropic API, used only when ``ANTHROPIC_API_KEY`` is set
and ``llm.enabled: true`` in the config, to:

  * attach a natural-language rationale to each candidate finding
    (``explain_finding``), and
  * help draft the free-text portion of an attack-chain narrative in
    Module III (``draft_attack_narrative``).

If the SDK or API key is unavailable, every function here returns
``None`` and the caller is expected to proceed without the LLM-authored
text -- the pipeline must never hard-fail because the optional stage is
unavailable.
"""
from __future__ import annotations

import os
from typing import Any, Optional

from maritime_vuln.detector import prompts

_DEFAULT_MODEL = "claude-sonnet-4-5"


def _get_client():
    api_key = os.environ.get("ANTHROPIC_API_KEY")
    if not api_key:
        return None
    try:
        import anthropic
    except ImportError:
        return None
    return anthropic.Anthropic(api_key=api_key)


def is_available() -> bool:
    return _get_client() is not None


def _complete(system: str, user: str, model: str = _DEFAULT_MODEL, max_tokens: int = 400) -> Optional[str]:
    client = _get_client()
    if client is None:
        return None
    try:
        resp = client.messages.create(
            model=model,
            max_tokens=max_tokens,
            system=system,
            messages=[{"role": "user", "content": user}],
        )
        parts = [block.text for block in resp.content if getattr(block, "type", None) == "text"]
        return "\n".join(parts).strip() or None
    except Exception:
        # Best-effort augmentation only; never let an API error break the pipeline.
        return None


def explain_finding(finding: Any) -> Optional[str]:
    user = prompts.FINDING_EXPLANATION_PROMPT.format(
        gap_class=finding.gap_class,
        sentence_type=finding.sentence_type,
        field_name=finding.field_name,
        description=finding.description,
        spec_citation=finding.spec_citation,
        code_citation=finding.code_citation,
        evidence="\n".join(finding.evidence),
    )
    return _complete(prompts.SYSTEM_PROMPT, user)


def draft_attack_narrative(finding: Any, techniques: list[dict], cti_notes: list[str]) -> Optional[str]:
    user = prompts.ATTACK_NARRATIVE_PROMPT.format(
        finding_summary=finding.short_summary(),
        techniques="\n".join(f"- {t['id']} {t['name']}: {t['description']}" for t in techniques),
        cti_notes="\n".join(f"- {n}" for n in cti_notes),
    )
    return _complete(prompts.SYSTEM_PROMPT, user, max_tokens=600)
