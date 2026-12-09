"""
prompts.py -- prompt templates for the optional LLM augmentation hook.

Kept separate from llm_client.py so the wording can be iterated on
without touching the API-call plumbing, and so a user can see exactly
what is sent to the model before enabling ``llm.enabled`` in config.
"""

SYSTEM_PROMPT = (
    "You are assisting a maritime cybersecurity researcher who is "
    "auditing an NMEA 0183/2000 protocol implementation under "
    "authorized, non-production conditions. You add concise, factual "
    "analyst-style notes to findings that have already been detected "
    "by deterministic code. Do not invent findings, do not provide "
    "attack instructions beyond what is needed for authorized testing "
    "and responsible disclosure, and keep responses under 150 words."
)

FINDING_EXPLANATION_PROMPT = """\
A deterministic cross-check detector flagged the following candidate
vulnerability in a maritime protocol implementation. Write a short
(3-5 sentence) analyst rationale explaining the real-world navigational
or operational impact of this gap, suitable for inclusion in a
disclosure report. Do not restate the raw fields verbatim; add
interpretive value.

Gap class: {gap_class}
Sentence type: {sentence_type}
Field: {field_name}
Detector description: {description}
Specification citation: {spec_citation}
Code citation: {code_citation}
Evidence (raw traffic lines):
{evidence}
"""

ATTACK_NARRATIVE_PROMPT = """\
Draft a short (4-6 sentence) attack-chain narrative for a disclosure
report, for authorized red-team / responsible-disclosure use only. Tie
the finding below to the listed MITRE ATT&CK (ICS) techniques and the
listed CTI grounding notes. Do not provide step-by-step exploitation
instructions beyond what is already evidenced by the finding; focus on
tactic-level narrative suitable for a report to the vendor/operator.

Finding: {finding_summary}

Mapped ATT&CK techniques:
{techniques}

CTI grounding notes:
{cti_notes}
"""
