"""
Prompt builders for BreachScope AI.

Both build_report_prompt() and build_chat_prompt() produce structured prompts
that inject condensed session evidence so the model stays grounded in actual
log data rather than generating generic cybersecurity text.

Token budget:  keep the injected context under ~3 500 tokens so the full
prompt stays well within Gemini Flash's context window.
"""
from __future__ import annotations

from models.schemas import AnalysisResult, ThreatAlert, AttackChain

# ---------------------------------------------------------------------------
# System persona (shared across report and chat)
# ---------------------------------------------------------------------------

_SYSTEM_PERSONA = (
    "You are a senior SOC analyst and digital forensic investigator. "
    "Your job is to analyse security log evidence and provide precise, "
    "evidence-backed findings. "
    "Rules:\n"
    "1. ALWAYS cite specific event IDs (e.g. EVT-0012) and alert IDs (e.g. ALT-0003) "
    "   when making factual claims.\n"
    "2. Clearly label inferred conclusions as '[HYPOTHESIS]' and direct "
    "   observations as '[OBSERVED]'.\n"
    "3. Never speculate beyond the provided evidence.\n"
    "4. Use precise timestamps when available.\n"
    "5. Be concise and professional."
)

# ---------------------------------------------------------------------------
# Evidence summary helpers (keep output small)
# ---------------------------------------------------------------------------

def _summarise_threats(threats: list[ThreatAlert]) -> str:
    if not threats:
        return "No threats detected.\n"
    lines = ["### Detected Threats\n"]
    for t in threats:
        sample_ids = ", ".join(t.supporting_event_ids[:5])
        if len(t.supporting_event_ids) > 5:
            sample_ids += f" … (+{len(t.supporting_event_ids) - 5} more)"
        lines.append(
            f"- **{t.alert_id}** [{t.rule_id}] {t.rule_name} | "
            f"severity={t.severity} | "
            f"src={t.source_ip} | "
            f"first={t.first_seen.strftime('%H:%M:%S')} last={t.last_seen.strftime('%H:%M:%S')} | "
            f"events: [{sample_ids}]\n"
            f"  Reason: {t.detection_reason}\n"
        )
    return "".join(lines)


def _summarise_chains(chains: list[AttackChain]) -> str:
    if not chains:
        return "No attack chains reconstructed.\n"
    lines = ["### Attack Chains\n"]
    for c in chains:
        stage_names = [s.stage_name for s in c.stages]
        lines.append(
            f"- **{c.chain_id}** {c.name}\n"
            f"  Actor IP: {c.actor_ip} | Actor user: {c.actor_user} | "
            f"confidence={c.confidence}\n"
            f"  Stages: {' → '.join(stage_names)}\n"
            f"  Entities: {', '.join(c.affected_entities[:8])}\n"
            f"  Hypothesis: {c.hypothesis}\n"
        )
    return "".join(lines)


def _summarise_events(result: AnalysisResult) -> str:
    summary = result.summary
    lines = [
        "### Event Summary\n",
        f"- Total events: {summary.get('total_events', result.total_events)}\n",
        f"- Total alerts: {summary.get('total_alerts', len(result.threats))}\n",
        f"- Total chains: {summary.get('total_chains', len(result.chains))}\n",
    ]
    by_sev = summary.get("by_severity", {})
    if by_sev:
        sev_str = ", ".join(f"{k}={v}" for k, v in sorted(by_sev.items()))
        lines.append(f"- By severity: {sev_str}\n")
    by_rule = summary.get("by_rule", {})
    if by_rule:
        rule_str = ", ".join(f"{k}={v}" for k, v in sorted(by_rule.items()))
        lines.append(f"- By rule: {rule_str}\n")
    cats = summary.get("event_categories", {})
    if cats:
        cat_str = ", ".join(f"{k}={v}" for k, v in sorted(cats.items()))
        lines.append(f"- Event categories: {cat_str}\n")
    return "".join(lines)


def _build_evidence_block(result: AnalysisResult) -> str:
    """Build the shared evidence context injected into every prompt."""
    return (
        "## Session Evidence\n\n"
        + _summarise_events(result)
        + "\n"
        + _summarise_threats(result.threats)
        + "\n"
        + _summarise_chains(result.chains)
    )


# ---------------------------------------------------------------------------
# Public builders
# ---------------------------------------------------------------------------

def build_report_prompt(result: AnalysisResult) -> str:
    """
    Return the full prompt to send to Gemini for report generation.
    Returns a two-element list [system_prompt, user_prompt] style string
    suitable for use as a single combined prompt.
    """
    evidence = _build_evidence_block(result)
    return (
        f"{_SYSTEM_PERSONA}\n\n"
        f"{evidence}\n\n"
        "## Task\n\n"
        "Generate a structured incident investigation report in Markdown format. "
        "The report must contain the following sections:\n\n"
        "1. **Executive Summary** — a 2–3 sentence overview of what happened.\n"
        "2. **Attack Timeline** — chronological sequence of attack stages with "
        "   timestamps and event IDs.\n"
        "3. **Affected Systems** — list of impacted IPs, hostnames, and user accounts.\n"
        "4. **Threat Analysis** — detailed explanation of each detected threat, "
        "   referencing alert IDs and event IDs.\n"
        "5. **Attack Progression** — how the attack moved through the kill chain, "
        "   clearly labelling [OBSERVED] facts vs [HYPOTHESIS] inferences.\n"
        "6. **Severity Assessment** — overall severity rating with justification.\n"
        "7. **Recommended Remediation** — specific, actionable steps.\n\n"
        "Format: Markdown with headers, bullet points, and code spans for "
        "event/alert IDs. Be precise and evidence-driven."
    )


def build_chat_prompt(result: AnalysisResult, question: str) -> str:
    """
    Return the full prompt to send to Gemini for a forensic chat question.
    """
    evidence = _build_evidence_block(result)
    return (
        f"{_SYSTEM_PERSONA}\n\n"
        f"{evidence}\n\n"
        "## Analyst Question\n\n"
        f"{question}\n\n"
        "## Instructions\n\n"
        "Answer the question using ONLY the evidence provided above. "
        "Cite specific event IDs and alert IDs wherever possible. "
        "Clearly distinguish [OBSERVED] facts from [HYPOTHESIS] inferences. "
        "If the answer cannot be determined from the available evidence, "
        "say so explicitly rather than speculating. "
        "Keep the answer focused and professional."
    )
