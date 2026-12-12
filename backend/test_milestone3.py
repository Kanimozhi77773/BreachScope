"""Milestone 3 validation test."""
import sys
import io
sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8', errors='replace')
sys.path.insert(0, ".")

from parsers import get_parser
from pipeline.normaliser import normalise_events
from pipeline.detector import run_detection
from pipeline.correlator import correlate
from pipeline.graph_builder import build_graph
from ai.client import AI_MODE, generate_report, answer_question
from models.schemas import AnalysisResult
from datetime import datetime, timezone

with open("data/synthetic_logs.json", "rb") as f:
    content = f.read()

parser = get_parser("application/json", "synthetic_logs.json")
raw = parser.parse(content)
events = normalise_events(raw)
alerts = run_detection(events)
chains = correlate(events, alerts)
graph = build_graph(events, alerts)

event_ids_set = {e.event_id for e in events}
print(f"Total events: {len(events)}")
print(f"Total alerts: {len(alerts)}")
print(f"AI_MODE: {AI_MODE}")
print()

# Validate all supporting_event_ids
all_ok = True
for a in alerts:
    invalid = [eid for eid in a.supporting_event_ids if eid not in event_ids_set]
    status = "OK" if not invalid else f"INVALID: {invalid}"
    print(f"  [{a.rule_id}] {a.alert_id} {a.rule_name}: {len(a.supporting_event_ids)} event IDs -- {status}")
    if invalid:
        all_ok = False

print()
print(f"All supporting_event_ids valid: {'YES' if all_ok else 'NO'}")
print()

# Attack chains
print(f"Chains: {len(chains)}")
for c in chains:
    print(f"  {c.chain_id} | {c.name}")
    print(f"  actor_ip={c.actor_ip} | actor_user={c.actor_user} | confidence={c.confidence}")
    print(f"  detection_reasons={c.detection_reasons}")
    for s in c.stages:
        print(f"    Stage: {s.stage_name} | {len(s.event_ids)} events | {s.confidence}")
print()

# Graph
print(f"Graph: {len(graph['nodes'])} nodes, {len(graph['edges'])} edges")
print()

# Build AnalysisResult for AI test
from collections import Counter
summary = {
    "total_events": len(events),
    "total_alerts": len(alerts),
    "total_chains": len(chains),
    "by_severity": dict(Counter(a.severity for a in alerts)),
    "by_rule": dict(Counter(a.rule_id for a in alerts)),
    "event_categories": dict(Counter(e.event_category for e in events if e.event_category)),
}
result = AnalysisResult(
    session_id="test-session",
    total_events=len(events),
    threats=alerts,
    chains=chains,
    graph=graph,
    analysed_at=datetime.now(tz=timezone.utc),
    summary=summary,
)

# Test report generation
print("=== REPORT (first 500 chars) ===")
report_text, ai_mode = generate_report(result)
print(f"ai_mode: {ai_mode}")
print(report_text[:500])
print()

# Validate report structure
required_sections = ["Executive Summary", "Attack Timeline", "Affected Systems",
                     "Threat Analysis", "Attack Progression", "Severity Assessment",
                     "Recommended Remediation"]
missing = [s for s in required_sections if s not in report_text]
print(f"Report sections present: {len(required_sections) - len(missing)}/{len(required_sections)}")
if missing:
    print(f"  Missing: {missing}")

import re
evt_refs = len(re.findall(r'EVT-\d{4}', report_text))
alt_refs = len(re.findall(r'ALT-\d{4}', report_text))
obs_tags = len(re.findall(r'\[OBSERVED\]', report_text))
print(f"Event ID refs: {evt_refs} | Alert ID refs: {alt_refs} | [OBSERVED] tags: {obs_tags}")
print(f"STUB banner: {'YES' if 'STUB MODE' in report_text else 'NO'}")
print()

# Test chat answers
test_questions = [
    ("brute force", "What brute force activity was detected?"),
    ("lateral movement", "Describe the lateral movement activity"),
    ("attacker IP", "Who is the attacker?"),
    ("attack chain", "What is the full attack sequence?"),
    ("remediation", "What remediation steps are recommended?"),
    ("exfiltration", "Was any data exfiltrated?"),
    ("severity", "What is the severity of this incident?"),
    ("unknown topic", "Tell me about the network topology"),
]
print("=== CHAT TESTS ===")
for label, q in test_questions:
    answer, event_ids, mode = answer_question(result, q)
    # Verify event IDs cited are real
    cited_valid = all(eid in event_ids_set for eid in event_ids)
    print(f"  [{label}] ai_mode={mode} | cited_events={len(event_ids)} | valid={'YES' if cited_valid else 'NO'} | answer_len={len(answer)}")

print()
print("=== MILESTONE 3 VALIDATION COMPLETE ===")
