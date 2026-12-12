"""
Test 1: Full pipeline test on synthetic dataset.
Run from backend/ directory: python test_pipeline.py
"""
import sys
import os
sys.path.insert(0, os.path.dirname(__file__))

import json
from parsers import get_parser
from pipeline.normaliser import normalise_events
from pipeline.detector import run_detection
from pipeline.correlator import correlate
from pipeline.graph_builder import build_graph

with open("data/synthetic_logs.json", "rb") as f:
    content = f.read()

parser = get_parser("application/json")
raw = parser.parse(content)
events = normalise_events(raw)
alerts = run_detection(events)
chains = correlate(events, alerts)
graph = build_graph(events, alerts)

print(f"Events: {len(events)}")
print(f"Alerts: {len(alerts)}")
for a in alerts:
    print(f"  [{a.rule_id}] {a.rule_name}: {a.description} | events: {len(a.supporting_event_ids)}")
print(f"Chains: {len(chains)}")
for c in chains:
    print(f"  {c.name!r} | stages: {len(c.stages)} | confidence: {c.confidence}")
    for s in c.stages:
        print(f"    Stage: {s.stage_name} | events: {len(s.event_ids)}")
print(f"Graph: {len(graph['nodes'])} nodes, {len(graph['edges'])} edges")

# Validate: all supporting_event_ids exist
valid_ids = {e.event_id for e in events}
for a in alerts:
    bad = [eid for eid in a.supporting_event_ids if eid not in valid_ids]
    if bad:
        print(f"ERROR [{a.alert_id}] has invalid event_ids: {bad}")
    else:
        print(f"OK [{a.alert_id}] all {len(a.supporting_event_ids)} event_ids valid")

print("\nAll rules fired:", sorted({a.rule_id for a in alerts}))
print("Expected: ['R001', 'R002', 'R003', 'R004', 'R005', 'R006']")
