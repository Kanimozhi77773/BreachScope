"""
Test 2: CSV parser + normaliser.
Run from backend/ directory: python test_csv.py
"""
import sys
import os
sys.path.insert(0, os.path.dirname(__file__))

import io
from parsers import get_parser
from pipeline.normaliser import normalise_events

CSV_DATA = """event_id,timestamp,source_ip,dest_ip,dest_port,hostname,user,action,resource,status,severity,bytes_transferred,file_access_count,event_category
EVT-CSV-001,2024-03-15T10:00:00Z,192.168.1.1,10.0.0.1,80,app-srv-01,alice,login_attempt,,success,info,,,authentication
EVT-CSV-002,2024-03-15T10:01:00Z,192.168.1.2,10.0.0.2,443,db-srv-01,bob,file_read,/data/secret.txt,success,medium,,5,file
EVT-CSV-003,2024-03-15T10:02:00Z,10.0.0.1,,,web-srv-01,alice,logout,,success,info,,,authentication
EVT-CSV-004,2024-03-15T10:03:00Z,172.16.0.5,10.0.0.5,22,ssh-srv,charlie,login_attempt,,failure,high,,,authentication
EVT-CSV-005,2024-03-15T10:04:00Z,172.16.0.5,10.0.0.5,22,ssh-srv,charlie,login_attempt,,failure,high,,,authentication
"""

content = CSV_DATA.encode("utf-8")
parser = get_parser("text/csv", "test.csv")
raw = parser.parse(content)
print(f"Raw dicts parsed: {len(raw)}")
for r in raw:
    print(f"  {r}")

events = normalise_events(raw)
print(f"\nNormalised events: {len(events)}")
for e in events:
    print(f"  {e.event_id} | {e.action} | {e.status} | {e.severity}")

# Verify types
for e in events:
    assert isinstance(e.timestamp.year, int), "timestamp should be datetime"
    if e.bytes_transferred is not None:
        assert isinstance(e.bytes_transferred, int), "bytes_transferred should be int"
    if e.file_access_count is not None:
        assert isinstance(e.file_access_count, int), "file_access_count should be int"

print("\nAll type checks passed.")
