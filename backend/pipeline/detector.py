"""
Threat Detector — 6 detection rules.

Each rule produces one or more ThreatAlert objects from a list of LogEvent
objects.  Thresholds are module-level constants for easy tuning.
"""
from __future__ import annotations

import itertools
from collections import defaultdict
from datetime import datetime, timedelta, timezone

from models.schemas import LogEvent, ThreatAlert

# ---------------------------------------------------------------------------
# Thresholds
# ---------------------------------------------------------------------------
BRUTE_FORCE_THRESHOLD = 5
BRUTE_FORCE_WINDOW_SECS = 60

PORT_SCAN_THRESHOLD = 10
PORT_SCAN_WINDOW_SECS = 120           # 2 min — covers typical scan sequences

LATERAL_MOVEMENT_HOST_THRESHOLD = 3
LATERAL_MOVEMENT_WINDOW_SECS = 700   # ~12 min — covers multi-hop lateral movement

EXFIL_BYTES_THRESHOLD = 100_000_000       # 100 MB
EXFIL_FILE_COUNT_THRESHOLD = 1_000
EXFIL_WINDOW_SECS = 600                   # 10 min

PRIV_ESC_LOOKBACK_SECS = 600             # 10 min

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
_alert_counter = itertools.count(1)


def _next_alert_id() -> str:
    return f"ALT-{next(_alert_counter):04d}"


def _ts(dt: datetime) -> float:
    """Return UTC timestamp as float seconds."""
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp()


def _affected_entities(events: list[LogEvent]) -> list[str]:
    """Collect unique non-None IPs, users, and hostnames from events."""
    entities: set[str] = set()
    for ev in events:
        if ev.source_ip:
            entities.add(ev.source_ip)
        if ev.dest_ip:
            entities.add(ev.dest_ip)
        if ev.user:
            entities.add(ev.user)
        if ev.hostname:
            entities.add(ev.hostname)
    return sorted(entities)


# ---------------------------------------------------------------------------
# R001 — Brute Force Login
# ---------------------------------------------------------------------------

def _r001_brute_force(events: list[LogEvent]) -> list[ThreatAlert]:
    """
    Sliding-window detection: ≥ BRUTE_FORCE_THRESHOLD failures within
    BRUTE_FORCE_WINDOW_SECS for the same source_ip + user pair.

    Returns one alert per distinct (ip, user) group that fires.
    """
    failures: dict[tuple[str, str], list[LogEvent]] = defaultdict(list)
    for ev in events:
        if ev.action == "login_attempt" and ev.status == "failure":
            key = (ev.source_ip, ev.user or "")
            failures[key].append(ev)

    alerts: list[ThreatAlert] = []
    for (src_ip, user), evs in failures.items():
        sorted_evs = sorted(evs, key=lambda e: e.timestamp)
        # Sliding window
        window_evs = _max_window(sorted_evs, BRUTE_FORCE_WINDOW_SECS)
        if len(window_evs) >= BRUTE_FORCE_THRESHOLD:
            ts_start = window_evs[0].timestamp
            ts_end = window_evs[-1].timestamp
            count = len(window_evs)
            user_label = user or "unknown"
            alerts.append(ThreatAlert(
                alert_id=_next_alert_id(),
                rule_id="R001",
                rule_name="Brute Force Login",
                severity="high",
                source_ip=src_ip,
                timestamp=ts_start,
                description=(
                    f"{count} failed login attempts for user '{user_label}' "
                    f"from {src_ip}"
                ),
                supporting_event_ids=[e.event_id for e in window_evs],
                detection_reason=(
                    f"{count} failed login attempts for user '{user_label}' "
                    f"from {src_ip} within {BRUTE_FORCE_WINDOW_SECS}s"
                ),
                affected_entities=_affected_entities(window_evs),
                first_seen=ts_start,
                last_seen=ts_end,
            ))
    return alerts


def _max_window(sorted_evs: list[LogEvent], window_secs: int) -> list[LogEvent]:
    """
    Find the sliding window of *window_secs* containing the maximum number
    of events.  Returns the events in that best window.
    """
    best: list[LogEvent] = []
    left = 0
    for right in range(len(sorted_evs)):
        while (_ts(sorted_evs[right].timestamp) - _ts(sorted_evs[left].timestamp)
               > window_secs):
            left += 1
        window = sorted_evs[left:right + 1]
        if len(window) > len(best):
            best = window
    return best


# ---------------------------------------------------------------------------
# R002 — Port Scan
# ---------------------------------------------------------------------------

def _r002_port_scan(events: list[LogEvent]) -> list[ThreatAlert]:
    """
    ≥ PORT_SCAN_THRESHOLD distinct ports from same source_ip within
    PORT_SCAN_WINDOW_SECS.
    """
    scan_events: dict[str, list[LogEvent]] = defaultdict(list)
    for ev in events:
        is_scan = ev.action == "port_scan"
        is_network = ev.event_category == "network" and ev.dest_port is not None
        if is_scan or is_network:
            scan_events[ev.source_ip].append(ev)

    alerts: list[ThreatAlert] = []
    for src_ip, evs in scan_events.items():
        sorted_evs = sorted(evs, key=lambda e: e.timestamp)
        # Sliding window — look for max distinct ports
        best_window = _max_port_window(sorted_evs, PORT_SCAN_WINDOW_SECS)
        distinct_ports = {e.dest_port for e in best_window if e.dest_port is not None}
        if len(distinct_ports) >= PORT_SCAN_THRESHOLD:
            ts_start = best_window[0].timestamp
            ts_end = best_window[-1].timestamp
            alerts.append(ThreatAlert(
                alert_id=_next_alert_id(),
                rule_id="R002",
                rule_name="Port Scan",
                severity="medium",
                source_ip=src_ip,
                timestamp=ts_start,
                description=f"{len(distinct_ports)} distinct ports scanned by {src_ip}",
                supporting_event_ids=[e.event_id for e in best_window],
                detection_reason=(
                    f"{len(distinct_ports)} distinct ports scanned by {src_ip} "
                    f"within {PORT_SCAN_WINDOW_SECS}s"
                ),
                affected_entities=_affected_entities(best_window),
                first_seen=ts_start,
                last_seen=ts_end,
            ))
    return alerts


def _max_port_window(sorted_evs: list[LogEvent], window_secs: int) -> list[LogEvent]:
    """Find the window with the most distinct ports."""
    best: list[LogEvent] = []
    best_distinct = 0
    left = 0
    for right in range(len(sorted_evs)):
        while (_ts(sorted_evs[right].timestamp) - _ts(sorted_evs[left].timestamp)
               > window_secs):
            left += 1
        window = sorted_evs[left:right + 1]
        distinct = len({e.dest_port for e in window if e.dest_port is not None})
        if distinct > best_distinct:
            best_distinct = distinct
            best = window
    return best


# ---------------------------------------------------------------------------
# R003 — Privilege Escalation
# ---------------------------------------------------------------------------

_PRIV_ESC_ACTIONS = {"sudo", "su", "chmod", "chown", "setuid"}
_PRIV_INFO_ACTIONS = {"whoami", "id", "cat /etc/passwd", "cat /etc/shadow"}


def _is_priv_esc(ev: LogEvent) -> bool:
    action_lower = ev.action.lower()
    # exact match
    if action_lower in _PRIV_ESC_ACTIONS:
        return True
    # prefix/contains match (e.g. "sudo su -", "sudo -l", "chmod 777 ...")
    for keyword in _PRIV_ESC_ACTIONS:
        if action_lower.startswith(keyword):
            return True
    if "priv" in action_lower:
        return True
    return False


def _is_priv_info(ev: LogEvent) -> bool:
    action_lower = ev.action.lower()
    if action_lower in _PRIV_INFO_ACTIONS:
        return True
    if ev.severity in ("high", "critical") and action_lower in _PRIV_INFO_ACTIONS:
        return True
    return False


def _r003_privilege_escalation(
    events: list[LogEvent],
    brute_force_alerts: list[ThreatAlert],
) -> list[ThreatAlert]:
    """
    Detect privilege escalation events.  Cross-join: check if the same user
    had a failed login_attempt within PRIV_ESC_LOOKBACK_SECS before the
    priv-esc event.
    """
    # Collect priv-esc events (by user)
    priv_evs: dict[str, list[LogEvent]] = defaultdict(list)
    for ev in events:
        if _is_priv_esc(ev) or _is_priv_info(ev):
            user = ev.user or ev.source_ip
            priv_evs[user].append(ev)

    # Collect failed login events by user
    failed_logins: dict[str, list[LogEvent]] = defaultdict(list)
    for ev in events:
        if ev.action == "login_attempt" and ev.status == "failure":
            user = ev.user or ev.source_ip
            failed_logins[user].append(ev)

    alerts: list[ThreatAlert] = []
    for user, pev_list in priv_evs.items():
        fl_list = failed_logins.get(user, [])
        for pev in pev_list:
            lookback_start = _ts(pev.timestamp) - PRIV_ESC_LOOKBACK_SECS
            preceding = [
                fl for fl in fl_list
                if lookback_start <= _ts(fl.timestamp) < _ts(pev.timestamp)
            ]
            if preceding:
                all_supporting = [pev] + preceding
                ts_start = min(e.timestamp for e in all_supporting)
                ts_end = max(e.timestamp for e in all_supporting)
                fail_count = len(preceding)
                alerts.append(ThreatAlert(
                    alert_id=_next_alert_id(),
                    rule_id="R003",
                    rule_name="Privilege Escalation",
                    severity="high",
                    source_ip=pev.source_ip,
                    timestamp=pev.timestamp,
                    description=(
                        f"User '{user}' executed '{pev.action}' after "
                        f"{fail_count} failed logins in preceding "
                        f"{PRIV_ESC_LOOKBACK_SECS // 60} min"
                    ),
                    supporting_event_ids=[e.event_id for e in all_supporting],
                    detection_reason=(
                        f"User '{user}' executed '{pev.action}' after "
                        f"{fail_count} failed logins in preceding "
                        f"{PRIV_ESC_LOOKBACK_SECS // 60} min"
                    ),
                    affected_entities=_affected_entities(all_supporting),
                    first_seen=ts_start,
                    last_seen=ts_end,
                ))
                # Only fire once per priv-esc event
                break

    # De-duplicate: keep at most one R003 per (user, priv_action) pair
    seen: set[tuple[str, str]] = set()
    deduped: list[ThreatAlert] = []
    for a in alerts:
        # Use description as dedup key
        key = (a.source_ip, a.description)
        if key not in seen:
            seen.add(key)
            deduped.append(a)
    return deduped


# ---------------------------------------------------------------------------
# R004 — Lateral Movement
# ---------------------------------------------------------------------------

_LATERAL_ACTIONS = {"ssh_login", "login_attempt", "rdp_login", "smb_connect"}


def _r004_lateral_movement(events: list[LogEvent]) -> list[ThreatAlert]:
    """
    User authenticating to ≥ LATERAL_MOVEMENT_HOST_THRESHOLD distinct
    hostnames within LATERAL_MOVEMENT_WINDOW_SECS.
    """
    lat_evs: dict[str, list[LogEvent]] = defaultdict(list)
    for ev in events:
        if ev.action in _LATERAL_ACTIONS and ev.user and ev.hostname:
            lat_evs[ev.user].append(ev)

    alerts: list[ThreatAlert] = []
    for user, evs in lat_evs.items():
        sorted_evs = sorted(evs, key=lambda e: e.timestamp)
        # Sliding window — find max distinct hostnames
        best_window, best_hosts = _max_host_window(
            sorted_evs, LATERAL_MOVEMENT_WINDOW_SECS
        )
        if len(best_hosts) >= LATERAL_MOVEMENT_HOST_THRESHOLD:
            ts_start = best_window[0].timestamp
            ts_end = best_window[-1].timestamp
            host_count = len(best_hosts)
            # representative source IP
            src_ip = best_window[0].source_ip
            alerts.append(ThreatAlert(
                alert_id=_next_alert_id(),
                rule_id="R004",
                rule_name="Lateral Movement",
                severity="high",
                source_ip=src_ip,
                timestamp=ts_start,
                description=(
                    f"User '{user}' authenticated to {host_count} distinct "
                    f"hosts within {LATERAL_MOVEMENT_WINDOW_SECS // 60} min"
                ),
                supporting_event_ids=[e.event_id for e in best_window],
                detection_reason=(
                    f"User '{user}' authenticated to {host_count} distinct "
                    f"hosts within {LATERAL_MOVEMENT_WINDOW_SECS // 60} min"
                ),
                affected_entities=_affected_entities(best_window),
                first_seen=ts_start,
                last_seen=ts_end,
            ))
    return alerts


def _max_host_window(
    sorted_evs: list[LogEvent], window_secs: int
) -> tuple[list[LogEvent], set[str]]:
    """Return (window_events, distinct_hostnames) for the best window."""
    best_window: list[LogEvent] = []
    best_hosts: set[str] = set()
    left = 0
    for right in range(len(sorted_evs)):
        while (_ts(sorted_evs[right].timestamp) - _ts(sorted_evs[left].timestamp)
               > window_secs):
            left += 1
        window = sorted_evs[left:right + 1]
        hosts = {e.hostname for e in window if e.hostname}
        if len(hosts) > len(best_hosts):
            best_hosts = hosts
            best_window = window
    return best_window, best_hosts


# ---------------------------------------------------------------------------
# R005 — Data Exfiltration
# ---------------------------------------------------------------------------

_EXFIL_ACTIONS = {"file_read", "file_copy", "scp", "ftp_put", "s3_upload"}


def _r005_data_exfiltration(events: list[LogEvent]) -> list[ThreatAlert]:
    """
    For each IP+user combination, sum bytes and file_access_count over
    EXFIL_WINDOW_SECS.  Fire if total_bytes > threshold OR total_files > threshold.
    """
    exfil_evs: dict[tuple[str, str], list[LogEvent]] = defaultdict(list)
    for ev in events:
        if ev.action in _EXFIL_ACTIONS:
            key = (ev.source_ip, ev.user or "")
            exfil_evs[key].append(ev)

    alerts: list[ThreatAlert] = []
    for (src_ip, user), evs in exfil_evs.items():
        sorted_evs = sorted(evs, key=lambda e: e.timestamp)
        # Find the window with maximum bytes OR file count
        best_window, best_bytes, best_files = _max_exfil_window(
            sorted_evs, EXFIL_WINDOW_SECS
        )
        if best_bytes > EXFIL_BYTES_THRESHOLD or best_files > EXFIL_FILE_COUNT_THRESHOLD:
            ts_start = best_window[0].timestamp
            ts_end = best_window[-1].timestamp
            mb = best_bytes / (1024 * 1024)
            user_label = user or "unknown"
            alerts.append(ThreatAlert(
                alert_id=_next_alert_id(),
                rule_id="R005",
                rule_name="Data Exfiltration",
                severity="critical",
                source_ip=src_ip,
                timestamp=ts_start,
                description=(
                    f"{mb:.0f}MB transferred and {best_files} files accessed "
                    f"by {user_label} within {EXFIL_WINDOW_SECS // 60} min"
                ),
                supporting_event_ids=[e.event_id for e in best_window],
                detection_reason=(
                    f"{mb:.0f}MB transferred and {best_files} files accessed "
                    f"by {user_label} within {EXFIL_WINDOW_SECS // 60} min"
                ),
                affected_entities=_affected_entities(best_window),
                first_seen=ts_start,
                last_seen=ts_end,
            ))
    return alerts


def _max_exfil_window(
    sorted_evs: list[LogEvent], window_secs: int
) -> tuple[list[LogEvent], int, int]:
    """Return (window_events, total_bytes, total_files) for the best window."""
    best_window: list[LogEvent] = sorted_evs
    best_bytes = sum(e.bytes_transferred or 0 for e in sorted_evs)
    best_files = sum(e.file_access_count or 0 for e in sorted_evs)

    left = 0
    for right in range(len(sorted_evs)):
        while (_ts(sorted_evs[right].timestamp) - _ts(sorted_evs[left].timestamp)
               > window_secs):
            left += 1
        window = sorted_evs[left:right + 1]
        total_bytes = sum(e.bytes_transferred or 0 for e in window)
        total_files = sum(e.file_access_count or 0 for e in window)
        if total_bytes > best_bytes or total_files > best_files:
            best_bytes = total_bytes
            best_files = total_files
            best_window = window
    return best_window, best_bytes, best_files


# ---------------------------------------------------------------------------
# R006 — Suspicious Login
# ---------------------------------------------------------------------------

def _r006_suspicious_login(
    events: list[LogEvent],
    attacker_ips: set[str],
) -> list[ThreatAlert]:
    """
    Detect suspicious successful logins:
      - success from an IP that also had failures (success after brute force)
      - success from known attacker IP (triggered R001 or R002)
      - off-hours success (hour < 6 or > 22)
    """
    # Group failures by (ip, user)
    failure_map: dict[tuple[str, str], list[LogEvent]] = defaultdict(list)
    for ev in events:
        if ev.action == "login_attempt" and ev.status == "failure":
            failure_map[(ev.source_ip, ev.user or "")].append(ev)

    alerts: list[ThreatAlert] = []
    for ev in events:
        if ev.action != "login_attempt" or ev.status != "success":
            continue

        reasons: list[str] = []
        related_failures: list[LogEvent] = []

        # Check 1: success after prior failures from same IP+user
        key = (ev.source_ip, ev.user or "")
        failures = failure_map.get(key, [])
        pre_failures = [f for f in failures if f.timestamp < ev.timestamp]
        if pre_failures:
            reasons.append(
                f"Successful login after {len(pre_failures)} failed attempts"
            )
            related_failures = pre_failures

        # Check 2: known attacker IP
        if ev.source_ip in attacker_ips:
            reasons.append(
                f"Successful login from known attacker IP {ev.source_ip}"
            )

        # Check 3: off-hours
        hour = ev.timestamp.hour
        if hour < 6 or hour > 22:
            reasons.append(
                f"Off-hours login at {ev.timestamp.strftime('%H:%M')} UTC"
            )

        if reasons:
            all_evs = [ev] + related_failures
            ts_start = min(e.timestamp for e in all_evs)
            ts_end = max(e.timestamp for e in all_evs)
            alerts.append(ThreatAlert(
                alert_id=_next_alert_id(),
                rule_id="R006",
                rule_name="Suspicious Login",
                severity="high",
                source_ip=ev.source_ip,
                timestamp=ev.timestamp,
                description="; ".join(reasons),
                supporting_event_ids=[e.event_id for e in all_evs],
                detection_reason="; ".join(reasons),
                affected_entities=_affected_entities(all_evs),
                first_seen=ts_start,
                last_seen=ts_end,
            ))
    return alerts


# ---------------------------------------------------------------------------
# Main entry point
# ---------------------------------------------------------------------------

def run_detection(events: list[LogEvent]) -> list[ThreatAlert]:
    """Run all 6 detection rules and return a combined list of ThreatAlerts."""
    # Reset alert counter for determinism per call
    global _alert_counter
    _alert_counter = itertools.count(1)

    alerts: list[ThreatAlert] = []

    r001 = _r001_brute_force(events)
    alerts.extend(r001)

    r002 = _r002_port_scan(events)
    alerts.extend(r002)

    # Build attacker IP set from R001 + R002 for R006
    attacker_ips = {a.source_ip for a in r001 + r002}

    r003 = _r003_privilege_escalation(events, r001)
    alerts.extend(r003)

    r004 = _r004_lateral_movement(events)
    alerts.extend(r004)

    r005 = _r005_data_exfiltration(events)
    alerts.extend(r005)

    r006 = _r006_suspicious_login(events, attacker_ips)
    alerts.extend(r006)

    # Validate: ensure all event IDs exist
    valid_ids = {e.event_id for e in events}
    for alert in alerts:
        alert.supporting_event_ids = [
            eid for eid in alert.supporting_event_ids if eid in valid_ids
        ]

    return alerts
