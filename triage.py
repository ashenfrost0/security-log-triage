"""Analyze normalized authentication logs without accessing live systems."""

import argparse
from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import ipaddress
import json
from pathlib import Path
from typing import Iterable


@dataclass(frozen=True)
class Event:
    event_id: str
    time: datetime
    source_ip: str
    account: str
    outcome: str


@dataclass(frozen=True)
class Rules:
    window_minutes: int = 10
    failures_per_account: int = 5
    accounts_per_source: int = 5
    failures_before_success: int = 3


def parse_event(row: dict) -> Event:
    required = ("event_id", "timestamp", "source_ip", "account", "outcome")
    if not isinstance(row, dict) or any(
        not isinstance(row.get(key), str) or not row[key].strip() for key in required
    ):
        raise ValueError("every event requires five nonempty string fields")
    time = datetime.fromisoformat(row["timestamp"].replace("Z", "+00:00"))
    if time.tzinfo is None:
        raise ValueError("timestamp requires a UTC offset")
    outcome = row["outcome"].strip().lower()
    if outcome not in {"success", "failure"}:
        raise ValueError("outcome must be success or failure")
    return Event(
        row["event_id"].strip(), time.astimezone(timezone.utc),
        str(ipaddress.ip_address(row["source_ip"])), row["account"].strip().casefold(), outcome,
    )


def load_events(lines: Iterable[str]) -> list[Event]:
    events = {}
    for number, line in enumerate(lines, 1):
        if not line.strip():
            continue
        try:
            event = parse_event(json.loads(line))
            if event.event_id in events and events[event.event_id] != event:
                raise ValueError("an event ID was reused with different contents")
            events[event.event_id] = event
        except ValueError as error:
            raise ValueError(f"line {number}: {error}") from error
    return sorted(events.values(), key=lambda event: (event.time, event.event_id))


def detect(events: list[Event], rules: Rules = Rules()) -> dict:
    if min(rules.window_minutes, rules.failures_per_account,
           rules.accounts_per_source, rules.failures_before_success) < 1:
        raise ValueError("rule thresholds and the time window must be positive")
    window = timedelta(minutes=rules.window_minutes)
    sources = defaultdict(list)
    for event in events:
        sources[event.source_ip].append(event)
    alerts = []
    for address, stream in sorted(sources.items()):
        failures = []
        first = 0
        counts = Counter()
        active = set()
        for event in sorted(stream, key=lambda item: (item.time, item.event_id)):
            while first < len(failures) and failures[first].time < event.time - window:
                expired = failures[first]
                first += 1
                counts[expired.account] -= 1
                if counts[expired.account] == 0:
                    del counts[expired.account]
            if len(counts) < rules.accounts_per_source:
                active.discard(("multiple_accounts", ""))
            if counts[event.account] < rules.failures_per_account:
                active.discard(("repeated_failures", event.account))
            if event.outcome == "failure":
                failures.append(event)
                counts[event.account] += 1
                candidates = []
                if len(counts) >= rules.accounts_per_source:
                    candidates.append(("multiple_accounts", "", "medium"))
                if counts[event.account] >= rules.failures_per_account:
                    candidates.append(("repeated_failures", event.account, "medium"))
            else:
                candidates = []
                if counts[event.account] >= rules.failures_before_success:
                    candidates.append(("success_after_failures", event.account, "high"))
            for rule, account, severity in candidates:
                key = (rule, account)
                if key in active and rule != "success_after_failures":
                    continue
                evidence = [
                    failure.event_id for failure in failures[first:]
                    if not account or failure.account == account
                ]
                if event.outcome == "success":
                    evidence.append(event.event_id)
                alerts.append({
                    "rule": rule, "severity": severity, "source_ip": address,
                    "account": account or None, "observed_at": event.time.isoformat(),
                    "distinct_failed_accounts": len(counts), "evidence_event_ids": evidence,
                })
                active.add(key)
    alerts.sort(key=lambda item: (item["observed_at"], item["source_ip"], item["rule"]))
    return {
        "events_analyzed": len(events),
        "alert_counts": dict(Counter(alert["rule"] for alert in alerts)),
        "alerts": alerts,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("events", type=Path, help="normalized UTF-8 JSONL authentication events")
    parser.add_argument("--output", type=Path, help="optional output report path")
    parser.add_argument("--window-minutes", type=int, default=10)
    parser.add_argument("--failures-per-account", type=int, default=5)
    parser.add_argument("--accounts-per-source", type=int, default=5)
    parser.add_argument("--failures-before-success", type=int, default=3)
    args = parser.parse_args()
    try:
        with args.events.open(encoding="utf-8") as source:
            report = detect(load_events(source), Rules(
                args.window_minutes, args.failures_per_account, args.accounts_per_source,
                args.failures_before_success,
            ))
        output = json.dumps(report, indent=2) + "\n"
        if args.output:
            args.output.write_text(output, encoding="utf-8")
        else:
            print(output, end="")
    except (OSError, ValueError) as error:
        parser.exit(2, f"triage: {error}\n")


if __name__ == "__main__":
    main()
