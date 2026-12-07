#!/usr/bin/env python3
"""Windows Security event analyzer - detects suspicious activity in exported event XML."""
import argparse
import re
import xml.etree.ElementTree as ET
from collections import Counter, defaultdict
from datetime import datetime

NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"


def parse_events(path):
    """Parse events exported with wevtutil/PowerShell into a list of dicts, sorted by time."""
    with open(path, encoding="utf-8-sig", errors="replace") as f:
        text = f.read()
    # wevtutil output has many <Event> elements and no common root, so add one
    text = re.sub(r"<\?xml[^>]*\?>", "", text)
    root = ET.fromstring(f"<Events>{text}</Events>")

    events = []
    for event in root.iter(f"{NS}Event"):
        system = event.find(f"{NS}System")
        created = system.find(f"{NS}TimeCreated").get("SystemTime")

        fields = {}
        for data in event.iter(f"{NS}Data"):
            name = data.get("Name")
            if name:
                fields[name] = (data.text or "").strip()
        user_data = event.find(f"{NS}UserData")
        if user_data is not None:
            for elem in user_data.iter():
                tag = elem.tag.rpartition("}")[2]
                if elem.text and elem.text.strip():
                    fields[tag] = elem.text.strip()

        events.append({
            "id": system.findtext(f"{NS}EventID"),
            "time": datetime.strptime(created[:19], "%Y-%m-%dT%H:%M:%S"),
            "computer": system.findtext(f"{NS}Computer"),
            "fields": fields,
        })

    events.sort(key=lambda e: e["time"])
    return events

IGNORED_IPS = {"", "-", "::1", "127.0.0.1"}


def find_brute_force(events, threshold):
    """Return {ip: [(time, user), ...]} for IPs with >= threshold failed logons (4625)."""
    failures = defaultdict(list)
    for e in events:
        if e["id"] == "4625":
            ip = e["fields"].get("IpAddress", "")
            if ip not in IGNORED_IPS:
                failures[ip].append((e["time"], e["fields"].get("TargetUserName", "?")))
    return {ip: f for ip, f in failures.items() if len(f) >= threshold}

def find_success_after_failures(events, brute_force):
    """Successful logons (4624) from a brute-forcing IP that happened after its first failure."""
    hits = []
    for e in events:
        if e["id"] != "4624":
            continue
        ip = e["fields"].get("IpAddress", "")
        if ip in brute_force and e["time"] > brute_force[ip][0][0]:
            hits.append(e)
    return hits

PRIVILEGED_GROUPS = {"administrators", "domain admins", "enterprise admins", "schema admins"}
GROUP_ADD_IDS = {"4728", "4732", "4756"}


def find_suspicious_changes(events):
    """Return (time, severity, description) for account creation, privilege changes and log clearing."""
    findings = []
    for e in events:
        f = e["fields"]
        if e["id"] == "4720":
            findings.append((e["time"], "MEDIUM",
                             f"User account created: {f.get('TargetUserName')} by {f.get('SubjectUserName')}"))
        elif e["id"] in GROUP_ADD_IDS and f.get("TargetUserName", "").lower() in PRIVILEGED_GROUPS:
            findings.append((e["time"], "HIGH",
                             f"Member {f.get('MemberSid')} added to {f.get('TargetUserName')} by {f.get('SubjectUserName')}"))
        elif e["id"] == "1102":
            findings.append((e["time"], "HIGH",
                             f"Security audit log cleared by {f.get('SubjectUserName')}"))
    return findings

def main():
    parser = argparse.ArgumentParser(description="Analyze exported Windows Security events.")
    parser.add_argument("xmlfile", help="path to exported events (XML)")
    parser.add_argument("-t", "--threshold", type=int, default=5,
                        help="failed logons to flag an IP (default: 5)")
    args = parser.parse_args()

    events = parse_events(args.xmlfile)
    findings = []

    brute_force = find_brute_force(events, args.threshold)
    for ip, failures in brute_force.items():
        users = ", ".join(sorted({user for _, user in failures}))
        findings.append((failures[0][0], "MEDIUM",
                         f"Brute force: {len(failures)} failed logons from {ip} (users tried: {users})"))

    for e in find_success_after_failures(events, brute_force):
        f = e["fields"]
        findings.append((e["time"], "HIGH",
                         f"Successful logon (type {f.get('LogonType', '?')}) for '{f.get('TargetUserName')}' "
                         f"from {f.get('IpAddress')} after failed attempts - possible compromise"))

    findings += find_suspicious_changes(events)
    findings.sort(key=lambda x: x[0])

    counts = ", ".join(f"{k}: {v}" for k, v in Counter(e["id"] for e in events).most_common())
    print("=== Windows Security log analysis ===")
    print(f"Events parsed: {len(events)} ({counts})")
    print(f"\nFindings ({len(findings)}):")
    if not findings:
        print("  none")
    for time, severity, text in findings:
        print(f"  {time:%H:%M:%S}  {severity:<6} {text}")


if __name__ == "__main__":
    main()