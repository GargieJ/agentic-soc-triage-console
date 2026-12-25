
import json
import random
import uuid

from datetime import datetime, timedelta, timezone
from pathlib import Path

random.seed(42)

OUTPUT_DIR = Path("data/raw")
OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

NORMAL_EVENTS_PER_PLATFORM = 9995

USERS = ["admin", "alice", "bob", "charlie", "david", "service"]

INTERNAL_IPS = [
    "192.168.1.10",
    "192.168.1.11",
    "192.168.1.15",
    "10.0.0.5",
]

EXTERNAL_IPS = [
    "203.0.113.45",
    "198.51.100.23",
    "192.0.2.78",
]

BASE_TIME = datetime.now(timezone.utc) - timedelta(days=1)

events = []


def create_event(
    platform,
    event_type,
    username,
    source_ip,
    message,
    timestamp,
    incident_id=None,
    extra=None,
    raw_log=None,
):
    event = {
        "event_id": str(uuid.uuid4()),
        "timestamp": timestamp.isoformat(),
        "platform": platform,
        "event_type": event_type,
        "username": username,
        "source_ip": source_ip,
        "message": message,
        "severity": "info",
        "incident_id": incident_id,  # Evaluation metadata only
        "extra": extra or {},
        "raw_log": raw_log or message,
    }

    events.append(event)


# --------------------------------------------------
# 1. NORMAL LINUX EVENTS
# --------------------------------------------------

linux_event_types = [
    "ssh_login_success",
    "ssh_login_failed",
    "sudo_command",
    "session_open",
]

for i in range(NORMAL_EVENTS_PER_PLATFORM):
    timestamp = BASE_TIME + timedelta(
        seconds=random.randint(0, 86400)
    )

    username = random.choice(USERS)
    source_ip = random.choice(INTERNAL_IPS)
    event_type = random.choice(linux_event_types)

    if event_type == "ssh_login_failed":
        message = (
            f"Failed password for {username} "
            f"from {source_ip}"
        )
    elif event_type == "ssh_login_success":
        message = (
            f"Accepted password for {username} "
            f"from {source_ip}"
        )
    elif event_type == "sudo_command":
        message = f"{username} executed a sudo command"
    else:
        message = f"Session opened for user {username}"

    raw_log = (
        f"Dec 25 10:30:00 office-linux sshd[1234]: "
        f"{message}"
    )

    create_event(
        "linux",
        event_type,
        username,
        source_ip,
        message,
        timestamp,
        raw_log=raw_log,
    )


# --------------------------------------------------
# 2. NORMAL WINDOWS EVENTS
# --------------------------------------------------

windows_event_types = [
    "4624",
    "4634",
    "4688",
    "4672",
]

for i in range(NORMAL_EVENTS_PER_PLATFORM):
    timestamp = BASE_TIME + timedelta(
        seconds=random.randint(0, 86400)
    )

    username = random.choice(USERS)
    source_ip = random.choice(INTERNAL_IPS)
    event_type = random.choice(windows_event_types)

    message = (
        f"Windows Security Event {event_type}: "
        f"user={username}, source={source_ip}"
    )

    raw_event = {
        "EventID": event_type,
        "Computer": "OFFICE-PC-01",
        "TimeCreated": timestamp.isoformat(),
        "TargetUserName": username,
        "IpAddress": source_ip,
        "Message": message,
    }

    create_event(
        "windows",
        event_type,
        username,
        source_ip,
        message,
        timestamp,
        extra={"raw_event": raw_event},
        raw_log=json.dumps(raw_event),
    )


# --------------------------------------------------
# 3. INCIDENT 1: BRUTE FORCE FOLLOWED BY SUCCESS
# --------------------------------------------------

incident_id = "INC-001"
attack_ip = "203.0.113.45"
attack_user = "admin"

incident_time = BASE_TIME + timedelta(hours=5)

for i in range(6):
    timestamp = incident_time + timedelta(minutes=i)

    message = (
        f"Failed password for {attack_user} "
        f"from {attack_ip}"
    )

    create_event(
        "linux",
        "ssh_login_failed",
        attack_user,
        attack_ip,
        message,
        timestamp,
        incident_id=incident_id,
        raw_log=(
            f"Dec 25 05:0{i}:00 office-linux "
            f"sshd[2200]: {message}"
        ),
    )

timestamp = incident_time + timedelta(minutes=7)

message = (
    f"Accepted password for {attack_user} "
    f"from {attack_ip}"
)

create_event(
    "linux",
    "ssh_login_success",
    attack_user,
    attack_ip,
    message,
    timestamp,
    incident_id=incident_id,
    raw_log=(
        f"Dec 25 05:07:00 office-linux "
        f"sshd[2200]: {message}"
    ),
)


# --------------------------------------------------
# 4. INCIDENT 2: NEW ADMINISTRATOR ACCOUNT
# --------------------------------------------------

incident_id = "INC-002"

timestamp = BASE_TIME + timedelta(hours=10)

message = "New account created: backup_admin"

raw_event = {
    "EventID": "4720",
    "Computer": "OFFICE-PC-01",
    "TimeCreated": timestamp.isoformat(),
    "SubjectUserName": "unknown_user",
    "TargetUserName": "backup_admin",
    "Message": message,
}

create_event(
    "windows",
    "4720",
    "unknown_user",
    "192.168.1.10",
    message,
    timestamp,
    incident_id=incident_id,
    extra={"raw_event": raw_event},
    raw_log=json.dumps(raw_event),
)

timestamp = BASE_TIME + timedelta(hours=10, minutes=2)

message = (
    "backup_admin added to Administrators group"
)

raw_event = {
    "EventID": "4732",
    "Computer": "OFFICE-PC-01",
    "TimeCreated": timestamp.isoformat(),
    "SubjectUserName": "unknown_user",
    "TargetUserName": "backup_admin",
    "GroupName": "Administrators",
    "Message": message,
}

create_event(
    "windows",
    "4732",
    "unknown_user",
    "192.168.1.10",
    message,
    timestamp,
    incident_id=incident_id,
    extra={"raw_event": raw_event},
    raw_log=json.dumps(raw_event),
)


# --------------------------------------------------
# 5. INCIDENT 3: SUSPICIOUS POWERSHELL EXECUTION
# --------------------------------------------------

incident_id = "INC-003"

timestamp = BASE_TIME + timedelta(hours=15)

command = (
    "powershell.exe -EncodedCommand suspicious_payload"
)

message = f"Process created: {command}"

raw_event = {
    "EventID": "4688",
    "Computer": "OFFICE-PC-01",
    "TimeCreated": timestamp.isoformat(),
    "SubjectUserName": "alice",
    "NewProcessName": "powershell.exe",
    "CommandLine": command,
    "Message": message,
}

create_event(
    "windows",
    "4688",
    "alice",
    "192.168.1.15",
    message,
    timestamp,
    incident_id=incident_id,
    extra={
        "raw_event": raw_event,
        "process_name": "powershell.exe",
        "command_line": command,
    },
    raw_log=json.dumps(raw_event),
)


# --------------------------------------------------
# 6. SHUFFLE AND SAVE
# --------------------------------------------------

random.shuffle(events)

jsonl_path = OUTPUT_DIR / "synthetic_events.jsonl"
json_path = OUTPUT_DIR / "synthetic_events.json"

with open(jsonl_path, "w", encoding="utf-8") as file:
    for event in events:
        file.write(json.dumps(event) + "\n")

with open(json_path, "w", encoding="utf-8") as file:
    json.dump(events, file, indent=2)


# --------------------------------------------------
# 7. VALIDATION SUMMARY
# --------------------------------------------------

linux_count = sum(
    event["platform"] == "linux" for event in events
)

windows_count = sum(
    event["platform"] == "windows" for event in events
)

incident_counts = {}

for event in events:
    if event["incident_id"]:
        incident_counts[event["incident_id"]] = (
            incident_counts.get(event["incident_id"], 0) + 1
        )

print("=" * 55)
print("SYNTHETIC EVENT GENERATION COMPLETE")
print("=" * 55)

print(f"Total events: {len(events)}")
print(f"Linux events: {linux_count}")
print(f"Windows events: {windows_count}")
print(f"Normal events: {len(events) - 10}")
print(f"Planted incident events: {sum(incident_counts.values())}")

print("\nIncident breakdown:")

for incident, count in sorted(incident_counts.items()):
    print(f"{incident}: {count} events")

print("\nOutput files:")
print(jsonl_path)
print(json_path)

assert len(events) == 20000
assert linux_count == 10002
assert windows_count == 9998
assert incident_counts == {
    "INC-001": 7,
    "INC-002": 2,
    "INC-003": 1,
}

print("\nAll dataset validation checks passed.")




