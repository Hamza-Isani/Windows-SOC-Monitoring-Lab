import argparse
import csv
import os
import subprocess
import xml.etree.ElementTree as ET

NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}
QUERY = "*[System[(EventID=4624 or EventID=4625 or EventID=4740)]]"
FIELDS = ["timestamp", "event_id", "username", "source_ip", "logon_type", "computer"]
SKIP_NAMES = {"SYSTEM", "LOCAL SERVICE", "NETWORK SERVICE", "ANONYMOUS LOGON", "-"}
SKIP_PREFIXES = ("DWM-", "UMFD-")
LOCAL_IPS = {"", "-", "::1", "127.0.0.1"}


def export_xml(count):
    result = subprocess.run(
        [
            "wevtutil",
            "qe",
            "Security",
            f"/q:{QUERY}",
            f"/c:{count}",
            "/rd:true",
            "/f:xml",
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    if result.returncode != 0:
        message = result.stderr.strip() or "wevtutil failed"
        raise RuntimeError(f"{message} (run this from an administrator terminal)")
    return result.stdout


def data_value(event, name):
    node = event.find(f"e:EventData/e:Data[@Name='{name}']", NS)
    if node is not None and node.text:
        return node.text
    return ""


def parse_events(xml_text):
    root = ET.fromstring("<Events>" + xml_text + "</Events>")
    rows = []

    for event in root.findall("e:Event", NS):
        event_id = int(event.find("e:System/e:EventID", NS).text)
        created = event.find("e:System/e:TimeCreated", NS).get("SystemTime")
        computer = event.find("e:System/e:Computer", NS).text
        username = data_value(event, "TargetUserName")

        if not username or username.endswith("$"):
            continue
        if username.upper() in SKIP_NAMES or username.upper().startswith(SKIP_PREFIXES):
            continue

        if event_id == 4740:
            source_ip = data_value(event, "CallerComputerName")
            logon_type = ""
        else:
            source_ip = data_value(event, "IpAddress")
            logon_type = data_value(event, "LogonType")

        if source_ip in LOCAL_IPS:
            source_ip = "local"

        rows.append(
            {
                "timestamp": created[:19] + "Z",
                "event_id": event_id,
                "username": username,
                "source_ip": source_ip,
                "logon_type": logon_type,
                "computer": computer,
            }
        )

    return rows


def main():
    parser = argparse.ArgumentParser(description="Export Windows logon events to CSV")
    parser.add_argument("--count", type=int, default=2000)
    parser.add_argument("--output", default="raw_exports/windows_events.csv")
    args = parser.parse_args()

    rows = parse_events(export_xml(args.count))

    os.makedirs(os.path.dirname(args.output), exist_ok=True)
    with open(args.output, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=FIELDS)
        writer.writeheader()
        writer.writerows(rows)

    print(f"Events exported: {len(rows)}")
    for event_id in (4624, 4625, 4740):
        count = sum(1 for r in rows if r["event_id"] == event_id)
        print(f"  {event_id}: {count}")
    print(f"Saved to: {args.output}")


if __name__ == "__main__":
    main()