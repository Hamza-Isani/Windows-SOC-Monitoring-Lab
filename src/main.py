import argparse

from src.analyzer.detection_engine import run_all_detections
from src.analyzer.event_parser import load_events
from src.analyzer.report_generator import save_reports


def main():
    parser = argparse.ArgumentParser(description="Windows SOC event analyser")
    parser.add_argument("--input", default="sample_logs/windows_security_sample.csv")
    parser.add_argument("--output", default="reports")
    args = parser.parse_args()

    events = load_events(args.input)
    alerts = run_all_detections(events)
    csv_path, json_path = save_reports(alerts, args.output)

    print(f"Events processed: {len(events)}")
    print(f"Alerts generated: {len(alerts)}")
    for severity in ["HIGH", "MEDIUM"]:
        count = (alerts["severity"] == severity).sum()
        print(f"  {severity}: {count}")
    print(f"CSV report:  {csv_path}")
    print(f"JSON report: {json_path}")


if __name__ == "__main__":
    main()