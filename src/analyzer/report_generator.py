import os

import pandas as pd


def save_reports(alerts, output_dir="reports"):
    os.makedirs(output_dir, exist_ok=True)

    export = alerts.copy()
    export["timestamp"] = export["timestamp"].dt.strftime("%Y-%m-%dT%H:%M:%SZ")

    csv_path = os.path.join(output_dir, "security_alerts.csv")
    json_path = os.path.join(output_dir, "security_alerts.json")

    export.to_csv(csv_path, index=False)
    export.to_json(json_path, orient="records", indent=2)

    return csv_path, json_path