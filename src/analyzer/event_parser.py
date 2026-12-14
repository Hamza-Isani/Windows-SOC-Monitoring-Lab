import pandas as pd

REQUIRED_COLUMNS = [
    "timestamp",
    "event_id",
    "username",
    "source_ip",
    "logon_type",
    "computer",
]


def load_events(csv_path):
    events = pd.read_csv(csv_path)

    missing = [c for c in REQUIRED_COLUMNS if c not in events.columns]
    if missing:
        raise ValueError(f"Missing required columns: {', '.join(missing)}")

    events = events[REQUIRED_COLUMNS].copy()
    events["timestamp"] = pd.to_datetime(events["timestamp"], utc=True)
    events["event_id"] = events["event_id"].astype(int)
    events["logon_type"] = events["logon_type"].astype("Int64")

    return events.sort_values("timestamp").reset_index(drop=True)