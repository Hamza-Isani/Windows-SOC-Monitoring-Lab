import pandas as pd

LOCAL_TZ = "Africa/Johannesburg"
BRUTE_FORCE_THRESHOLD = 5
BRUTE_FORCE_WINDOW = pd.Timedelta(minutes=10)
SPRAY_USER_THRESHOLD = 5
SPRAY_WINDOW = pd.Timedelta(minutes=10)
SUCCESS_LOOKBACK = pd.Timedelta(minutes=30)
WORK_START_HOUR = 8
WORK_END_HOUR = 18

ALERT_COLUMNS = [
    "timestamp",
    "rule",
    "severity",
    "username",
    "source_ip",
    "computer",
    "details",
]


def make_alert(rule, severity, timestamp, username, source_ip, computer, details):
    return {
        "timestamp": timestamp,
        "rule": rule,
        "severity": severity,
        "username": username,
        "source_ip": source_ip,
        "computer": computer,
        "details": details,
    }


def detect_brute_force(events):
    alerts = []
    failures = events[events["event_id"] == 4625]

    for (username, source_ip), group in failures.groupby(["username", "source_ip"]):
        times = list(group["timestamp"])
        for i in range(len(times) - BRUTE_FORCE_THRESHOLD + 1):
            if times[i + BRUTE_FORCE_THRESHOLD - 1] - times[i] <= BRUTE_FORCE_WINDOW:
                count = sum(1 for t in times[i:] if t - times[i] <= BRUTE_FORCE_WINDOW)
                alerts.append(
                    make_alert(
                        "BRUTE_FORCE",
                        "HIGH",
                        times[i + BRUTE_FORCE_THRESHOLD - 1],
                        username,
                        source_ip,
                        group.iloc[0]["computer"],
                        f"{count} failed logins within 10 minutes",
                    )
                )
                break

    return alerts


def detect_lockouts(events):
    alerts = []
    lockouts = events[events["event_id"] == 4740]

    for _, row in lockouts.iterrows():
        alerts.append(
            make_alert(
                "ACCOUNT_LOCKOUT",
                "MEDIUM",
                row["timestamp"],
                row["username"],
                row["source_ip"],
                row["computer"],
                "Account was locked out",
            )
        )

    return alerts


def detect_success_after_failures(events):
    alerts = []
    failures = events[events["event_id"] == 4625]
    successes = events[events["event_id"] == 4624]

    for _, success in successes.iterrows():
        prior = failures[
            (failures["username"] == success["username"])
            & (failures["source_ip"] == success["source_ip"])
            & (failures["timestamp"] < success["timestamp"])
            & (failures["timestamp"] >= success["timestamp"] - SUCCESS_LOOKBACK)
        ]
        if len(prior) >= BRUTE_FORCE_THRESHOLD:
            alerts.append(
                make_alert(
                    "SUCCESS_AFTER_FAILURES",
                    "MEDIUM",
                    success["timestamp"],
                    success["username"],
                    success["source_ip"],
                    success["computer"],
                    f"Successful login after {len(prior)} failures in the previous 30 minutes",
                )
            )

    return alerts


def detect_password_spraying(events):
    alerts = []
    failures = events[events["event_id"] == 4625]

    for source_ip, group in failures.groupby("source_ip"):
        rows = group.reset_index(drop=True)
        for i in range(len(rows)):
            start = rows.loc[i, "timestamp"]
            window = rows[
                (rows["timestamp"] >= start) & (rows["timestamp"] <= start + SPRAY_WINDOW)
            ]
            user_count = window["username"].nunique()
            if user_count >= SPRAY_USER_THRESHOLD:
                alerts.append(
                    make_alert(
                        "PASSWORD_SPRAYING",
                        "HIGH",
                        window.iloc[-1]["timestamp"],
                        "multiple",
                        source_ip,
                        rows.loc[i, "computer"],
                        f"{user_count} different accounts failed from one IP within 10 minutes",
                    )
                )
                break

    return alerts


def detect_after_hours_logons(events):
    alerts = []
    logons = events[events["event_id"] == 4624]

    for _, row in logons.iterrows():
        local_time = row["timestamp"].tz_convert(LOCAL_TZ)
        if local_time.hour < WORK_START_HOUR or local_time.hour >= WORK_END_HOUR:
            alerts.append(
                make_alert(
                    "AFTER_HOURS_LOGON",
                    "MEDIUM",
                    row["timestamp"],
                    row["username"],
                    row["source_ip"],
                    row["computer"],
                    f"Successful login at {local_time.strftime('%H:%M')} local time",
                )
            )

    return alerts


def run_all_detections(events):
    alerts = []
    alerts += detect_brute_force(events)
    alerts += detect_lockouts(events)
    alerts += detect_success_after_failures(events)
    alerts += detect_password_spraying(events)
    alerts += detect_after_hours_logons(events)

    result = pd.DataFrame(alerts, columns=ALERT_COLUMNS)
    result = result.drop_duplicates()
    return result.sort_values("timestamp").reset_index(drop=True)