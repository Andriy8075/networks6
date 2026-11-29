"""Fetch Zabbix web scenario history for lab1-proxy around the experiment window."""

from __future__ import annotations

import csv
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

import requests

ROOT = Path(__file__).resolve().parents[1]
TABLES = ROOT / "evidence" / "tables"
DEFAULT_TOKEN = (
    ROOT.parent / "lab3" / "code" / "bootstrap" / "state" / "zabbix-api.token"
)
KEYS = [
    "web.test.rspcode[lab1-proxy,home]",
    "web.test.fail[lab1-proxy]",
    "web.test.time[lab1-proxy,home,resp]",
]


def load_env(path: Path) -> dict:
    values = {}
    if not path.is_file():
        return values
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        values[key.strip()] = value.strip().strip('"').strip("'")
    return values


def zbx(url: str, token: str, method: str, params: dict):
    payload = {"jsonrpc": "2.0", "method": method, "params": params, "id": 1}
    headers = {"Content-Type": "application/json-rpc", "Authorization": f"Bearer {token}"}
    response = requests.post(url, json=payload, headers=headers, timeout=30)
    response.raise_for_status()
    data = response.json()
    if "error" in data:
        raise RuntimeError(data["error"])
    return data["result"]


def parse_time(value: str) -> int:
    # Accept ISO with Z or offset
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    return int(datetime.fromisoformat(text).timestamp())


def main():
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", line_buffering=True)

    env = load_env(Path(__file__).resolve().parent / ".env")
    url = os.path.expandvars(env.get("ZABBIX_URL", "http://127.0.0.1:8081/api_jsonrpc.php"))
    token_path = Path(
        os.path.expandvars(env.get("ZABBIX_TOKEN_FILE", str(DEFAULT_TOKEN)))
    )
    if not token_path.is_file():
        raise SystemExit(f"Zabbix token not found: {token_path}")
    token = token_path.read_text(encoding="utf-8").strip()

    timeline_path = TABLES / "timeline.json"
    if timeline_path.is_file():
        timeline = json.loads(timeline_path.read_text(encoding="utf-8"))
        time_from = parse_time(timeline["started_at_utc"]) - 60
        time_till = parse_time(timeline.get("finished_at_utc", timeline["started_at_utc"])) + 60
    else:
        now = int(datetime.now(timezone.utc).timestamp())
        time_from = now - 3600
        time_till = now

    items = zbx(
        url,
        token,
        "item.get",
        {
            "search": {"key_": "web.test"},
            "output": ["itemid", "key_", "name", "value_type", "hostid"],
            "webitems": True,
            "limit": 100,
        },
    )
    wanted = {item["key_"]: item for item in items if item["key_"] in KEYS}
    if not wanted:
        raise SystemExit("No lab1-proxy web.test items found. Is bootstrap done?")

    rows = []
    for key, item in wanted.items():
        # value_type 3 = unsigned, 0 = float; history.get uses history type
        history_type = 0 if item["value_type"] == "0" else 3
        history = zbx(
            url,
            token,
            "history.get",
            {
                "history": history_type,
                "itemids": [item["itemid"]],
                "time_from": time_from,
                "time_till": time_till,
                "sortfield": "clock",
                "sortorder": "ASC",
                "output": "extend",
            },
        )
        for point in history:
            clock = int(point["clock"])
            rows.append(
                {
                    "key": key,
                    "name": item["name"],
                    "clock": clock,
                    "time_utc": datetime.fromtimestamp(clock, timezone.utc).strftime(
                        "%Y-%m-%dT%H:%M:%SZ"
                    ),
                    "value": point["value"],
                }
            )

    rows.sort(key=lambda row: (row["clock"], row["key"]))
    TABLES.mkdir(parents=True, exist_ok=True)
    csv_path = TABLES / "zabbix_history.csv"
    with csv_path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(
            handle, fieldnames=["time_utc", "clock", "key", "name", "value"]
        )
        writer.writeheader()
        writer.writerows(rows)

    summary_path = TABLES / "zabbix_history.json"
    summary_path.write_text(json.dumps(rows, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"Wrote {csv_path} ({len(rows)} points)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
