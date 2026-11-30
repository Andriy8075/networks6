"""One-shot Docker SDK + HTTP check for the lab1 route (no SSH)."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import docker
import requests

ROOT = Path(__file__).resolve().parents[1]
CONSOLE = ROOT / "evidence" / "console"
PROJECT = "code"
URL = "http://127.0.0.1:8080/"


def main():
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", line_buffering=True)

    client = docker.from_env()
    containers = []
    for container in client.containers.list(
        all=True, filters={"label": f"com.docker.compose.project={PROJECT}"}
    ):
        container.reload()
        containers.append(
            {
                "name": container.name,
                "service": container.labels.get("com.docker.compose.service", ""),
                "state": container.attrs["State"]["Status"],
                "id": container.id[:12],
            }
        )
    containers.sort(key=lambda row: (row["service"], row["name"]))
    try:
        response = requests.get(URL, timeout=50)
        http = {
            "status_code": response.status_code,
            "body": " ".join(response.text.split())[:200],
        }
    except requests.RequestException as exc:
        http = {"status_code": None, "error": str(exc)}

    payload = {
        "docker_engine": client.version().get("Version"),
        "sdk": docker.__version__,
        "containers": containers,
        "http": http,
    }
    text = json.dumps(payload, ensure_ascii=False, indent=2)
    print(text)
    CONSOLE.mkdir(parents=True, exist_ok=True)
    cwd = str(Path(__file__).resolve().parent)
    (CONSOLE / "02-check-sdk.txt").write_text(
        f"PS {cwd}> .\\.venv\\Scripts\\python.exe check_sdk.py\n{text}\n",
        encoding="utf-8",
    )
    client.close()
    return 0 if http.get("status_code") == 200 else 1


if __name__ == "__main__":
    raise SystemExit(main())
