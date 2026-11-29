"""Find notable HTTP frames in lab6 PCAPs using tshark."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PCAPS = ROOT / "evidence" / "pcaps"
TABLES = ROOT / "evidence" / "tables"
CONSOLE = ROOT / "evidence" / "console"


def find_tshark() -> str:
    which = shutil.which("tshark")
    if which:
        return which
    candidate = Path(r"C:\Program Files\Wireshark\tshark.exe")
    if candidate.is_file():
        return str(candidate)
    raise SystemExit("tshark not found")


def run_tshark(pcap: Path, display_filter: str, fields: list[str], limit: int = 50) -> str:
    tshark = find_tshark()
    cmd = [
        tshark,
        "-r",
        str(pcap),
        "-Y",
        display_filter,
        "-T",
        "fields",
        "-E",
        "header=y",
        "-E",
        "separator=|",
    ]
    for field in fields:
        cmd.extend(["-e", field])
    if limit:
        cmd.extend(["-c", str(limit)])
    result = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace")
    body = result.stdout
    if result.returncode != 0 and not body:
        body = result.stderr
    return f"$ {' '.join(cmd)}\n{body}"


def summarize_pcap(pcap: Path) -> dict:
    if not pcap.is_file() or pcap.stat().st_size < 24:
        return {"file": pcap.name, "exists": pcap.is_file(), "size": pcap.stat().st_size if pcap.is_file() else 0}

    fields = [
        "frame.number",
        "frame.time_utc",
        "ip.src",
        "ip.dst",
        "tcp.srcport",
        "tcp.dstport",
        "http.request.method",
        "http.response.code",
        "http.content_type",
    ]
    http_all = run_tshark(pcap, "http", fields, limit=80)
    http_ok = run_tshark(pcap, "http.response.code == 200", fields, limit=20)
    http_err = run_tshark(
        pcap,
        "http.response.code >= 400",
        fields,
        limit=40,
    )
    tcp_syn = run_tshark(
        pcap,
        "tcp.port == 8080 && tcp.flags.syn==1 && tcp.flags.ack==0",
        ["frame.number", "frame.time_utc", "ip.src", "ip.dst", "tcp.dstport"],
        limit=20,
    )
    CONSOLE.mkdir(parents=True, exist_ok=True)
    (CONSOLE / f"pcap-{pcap.stem}-http.txt").write_text(http_all, encoding="utf-8")
    (CONSOLE / f"pcap-{pcap.stem}-http-200.txt").write_text(http_ok, encoding="utf-8")
    (CONSOLE / f"pcap-{pcap.stem}-http-err.txt").write_text(http_err, encoding="utf-8")
    (CONSOLE / f"pcap-{pcap.stem}-syn.txt").write_text(tcp_syn, encoding="utf-8")

    def first_frames(text: str, n: int = 5) -> list[dict]:
        lines = [line for line in text.splitlines() if line and not line.startswith("$") and "frame.number" not in line]
        rows = []
        for line in lines[:n]:
            parts = line.split("|")
            if len(parts) >= 2:
                rows.append({"frame": parts[0], "time_utc": parts[1] if len(parts) > 1 else "", "raw": line})
        return rows

    return {
        "file": pcap.name,
        "size": pcap.stat().st_size,
        "http_200_samples": first_frames(http_ok),
        "http_error_samples": first_frames(http_err),
        "syn_samples": first_frames(tcp_syn),
    }


def main():
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", line_buffering=True)

    TABLES.mkdir(parents=True, exist_ok=True)
    report = {}
    for name in ("lab6_host.pcap", "lab6_frontend.pcap", "lab6_backend.pcap"):
        report[name] = summarize_pcap(PCAPS / name)
        print(f"Analyzed {name}: size={report[name].get('size')}")

    # Redis RESP rough filter on backend (tcp 6379 payload)
    backend = PCAPS / "lab6_backend.pcap"
    if backend.is_file() and backend.stat().st_size > 24:
        redis_out = run_tshark(
            backend,
            "tcp.port == 6379",
            ["frame.number", "frame.time_utc", "ip.src", "ip.dst", "tcp.len"],
            limit=40,
        )
        (CONSOLE / "pcap-lab6_backend-redis.txt").write_text(redis_out, encoding="utf-8")
        report["lab6_backend.pcap"]["redis_sample"] = redis_out.splitlines()[:15]

    out = TABLES / "pcap_frames.json"
    out.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"Wrote {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
