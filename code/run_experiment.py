"""Lab6 experiment: baseline + stop proxy/app/db with Docker SDK, HTTP, PCAP."""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import docker
import requests

ROOT = Path(__file__).resolve().parents[1]
LAB1 = ROOT.parent / "lab1" / "code"
EVIDENCE = ROOT / "evidence"
TABLES = EVIDENCE / "tables"
PCAPS = EVIDENCE / "pcaps"
LOGS = EVIDENCE / "logs"
CONSOLE = EVIDENCE / "console"

VISIT_RE = re.compile(r"Visit count:\s*(\d+)", re.I)
HTTP_TIMEOUT = 5


def configure_stdio():
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", line_buffering=True)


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


def env_expand(value: str) -> str:
    return os.path.expandvars(value).strip()


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def local_now() -> str:
    return datetime.now().astimezone().isoformat(timespec="seconds")


def append_console(name: str, cwd: str, command: str, body: str):
    CONSOLE.mkdir(parents=True, exist_ok=True)
    path = CONSOLE / f"{name}.txt"
    block = f"{cwd}> {command}\n{body.rstrip()}\n\n"
    with path.open("a", encoding="utf-8") as handle:
        handle.write(block)


def http_check(url: str) -> dict:
    started = time.perf_counter()
    try:
        response = requests.get(url, timeout=HTTP_TIMEOUT)
        elapsed = time.perf_counter() - started
        body = " ".join(response.text.split())
        visit = None
        match = VISIT_RE.search(body)
        if match:
            visit = int(match.group(1))
        return {
            "ok": True,
            "status_code": response.status_code,
            "elapsed_seconds": round(elapsed, 3),
            "body": body[:200],
            "visit_count": visit,
            "error": None,
        }
    except requests.RequestException as exc:
        elapsed = time.perf_counter() - started
        return {
            "ok": False,
            "status_code": None,
            "elapsed_seconds": round(elapsed, 3),
            "body": None,
            "visit_count": None,
            "error": f"{type(exc).__name__}: {exc}",
        }


def list_project_containers(client, project: str):
    containers = client.containers.list(
        all=True,
        filters={"label": f"com.docker.compose.project={project}"},
    )
    rows = []
    for container in containers:
        container.reload()
        rows.append(
            {
                "id": container.id[:12],
                "name": container.name,
                "service": container.labels.get("com.docker.compose.service", ""),
                "state": container.attrs["State"]["Status"],
                "running": container.attrs["State"]["Running"],
            }
        )
    rows.sort(key=lambda row: (row["service"], row["name"]))
    return rows


def containers_by_service(client, project: str, service: str):
    return client.containers.list(
        all=True,
        filters={
            "label": [
                f"com.docker.compose.project={project}",
                f"com.docker.compose.service={service}",
            ]
        },
    )


def stop_service(client, project: str, service: str):
    stopped = []
    for container in containers_by_service(client, project, service):
        container.reload()
        if container.status == "running":
            container.stop(timeout=10)
            stopped.append(container.name)
        container.reload()
    return stopped


def start_service(service: str):
    cmd = ["docker", "compose", "up", "-d", service]
    result = subprocess.run(
        cmd,
        cwd=str(LAB1),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    append_console(
        f"compose-up-{service}",
        str(LAB1),
        " ".join(cmd),
        (result.stdout or "") + (result.stderr or ""),
    )
    return {
        "compose_code": result.returncode,
        "compose_out": result.stdout,
        "compose_err": result.stderr,
    }


def wait_healthy(url: str, require_visit: bool = True, timeout: int = 120) -> dict:
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        last = http_check(url)
        if last["ok"] and last["status_code"] == 200:
            if not require_visit or last["visit_count"] is not None:
                return last
        time.sleep(2)
    return last or http_check(url)


def find_tshark() -> str | None:
    which = shutil.which("tshark")
    if which:
        return which
    candidate = Path(r"C:\Program Files\Wireshark\tshark.exe")
    if candidate.is_file():
        return str(candidate)
    return None


def list_tshark_interfaces(tshark: str) -> str:
    result = subprocess.run(
        [tshark, "-D"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    return result.stdout or result.stderr


def pick_capture_interface(tshark: str) -> str:
    listing = list_tshark_interfaces(tshark)
    append_console("01-tshark-interfaces", str(Path.cwd()), f"{tshark} -D", listing)
    lower = listing.lower()
    for line in listing.splitlines():
        if "loopback" in line.lower() or "npcap_loopback" in line.lower():
            # format: "1. \\Device\\NPF_Loopback (Adapter for loopback traffic capture)"
            num = line.split(".", 1)[0].strip()
            if num.isdigit():
                return num
    # Fallback to first interface
    for line in listing.splitlines():
        num = line.split(".", 1)[0].strip()
        if num.isdigit():
            return num
    return "1"


def start_host_capture(pcap_path: Path) -> subprocess.Popen | None:
    tshark = find_tshark()
    if not tshark:
        print("WARNING: tshark not found; host PCAP skipped", file=sys.stderr)
        return None
    pcap_path.parent.mkdir(parents=True, exist_ok=True)
    iface = pick_capture_interface(tshark)
    cmd = [
        tshark,
        "-i",
        iface,
        "-f",
        "tcp port 8080",
        "-w",
        str(pcap_path),
        "-q",
    ]
    creationflags = 0
    if os.name == "nt":
        creationflags = subprocess.CREATE_NEW_PROCESS_GROUP
    proc = subprocess.Popen(
        cmd,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        creationflags=creationflags,
    )
    time.sleep(1.5)
    if proc.poll() is not None:
        err = (proc.stderr.read() or b"").decode("utf-8", "replace")
        print(f"WARNING: host capture failed: {err}", file=sys.stderr)
        append_console("01-capture-host-fail", str(Path.cwd()), " ".join(cmd), err)
        return None
    append_console("01-capture-host", str(Path.cwd()), " ".join(cmd), "tshark capture started")
    return proc


def stop_process(proc: subprocess.Popen | None):
    if proc is None or proc.poll() is not None:
        return
    try:
        if os.name == "nt":
            proc.send_signal(signal.CTRL_BREAK_EVENT)
        else:
            proc.send_signal(signal.SIGINT)
    except OSError:
        proc.terminate()
    try:
        proc.wait(timeout=15)
    except subprocess.TimeoutExpired:
        proc.kill()


def start_net_capture(client, network: str, pcap_name: str) -> str | None:
    name = f"lab6-cap-{network}"
    try:
        old = client.containers.get(name)
        old.remove(force=True)
    except docker.errors.NotFound:
        pass
    # Mount Windows path via Docker Desktop / host path
    host_pcaps = str(PCAPS.resolve())
    try:
        container = client.containers.run(
            "nicolaka/netshoot",
            command=f"tcpdump -i eth0 -w /out/{pcap_name} -U",
            name=name,
            network=network,
            volumes={host_pcaps: {"bind": "/out", "mode": "rw"}},
            detach=True,
            remove=False,
        )
        append_console(
            "01-capture-net",
            "docker SDK",
            f"run netshoot on {network} -> {pcap_name}",
            container.id,
        )
        return container.id
    except docker.errors.ImageNotFound:
        print(f"Pulling nicolaka/netshoot for {network} capture...", flush=True)
        client.images.pull("nicolaka/netshoot")
        return start_net_capture(client, network, pcap_name)
    except docker.errors.APIError as exc:
        print(f"WARNING: net capture on {network} failed: {exc}", file=sys.stderr)
        return None


def stop_net_capture(client, container_id: str | None, name: str | None = None):
    for target in (container_id, name):
        if not target:
            continue
        try:
            container = client.containers.get(target)
            container.stop(timeout=5)
            container.remove(force=True)
        except docker.errors.NotFound:
            pass
        except docker.errors.APIError:
            pass


def snapshot(client, project: str, url: str, label: str) -> dict:
    containers = list_project_containers(client, project)
    http = http_check(url)
    return {
        "label": label,
        "at_utc": utc_now(),
        "at_local": local_now(),
        "containers": containers,
        "http": http,
    }


def save_logs(client, project: str, tag: str):
    LOGS.mkdir(parents=True, exist_ok=True)
    for service in ("proxy", "app", "db"):
        for container in containers_by_service(client, project, service):
            try:
                text = container.logs(tail=80).decode("utf-8", "replace")
                (LOGS / f"{tag}_{service}_{container.name}.txt").write_text(text, encoding="utf-8")
            except docker.errors.APIError:
                pass


def parse_args():
    parser = argparse.ArgumentParser(description="Lab6 failure experiments")
    parser.add_argument("--skip-capture", action="store_true")
    parser.add_argument("--zabbix-wait", type=int, default=None)
    return parser.parse_args()


def main():
    configure_stdio()
    args = parse_args()
    env = load_env(Path(__file__).resolve().parent / ".env")
    project = env_expand(env.get("COMPOSE_PROJECT", "code"))
    proxy_url = env_expand(env.get("PROXY_URL", "http://127.0.0.1:8080/"))
    zabbix_wait = args.zabbix_wait
    if zabbix_wait is None:
        zabbix_wait = int(env_expand(env.get("ZABBIX_WAIT_SECONDS", "45")))

    for path in (TABLES, PCAPS, LOGS, CONSOLE):
        path.mkdir(parents=True, exist_ok=True)

    timeline = {
        "started_at_utc": utc_now(),
        "proxy_url": proxy_url,
        "project": project,
        "events": [],
        "stages": {},
    }

    client = docker.from_env()
    host_proc = None
    frontend_cap = None
    backend_cap = None

    try:
        if not args.skip_capture:
            host_proc = start_host_capture(PCAPS / "lab6_host.pcap")
            frontend_cap = start_net_capture(client, "frontend", "lab6_frontend.pcap")
            backend_cap = start_net_capture(client, "backend", "lab6_backend.pcap")
            timeline["events"].append({"at_utc": utc_now(), "event": "capture_started"})
            time.sleep(2)

        print("=== BASELINE ===", flush=True)
        base = snapshot(client, project, proxy_url, "baseline")
        timeline["stages"]["baseline"] = base
        timeline["events"].append({"at_utc": utc_now(), "event": "baseline", "http": base["http"]})
        append_console(
            "02-baseline",
            "lab6/code (Docker SDK)",
            "list containers + GET " + proxy_url,
            json.dumps(base, ensure_ascii=False, indent=2),
        )
        if not (base["http"]["ok"] and base["http"]["status_code"] == 200):
            raise RuntimeError(f"Baseline HTTP failed: {base['http']}")
        print(json.dumps(base["http"], ensure_ascii=False), flush=True)

        def run_failure(service: str, high_level_http: bool = False):
            print(f"=== FAILURE: {service} ===", flush=True)
            stop_at = utc_now()
            stopped = stop_service(client, project, service)
            timeline["events"].append(
                {"at_utc": stop_at, "event": f"stop_{service}", "stopped": stopped}
            )
            time.sleep(2)
            during = snapshot(client, project, proxy_url, f"{service}_down")
            high = {}
            if high_level_http:
                high["during_manual"] = http_check(proxy_url)
                high["during_manual_at_utc"] = utc_now()
                append_console(
                    "04-app-high-during",
                    f"PS {Path.cwd()}",
                    f"GET {proxy_url}",
                    json.dumps(high["during_manual"], ensure_ascii=False, indent=2),
                )
            print(f"Waiting {zabbix_wait}s for Zabbix poll window...", flush=True)
            time.sleep(zabbix_wait)
            during_late = snapshot(client, project, proxy_url, f"{service}_down_late")
            save_logs(client, project, f"during_{service}")

            start_at = utc_now()
            start_info = start_service(service)
            timeline["events"].append(
                {"at_utc": start_at, "event": f"start_{service}", "info": start_info}
            )
            recovered = wait_healthy(proxy_url, require_visit=True)
            after = snapshot(client, project, proxy_url, f"{service}_up")
            if high_level_http:
                high["after_manual"] = http_check(proxy_url)
                high["after_manual_at_utc"] = utc_now()
                append_console(
                    "04-app-high-after",
                    f"PS {Path.cwd()}",
                    f"GET {proxy_url}",
                    json.dumps(high["after_manual"], ensure_ascii=False, indent=2),
                )

            stage = {
                "service": service,
                "stop_at_utc": stop_at,
                "start_at_utc": start_at,
                "stopped_containers": stopped,
                "during": during,
                "during_late": during_late,
                "after": after,
                "recovered_http": recovered,
                "high_level": high,
            }
            timeline["stages"][f"failure_{service}"] = stage
            append_console(
                f"03-failure-{service}",
                "lab6/code (Docker SDK)",
                f"stop {service} → check → start {service} → check",
                json.dumps(stage, ensure_ascii=False, indent=2),
            )
            if not (recovered and recovered.get("ok") and recovered.get("status_code") == 200):
                raise RuntimeError(f"Service {service} did not recover: {recovered}")
            print(
                f"Recovered {service}: HTTP {recovered['status_code']} visit={recovered.get('visit_count')}",
                flush=True,
            )
            # Settle before next failure
            time.sleep(5)
            return stage

        run_failure("proxy")
        run_failure("app", high_level_http=True)
        run_failure("db")

        final = snapshot(client, project, proxy_url, "final")
        timeline["stages"]["final"] = final
        timeline["finished_at_utc"] = utc_now()
        # Keep capturing a bit so late packets flush
        time.sleep(3)

    finally:
        stop_process(host_proc)
        stop_net_capture(client, frontend_cap, "lab6-cap-frontend")
        stop_net_capture(client, backend_cap, "lab6-cap-backend")
        client.close()

    out_path = TABLES / "timeline.json"
    out_path.write_text(json.dumps(timeline, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"Wrote {out_path}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
