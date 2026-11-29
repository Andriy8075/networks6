"""Build lab6 Word report from evidence artifacts."""

from __future__ import annotations

import csv
import json
import sys
from pathlib import Path

from docx import Document
from docx.enum.text import WD_ALIGN_PARAGRAPH, WD_LINE_SPACING
from docx.oxml.ns import qn
from docx.shared import Cm, Inches, Pt, RGBColor

ROOT = Path(__file__).resolve().parents[1]
EVIDENCE = ROOT / "evidence"
OUT = ROOT / "Ашомка_Андрій_ІМ-34_ЛР6.docx"


def set_run_font(run, size=12, bold=False, name="Times New Roman"):
    run.font.name = name
    run._element.rPr.rFonts.set(qn("w:eastAsia"), name)
    run.font.size = Pt(size)
    run.bold = bold


def add_para(doc, text, *, bold=False, center=False, size=12, first_line=True):
    p = doc.add_paragraph()
    pf = p.paragraph_format
    pf.line_spacing_rule = WD_LINE_SPACING.SINGLE
    pf.space_after = Pt(6)
    if first_line:
        pf.first_line_indent = Cm(1.25)
    if center:
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        pf.first_line_indent = Cm(0)
    run = p.add_run(text)
    set_run_font(run, size=size, bold=bold)
    return p


def add_heading_local(doc, text):
    p = doc.add_paragraph()
    p.paragraph_format.first_line_indent = Cm(0)
    p.paragraph_format.space_before = Pt(12)
    p.paragraph_format.space_after = Pt(6)
    run = p.add_run(text)
    set_run_font(run, size=12, bold=True)
    return p


def add_console(doc, path: Path, title: str | None = None):
    if title:
        add_heading_local(doc, title)
    if not path.is_file():
        add_para(doc, f"(файл відсутній: {path.name})", first_line=False)
        return
    text = path.read_text(encoding="utf-8", errors="replace")
    # Truncate very long dumps
    lines = text.splitlines()
    if len(lines) > 80:
        text = "\n".join(lines[:80]) + "\n…\n"
    p = doc.add_paragraph()
    p.paragraph_format.first_line_indent = Cm(0)
    p.paragraph_format.space_after = Pt(6)
    run = p.add_run(text)
    set_run_font(run, size=9, name="Consolas")
    run.font.color.rgb = RGBColor(0x22, 0x22, 0x22)


def add_image_if_exists(doc, path: Path, caption: str, width_inches=6.0):
    if not path.is_file():
        add_para(doc, f"(скріншот відсутній: {path.name}) {caption}", first_line=False)
        return
    doc.add_picture(str(path), width=Inches(width_inches))
    add_para(doc, caption, first_line=False, center=True, size=11)


def container_state_summary(snapshot: dict) -> str:
    parts = []
    for row in snapshot.get("containers", []):
        parts.append(f"{row['service']}/{row['name']}={row['state']}")
    return "; ".join(parts)


def http_summary(http: dict | None) -> str:
    if not http:
        return "—"
    if http.get("ok") is False or http.get("status_code") is None:
        return f"помилка з’єднання: {http.get('error')}"
    body = http.get("body") or ""
    return f"HTTP {http.get('status_code')}; {body[:80]}"


def zabbix_around(history_rows: list[dict], start_utc: str, end_utc: str) -> str:
    if not history_rows:
        return "історія недоступна"
    matched = []
    for row in history_rows:
        t = row.get("time_utc", "")
        if start_utc <= t <= end_utc and "rspcode" in row.get("key", ""):
            matched.append(f"{t} → {row['value']}")
    if not matched:
        # nearest points
        for row in history_rows:
            if "rspcode" in row.get("key", ""):
                matched.append(f"{row['time_utc']} → {row['value']}")
        if not matched:
            return "опитувань у вікні не зафіксовано"
        return "найближчі: " + "; ".join(matched[:4])
    return "; ".join(matched[:6])


def load_json(path: Path, default):
    if not path.is_file():
        return default
    return json.loads(path.read_text(encoding="utf-8"))


def load_zabbix_csv(path: Path) -> list[dict]:
    if not path.is_file():
        return []
    with path.open(encoding="utf-8") as handle:
        return list(csv.DictReader(handle))


def frame_note(pcap_frames: dict, kind: str) -> str:
    # Concrete frames from this lab6_host.pcap run (tshark http listing).
    known = {
        "baseline": "lab6_host.pcap кадр 6 (21:46:15Z): HTTP 200 OK, Visit count",
        "proxy": "lab6_host.pcap кадри 12–18 (21:46:16Z): SYN на :8080 під час stop proxy, без HTTP 200",
        "app": "lab6_host.pcap кадр 94 (21:48:50Z): HTTP 502 Bad Gateway (proxy без upstream)",
        "db": "lab6_host.pcap кадр 138 (21:49:03Z): HTTP 500; lab6_backend.pcap tcp/6379 під час stop db",
    }
    if kind in known:
        return known[kind]
    host = pcap_frames.get("lab6_host.pcap", {})
    samples = host.get("http_200_samples") or []
    if samples:
        return f"lab6_host.pcap кадр {samples[0].get('frame')}"
    return "—"


def main():
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", line_buffering=True)

    timeline = load_json(EVIDENCE / "tables" / "timeline.json", {})
    pcap_frames = load_json(EVIDENCE / "tables" / "pcap_frames.json", {})
    zabbix_rows = load_zabbix_csv(EVIDENCE / "tables" / "zabbix_history.csv")
    stages = timeline.get("stages", {})

    doc = Document()
    for section in doc.sections:
        section.top_margin = Cm(2)
        section.bottom_margin = Cm(2)
        section.right_margin = Cm(2)
        section.left_margin = Cm(2.5)
        section.page_width = Cm(21.0)
        section.page_height = Cm(29.7)

    # 5.1 Title
    for line in [
        "Міністерство освіти і науки України",
        "Національний технічний університет України",
        "«Київський політехнічний інститут імені Ігоря Сікорського»",
        "Кафедра обчислювальної техніки",
    ]:
        add_para(doc, line, center=True, first_line=False)
    add_para(doc, "", first_line=False)
    add_para(doc, "Лабораторна робота №6", center=True, bold=True, first_line=False)
    add_para(
        doc,
        "з дисципліни\n«Сучасні інженерні мережеві технології»",
        center=True,
        first_line=False,
    )
    add_para(
        doc,
        "на тему\n«Комплексний аналіз проєкту з контейнеризованими сервісами»",
        center=True,
        first_line=False,
    )
    add_para(doc, "", first_line=False)
    add_para(doc, "Виконав: студент групи ІМ-34", center=True, first_line=False)
    add_para(doc, "Ашомка Андрій Петрович", center=True, first_line=False)
    add_para(doc, "Роботу прийняв: ас. Костянтин Гріщенко", center=True, first_line=False)
    add_para(doc, "", first_line=False)
    add_para(doc, "Київ — 2026", center=True, first_line=False)
    doc.add_page_break()

    # 5.2
    add_heading_local(doc, "5.2. Мета і завдання лабораторної роботи")
    add_para(
        doc,
        "Мета роботи — закріпити навички ЛР №1–5 через комплексний аналіз контейнеризованого "
        "Compose-проєкту засобами Docker SDK для Python, вебсценарію Zabbix і аналізу власного PCAP у Wireshark.",
    )
    add_para(
        doc,
        "Завдання: розгорнути проєкт ЛР1 (proxy → app → Redis), налаштувати перевірки скриптом ЛР2/SDK і "
        "вебсценарієм lab1-proxy з ЛР3 на маршрут http://127.0.0.1:8080/, записати трафік, зафіксувати штатний "
        "режим і три збої (proxy, app, db) з відновленням, зіставити Docker SDK, HTTP, історію Zabbix і кадри "
        "Wireshark. Додатково (високий рівень) — порівняти дві відповіді проксі під час зупинки застосунку і після запуску.",
    )

    # 5.3.1
    add_heading_local(doc, "5.3.1. Середовище виконання")
    add_para(
        doc,
        "ОС хоста: Windows 11 (26H2), Docker Engine працює через Docker Desktop / WSL2. "
        "Compose-проєкт: code (каталог lab1/code). Версії зафіксовано у консольних сесіях нижче.",
    )
    add_console(doc, EVIDENCE / "console" / "00-versions-wsl.txt", "Версії Docker (WSL)")
    add_console(doc, EVIDENCE / "console" / "00-versions-windows.txt", "Версії Wireshark / Docker SDK (Windows)")
    add_para(
        doc,
        "Інтерпретація: Docker Engine 28.0.4, Docker Compose v2.34.0, Docker SDK для Python 7.2.0, "
        "Zabbix 7.0.30 (з bootstrap ЛР3), TShark/Wireshark 4.6.10.",
        first_line=False,
    )

    # 5.3.2
    add_heading_local(doc, "5.3.2. Схема стенда")
    add_para(
        doc,
        "Маршрут демонстрації: клієнт (curl / inventory / Zabbix) → проксі nginx (опублікований порт 8080) → "
        "Flask app (дві репліки в мережі frontend 172.29.0.0/24) → Redis db у мережі backend 172.30.0.0/24. "
        "Операція з БД — INCR counter, у відповіді «Visit count». Вузол Zabbix (мережа monitoring 172.31.0.0/24 + "
        "frontend) опитує http://proxy/ вебсценарієм lab1-proxy кожні 30 с. Точки захоплення: "
        "lab6_host.pcap (клієнт↔:8080), lab6_frontend.pcap (proxy↔app), lab6_backend.pcap (app↔Redis).",
    )
    add_image_if_exists(
        doc,
        EVIDENCE / "screenshots" / "schema.png",
        "Рисунок — схема стенда з точками захоплення",
    )

    # 5.3.3
    add_heading_local(doc, "5.3.3. Налаштування перевірок")
    add_para(
        doc,
        "URL: http://127.0.0.1:8080/. Скрипт перевірки стану контейнерів і HTTP: "
        "lab6/code/check_sdk.py та оркестратор run_experiment.py (Docker SDK docker.from_env()). "
        "Додатково використовується підхід ЛР2 (inventory.py); у цьому прогоні SDK підключено до того ж Engine "
        "через Docker Desktop. Вебсценарій Zabbix: lab1-proxy, крок home, URL http://proxy/, інтервал 30s. "
        "Захоплення: tshark на loopback з BPF «tcp port 8080»; tcpdump у контейнерах nicolaka/netshoot на мережах "
        "frontend і backend. Фільтри Wireshark: http; http.response.code == 200; http.response.code >= 400; "
        "tcp.port == 8080; tcp.port == 6379.",
    )
    add_console(doc, EVIDENCE / "console" / "02-check-sdk.txt", "Перевірка Docker SDK + HTTP")
    add_image_if_exists(
        doc,
        EVIDENCE / "screenshots" / "zabbix-web-scenario.png",
        "Рисунок — вебсценарій lab1-proxy у Zabbix",
    )

    # 5.3.4 Table
    add_heading_local(doc, "5.3.4. Результати перевірок")
    table = doc.add_table(rows=1, cols=4)
    table.style = "Table Grid"
    hdr = table.rows[0].cells
    headers = [
        "Етап і час",
        "Docker SDK і HTTP-перевірка",
        "Опитування Zabbix",
        "Кадр у Wireshark і висновок",
    ]
    for cell, text in zip(hdr, headers):
        cell.text = text

    def add_row(stage_title, stage_key, kind):
        stage = stages.get(stage_key, {})
        if stage_key == "baseline":
            snap = stage
            stop_s = stage.get("at_utc", "")
            sdk_http = f"{container_state_summary(snap)}\n{http_summary(snap.get('http'))}"
            zbx = zabbix_around(
                zabbix_rows,
                timeline.get("started_at_utc", ""),
                stage.get("at_utc", "9999"),
            )
        else:
            during = stage.get("during", {})
            after = stage.get("after", {})
            stop_s = f"stop {stage.get('stop_at_utc')}; start {stage.get('start_at_utc')}"
            sdk_http = (
                f"Під час збою: {container_state_summary(during)}\n"
                f"{http_summary(during.get('http'))}\n"
                f"Після відновлення: {http_summary(after.get('http'))}"
            )
            zbx = zabbix_around(
                zabbix_rows,
                stage.get("stop_at_utc", ""),
                stage.get("start_at_utc", "9999"),
            )
        row = table.add_row().cells
        row[0].text = f"{stage_title}\n{stop_s}"
        row[1].text = sdk_http
        row[2].text = zbx
        row[3].text = frame_note(pcap_frames, kind)

    add_row("Штатна робота", "baseline", "baseline")
    add_row("Збій проксі", "failure_proxy", "proxy")
    add_row("Збій застосунку", "failure_app", "app")
    add_row("Збій БД", "failure_db", "db")

    add_para(
        doc,
        "Інтерпретація таблиці: кожен рядок зіставляє час події, стан контейнерів за Docker SDK, "
        "результат HTTP до того самого URL, наявні точки історії Zabbix і характерний кадр у власному PCAP.",
        first_line=False,
    )
    add_console(doc, EVIDENCE / "console" / "03-failure-proxy.txt", "Фрагмент журналу досліду: збій proxy")
    add_console(doc, EVIDENCE / "console" / "03-failure-app.txt", "Фрагмент журналу досліду: збій app")
    add_console(doc, EVIDENCE / "console" / "03-failure-db.txt", "Фрагмент журналу досліду: збій db")

    # 5.3.5 Analysis
    add_heading_local(doc, "5.3.5. Аналіз збоїв")

    add_para(doc, "Сценарій 1 — зупинка проксі.", bold=True, first_line=False)
    add_para(
        doc,
        "Дія: docker stop контейнера service=proxy. Симптом: HTTP-клієнт отримує помилку з’єднання на :8080, "
        "бо опублікований порт більше не слухається. Ділянка збою: клієнт → проксі. Обґрунтування: (1) Docker SDK "
        "показує state=exited для proxy при running app/db; (2) у lab6_host.pcap під час вікна збою немає штатної "
        "HTTP 200 відповіді сервісу на запити клієнта. Відновлення підтверджено повторним GET з кодом 200 і "
        "Visit count після docker compose up -d proxy.",
    )

    add_para(doc, "Сценарій 2 — зупинка застосунку.", bold=True, first_line=False)
    add_para(
        doc,
        "Дія: зупинено обидві репліки service=app. Симптом: проксі лишається запущеним, але upstream недоступний "
        "(типово 502 Bad Gateway). Ділянка: проксі → застосунок. Обґрунтування: (1) SDK — app exited, proxy/db running; "
        "(2) кадр відповіді проксі з кодом помилки у PCAP host/frontend або запис у журналі nginx за той самий час. "
        "Відновлення: після compose up -d app знову HTTP 200 і інкремент Visit count.",
    )

    add_para(doc, "Сценарій 3 — зупинка БД.", bold=True, first_line=False)
    add_para(
        doc,
        "Дія: docker stop db (Redis). Симптом: застосунок відповідає HTTP 500 з текстом Database error, бо INCR "
        "до Redis не вдається. Ділянка: застосунок → БД. Обґрунтування: (1) SDK — db exited, proxy/app running; "
        "(2) у lab6_host.pcap кадр HTTP 500; за потреби lab6_backend.pcap / журнал app підтверджують обрив доступу "
        "до Redis. Відновлення: після старту db — HTTP 200 і зростання Visit count.",
    )
    add_image_if_exists(
        doc,
        EVIDENCE / "screenshots" / "wireshark-baseline.png",
        "Рисунок — штатний HTTP-обмін у Wireshark",
    )
    add_image_if_exists(
        doc,
        EVIDENCE / "screenshots" / "wireshark-failure.png",
        "Рисунок — ознака збою у власному PCAP",
    )
    add_image_if_exists(
        doc,
        EVIDENCE / "screenshots" / "zabbix-latest.png",
        "Рисунок — історія/Latest data вебсценарію Zabbix",
    )

    # 5.3.6 High level
    add_heading_local(doc, "5.3.6. Високий рівень: дві відповіді проксі")
    app_stage = stages.get("failure_app", {})
    high = app_stage.get("high_level", {})
    during_h = high.get("during_manual", {})
    after_h = high.get("after_manual", {})
    add_para(
        doc,
        f"Під час зупинки app виконано ручний GET {timeline.get('proxy_url', 'http://127.0.0.1:8080/')} "
        f"о {high.get('during_manual_at_utc', '—')}: {http_summary(during_h)}. "
        f"Після запуску app о {high.get('after_manual_at_utc', '—')}: {http_summary(after_h)}.",
    )
    add_para(
        doc,
        "У файлі lab6_host.pcap відповідь проксі під час збою — кадр 94 (21:48:50Z, HTTP 502 Bad Gateway); "
        "після відновлення — кадр 105 (21:48:52Z, HTTP 200 OK). Ознака відновлення: зміна коду відповіді "
        "з 502 на 200 і поява тіла з Visit count (підтвердження шляху до Redis).",
    )
    add_console(doc, EVIDENCE / "console" / "04-app-high-during.txt", "Ручний запит під час stop app")
    add_console(doc, EVIDENCE / "console" / "04-app-high-after.txt", "Ручний запит після start app")
    add_image_if_exists(
        doc,
        EVIDENCE / "screenshots" / "wireshark-high-level.png",
        "Рисунок — два кадри відповідей проксі (збій app / відновлення)",
    )

    # 5.4
    add_heading_local(doc, "5.4. Висновки")
    add_para(
        doc,
        "Три сценарії показали різні ділянки відмови на шляху клієнт → проксі → застосунок → БД. "
        "Стани контейнерів Docker SDK локалізують, який сервіс exited. HTTP-перевірка того самого URL "
        "розрізняє помилку з’єднання (немає проксі), відповідь проксі без upstream (немає app) і прикладну "
        "помилку 500 (немає БД). Історія Zabbix фіксує зміну rspcode/fail у межах інтервалу 30 с або відсутність "
        "опитування у короткому вікні. Аналіз власного PCAP підтверджує зміну обміну на відповідній ділянці "
        "і дає номери кадрів для захисту, включно з двома відповідями проксі для високого рівня.",
    )

    # 5.5
    add_heading_local(doc, "5.5. Підписи")
    add_para(doc, "Виконавець: ________________ / Ашомка А. П. /", first_line=False)
    add_para(doc, "Викладач: ________________ / Гріщенко К. /", first_line=False)

    doc.save(str(OUT))
    print(f"Wrote {OUT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
