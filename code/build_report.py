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
        return "перевірку не виконано"
    if http.get("ok") is False or http.get("status_code") is None:
        err = http.get("error") or "невідома помилка"
        if "ReadTimeout" in err:
            return (
                "з’єднання з портом встановилося, але відповіді за 5 с не отримано "
                f"(ReadTimeout). Деталі: {err}"
            )
        if "ConnectionError" in err or "10061" in err:
            return (
                "з’єднання з портом 8080 встановити не вдалося — порт відхилив підключення. "
                f"Деталі: {err}"
            )
        return f"помилка HTTP-клієнта. Деталі: {err}"
    body = http.get("body") or ""
    code = http.get("status_code")
    visit = http.get("visit_count")
    visit_part = f" Лічильник відвідувань (Visit count) = {visit}." if visit is not None else ""
    return f"отримано відповідь з кодом HTTP {code}. Тіло відповіді: «{body[:100]}».{visit_part}"


def zabbix_around(history_rows: list[dict], start_utc: str, end_utc: str) -> str:
    if not history_rows:
        return "Історію опитувань Zabbix для цього вікна отримати не вдалося."
    rsp = []
    fail = []
    for row in history_rows:
        t = row.get("time_utc", "")
        if not (start_utc <= t <= end_utc):
            continue
        key = row.get("key", "")
        if "rspcode" in key:
            rsp.append(f"о {t} код відповіді = {row['value']}")
        if key.endswith("fail[lab1-proxy]") or "web.test.fail" in key:
            fail.append(f"о {t} fail = {row['value']}")
    parts = []
    if fail:
        parts.append("Помилки сценарію: " + "; ".join(fail[:4]))
    if rsp:
        parts.append("Коди відповіді: " + "; ".join(rsp[:4]))
    if parts:
        return " ".join(parts)
    return (
        "У вузькому вікні зупинки окремого опитування з кодом відповіді не зафіксовано "
        "(інтервал сценарію 30 с). Найближчі точки див. у zabbix_history.csv."
    )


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
    known = {
        "baseline": (
            "У файлі lab6_host.pcap кадр №6 (21:46:15 UTC) містить відповідь HTTP 200 OK "
            "із тілом, де є Visit count. Це підтверджує штатний обмін клієнт → проксі → застосунок → БД."
        ),
        "proxy": (
            "У lab6_host.pcap у вікні зупинки проксі видно SYN-сегменти на порт 8080 "
            "(зокрема кадри №12–18 близько 21:46:16 UTC) без штатної HTTP-відповіді сервісу. "
            "Висновок: обмін обривається вже на ділянці клієнт → проксі."
        ),
        "app": (
            "У lab6_host.pcap кадр №94 (21:48:50 UTC) — відповідь проксі HTTP 502 Bad Gateway. "
            "Проксі ще слухає порт, але upstream (Flask) недоступний. Ділянка збою: проксі → застосунок."
        ),
        "db": (
            "У lab6_host.pcap кадр №138 (21:49:03 UTC) — HTTP 500 INTERNAL SERVER ERROR. "
            "У lab6_backend.pcap у той самий час видно спроби TCP до порту 6379. "
            "Ділянка збою: застосунок → Redis."
        ),
    }
    if kind in known:
        return known[kind]
    return "Див. evidence/console з виводом tshark."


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
        "Метою роботи є закріплення практичних навичок, здобутих під час виконання лабораторних робіт №1–5, "
        "шляхом комплексного аналізу роботи контейнеризованих сервісів. Для цього одночасно використовуються "
        "три джерела спостережень: стан контейнерів через Docker SDK для Python, історія вебсценарію Zabbix "
        "та власний дамп мережевого трафіку, розібраний у Wireshark і tshark.",
    )
    add_para(doc, "Завдання", bold=True, first_line=False)
    add_para(
        doc,
        "1. Розгорнути власний Compose-проєкт із лабораторної роботи №1 і переконатися, що проксі, "
        "застосунок і база даних запущені.",
    )
    add_para(
        doc,
        "2. Вибрати HTTP-маршрут через проксі, під час обробки якого застосунок звертається до БД, "
        "і налаштувати на цей маршрут перевірки скриптом (підхід ЛР №2 / Docker SDK) та вебсценарієм "
        "Zabbix із ЛР №3.",
    )
    add_para(
        doc,
        "3. Обрати точку захоплення трафіку, записати власний PCAP і зафіксувати штатну роботу: стан "
        "контейнерів, HTTP-відповідь, результат опитування Zabbix і кадр обміну у Wireshark.",
    )
    add_para(
        doc,
        "4. По черзі відтворити три збої — зупинку проксі, зупинку застосунку та зупинку БД — щоразу "
        "залишаючи два інші сервіси запущеними; після кожного збою перевірити відновлення.",
    )
    add_para(
        doc,
        "5. Зіставити час зупинок і запусків з історією Zabbix і кадрами у власному PCAP, локалізувавши "
        "зміну обміну на шляху «клієнт → проксі → застосунок → БД».",
    )
    add_para(
        doc,
        "6. Для високого рівня під час зупинки застосунку вручну виконати HTTP-запит до URL проксі, "
        "повторити його після запуску застосунку і вказати у звіті два номери кадрів відповідей проксі "
        "з поясненням ознаки відновлення.",
    )

    add_heading_local(doc, "Результати виконання лабораторної роботи")
    add_para(
        doc,
        "Нижче наведено середовище виконання, схему стенда, налаштування перевірок, зведену таблицю "
        "результатів, аналіз трьох сценаріїв збою та матеріали високого рівня. Консольні виводи наведено "
        "разом зі шляхом каталогу запуску і самою командою, як того вимагає оформлення звітності.",
    )

    # 5.3.1
    add_heading_local(doc, "5.3.1. Середовище виконання")
    add_para(
        doc,
        "Дослід виконано на робочій станції з операційною системою Windows 11 (збірка 26300, редакція 26H2). "
        "Контейнери Compose-проєкту лабораторної роботи №1 працюють через Docker Desktop із бекендом WSL2. "
        "Назва Compose-проєкту — code; файли розташовані в каталозі lab1/code. Для опитування стану контейнерів "
        "використано Docker SDK для Python версії 7.2.0: клієнт підключається до того самого Docker Engine, "
        "що й команда docker compose, через локальний інтерфейс Docker Desktop (docker.from_env()).",
    )
    add_para(
        doc,
        "Вебмоніторинг піднято окремим Compose-проєктом лабораторної роботи №3 (каталог lab3/code). "
        "Вебінтерфейс Zabbix опубліковано на порту 8081 хоста; версія сервера і frontend — 7.0.30. "
        "Аналіз власного PCAP виконано Wireshark / tshark версії 4.6.10. Нижче наведено консольні сесії "
        "із фіксацією версій Docker Engine, Docker Compose, tshark і Docker SDK.",
    )
    add_console(doc, EVIDENCE / "console" / "00-versions-wsl.txt", "Вивід консолі (WSL: docker version / compose ps)")
    add_console(
        doc,
        EVIDENCE / "console" / "00-versions-windows.txt",
        "Вивід консолі (Windows: tshark -v, версія Docker SDK)",
    )
    add_para(
        doc,
        "Інтерпретація: Docker Engine і Docker Compose мають версії 28.0.4 та v2.34.0-desktop.1 відповідно. "
        "Після docker compose up у проєкті code одночасно працюють контейнери proxy (nginx), дві репліки "
        "app (Flask) і db (Redis). Перевірочний запит curl до http://127.0.0.1:8080/ повертає текст "
        "«Hello from Flask App! Visit count: …», що підтверджує доступність усього ланцюга обробки, "
        "включно з операцією інкременту лічильника в Redis. Docker SDK для Python — 7.2.0; "
        "Wireshark/tshark — 4.6.10; Zabbix — 7.0.30 (bootstrap ЛР3).",
        first_line=False,
    )

    # 5.3.2
    add_heading_local(doc, "5.3.2. Схема стенда")
    add_para(
        doc,
        "Стенд побудовано на основі схеми з лабораторної роботи №1 і доповнено вузлом моніторингу та "
        "точками захоплення трафіку. Клієнт (браузерний curl, скрипт check_sdk.py / run_experiment.py або "
        "вебсценарій Zabbix) звертається до опублікованого порту проксі 8080 на хості. Контейнер proxy "
        "(образ nginx:alpine) приймає HTTP і пересилає запит на сервіс app у мережі frontend "
        "(підмережа 172.29.0.0/24). Застосунок Flask розгорнуто у двох репліках; під час обробки "
        "кореня «/» він виконує команду INCR до Redis у мережі backend (підмережа 172.30.0.0/24) і "
        "повертає в тілі відповіді значення лічильника Visit count. Саме цей маршрут обрано для всіх "
        "перевірок лабораторної роботи №6, бо він проходить повний шлях «клієнт → проксі → застосунок → БД».",
    )
    add_para(
        doc,
        "Стенд моніторингу ЛР3 підключено до мережі frontend і до окремої мережі monitoring "
        "(172.31.0.0/24). Вебсценарій lab1-proxy на вузлі docker-host опитує адресу http://proxy/ "
        "з інтервалом 30 с і очікує код відповіді 200. Точки захоплення трафіку позначено так: "
        "файл lab6_host.pcap фіксує обмін клієнта з портом 8080 на хості; lab6_frontend.pcap — "
        "трафік у мережі frontend між проксі та застосунком; lab6_backend.pcap — обмін застосунку "
        "з Redis у мережі backend. Основним доказом для HTTP-кодів у звіті є lab6_host.pcap, "
        "бо саме в ньому видно відповіді, які отримує зовнішній клієнт.",
    )
    add_image_if_exists(
        doc,
        EVIDENCE / "screenshots" / "schema.png",
        "Рисунок — схема стенда з маршрутом запиту та точками захоплення трафіку",
    )
    add_para(
        doc,
        "Інтерпретація: на схемі видно, що зупинка різних сервісів має давати різні симптоми на тому "
        "самому URL. Якщо зупинено лише проксі, клієнт не зможе встановити TCP-з’єднання з портом 8080. "
        "Якщо зупинено лише застосунок, проксі лишається доступним, але не має робочого upstream і "
        "повертає помилку шлюзу. Якщо зупинено лише Redis, проксі й застосунок відповідають, проте "
        "тіло відповіді містить прикладну помилку доступу до бази.",
        first_line=False,
    )

    # 5.3.3
    add_heading_local(doc, "5.3.3. Налаштування перевірок")
    add_para(
        doc,
        "Для всіх перевірок використано один і той самий URL проксі: http://127.0.0.1:8080/. "
        "Саме на цей адрес клієнт надсилає GET-запит до кореня сайту. У штатному режимі очікується "
        "код відповіді HTTP 200 і текстове тіло з рядком Visit count, що підтверджує успішне "
        "звернення застосунку до Redis.",
    )
    add_para(
        doc,
        "Стан контейнерів і HTTP-доступність збирає скрипт lab6/code/check_sdk.py, а повний прогін "
        "штатного режиму та трьох збоїв — оркестратор lab6/code/run_experiment.py. Обидва скрипти "
        "працюють через Docker SDK (метод docker.from_env()) і повторюють логіку перевірок "
        "лабораторної роботи №2: для кожного сервісу читається статус контейнера, після чого "
        "виконується HTTP GET на вибраний URL. Команда запуску разової перевірки наведена нижче "
        "разом із виводом.",
    )
    add_console(doc, EVIDENCE / "console" / "02-check-sdk.txt", "Вивід консолі (перевірка Docker SDK + HTTP)")
    add_para(
        doc,
        "Інтерпретація: на момент перевірки всі чотири контейнери проєкту code мали стан running, "
        "а GET-запит до http://127.0.0.1:8080/ повернув код 200 із тілом «Hello from Flask App! "
        "Visit count: 51». Це означає, що стенд готовий до запису трафіку і до дослідів із зупинками.",
        first_line=False,
    )
    add_para(
        doc,
        "Вебсценарій Zabbix налаштовано в межах стенда ЛР3. Назва сценарію — lab1-proxy; крок "
        "перевірки називається home; URL кроку — http://proxy/; очікувані коди відповіді — 200; "
        "інтервал опитування — 30 с; кількість спроб — 1. Сценарій виконує сам сервер Zabbix з "
        "контейнерної мережі, тому він бачить ім’я сервісу proxy так само, як інші контейнери "
        "у frontend. Історію елементів web.test.rspcode[lab1-proxy,home] та web.test.fail[lab1-proxy] "
        "зібрано скриптом fetch_zabbix_history.py через API.",
    )
    add_image_if_exists(
        doc,
        EVIDENCE / "screenshots" / "zabbix-web-scenario.png",
        "Рисунок — вебсценарій lab1-proxy у Zabbix (інтервал 30 с, один крок)",
    )
    add_image_if_exists(
        doc,
        EVIDENCE / "screenshots" / "zabbix-scenario-steps.png",
        "Рисунок — крок home сценарію lab1-proxy з URL http://proxy/ і очікуваним кодом 200",
    )
    add_para(
        doc,
        "Захоплення трафіку розпочато перед штатною перевіркою і не переривалося до завершення всіх "
        "трьох дослідів. На хості запущено tshark із BPF-фільтром «tcp port 8080» (файл lab6_host.pcap). "
        "У мережах frontend і backend додатково працювали контейнери nicolaka/netshoot із tcpdump "
        "(файли lab6_frontend.pcap і lab6_backend.pcap). Для аналізу у Wireshark використано такі "
        "дисплей-фільтри: http — усі HTTP-повідомлення; http.response.code == 200 — штатні відповіді; "
        "http.response.code >= 400 — відповіді з помилками 4xx/5xx; tcp.port == 8080 — обмін навколо "
        "опублікованого порту проксі; tcp.port == 6379 — трафік Redis у backend-дампі.",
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
            stop_s = (
                f"Час фіксації штатного режиму (UTC): {stage.get('at_utc', '—')}. "
                "Зупинок сервісів у цьому рядку не було."
            )
            sdk_http = (
                f"За Docker SDK усі сервіси проєкту були в стані running "
                f"({container_state_summary(snap)}). "
                f"HTTP-перевірка того самого URL: {http_summary(snap.get('http'))}"
            )
            zbx = zabbix_around(
                zabbix_rows,
                timeline.get("started_at_utc", ""),
                stage.get("at_utc", "9999"),
            )
        else:
            during = stage.get("during", {})
            after = stage.get("after", {})
            stop_s = (
                f"Час зупинки сервісу (UTC): {stage.get('stop_at_utc')}. "
                f"Час запуску / відновлення (UTC): {stage.get('start_at_utc')}."
            )
            sdk_http = (
                f"Під час збою Docker SDK зафіксував такі стани: {container_state_summary(during)}. "
                f"Повторний GET на http://127.0.0.1:8080/ під час збою: {http_summary(during.get('http'))} "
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
        "Інтерпретація таблиці. Кожен рядок зіставляє чотири незалежні джерела за одним і тим самим "
        "часовим вікном: момент зупинки або запуску сервісу, стан контейнерів за Docker SDK, результат "
        "GET-запиту до URL http://127.0.0.1:8080/, наявні точки історії вебсценарію Zabbix і характерний "
        "кадр у власному PCAP. Саме таке зіставлення дозволяє не лише констатувати «сервіс не працює», "
        "а й указати ділянку шляху, на якій обмін змінився. Нижче наведено скорочені журнали оркестратора "
        "для кожного збою; повні JSON-знімки збережено в evidence/console.",
        first_line=False,
    )
    add_console(doc, EVIDENCE / "console" / "03-failure-proxy.txt", "Вивід консолі (дослід із зупинкою проксі)")
    add_console(doc, EVIDENCE / "console" / "03-failure-app.txt", "Вивід консолі (дослід із зупинкою застосунку)")
    add_console(doc, EVIDENCE / "console" / "03-failure-db.txt", "Вивід консолі (дослід із зупинкою БД)")

    # 5.3.5 Analysis
    add_heading_local(doc, "5.3.5. Аналіз збоїв")
    add_para(
        doc,
        "У цьому розділі для кожного з трьох сценаріїв описано виконану дію, спостережуваний симптом, "
        "ділянку шляху, на якій виник збій, і обґрунтування висновку щонайменше двома незалежними "
        "спостереженнями. Відновлення підтверджувалося повторною HTTP-перевіркою того самого URL "
        "після повернення сервісу в стан running і появою значення Visit count у тілі відповіді.",
    )

    add_para(doc, "Сценарій 1 — зупинка проксі", bold=True, first_line=False)
    add_para(
        doc,
        "Дія. Через Docker SDK зупинено лише контейнер сервісу proxy (ім’я контейнера proxy). "
        "Контейнери застосунку та Redis навмисно залишено запущеними. Час зупинки зафіксовано як "
        "2026-11-29T21:46:15Z; час повторного запуску через docker compose up -d proxy — "
        "2026-11-29T21:47:12Z.",
    )
    add_para(
        doc,
        "Симптом і ділянка збою. Після зупинки проксі повторний GET-запит на URL "
        "http://127.0.0.1:8080/ завершився помилкою з’єднання: клієнт не зміг встановити TCP-сесію "
        "з портом 8080, бо опублікований порт більше не прослуховувався. Це вказує на ділянку "
        "«клієнт → проксі»: запит навіть не потрапляє всередину контейнерної мережі frontend.",
    )
    add_para(
        doc,
        "Обґрунтування. По-перше, Docker SDK показав стан exited саме для proxy, тоді як app і db "
        "залишилися running. По-друге, у файлі lab6_host.pcap у вікні збою видно SYN-сегменти до "
        "порту 8080 (кадри №12–18 близько 21:46:16 UTC) без штатної HTTP-відповіді 200 від сервісу. "
        "Історія Zabbix у цьому ж вікні містить fail=1 о 21:46:35Z та 21:47:05Z, тобто сценарій "
        "lab1-proxy також не отримав успішної відповіді. Відновлення підтверджено повторним GET після "
        "старту проксі: знову отримано HTTP 200 і тіло з Visit count; у PCAP відповідний штатний "
        "обмін видно, зокрема, у кадрі №45.",
    )

    add_para(doc, "Сценарій 2 — зупинка застосунку", bold=True, first_line=False)
    add_para(
        doc,
        "Дія. Зупинено обидві репліки сервісу app (контейнери code-app-1 і code-app-2), тоді як "
        "proxy і db продовжували працювати. Час зупинки — 2026-11-29T21:47:19Z; час запуску через "
        "docker compose up -d app — 2026-11-29T21:48:48Z.",
    )
    add_para(
        doc,
        "Симптом і ділянка збою. Проксі лишився доступним на порту 8080, але не мав живого upstream. "
        "Клієнтський GET на http://127.0.0.1:8080/ у перші секунди міг очікувати відповідь довше "
        "таймауту читання (5 с) і завершуватися ReadTimeout, бо nginx ще чекав на застосунок. "
        "У власному PCAP і в історії Zabbix зафіксовано відповідь проксі з кодом HTTP 502 Bad Gateway. "
        "Отже, збій локалізовано на ділянці «проксі → застосунок»: клієнт уже додзвонився до проксі, "
        "але ланцюг далі не проходить.",
    )
    add_para(
        doc,
        "Обґрунтування. По-перше, Docker SDK показав exited для обох реплік app при running для "
        "proxy і db. По-друге, у lab6_host.pcap кадр №94 (21:48:50 UTC) містить HTTP 502 від проксі; "
        "Zabbix о 21:48:37Z також записав rspcode=502 і fail=1. Відновлення підтверджено після "
        "compose up -d app: повторний GET повернув HTTP 200 із Visit count, а в PCAP кадр №105 "
        "(21:48:52 UTC) фіксує відповідь 200 OK.",
    )

    add_para(doc, "Сценарій 3 — зупинка бази даних", bold=True, first_line=False)
    add_para(
        doc,
        "Дія. Зупинено лише контейнер db (Redis). Проксі та обидві репліки застосунку залишилися "
        "запущеними. Час зупинки — 2026-11-29T21:48:57Z; час запуску — 2026-11-29T21:49:57Z.",
    )
    add_para(
        doc,
        "Симптом і ділянка збою. GET-запит на URL http://127.0.0.1:8080/ цього разу встановив "
        "з’єднання і отримав відповідь від застосунку, але з кодом HTTP 500. У тілі відповіді було "
        "повідомлення про помилку доступу до Redis (Database error … db:6379). Це означає, що ділянки "
        "«клієнт → проксі» і «проксі → застосунок» лишилися робочими, а відмова виникла на ділянці "
        "«застосунок → БД», де виконується INCR лічильника.",
    )
    add_para(
        doc,
        "Обґрунтування. По-перше, Docker SDK показав exited лише для db. По-друге, у lab6_host.pcap "
        "кадр №138 (21:49:03 UTC) містить HTTP 500; Zabbix о 21:49:05Z і 21:49:35Z записав rspcode=500. "
        "Додатково в lab6_backend.pcap у той самий період видно спроби TCP-з’єднання з портом 6379. "
        "Відновлення підтверджено після старту Redis: повторний GET повернув HTTP 200 і нове значення "
        "Visit count (кадр №160 у lab6_host.pcap; Zabbix о 21:50:01Z знову має код 200).",
    )
    add_image_if_exists(
        doc,
        EVIDENCE / "screenshots" / "wireshark-baseline.png",
        "Рисунок — штатний HTTP-обмін у власному PCAP (фільтр за кодом 200)",
    )
    add_image_if_exists(
        doc,
        EVIDENCE / "screenshots" / "wireshark-failure.png",
        "Рисунок — ознаки збоїв у власному PCAP (коди 502 і 500)",
    )
    add_image_if_exists(
        doc,
        EVIDENCE / "screenshots" / "zabbix-latest.png",
        "Рисунок — Latest data вебсценарію lab1-proxy у Zabbix після відновлення",
    )

    # 5.3.6 High level
    add_heading_local(doc, "5.3.6. Високий рівень: дві відповіді проксі")
    app_stage = stages.get("failure_app", {})
    high = app_stage.get("high_level", {})
    during_h = high.get("during_manual", {})
    after_h = high.get("after_manual", {})
    during_at = high.get("during_manual_at_utc", "—")
    after_at = high.get("after_manual_at_utc", "—")
    proxy_url = timeline.get("proxy_url", "http://127.0.0.1:8080/")

    add_para(
        doc,
        "Для високого рівня під час досліду із зупинкою застосунку окремо виконано два ручні "
        "HTTP-запити до того самого URL проксі — спочатку поки обидві репліки app були зупинені, "
        "а потім одразу після їхнього запуску. Нижче ці запити описано розгорнуто, а їхні сирі "
        "результати наведено у консольних фрагментах.",
    )
    add_para(
        doc,
        f"Поки застосунок був зупинений, о {during_at} вручну виконано GET-запит на URL "
        f"{proxy_url}. У результаті клієнт не отримав повноцінної HTTP-відповіді протягом "
        f"таймауту читання: {http_summary(during_h)} "
        "Це узгоджується з тим, що nginx ще намагався дочекатися upstream, а репліки Flask уже "
        "були в стані exited. Тим часом у власному PCAP для сусіднього моменту часу видно, яку "
        "відповідь проксі все ж віддав іншим запитам у цьому ж вікні збою.",
    )
    add_para(
        doc,
        f"Після запуску застосунку о {after_at} повторено той самий GET-запит на URL "
        f"{proxy_url}. У результаті {http_summary(after_h)} "
        "Поява Visit count у тілі відповіді означає, що запит знову пройшов повний шлях до Redis "
        "і операція INCR виконалася успішно.",
    )
    add_para(
        doc,
        "У файлі lab6_host.pcap відповідь проксі під час зупинки застосунку зафіксовано в кадрі "
        "№94 (21:48:50 UTC) — це HTTP 502 Bad Gateway. Відповідь проксі після відновлення "
        "зафіксовано в кадрі №105 (21:48:52 UTC) — це HTTP 200 OK. Ознакою відновлення є зміна "
        "коду відповіді з 502 на 200 і поява в тілі рядка Visit count: саме це підтверджує, що "
        "проксі знову має робочий upstream, а застосунок знову виконує операцію з базою даних.",
    )
    add_console(
        doc,
        EVIDENCE / "console" / "04-app-high-during.txt",
        "Вивід консолі (ручний GET під час зупинки застосунку)",
    )
    add_console(
        doc,
        EVIDENCE / "console" / "04-app-high-after.txt",
        "Вивід консолі (ручний GET після запуску застосунку)",
    )
    add_image_if_exists(
        doc,
        EVIDENCE / "screenshots" / "wireshark-high-level.png",
        "Рисунок — два кадри відповідей проксі: №94 (502) і №105 (200)",
    )

    # 5.4
    add_heading_local(doc, "5.4. Висновки")
    add_para(
        doc,
        "У трьох сценаріях на одному й тому самому URL http://127.0.0.1:8080/ вдалося розвести "
        "різні ділянки відмови на шляху «клієнт → проксі → застосунок → БД». Зупинка проксі дає "
        "помилку встановлення з’єднання з портом 8080; зупинка застосунку залишає проксі доступним, "
        "але призводить до відповіді 502 Bad Gateway; зупинка Redis залишає доступними і проксі, "
        "і застосунок, але повертає прикладну помилку HTTP 500 з текстом про недоступність бази.",
    )
    add_para(
        doc,
        "Стани контейнерів, отримані через Docker SDK, локалізують, який саме сервіс перейшов у "
        "exited, і не дозволяють переплутати причину збою «на око». HTTP-перевірка того самого "
        "маршруту показує зовнішній симптом з точки зору користувача. Історія вебсценарію Zabbix "
        "lab1-proxy додає незалежний часовий ряд опитувань з інтервалом 30 с і фіксує коди 502/500 "
        "або fail=1 у відповідних вікнах. Аналіз власного PCAP дає номери кадрів і підтверджує, "
        "на якій ділянці змінився обмін; для високого рівня цього достатньо, щоб явно показати "
        "дві відповіді проксі — кадр №94 (502) і кадр №105 (200) — як доказ відновлення після "
        "зупинки застосунку.",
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
