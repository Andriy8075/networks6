# Лабораторна робота 6 — розташування файлів

**Звіт**

- `Ашомка_Андрій_ІМ-34_ЛР6.docx`

**План відеозахисту**

- `відеозахист.txt`

**Скрипти** — `code/`

- `check_sdk.py` — разова перевірка контейнерів (Docker SDK) + HTTP
- `run_experiment.py` — штатний режим + збої proxy / app / db, Docker SDK, HTTP, PCAP
- `fetch_zabbix_history.py` — історія вебсценарію `lab1-proxy`
- `analyze_pcap.py` — пошук HTTP-кадрів у власних PCAP
- `build_report.py` — збір звіту `.docx` з `evidence/`

**Evidence** — `evidence/`

- `pcaps/` — `lab6_host.pcap`, `lab6_frontend.pcap`, `lab6_backend.pcap`
- `tables/timeline.json`, `tables/zabbix_history.csv`
- `console/`, `screenshots/`, `logs/`

## Запуск досліду

```text
cd C:\Users\Admin\projects\NetworkLabs\lab6\code
py -3.13 -m venv .venv
.venv\Scripts\python.exe -m pip install -r requirements.txt
.venv\Scripts\python.exe run_experiment.py
.venv\Scripts\python.exe fetch_zabbix_history.py
.venv\Scripts\python.exe analyze_pcap.py
.venv\Scripts\python.exe build_report.py
```

Перед дослідом мають працювати Compose ЛР1 (`:8080`) і моніторинг ЛР3 (Zabbix `:8081`).
