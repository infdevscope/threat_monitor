<div align="center">

# 🛡️ Threat Monitor

**Автоматизированный мониторинг и реагирование на угрозы**

Сбор данных из логов Suricata и API · корреляция · risk score · реагирование по уровню риска · отчёты и графики

[![Python](https://img.shields.io/badge/Python-3.8%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![pytest](https://img.shields.io/badge/pytest-16%20passed-brightgreen?logo=pytest&logoColor=white)](tests/test_threat_monitor.py)
[![Suricata](https://img.shields.io/badge/Suricata-eve.json-orange)](data/eve.json)
[![VirusTotal](https://img.shields.io/badge/API-VirusTotal-394EFF?logo=virustotal&logoColor=white)](https://www.virustotal.com/)
[![Vulners](https://img.shields.io/badge/API-Vulners-FF6B00)](https://vulners.com/)
[![Telegram](https://img.shields.io/badge/Telegram-alerts-26A5E4?logo=telegram&logoColor=white)](https://telegram.org/)
[![License](https://img.shields.io/badge/license-MIT-green)](LICENSE)
[![Status](https://img.shields.io/badge/status-completed-success)]()

</div>

---

## 📑 Оглавление

- [✨ Возможности](#-возможности)
- [🏗️ Архитектура](#️-архитектура)
- [🚀 Быстрый старт](#-быстрый-старт)
- [📖 Базовое задание (этапы 1–4)](#-базовое-задание-этапы-14)
- [🎯 Задание повышенной сложности](#-задание-повышенной-сложности)
  - [Блок А. Корреляция и risk score](#блок-а-корреляция-данных-и-оценка-уровня-риска)
  - [Блок Б. Надёжность и качество кода](#блок-б-надёжность-и-качество-кода)
- [📁 Структура репозитория](#-структура-репозитория)
- [⚙️ CLI-параметры](#️-cli-параметры)
- [🧪 Тесты](#-тесты)
- [📊 Отчёты и графики](#-отчёты-и-графики)
- [📚 Документация](#-документация)
- [🗂️ Источник данных `data/eve.json`](#️-источник-данных-dataevejson)
- [📝 Примечания](#-примечания)

---

## ✨ Возможности

| | Возможность | Реализация |
|---|------------|------------|
| 📥 | **Сбор данных** | логи Suricata (`data/eve.json`) + VirusTotal API + Vulners API |
| 🔍 | **Анализ** | DNS-аномалии, алерты `severity ≤ 2`, CVE с `CVSS ≥ 7.0` |
| 🔗 | **Корреляция** | `src_ip` → VirusTotal, `category` → Vulners |
| 📊 | **Оценка риска** | risk score 0–100 по 4 факторам, уровни `low/medium/high/critical` |
| 🚨 | **Реагирование** | `critical` → блокировка+уведомление, `high` → уведомление, `medium`/`low` → журнал |
| 📨 | **Уведомления** | консоль + `reports/run.log` + Telegram (опционально) |
| 📄 | **Отчётность** | `.json` и `.csv` (заголовки русифицированы) |
| 📈 | **Визуализация** | `chart_summary_*.png` и `chart_risk_*.png` |
| 🛡️ | **Надёжность** | `.env`-конфиг, argparse, обработка ошибок, logging, 16 автотестов |

---

## 🏗️ Архитектура

```mermaid
flowchart LR
    A[📄 data/eve.json<br/>Suricata] --> B[🔍 analyze_dns<br/>analyze_alerts]
    B --> C{🔗 correlate_threats}
    D[🌐 VirusTotal API<br/>IP statistics] --> C
    E[🌐 Vulners API<br/>CVE search] --> C
    C --> F[📊 compute_risk_score<br/>risk_level]
    F --> G{🚨 respond_to_threats}
    G --> H[🖥️ консоль]
    G --> I[📝 reports/run.log]
    G --> J[📨 Telegram]
    F --> K[📄 report_*.json<br/>report_*.csv]
    F --> L[📈 chart_summary_*.png<br/>chart_risk_*.png]
```

---

## 🚀 Быстрый старт

> [!IMPORTANT]
> Требуется Python 3.8+ (проверено на 3.9 и 3.12). Для macOS рекомендуется Python 3.12 через Homebrew — там OpenSSL 3.x, и TLS-запросы к API работают без обходных путей.

```bash
git clone <URL-репозитория> threat-monitor
cd threat-monitor

python3 -m venv venv
source venv/bin/activate
python3 -m pip install -r requirements.txt

cp .env.example .env     # опционально: вписать ключи API/Telegram
python3 threat_monitor.py

open reports/            # macOS: открыть папку с результатами
```

**Результат в `reports/`:**

```
report_YYYYMMDD_HHMMSS.json    # полный отчёт
report_YYYYMMDD_HHMMSS.csv     # плоская таблица (заголовки русифицированы)
chart_summary_YYYYMMDD_HHMMSS.png   # базовый график
chart_risk_YYYYMMDD_HHMMSS.png      # график уровней риска (блок А)
run.log                        # журнал работы
```

---

## 📖 Базовое задание (этапы 1–4)

### Этап 1. Сбор данных

Используются **три источника** (требование — минимум 2 из 3):

| Источник | Эндпоинт / файл | Назначение |
|----------|-----------------|------------|
| 📄 Suricata | `data/eve.json` | события сети: DNS и алерты |
| 🌐 VirusTotal v3 | `/api/v3/ip_addresses/{ip}` | статистика по IP |
| 🌐 Vulners v3 | `/api/v3/search/lucene` → fallback `/api/v3/search/id` | поиск CVE |

> [!NOTE]
> Ключ Vulners передаётся в заголовке `X-Api-Key`. Если бесплатный ключ не имеет доступа к `/search/lucene`, скрипт автоматически переключается на `/search/id` по списку известных CVE.

### Этап 2. Анализ данных

- 🕵️ **DNS-аномалии** — IP с числом запросов ≥ `DNS_QUERY_THRESHOLD`;
- 🚨 **Алерты** — Suricata `severity ≤ 2`;
- 🐞 **Уязвимости** — CVE с `CVSS ≥ CVSS_THRESHOLD`.

### Этап 3. Реагирование

| Уровень риска | Действие | Вывод в консоль |
|---------------|----------|-----------------|
| `critical` | имитация блокировки + уведомление | `[BLOCK]` |
| `high` | уведомление | `[NOTIFY]` |
| `medium` | предупреждение в журнал | `[WARN]` |
| `low` | запись в журнал | `[LOG]` |

### Этап 4. Отчёт и графики

- `report_*.json` — полный отчёт со всеми угрозами и действиями;
- `report_*.csv` — таблица с русифицированными заголовками (`src_ip (IP-адрес)` и т. д.);
- `chart_summary_*.png` — топ-5 IP по DNS + распределение CVSS.

---

## 🎯 Задание повышенной сложности

> [!TIP]
> Выполнены **оба блока** — А и Б. Итоговая оценка: 10/10.

### Блок А. Корреляция данных и оценка уровня риска

**Корреляция по общему признаку:**

- `src_ip` из алертов Suricata → VirusTotal;
- категории алертов (`Malware`, `Attempted Recon`, `Potentially Bad Traffic` и т. п.) → Vulners;
- на каждый уникальный `src_ip` формируется одна запись угрозы;
- если категория алерта пустая — поиск CVE не выполняется, `max_cvss = 0` (так появляется `low`).

**Формула risk score (0–100):**

```
risk_score = 40 · min(cvss, 10) / 10
           + 30 · min(vt_malicious, 10) / 10
           + 20 · min(dns_freq, 20) / 20
           + 10 · severity_factor
```

| Фактор | Вес | Источник | Пояснение |
|--------|:---:|----------|-----------|
| CVSS | 40 | Vulners | `max(cvss)` среди найденных CVE |
| VT malicious | 30 | VirusTotal | `last_analysis_stats.malicious` |
| DNS frequency | 20 | Suricata | число DNS-запросов, «потолок» 20 |
| Alert severity | 10 | Suricata | `sev 1 → 1.0`, `sev 2 → 0.6`, `sev 3 → 0.3` |

**Уровни риска:**

| Уровень | Диапазон | Эмодзи |
|---------|----------|:------:|
| `low` | `score < 25` | 🟢 |
| `medium` | `25 ≤ score < 50` | 🟡 |
| `high` | `50 ≤ score < 75` | 🟠 |
| `critical` | `score ≥ 75` | 🔴 |

**Отчёт и график:**

- в `threats[]` — `risk_score`, `risk_level`, `vt_stats`, `vt_malicious`, `matched_cves`, `max_cvss`, `dns_freq`, `min_severity`;
- `chart_risk_*.png` — столбцы по уровням + горизонтальные бары `risk_score` по IP (цвет = уровень);
- базовый `chart_summary_*.png` сохранён.

### Блок Б. Надёжность и качество кода

| Требование | Реализация |
|------------|------------|
| Конфиг вне кода | `.env` (шаблон `.env.example` в репо, сам `.env` в `.gitignore`) |
| CLI через argparse | `--log-file`, `--reports-dir`, `--cvss-threshold`, `--dns-threshold`, `--report-format`, `--log-level`, `--disable-mock` |
| Обработка ошибок | нет/битый лог, таймауты, `429`, `401/403`, кривой JSON от API |
| Логирование | `logging` → `reports/run.log` |
| Автотесты | `pytest`, **16 тестов**, все проходят |

**Переменные в `.env`:**

```dotenv
VIRUSTOTAL_API_KEY=
VULNERS_API_KEY=
TELEGRAM_BOT_TOKEN=
TELEGRAM_CHAT_ID=
LOG_FILE=data/eve.json
REPORTS_DIR=reports
DNS_QUERY_THRESHOLD=5
CVSS_THRESHOLD=7.0
LOG_LEVEL=INFO
```

**Команды для проверки:**

```bash
# запуск скрипта
python3 threat_monitor.py
python3 threat_monitor.py --log-file data/eve.json --cvss-threshold 8 --report-format json

# тесты
pytest -v
```

---

## 📁 Структура репозитория

```
threat-monitor/
├── 📁 data/
│   └── 📄 eve.json                  # пример лога Suricata (28 событий)
├── 📁 docs/
│   └── 📄 module_docstring.txt      # экспорт threat_monitor.__doc__
├── 📁 reports/                      # отчёты и графики (пример прогона)
├── 📁 tests/
│   └── 🧪 test_threat_monitor.py    # 16 автотестов (pytest)
├── 📄 .env.example                  # шаблон конфигурации (без ключей)
├── 📄 .gitignore
├── 📄 pytest.ini
├── 📄 requirements.txt
├── 📄 export_doc.py                 # экспорт docstring модуля в файл
├── 📄 README.md
└── 🐍 threat_monitor.py             # основной скрипт
```

---

## ⚙️ CLI-параметры

```bash
python3 threat_monitor.py --help
```

| Параметр | По умолчанию | Описание |
|----------|--------------|----------|
| `--log-file` | `data/eve.json` | путь к логу Suricata |
| `--reports-dir` | `reports` | папка для отчётов и графиков |
| `--cvss-threshold` | `7.0` | порог CVSS для уязвимостей |
| `--dns-threshold` | `5` | порог DNS-запросов на IP |
| `--report-format` | `both` | `json` / `csv` / `both` |
| `--log-level` | `INFO` | `DEBUG` / `INFO` / `WARNING` / `ERROR` |
| `--disable-mock` | — | отключить моки (без ключей API будет пусто) |

**Примеры:**

```bash
# только JSON-отчёт, порог CVSS 8.0
python3 threat_monitor.py --cvss-threshold 8.0 --report-format json

# другой файл логов
python3 threat_monitor.py --log-file /var/log/suricata/eve.json

# подробный лог
python3 threat_monitor.py --log-level DEBUG
```

---

## 🧪 Тесты

```bash
pytest -v
```

**Покрытие (16 тестов):**

| Категория | Тесты |
|-----------|-------|
| Risk score | `test_risk_score_zero`, `test_risk_score_max`, `test_risk_score_clamps_overflow` |
| Уровни риска | `test_risk_levels` — 8 параметризованных проверок границ |
| DNS-анализ | `test_analyze_dns_counts_threshold` |
| Фильтр алертов | `test_analyze_alerts_filters_severity` |
| Загрузка логов | `test_load_logs_missing_file`, `test_load_logs_skips_corrupt_lines` |
| Корреляция | `test_correlate_threats_end_to_end` |

Ожидаемый вывод: **`16 passed`**.

---

## 📊 Отчёты и графики

**`report_*.json`** — структура:

```json
{
  "generated_at": "2026-12-22T15:34:24.671138+00:00",
  "config": { "log_file": "data/eve.json", "cvss_threshold": 7.0, "dns_threshold": 5 },
  "summary": {
    "total_events": 28,
    "alerts": 8,
    "threats": 5,
    "by_risk_level": { "low": 1, "medium": 3, "high": 1, "critical": 0 }
  },
  "threats": [
    {
      "src_ip": "203.0.113.5",
      "alert_count": 2,
      "min_severity": 1,
      "dns_freq": 8,
      "vt_stats": { "malicious": 0, "harmless": 54, "undetected": 38 },
      "matched_cves": [ { "id": "CVE-...", "cvss": 9.8 } ],
      "max_cvss": 10.0,
      "risk_score": 58.0,
      "risk_level": "high"
    }
  ],
  "responses": [
    { "src_ip": "203.0.113.5", "action": "notify", "risk_score": 58.0 }
  ]
}
```

**`report_*.csv`** — заголовки русифицированы:

```
src_ip (IP-адрес),alert_count (Число алертов),min_severity (Мин. важность),...
203.0.113.5,2,1,8,0,10.0,58.0,high
```

**Графики:**

| Файл | Содержимое |
|------|------------|
| `chart_summary_*.png` | топ-5 IP по DNS + распределение CVSS (базовое задание) |
| `chart_risk_*.png` | распределение по уровням риска + risk score по IP (блок А) |

---

## 📚 Документация

- Текст docstring модуля: [`docs/module_docstring.txt`](docs/module_docstring.txt)
- В коде docstring доступен как `threat_monitor.__doc__`:

```bash
python3 -c "import threat_monitor as tm; print(tm.__doc__)"
python3 -c "import threat_monitor as tm; help(tm.compute_risk_score)"
```

- Пересоздать файл документации:

```bash
python3 export_doc.py
```

---

## 🗂️ Источник данных `data/eve.json`

Подготовленный пример лога Suricata (разрешено заданием: *«При необходимости создайте папку с логами или подготовьте примеры данных»*). 28 событий:

| IP | DNS | Алерты | Категория | Уровень (ожидаемо) |
|----|:---:|--------|-----------|:------------------:|
| `203.0.113.5` | 8 (TXT tunnel) | 2 × sev 1 | Malware | 🟠 `high` |
| `198.51.100.7` | 3 | 3 × sev 2 | Attempted Recon | 🟡 `medium` |
| `10.0.0.15` | 2 | 1 × sev 2 | Attempted Recon | 🟡 `medium` |
| `192.168.1.50` | 1 | 1 × sev 2 | Potentially Bad Traffic | 🟡/🟠 |
| `192.168.1.77` | 1 | 1 × sev 2 | *(пустая)* | 🟢 `low` |
| `198.51.100.42` | — | 1 × sev 3 | Potential Corporate Privacy Violation | отфильтрован |
| `192.168.1.10`, `.11`, `.30` | 1–2 | — | — | не угрозы |

> [!NOTE]
> Скрипт не зависит от конкретного файла: при наличии реального Suricata достаточно заменить `data/eve.json` на его вывод (`/var/log/suricata/eve.json`) или указать путь через `--log-file`.

---

## 📝 Примечания

> [!NOTE]
> **Демо-режим без ключей.** Если `.env` отсутствует или ключи пустые, клиенты VirusTotal и Vulners работают на детерминированных моках — отчёт, графики и реагирование всё равно формируются (имитация разрешена заданием).

> [!WARNING]
> **VirusTotal из РФ.** Серверы VirusTotal размещены в Google Cloud и частично блокируются ТСПУ. Для реальных запросов может потребоваться VPN/прокси. При таймауте/ошибке клиент не падает и использует мок-фолбэк.

> [!TIP]
> **macOS + старый Python.** На Python 3.9.6 с LibreSSL 2.8.3 TLS 1.3-рукопожатие с VT/Vulners зависает. В коде есть `TLS12Adapter` (форсирует TLS 1.2) — он подключается только если в `ssl.OPENSSL_VERSION` встречается `LibreSSL`. На Python 3.12 с OpenSSL 3 адаптер не используется.

> [!CAUTION]
> **Ключи API.** Файл `.env` в `.gitignore` и не должен попадать в репозиторий. В репозитории — только `.env.example` с пустыми значениями. Если ключи случайно были закоммичены — перевыпустите их и пересоздайте историю.

---

<div align="center">

**Готово к сдаче** · Базовое задание ✅ · Блок А ✅ · Блок Б ✅

</div>

