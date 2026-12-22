"""
Threat Monitor — автоматизированный мониторинг и реагирование на угрозы.

Назначение:
    Скрипт собирает данные об угрозах из логов Suricata (eve.json) и API
    (VirusTotal, Vulners), коррелирует их, рассчитывает оценку риска (risk score),
    присваивает уровень риска и выполняет реагирование в зависимости от уровня.

Блок А (повышенная сложность):
    - корреляция: src_ip из алертов Suricata → VirusTotal; категории алертов → Vulners;
    - risk score (0–100) по формуле:
        40 * min(cvss, 10) / 10
      + 30 * min(vt_malicious, 10) / 10
      + 20 * min(dns_freq, 20) / 20
      + 10 * severity_factor (sev 1 → 1.0, sev 2 → 0.6, sev 3 → 0.3);
    - уровни риска: low (<25), medium (25–49), high (50–74), critical (≥75);
    - реагирование: critical → блокировка + уведомление; high → уведомление;
      medium → предупреждение в журнал; low → запись в журнал;
    - дополнительный график распределения по уровням риска.

Блок Б (повышенная сложность):
    - конфигурация через .env (шаблон — .env.example);
    - CLI через argparse;
    - обработка ошибок: отсутствие/повреждение логов, таймауты, 429/403/401;
    - логирование через logging (файл reports/run.log);
    - автотесты (pytest).

Пример запуска:
    python3 threat_monitor.py
    python3 threat_monitor.py --log-file data/eve.json --cvss-threshold 8 --report-format json

Docstring модуля доступен как threat_monitor.__doc__.
"""

import argparse
import hashlib
import json
import logging
import os
import ssl
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import pandas as pd
import requests
from requests.adapters import HTTPAdapter
from urllib3.poolmanager import PoolManager

try:
    from dotenv import load_dotenv
    load_dotenv(Path(__file__).resolve().parent / ".env")
except ImportError:
    pass

log = logging.getLogger("threat_monitor")

RISK_LEVELS = ("low", "medium", "high", "critical")
RISK_COLORS = {
    "low": "#3cb371",
    "medium": "#f0c040",
    "high": "#e67e22",
    "critical": "#c0392b",
}

RISK_LEVEL_RU = {
    "low": "низкий",
    "medium": "средний",
    "high": "высокий",
    "critical": "критический",
}
ACTION_RU = {
    "block_and_notify": "блокировка + уведомление",
    "notify": "уведомление",
    "log_warning": "предупреждение в журнал",
    "log_only": "запись в журнал",
}

BROWSER_UA = (
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/122.0.0.0 Safari/537.36"
)


class TLS12Adapter(HTTPAdapter):
    """HTTP-адаптер, форсирующий TLS 1.2 для HTTPS-запросов.

    На macOS со старым Python (LibreSSL 2.8.3) TLS 1.3-рукопожатие
    с некоторыми API зависает. Явное ограничение TLS 1.2 решает проблему.
    На Python 3.12 с OpenSSL 3 адаптер не подключается.
    """

    def init_poolmanager(self, connections, maxsize, block=False, **kwargs):
        """Создаёт пул соединений с TLS-контекстом, ограниченным TLS 1.2."""
        ctx = ssl.create_default_context()
        try:
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            ctx.maximum_version = ssl.TLSVersion.TLSv1_2
        except AttributeError:
            ctx.options |= ssl.OP_NO_TLSv1 | ssl.OP_NO_TLSv1_1
        self.poolmanager = PoolManager(
            num_pools=connections,
            maxsize=maxsize,
            block=block,
            ssl_context=ctx,
        )


def make_session() -> requests.Session:
    """Создаёт requests.Session с браузерным User-Agent и TLS 1.2 при необходимости.

    Returns:
        Настроенная сессия requests.Session.
    """
    s = requests.Session()
    s.headers.update({"User-Agent": BROWSER_UA})
    if "LibreSSL" in ssl.OPENSSL_VERSION:
        s.mount("https://", TLS12Adapter())
    return s


_http = make_session()


def parse_args(argv=None):
    """Разбирает аргументы командной строки.

    Args:
        argv: Список аргументов (по умолчанию sys.argv[1:]).

    Returns:
        Объект argparse.Namespace с параметрами запуска.
    """
    p = argparse.ArgumentParser(description="Threat Monitor")
    p.add_argument("--log-file", default=os.getenv("LOG_FILE", "data/eve.json"),
                   help="Путь к логу Suricata (eve.json)")
    p.add_argument("--reports-dir", default=os.getenv("REPORTS_DIR", "reports"),
                   help="Куда складывать отчёты и графики")
    p.add_argument("--cvss-threshold", type=float,
                   default=float(os.getenv("CVSS_THRESHOLD", "7.0")),
                   help="Порог CVSS для уязвимостей")
    p.add_argument("--dns-threshold", type=int,
                   default=int(os.getenv("DNS_QUERY_THRESHOLD", "5")),
                   help="Порог DNS-запросов на IP")
    p.add_argument("--report-format", choices=("json", "csv", "both"), default="both",
                   help="Формат отчёта")
    p.add_argument("--log-level",
                   choices=("DEBUG", "INFO", "WARNING", "ERROR"),
                   default=os.getenv("LOG_LEVEL", "INFO"))
    p.add_argument("--disable-mock", action="store_true",
                   help="Отключить моки (без ключей API и при ошибках будет пусто)")
    return p.parse_args(argv)


def setup_logging(level: str, reports_dir: Path) -> None:
    """Настраивает логирование в файл reports/run.log и в консоль.

    Args:
        level: Уровень логирования (DEBUG/INFO/WARNING/ERROR).
        reports_dir: Папка для файла run.log.
    """
    reports_dir.mkdir(parents=True, exist_ok=True)
    file_fmt = logging.Formatter("%(asctime)s | %(levelname)-8s | %(message)s")
    console_fmt = logging.Formatter("%(levelname)-8s | %(message)s")

    fh = logging.FileHandler(reports_dir / "run.log", encoding="utf-8")
    fh.setFormatter(file_fmt)
    ch = logging.StreamHandler(sys.stdout)
    ch.setFormatter(console_fmt)

    logging.basicConfig(
        level=getattr(logging, level),
        handlers=[fh, ch],
    )


def _log_section(title: str) -> None:
    """Пишет в лог заголовок секции для наглядности.

    Args:
        title: Название этапа/секции.
    """
    log.info("")
    log.info("─" * 64)
    log.info("  %s", title)
    log.info("─" * 64)


def load_suricata_logs(path: Path) -> list:
    """Загружает события Suricata из файла eve.json.

    Файл читается построчно; каждая строка — отдельный JSON-объект.
    Некорректные строки пропускаются с предупреждением в лог.

    Args:
        path: Путь к файлу eve.json.

    Returns:
        Список словарей с событиями. Пустой список, если файл не найден
        или не читается.
    """
    events = []
    if not path.exists():
        log.error("Файл логов не найден: %s", path)
        return events
    try:
        with open(path, "r", encoding="utf-8") as f:
            for line_no, line in enumerate(f, 1):
                line = line.strip()
                if not line:
                    continue
                try:
                    events.append(json.loads(line))
                except json.JSONDecodeError as exc:
                    log.warning("Строка %d: некорректный JSON (%s)", line_no, exc)
    except OSError as exc:
        log.error("Не удалось прочитать %s: %s", path, exc)
    return events


def analyze_dns(events: list, threshold: int) -> dict:
    """Ищет IP с аномально большим числом DNS-запросов.

    Args:
        events: Список событий Suricata.
        threshold: Минимальное число DNS-запросов, чтобы IP считался подозрительным.

    Returns:
        Словарь с полями:
          - counts: {ip: число DNS-запросов};
          - suspicious: список словарей {"src_ip": ..., "dns_queries": ...}.
    """
    counts = Counter()
    for ev in events:
        if ev.get("event_type") == "dns" and ev.get("src_ip"):
            counts[ev["src_ip"]] += 1
    suspicious = [{"src_ip": ip, "dns_queries": cnt}
                  for ip, cnt in counts.most_common() if cnt >= threshold]
    return {"counts": dict(counts), "suspicious": suspicious}


def analyze_alerts(events: list) -> list:
    """Отбирает алерты Suricata с severity ≤ 2 (высокая и средняя важность).

    Args:
        events: Список событий Suricata.

    Returns:
        Список словарей с полями timestamp, src_ip, dest_ip, signature,
        category, severity.
    """
    alerts = []
    for ev in events:
        if ev.get("event_type") != "alert":
            continue
        a = ev.get("alert", {})
        sev = a.get("severity", 3)
        if sev <= 2:
            alerts.append({
                "timestamp": ev.get("timestamp", ""),
                "src_ip": ev.get("src_ip", ""),
                "dest_ip": ev.get("dest_ip", ""),
                "signature": a.get("signature", ""),
                "category": a.get("category", ""),
                "severity": sev,
            })
    return alerts


class MockVTClient:
    """Мок-клиент VirusTotal для демо-режима и тестов.

    Возвращает детерминированные значения на основе MD5-хеша IP,
    чтобы один и тот же IP всегда давал одинаковый результат.
    """

    def lookup_ip(self, ip: str) -> dict:
        """Возвращает фиктивную статистику VirusTotal для IP."""
        h = int(hashlib.md5(ip.encode()).hexdigest()[:8], 16)
        return {
            "malicious": h % 10,
            "suspicious": (h // 10) % 5,
            "harmless": 70,
            "undetected": 5,
        }


class MockVulnersClient:
    """Мок-клиент Vulners для демо-режима и тестов.

    Возвращает детерминированную выборку из встроенного списка CVE.
    """

    _DATA = [
        {"id": "CVE-2024-0001", "title": "RCE in HTTP Server", "cvss": 9.8},
        {"id": "CVE-2024-0002", "title": "SQL Injection in Web App", "cvss": 8.6},
        {"id": "CVE-2024-0003", "title": "Privilege Escalation in Kernel", "cvss": 7.8},
        {"id": "CVE-2024-0004", "title": "XSS in CMS", "cvss": 5.4},
        {"id": "CVE-2024-0005", "title": "DoS in DNS Resolver", "cvss": 6.5},
        {"id": "CVE-2024-0006", "title": "Auth Bypass in VPN", "cvss": 9.1},
        {"id": "CVE-2024-0007", "title": "Info Disclosure in API", "cvss": 4.3},
        {"id": "CVE-2024-0008", "title": "Buffer Overflow in FTP", "cvss": 8.2},
    ]

    def search(self, query: str, size: int = 20) -> list:
        """Возвращает фиктивную выборку CVE по строке-запросу."""
        h = int(hashlib.md5(query.encode()).hexdigest()[:8], 16)
        start = h % len(self._DATA)
        return [self._DATA[(start + i) % len(self._DATA)] for i in range(3)]


def _extract_cvss(src: dict) -> float:
    """Извлекает CVSS-балл из объекта Vulners в разных форматах ответа.

    Args:
        src: Словарь с данными уязвимости из ответа API.

    Returns:
        CVSS-балл (float) или 0.0, если балл не найден.
    """
    cvss = src.get("cvss")
    if isinstance(cvss, (int, float)):
        return float(cvss)
    if isinstance(cvss, dict):
        for k in ("score", "cvss3_base_score", "base_score"):
            if isinstance(cvss.get(k), (int, float)):
                return float(cvss[k])
        c3 = cvss.get("cvss3")
        if isinstance(c3, dict):
            for k in ("cvss3_base_score", "score"):
                if isinstance(c3.get(k), (int, float)):
                    return float(c3[k])
    metrics = src.get("metrics")
    if isinstance(metrics, dict):
        for v in metrics.values():
            if isinstance(v, dict):
                for k in ("cvss3_base_score", "cvss2_base_score", "score"):
                    if isinstance(v.get(k), (int, float)):
                        return float(v[k])
    return 0.0


class VirusTotalClient:
    """Клиент VirusTotal API v3 для проверки IP-адресов.

    При отсутствии ключа или при сетевой ошибке (таймаут, 429, 401/403)
    использует мок-фолбэк, если allow_mock=True.
    """

    URL = "https://www.virustotal.com/api/v3/ip_addresses/{ip}"

    def __init__(self, api_key: str, timeout: int = 15, allow_mock: bool = True):
        """Инициализирует клиент.

        Args:
            api_key: API-ключ VirusTotal (может быть пустым).
            timeout: Таймаут HTTP-запроса в секундах.
            allow_mock: Разрешить мок-фолбэк при отсутствии ключа/ошибках.
        """
        self.api_key = api_key
        self.timeout = timeout
        self.allow_mock = allow_mock
        self._mock = MockVTClient()
        if not api_key:
            log.warning("VIRUSTOTAL_API_KEY не задан — используется мок VT")

    def _empty(self) -> dict:
        """Возвращает пустую статистику VirusTotal."""
        return {"malicious": 0, "suspicious": 0, "harmless": 0, "undetected": 0}

    def lookup_ip(self, ip: str) -> dict:
        """Запрашивает статистику VirusTotal по IP-адресу.

        Args:
            ip: IP-адрес для проверки.

        Returns:
            Словарь last_analysis_stats (malicious, suspicious, harmless, undetected).
        """
        if not self.api_key:
            return self._mock.lookup_ip(ip) if self.allow_mock else self._empty()
        try:
            r = _http.get(
                self.URL.format(ip=ip),
                headers={"x-apikey": self.api_key},
                timeout=self.timeout,
            )
            if r.status_code == 429:
                log.warning("VT: превышен лимит запросов на %s", ip)
                return self._mock.lookup_ip(ip) if self.allow_mock else self._empty()
            if r.status_code == 404:
                log.info("VT: IP %s не найден в базе", ip)
                return self._empty()
            if r.status_code in (401, 403):
                log.error("VT: HTTP %s — проверьте ключ (%s)", r.status_code, ip)
                return self._mock.lookup_ip(ip) if self.allow_mock else self._empty()
            r.raise_for_status()
            return r.json()["data"]["attributes"]["last_analysis_stats"]
        except requests.Timeout:
            log.error("VT: таймаут для %s", ip)
            if self.allow_mock:
                log.info("VT: используется мок-фолбэк для %s", ip)
                return self._mock.lookup_ip(ip)
        except requests.RequestException as exc:
            log.error("VT: ошибка запроса для %s — %s", ip, exc)
            if self.allow_mock:
                log.info("VT: используется мок-фолбэк для %s", ip)
                return self._mock.lookup_ip(ip)
        except (KeyError, ValueError) as exc:
            log.error("VT: неожиданный ответ для %s — %s", ip, exc)
        return self._empty()


class VulnersClient:
    """Клиент Vulners API v3 для поиска уязвимостей.

    Ключ передаётся в заголовке X-Api-Key (актуальный способ).
    Основной запрос — /api/v3/search/lucene; если он недоступен (403/404),
    выполняется запасной поиск по ID через /api/v3/search/id.
    """

    URL_LUCENE = "https://vulners.com/api/v3/search/lucene"
    URL_BY_ID = "https://vulners.com/api/v3/search/id"

    FALLBACK_CVES = [
        "CVE-2021-44228",
        "CVE-2022-22965",
        "CVE-2023-4966",
        "CVE-2024-3094",
    ]

    def __init__(self, api_key: str, timeout: int = 15, allow_mock: bool = True):
        """Инициализирует клиент.

        Args:
            api_key: API-ключ Vulners (scope должен быть 'api').
            timeout: Таймаут HTTP-запроса в секундах.
            allow_mock: Разрешить мок-фолбэк при отсутствии ключа/ошибках.
        """
        self.api_key = api_key
        self.timeout = timeout
        self.allow_mock = allow_mock
        self._mock = MockVulnersClient()
        self._lucene_blocked = False
        if not api_key:
            log.warning("VULNERS_API_KEY не задан — используется мок Vulners")

    def _headers(self) -> dict:
        """Возвращает заголовки для запросов к Vulners."""
        return {
            "X-Api-Key": self.api_key,
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": BROWSER_UA,
        }

    def _parse_items(self, data: dict) -> list:
        """Разбирает ответ Vulners (/search/lucene или /search/id) в список CVE.

        Args:
            data: JSON-ответ API.

        Returns:
            Список словарей {"id", "title", "cvss", "published"}.
        """
        out = []
        payload = data.get("data", {}) if isinstance(data, dict) else {}
        items = []

        if isinstance(payload, dict):
            if isinstance(payload.get("search"), list):
                items = payload["search"]
            elif isinstance(payload.get("documents"), dict):
                items = list(payload["documents"].values())
            elif isinstance(payload.get("items"), list):
                items = payload["items"]
            elif "id" in payload and isinstance(payload["id"], dict):
                items = [payload["id"]]

        if not items and isinstance(payload, dict):
            for k, v in payload.items():
                if isinstance(v, dict) and ("cvss" in v or "title" in v):
                    items.append(v)

        for item in items:
            if not isinstance(item, dict):
                continue
            src = item.get("_source", item)
            cid = src.get("id") or src.get("cve") or item.get("id", "")
            if not cid:
                continue
            out.append({
                "id": cid,
                "title": src.get("title") or src.get("description", "")[:120],
                "cvss": _extract_cvss(src),
                "published": src.get("published", ""),
            })
        return out

    def _search_lucene(self, query: str, size: int = 20) -> list:
        """Поиск в Vulners через /api/v3/search/lucene.

        Args:
            query: Строка поискового запроса Lucene.
            size: Максимальное число результатов.

        Returns:
            Список CVE или пустой список при ошибке.
        """
        r = _http.post(
            self.URL_LUCENE,
            json={"query": query, "size": size, "fields": ["*"]},
            headers=self._headers(),
            timeout=self.timeout,
        )
        if r.status_code in (401, 403):
            log.error("Vulners: HTTP %s на /search/lucene — проверьте scope ключа ('api')",
                      r.status_code)
            return []
        if r.status_code == 429:
            log.warning("Vulners: превышен лимит запросов")
            return []
        r.raise_for_status()
        data = r.json()
        if data.get("result") not in (None, "OK"):
            log.warning("Vulners вернул статус: %s", data.get("result"))
            return []
        return self._parse_items(data)

    def _search_by_id(self, cve_ids: list) -> list:
        """Запасной поиск по ID через /api/v3/search/id.

        Используется, если /search/lucene недоступен для бесплатного ключа.

        Args:
            cve_ids: Список идентификаторов CVE.

        Returns:
            Список CVE, найденных по ID.
        """
        out = []
        for cid in cve_ids:
            try:
                r = _http.post(
                    self.URL_BY_ID,
                    json={"id": cid, "fields": ["*"]},
                    headers=self._headers(),
                    timeout=self.timeout,
                )
                if r.status_code in (401, 403):
                    log.error("Vulners: HTTP %s на /search/id", r.status_code)
                    return []
                if r.status_code == 429:
                    log.warning("Vulners: превышен лимит запросов на /search/id")
                    break
                r.raise_for_status()
                data = r.json()
                if data.get("result") not in (None, "OK"):
                    log.warning("Vulners /search/id вернул статус: %s",
                                data.get("result"))
                    continue
                parsed = self._parse_items(data)
                for p in parsed:
                    if p["id"] not in {x["id"] for x in out}:
                        out.append(p)
            except requests.Timeout:
                log.error("Vulners: таймаут на /search/id для %s", cid)
            except requests.RequestException as exc:
                log.error("Vulners: ошибка /search/id для %s — %s", cid, exc)
            except (KeyError, ValueError) as exc:
                log.error("Vulners: некорректный ответ /search/id — %s", exc)
        return out

    def search(self, query: str, size: int = 20) -> list:
        """Выполняет поиск уязвимостей в Vulners.

        Сначала пытается /search/lucene; при недоступности переходит на /search/id.
        При отсутствии ключа или ошибках может вернуть мок-данные.

        Args:
            query: Строка поискового запроса.
            size: Максимальное число результатов.

        Returns:
            Список словарей {"id", "title", "cvss", "published"}.
        """
        if not self.api_key:
            return self._mock.search(query, size) if self.allow_mock else []
        try:
            if not self._lucene_blocked:
                res = self._search_lucene(query, size)
                if res:
                    return res
                self._lucene_blocked = True
                log.warning("Vulners: /search/lucene недоступен — пробуем /search/id")

            res = self._search_by_id(self.FALLBACK_CVES)
            if res:
                return res

        except requests.Timeout:
            log.error("Vulners: таймаут запроса")
        except requests.RequestException as exc:
            log.error("Vulners: ошибка запроса — %s", exc)
        except (KeyError, ValueError) as exc:
            log.error("Vulners: некорректный ответ — %s", exc)

        if self.allow_mock:
            log.info("Vulners: используется мок-фолбэк")
            return self._mock.search(query, size)
        return []


def compute_risk_score(cvss: float, vt_malicious: int,
                       dns_freq: int, severity: int) -> float:
    """Рассчитывает итоговую оценку риска (0–100).

    Формула:
        40 * min(cvss, 10) / 10
      + 30 * min(vt_malicious, 10) / 10
      + 20 * min(dns_freq, 20) / 20
      + 10 * severity_factor

    Args:
        cvss: Максимальный CVSS среди найденных CVE.
        vt_malicious: Число срабатываний антивирусов в VirusTotal.
        dns_freq: Частота DNS-событий для IP из логов Suricata.
        severity: Минимальная severity алертов Suricata (1–3).

    Returns:
        Оценка риска, округлённая до двух знаков (0.0–100.0).
    """
    sev_map = {1: 1.0, 2: 0.6, 3: 0.3}
    return round(
        40.0 * min(max(cvss, 0.0), 10.0) / 10.0
        + 30.0 * min(max(vt_malicious, 0), 10) / 10.0
        + 20.0 * min(max(dns_freq, 0), 20) / 20.0
        + 10.0 * sev_map.get(severity, 0.0),
        2,
    )


def risk_level_from_score(score: float) -> str:
    """Преобразует числовую оценку риска в уровень.

    Args:
        score: Оценка риска (0–100).

    Returns:
        Один из уровней: 'low', 'medium', 'high', 'critical'.
    """
    if score >= 75:
        return "critical"
    if score >= 50:
        return "high"
    if score >= 25:
        return "medium"
    return "low"


def correlate_threats(alerts: list, dns_counts: dict,
                      vt_client, vulners_client,
                      cvss_threshold: float) -> list:
    """Сопоставляет алерты, DNS-активность и ответы API в список угроз.

    Для каждого уникального src_ip из алертов:
      - запрашивает VirusTotal по IP;
      - ищет CVE в Vulners по категориям алертов;
      - рассчитывает risk_score и риск-уровень.

    Args:
        alerts: Список алертов Suricata.
        dns_counts: Словарь {ip: число DNS-запросов}.
        vt_client: Клиент VirusTotal (реальный или мок).
        vulners_client: Клиент Vulners (реальный или мок).
        cvss_threshold: Порог CVSS для поиска уязвимостей.

    Returns:
        Список словарей-угроз с полями src_ip, alerts, alert_count,
        min_severity, dns_freq, vt_stats, vt_malicious, matched_cves,
        max_cvss, risk_score, risk_level.
    """
    grouped: dict = {}
    for al in alerts:
        grouped.setdefault(al["src_ip"], []).append(al)

    threats = []
    for ip, ip_alerts in grouped.items():
        dns_freq = dns_counts.get(ip, 0)
        vt_stats = vt_client.lookup_ip(ip)
        vt_mal = vt_stats.get("malicious", 0)
        min_sev = min(a["severity"] for a in ip_alerts)

        seen, cves = set(), []
        for cat in {a["category"] for a in ip_alerts if a["category"]}:
            query = f"{cat.lower()} AND cvss.score:[{cvss_threshold} TO 10.0]"
            for c in vulners_client.search(query):
                if c["id"] not in seen:
                    seen.add(c["id"])
                    cves.append(c)
        max_cvss = max((c["cvss"] for c in cves), default=0.0)

        score = compute_risk_score(max_cvss, vt_mal, dns_freq, min_sev)
        level = risk_level_from_score(score)

        threats.append({
            "src_ip": ip,
            "alerts": ip_alerts,
            "alert_count": len(ip_alerts),
            "min_severity": min_sev,
            "dns_freq": dns_freq,
            "vt_stats": vt_stats,
            "vt_malicious": vt_mal,
            "matched_cves": cves,
            "max_cvss": max_cvss,
            "risk_score": score,
            "risk_level": level,
        })
    return threats


def _notify_telegram(actions: list) -> None:
    """Отправляет уведомление в Telegram о критических и высоких угрозах.

    Текст сообщения русифицирован: уровни риска и действия переводятся
    через словари RISK_LEVEL_RU и ACTION_RU. В JSON-отчёте значения
    остаются английскими.

    Args:
        actions: Список действий из respond_to_threats().
    """
    token = os.getenv("TELEGRAM_BOT_TOKEN", "").strip()
    chat = os.getenv("TELEGRAM_CHAT_ID", "").strip()
    if not token or not chat:
        return
    important = [a for a in actions
                 if a["action"] in ("block_and_notify", "notify")]
    if not important:
        return

    lines = ["🚨 Отчёт монитора угроз:"]
    for a in important[:15]:
        level = RISK_LEVEL_RU.get(a["risk_level"], a["risk_level"])
        action = ACTION_RU.get(a["action"], a["action"])
        lines.append(
            f"• {a['src_ip']} — риск {a['risk_score']} ({level}) → {action}"
        )

    try:
        r = _http.post(
            f"https://api.telegram.org/bot{token}/sendMessage",
            json={"chat_id": chat, "text": "\n".join(lines)},
            timeout=15,
        )
        if r.status_code != 200:
            log.warning("Telegram: HTTP %s — %s", r.status_code, r.text[:200])
        else:
            log.info("Telegram: уведомление отправлено")
    except requests.RequestException as exc:
        log.error("Telegram: ошибка запроса — %s", exc)


def respond_to_threats(threats: list) -> list:
    """Выполняет реагирование в зависимости от уровня риска.

    Правила:
      - critical → имитация блокировки + уведомление;
      - high → уведомление;
      - medium → предупреждение в журнал;
      - low → запись в журнал.

    Args:
        threats: Список угроз из correlate_threats().

    Returns:
        Список словарей действий с полями src_ip, risk_level, risk_score,
        action, timestamp.
    """
    actions = []
    now = datetime.now(timezone.utc).isoformat()
    for t in threats:
        level, ip, score = t["risk_level"], t["src_ip"], t["risk_score"]
        if level == "critical":
            msg = f"[BLOCK] {ip} — risk {score} (critical) → блокировка + уведомление"
            log.warning(msg)
            print(msg)
            act = "block_and_notify"
        elif level == "high":
            msg = f"[NOTIFY] {ip} — risk {score} (high) → уведомление"
            log.warning(msg)
            print(msg)
            act = "notify"
        elif level == "medium":
            msg = f"[WARN] {ip} — risk {score} (medium) → журнал"
            log.info(msg)
            print(msg)
            act = "log_warning"
        else:
            msg = f"[LOG] {ip} — risk {score} (low) → журнал"
            log.info(msg)
            act = "log_only"
        actions.append({
            "src_ip": ip,
            "risk_level": level,
            "risk_score": score,
            "action": act,
            "timestamp": now,
        })
    _notify_telegram(actions)
    return actions


def _ts() -> str:
    """Возвращает текущую метку времени для имён файлов."""
    return datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")


def save_reports(report: dict, threats: list, reports_dir: Path, fmt: str) -> list:
    """Сохраняет отчёт в JSON и/или CSV.

    Args:
        report: Словарь полного отчёта.
        threats: Список угроз (для CSV).
        reports_dir: Папка для сохранения.
        fmt: 'json', 'csv' или 'both'.

    Returns:
        Список путей к сохранённым файлам.
    """
    reports_dir.mkdir(parents=True, exist_ok=True)
    ts = _ts()
    paths = []

    if fmt in ("json", "both"):
        p = reports_dir / f"report_{ts}.json"
        with open(p, "w", encoding="utf-8") as f:
            json.dump(report, f, ensure_ascii=False, indent=2)
        paths.append(p)
        log.info("  JSON-отчёт     : %s", p)

    if fmt in ("csv", "both"):
        rows = [{
            "src_ip": t["src_ip"],
            "alert_count": t["alert_count"],
            "min_severity": t["min_severity"],
            "dns_freq": t["dns_freq"],
            "vt_malicious": t["vt_malicious"],
            "max_cvss": t["max_cvss"],
            "risk_score": t["risk_score"],
            "risk_level": t["risk_level"],
        } for t in threats]
        p = reports_dir / f"report_{ts}.csv"
        pd.DataFrame(rows).to_csv(p, index=False, encoding="utf-8")
        paths.append(p)
        log.info("  CSV-отчёт      : %s", p)
    return paths


def plot_summary(threats: list, reports_dir: Path) -> Path:
    """Строит базовый график: топ IP по DNS и распределение CVSS.

    Args:
        threats: Список угроз.
        reports_dir: Папка для сохранения PNG.

    Returns:
        Путь к сохранённому файлу.
    """
    reports_dir.mkdir(parents=True, exist_ok=True)
    path = reports_dir / f"chart_summary_{_ts()}.png"
    fig, axes = plt.subplots(1, 2, figsize=(14, 6))

    ax = axes[0]
    top = sorted(threats, key=lambda x: x["dns_freq"], reverse=True)[:5]
    if top:
        ax.barh([t["src_ip"] for t in top][::-1],
                [t["dns_freq"] for t in top][::-1], color="tomato")
        ax.set_xlabel("DNS queries")
        ax.set_title("Топ-5 IP по DNS-запросам")
    else:
        ax.text(.5, .5, "нет данных", ha="center", va="center")
        ax.axis("off")

    ax = axes[1]
    scores = [c["cvss"] for t in threats for c in t["matched_cves"]]
    if scores:
        ax.hist(scores, bins=10, range=(0, 10), color="steelblue", edgecolor="black")
        ax.set_xlabel("CVSS")
        ax.set_ylabel("CVE")
        ax.set_title("Распределение CVSS")
    else:
        ax.text(.5, .5, "CVE не найдено", ha="center", va="center")
        ax.axis("off")

    plt.tight_layout()
    fig.savefig(path, dpi=120)
    plt.close(fig)
    log.info("  График-сводка  : %s", path)
    return path


def plot_risk_distribution(threats: list, reports_dir: Path) -> Path:
    """Строит дополнительный график: распределение по уровням риска и скоры.

    Args:
        threats: Список угроз.
        reports_dir: Папка для сохранения PNG.

    Returns:
        Путь к сохранённому файлу.
    """
    reports_dir.mkdir(parents=True, exist_ok=True)
    path = reports_dir / f"chart_risk_{_ts()}.png"
    fig, axes = plt.subplots(1, 2, figsize=(14, 6))

    ax = axes[0]
    counts = [sum(1 for t in threats if t["risk_level"] == lv) for lv in RISK_LEVELS]
    ax.bar(RISK_LEVELS, counts, color=[RISK_COLORS[l] for l in RISK_LEVELS])
    for i, c in enumerate(counts):
        ax.text(i, c, str(c), ha="center", va="bottom")
    ax.set_ylabel("Количество угроз")
    ax.set_title("Распределение угроз по уровням риска")

    ax = axes[1]
    if threats:
        order = sorted(threats, key=lambda t: t["risk_score"])
        ax.barh([t["src_ip"] for t in order],
                [t["risk_score"] for t in order],
                color=[RISK_COLORS[t["risk_level"]] for t in order])
        ax.set_xlim(0, 100)
        ax.set_xlabel("Risk score")
        ax.set_title("Risk score по угрозам")
    else:
        ax.text(.5, .5, "угроз нет", ha="center", va="center")
        ax.axis("off")

    plt.tight_layout()
    fig.savefig(path, dpi=120)
    plt.close(fig)
    log.info("  График рисков  : %s", path)
    return path


def main(argv=None) -> int:
    """Точка входа: загружает логи, анализирует, реагирует, сохраняет отчёты.

    Args:
        argv: Аргументы командной строки (по умолчанию sys.argv[1:]).

    Returns:
        Код возврата (0 — успех).
    """
    args = parse_args(argv)
    reports_dir = Path(args.reports_dir)
    setup_logging(args.log_level, reports_dir)

    log.info("═" * 64)
    log.info("  THREAT MONITOR — ЗАПУСК")
    log.info("═" * 64)
    log.info("  Файл логов     : %s", args.log_file)
    log.info("  Порог CVSS     : %s", args.cvss_threshold)
    log.info("  Порог DNS      : %s", args.dns_threshold)
    log.info("  Формат отчёта  : %s", args.report_format)
    log.info("  SSL            : %s", ssl.OPENSSL_VERSION)
    if os.getenv("TELEGRAM_BOT_TOKEN"):
        log.info("  Telegram       : настроен")
    else:
        log.info("  Telegram       : не настроен (только консоль/лог)")

    _log_section("ЭТАП 1. ЗАГРУЗКА ЛОГОВ")
    events = load_suricata_logs(Path(args.log_file))
    log.info("  Событий Suricata       : %d", len(events))

    dns = analyze_dns(events, args.dns_threshold)
    alerts = analyze_alerts(events)
    log.info("  Подозрительных IP      : %d", len(dns["suspicious"]))
    log.info("  Алертов severity≤2     : %d", len(alerts))

    _log_section("ЭТАП 2. КОРРЕЛЯЦИЯ И ОЦЕНКА РИСКА")
    vt = VirusTotalClient(os.getenv("VIRUSTOTAL_API_KEY", ""),
                          allow_mock=not args.disable_mock)
    vulners = VulnersClient(os.getenv("VULNERS_API_KEY", ""),
                            allow_mock=not args.disable_mock)

    threats = correlate_threats(alerts, dns["counts"], vt, vulners,
                                args.cvss_threshold)
    log.info("  Сформировано угроз     : %d", len(threats))

    _log_section("ЭТАП 3. РЕАГИРОВАНИЕ")
    actions = respond_to_threats(threats)

    _log_section("ЭТАП 4. ОТЧЁТЫ И ГРАФИКИ")
    by_level = {lv: sum(1 for t in threats if t["risk_level"] == lv)
                for lv in RISK_LEVELS}
    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "config": {
            "log_file": str(args.log_file),
            "cvss_threshold": args.cvss_threshold,
            "dns_threshold": args.dns_threshold,
        },
        "summary": {
            "total_events": len(events),
            "alerts": len(alerts),
            "threats": len(threats),
            "by_risk_level": by_level,
        },
        "threats": threats,
        "responses": actions,
    }
    save_reports(report, threats, reports_dir, args.report_format)
    plot_summary(threats, reports_dir)
    plot_risk_distribution(threats, reports_dir)

    log.info("")
    log.info("═" * 64)
    log.info("  ГОТОВО. Уровни риска: %s",
             ", ".join(f"{lv}={by_level[lv]}" for lv in RISK_LEVELS))
    log.info("═" * 64)
    return 0


if __name__ == "__main__":
    sys.exit(main())
