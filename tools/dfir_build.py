# -*- coding: utf-8 -*-
"""Сборка данных для раздела DFIR.

Собирает из dfir-src/raw (английский исходник) и dfir-src/ru (перевод)
четыре набора для страницы /dfir:

  app/static/data/dfir/targets.json   — цели KAPE
  app/static/data/dfir/registry.json  — ключи реестра (DFIRBatch)
  app/static/data/dfir/eventlogs.json — события журналов (EvtxECmd maps)
  app/static/data/dfir/guides.json    — разборы артефактов (markdown → HTML)
"""
from __future__ import annotations

import html
import json
import os
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = Path(os.environ.get("DFIR_SRC", ROOT.parent / "dfir-src"))
RAW = SRC / "raw"
RU = Path(__file__).resolve().parents[1] / "dfir-src" / "ru"
OUT = ROOT / "app" / "static" / "data" / "dfir"

FOLDERS_RU = {
    "Windows": "Windows",
    "Apps": "Приложения",
    "Browsers": "Браузеры",
    "Antivirus": "Антивирусные продукты",
    "Compound": "Составные наборы",
    "Logs": "Журналы",
    "P2P": "Файлообмен",
    "!Disabled": "Отключённые цели",
}

SECTIONS_RU = {
    "SYSTEM INFO": "Сведения о системе",
    "DEVICES": "Устройства",
    "NETWORK SHARES": "Сетевые ресурсы",
    "USER ACCOUNTS": "Учётные записи",
    "PROGRAM EXECUTION": "Запуск программ",
    "USER ACTIVITY": "Активность пользователя",
    "AUTORUNS": "Автозапуск",
    "THIRD PARTY APPLICATIONS": "Сторонние приложения",
    "CLOUD STORAGE": "Облачные хранилища",
    "SERVICES": "Службы",
    "EVENT LOGS": "Журналы событий",
    "MICROSOFT OFFICE/OFFICE 365": "Microsoft Office и Office 365",
    "MICROSOFT EXCHANGE": "Microsoft Exchange",
    "WEB BROWSERS": "Браузеры",
    "INSTALLED SOFTWARE": "Установленное ПО",
    "VOLUME SHADOW COPIES": "Теневые копии томов",
    "THREAT HUNTING": "Threat hunting",
    "N/A": "Прочее",
}

CATEGORIES_RU = {
    ".NET CLR UsageLogs": "Журналы .NET CLR",
    "Active Directory": "Active Directory",
    "Antivirus": "Антивирус",
    "Application": "Приложения",
    "Application Registry": "Реестр приложений",
    "ApplicationCompatibility": "Совместимость приложений",
    "ApplicationData": "Данные приложений",
    "ApplicationLogs": "Журналы приложений",
    "Apps": "Приложения",
    "Archives": "Архивы",
    "BITS": "BITS",
    "Browser Extensions": "Расширения браузеров",
    "Cache": "Кэш",
    "Certificate": "Сертификаты",
    "CommandHistory": "История команд",
    "Communications": "Связь",
    "Compound": "Составные",
    "Configuration": "Конфигурация",
    "Credentials": "Учётные данные",
    "DHCP": "DHCP",
    "DNS": "DNS",
    "Database": "Базы данных",
    "Databases": "Базы данных",
    "Diagnostics": "Диагностика",
    "Disk Images": "Образы дисков",
    "Documents": "Документы",
    "Drivers": "Драйверы",
    "EventLogs": "Журналы событий",
    "EventTraceLogs": "Трассировки событий",
    "EvidenceOfExecution": "Следы выполнения",
    "Executables": "Исполняемые файлы",
    "Execution": "Выполнение",
    "FTP": "FTP",
    "File Access": "Доступ к файлам",
    "File and Folder Usage": "Работа с файлами и папками",
    "FileDeletion": "Удаление файлов",
    "FileDownload": "Загрузка файлов",
    "FileFolderAccess": "Доступ к файлам и папкам",
    "FileKnowledge": "Сведения о файлах",
    "FileMetadata": "Метаданные файлов",
    "FileSystem": "Файловая система",
    "Folder capture": "Захват папок",
    "GroupPolicy": "Групповые политики",
    "HostsFile": "Файл hosts",
    "ICS": "ICS",
    "IconCache": "Кэш значков",
    "JumpLists": "JumpLists",
    "LNKFiles": "LNK-файлы",
    "LateralMovement": "Горизонтальное перемещение",
    "LiveUserFiles": "Файлы пользователя",
    "Logs": "Журналы",
    "Memory": "Память",
    "MessagingClients": "Мессенджеры",
    "Misc": "Прочее",
    "Multimedia": "Мультимедиа",
    "Nessus": "Nessus",
    "Nessus Logs": "Журналы Nessus",
    "Network": "Сеть",
    "Notifications": "Уведомления",
    "OS Upgrade": "Обновление ОС",
    "Persistence": "Закрепление",
    "PowerShell": "PowerShell",
    "PowerShellConsole": "Консоль PowerShell",
    "PowerShellConsoleLog": "Журнал консоли PowerShell",
    "PowerShellTranscripts": "Транскрипты PowerShell",
    "Prefetch": "Prefetch",
    "Program Execution": "Запуск программ",
    "RMM Tool": "Средства RMM",
    "RecycleBin_InfoFiles": "Корзина ($I)",
    "Registry": "Реестр",
    "Registry Hives": "Ветви реестра",
    "Remote Access": "Удалённый доступ",
    "RemoteAdmin": "Удалённое администрирование",
    "SQL Exploitation": "Эксплуатация SQL",
    "SQLDatabases": "Базы SQL",
    "SRUM": "SRUM",
    "SSH": "SSH",
    "ScheduledTasks": "Задачи планировщика",
    "Scripts": "Скрипты",
    "Search": "Поиск",
    "Software": "Программы",
    "Syscache": "Syscache",
    "SystemEvents": "Системные события",
    "Targets": "Цели",
    "TeraCopy": "TeraCopy",
    "Text Editor": "Текстовые редакторы",
    "Thumbcache": "Кэш эскизов",
    "Triage": "Триаж",
    "USB": "USB",
    "USBDevices": "USB-устройства",
    "UserData": "Данные пользователя",
    "VPN": "VPN",
    "WBEM": "WBEM",
    "WER": "WER",
    "WMI": "WMI",
    "WNS": "WNS",
    "WSL": "WSL",
    "Webservers": "Веб-серверы",
    "Windows Hello": "Windows Hello",
    "Windows Linux Profile": "Профиль Windows Linux",
    "Windows Notepad": "Блокнот Windows",
    "Windows Subsystem for Android": "Подсистема Windows для Android",
    "Windows Subsystem for Linux": "Подсистема Windows для Linux",
    "WindowsFirewallLogs": "Журналы брандмауэра",
    "WindowsLogs": "Журналы Windows",
    "WindowsTimeline": "Хронология Windows",
    "XML": "XML",
}

GUIDE_CATEGORIES_RU = {
    "account": "Учётные записи",
    "browser": "Браузеры",
    "enumeration": "Сведения о системе",
    "execution": "Выполнение",
    "file-activity": "Файловая активность",
    "group-policy": "Групповые политики",
    "media": "Медиа",
    "network": "Сеть",
    "persistence": "Закрепление",
    "user-activity": "Активность пользователя",
}

# Связь целей KAPE со статьями справочника: точное совпадение или явное соответствие.
ARTICLE_OVERRIDES = {
    "amcache": "amcache",
    "prefetch": "prefetch",
    "srum": "srum-db",
    "sum": "",
    "shimcache": "shimcache",
    "appcompatcache": "shimcache",
    "applicationcompatibility": "shimcache",
    "mft": "mft",
    "$mft": "mft",
    "usnjournal": "usn-journal",
    "usn-journal": "usn-journal",
    "recyclebin_infofiles": "recycle-bin-files",
    "recyclebin": "recycle-bin-files",
    "wer": "wer-files",
    "scheduledtasks": "task-scheduler-files",
    "taskscheduler": "task-scheduler-files",
    "appcompatpca": "program-compatibility-assistant",
    "pca": "program-compatibility-assistant",
    "bam": "bam-dam",
    "lnkfilesandjumplists": "automatic-destinations",
    "jumplists": "automatic-destinations",
    "rdpcache": "rdp-bitmap-cache",
    "rdpbitmapcache": "rdp-bitmap-cache",
    "terminal server client": "terminal-server-client-keys",
    "terminal-server-client": "terminal-server-client-keys",
    "zoneidentifier": "zone-identifier",
    "trustrecords": "trustrecords-registry-key",
    "services": "registry-services",
    "run": "reg-run-runonce",
    "runonce": "reg-run-runonce",
    "ifeo": "image-file-execution-options",
    "imagefileexecutionoptions": "image-file-execution-options",
    "sam": "sam-hive",
    "profilelist": "profile-list-key",
    "groupmembership": "group-membership-key",
    "computername": "computer-name",
    "currentversion": "current-version",
    "interfaces": "interfaces",
    "networkcards": "network-cards",
    "select": "select",
    "timezoneinformation": "time-zone-information",
    "wordwheelquery": "wordwheelquery",
    "defender": "detectionhistory",
    "detectionhistory": "detectionhistory",
    "firefox": "firefox-places-sqlite",
    "winget": "winget",
    "tracing": "tracing-keys",
}


def slug_name(value: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", value.lower()).strip("-")


def article_id_for(name: str, known: dict[str, str]) -> str:
    key = slug_name(name.replace("$", ""))
    if key in ARTICLE_OVERRIDES:
        return ARTICLE_OVERRIDES[key]
    if name.lower() in ARTICLE_OVERRIDES:
        return ARTICLE_OVERRIDES[name.lower()]
    if key in known:
        return known[key]
    if key.replace("$", "") in known:
        return known[key.replace("$", "")]
    return ""
MANUAL_RU = {
    "!KapeTriage": (
        "!KapeTriage",
        "Отключённая составная цель KAPE: та же логика сбора триажных данных, что у KapeTriage, но исключённая из общего набора.",
    ),
    "Notepad++": (
        "Notepad++",
        "Артефакты редактора Notepad++: параметры, список недавних файлов и данные сеансов правки.",
    ),
}

# Заголовки разделов, которые переводчики местами оставили на английском.
HEADING_FIXES = {
    "Analysis Value": "Ценность для анализа",
    "Behavioral Indications": "Поведенческие индикаторы",
    "Operating System Availability": "Доступность в операционных системах",
    "Artifact Location(s)": "Расположение артефакта",
    "Artifact Parsers": "Средства разбора артефакта",
    "Artifact Interpretation": "Интерпретация артефакта",
    "Caveats": "Ограничения",
    "Analysis Tips": "Рекомендации по анализу",
    "Full Path": "Полный путь",
}

# Пункты чек-листов «ценность для анализа», оставшиеся на английском.
LABEL_FIXES = {
    "Behavioral - Lateral Movement (TA0008)": "Поведение — горизонтальное перемещение (TA0008)",
    "Behavioral - Persistence (TA0003)": "Поведение — закрепление (TA0003)",
    "Execution - Command Line Options": "Выполнение — параметры командной строки",
    "Execution - Evidence of Execution": "Выполнение — свидетельство выполнения",
    "Execution - First Executed": "Выполнение — первое выполнение",
    "Execution - Last Executed": "Выполнение — последнее выполнение",
    "Execution - Time": "Выполнение — время",
    "File - Path": "Файл — путь",
    "Network Activity - Source Identification": "Сетевая активность — определение источника",
    "User Activity": "Активность пользователя",
    "Application Resource Usage": "Использование ресурсов приложений",
    "Network Connectivity Usage Monitor": "Монитор использования сетевых подключений",
    "Network Data Usage Monitor": "Монитор использования сетевых данных",
    "Push Notification Provider": "Поставщик push-уведомлений",
}


# --------------------------------------------------------------- markdown → html


def inline(text: str) -> str:
    text = html.escape(text, quote=False)
    text = re.sub(r"`([^`]+)`", r"<code>\1</code>", text)
    text = re.sub(r"\*\*([^*]+)\*\*", r"<b>\1</b>", text)
    text = re.sub(r"\*([^*]+)\*", r"<i>\1</i>", text)
    text = re.sub(r"!\[([^\]]*)\]\(([^)]+)\)", lambda m: image_tag(m.group(1), m.group(2)), text)
    text = re.sub(r"\[([^\]]+)\]\(([^)]+)\)", r'<a href="\2" target="_blank" rel="noreferrer">\1</a>', text)
    return text


def image_tag(alt: str, src: str) -> str:
    """Картинки в руководствах лежат в репозитории-первоисточнике, а не у нас."""
    if src.startswith("/"):
        src = "https://raw.githubusercontent.com/Psmths/windows-forensic-artifacts/main" + src
    return f'<img alt="{alt}" src="{src}" loading="lazy">'


def markdown_to_html(source: str) -> str:
    lines = source.splitlines()
    out: list[str] = []
    paragraph: list[str] = []
    list_items: list[tuple[str, str]] = []
    quote: list[str] = []
    table: list[list[str]] = []
    in_code = False
    code_lines: list[str] = []

    def flush_paragraph() -> None:
        if paragraph:
            out.append(f"<p>{inline(' '.join(paragraph))}</p>")
            paragraph.clear()

    def flush_list() -> None:
        if not list_items:
            return
        checks = [item for item in list_items if item[1]]
        if checks and len(checks) == len(list_items):
            rows = "".join(
                f'<li class="{"is-on" if state == "x" else "is-off"}">{inline(text)}</li>'
                for text, state in list_items
            )
            out.append(f'<ul class="dfir-doc__check">{rows}</ul>')
        else:
            rows = "".join(f"<li>{inline(text)}</li>" for text, _ in list_items)
            out.append(f"<ul>{rows}</ul>")
        list_items.clear()

    def flush_quote() -> None:
        if quote:
            body = " ".join(quote).strip()
            kind = "note" if body.startswith("[!NOTE]") or body.startswith("[!WARNING]") else "quote"
            body = re.sub(r"^\[!NOTE\]\s*", "", body)
            body = re.sub(r"^\[!WARNING\]\s*", "", body)
            out.append(f'<blockquote class="dfir-doc__{kind}">{inline(body)}</blockquote>')
            quote.clear()

    def flush_table() -> None:
        if not table:
            return
        rows = [r for r in table if not re.match(r"^[\s|:-]+$", "|".join(r))]
        if not rows:
            table.clear()
            return
        head = rows[0]
        body = rows[1:]
        html_rows = "".join(
            "<tr>" + "".join(f"<td>{inline(cell)}</td>" for cell in row) + "</tr>" for row in body
        )
        out.append(
            "<table><thead><tr>"
            + "".join(f"<th>{inline(cell)}</th>" for cell in head)
            + f"</tr></thead><tbody>{html_rows}</tbody></table>"
        )
        table.clear()

    for raw in lines:
        line = raw.rstrip()

        if line.startswith("```"):
            flush_paragraph()
            flush_list()
            flush_quote()
            flush_table()
            if in_code:
                out.append("<pre><code>" + html.escape("\n".join(code_lines)) + "</code></pre>")
                code_lines.clear()
                in_code = False
            else:
                in_code = True
            continue

        if in_code:
            code_lines.append(raw)
            continue

        if not line.strip():
            flush_paragraph()
            flush_list()
            flush_quote()
            flush_table()
            continue

        heading = re.match(r"^(#{1,4})\s+(.*)$", line)
        if heading:
            flush_paragraph()
            flush_list()
            flush_quote()
            flush_table()
            level = len(heading.group(1))
            text = heading.group(2).strip()
            if level == 1:
                out.append(f'<h2 class="dfir-doc__title">{inline(text)}</h2>')
            else:
                out.append(f"<h{level}>{inline(text)}</h{level}>")
            continue

        if re.match(r"^\s*[-*]\s+", line):
            flush_paragraph()
            flush_quote()
            flush_table()
            item = re.sub(r"^\s*[-*]\s+", "", line)
            checkbox = re.match(r"^\[(x| )\]\s*(.*)$", item, re.I)
            if checkbox:
                list_items.append((checkbox.group(2).strip(), checkbox.group(1).lower()))
            else:
                list_items.append((item.strip(), ""))
            continue

        if line.startswith(">"):
            flush_paragraph()
            flush_list()
            flush_table()
            quote.append(line.lstrip("> ").strip())
            continue

        if line.strip().startswith("|") and line.count("|") >= 2:
            flush_paragraph()
            flush_list()
            flush_quote()
            cells = [c.strip() for c in line.strip().strip("|").split("|")]
            table.append(cells)
            continue

        if re.match(r"^-{3,}$", line.strip()):
            flush_paragraph()
            flush_list()
            flush_quote()
            flush_table()
            out.append("<hr>")
            continue

        flush_list()
        flush_quote()
        flush_table()
        paragraph.append(line.strip())

    flush_paragraph()
    flush_list()
    flush_quote()
    flush_table()
    if in_code and code_lines:
        out.append("<pre><code>" + html.escape("\n".join(code_lines)) + "</code></pre>")
    return "\n".join(out)


def first_paragraph_html(text: str) -> str:
    match = re.search(r"<p>(.*?)</p>", text, re.S)
    return match.group(1) if match else ""


# ------------------------------------------------------------------ сборка наборов


def load_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def load_ru(prefix: str) -> dict:
    merged: dict[str, dict] = {}
    for path in sorted(RU.glob(f"{prefix}-*.json")):
        merged.update(load_json(path)["items"])
    return merged


def load_details() -> dict:
    merged: dict[str, dict] = {}
    folder = RU / "details"
    if folder.exists():
        for path in sorted(folder.glob("out-*.json")):
            merged.update(load_json(path)["items"])
    return merged


def build_targets(articles: list[dict] | None = None) -> dict:
    items = load_json(RAW / "targets.json")["items"]
    ru = load_ru("targets")
    known = {}
    for article in articles or []:
        known[slug_name(article.get("title_en") or article["title"])] = article["id"]
        known[article["id"]] = article["id"]
    seen_names: dict[str, int] = {}
    result = []
    for item in items:
        folder_slug = re.sub(r"[^a-z0-9]+", "-", item["folder"].lower()).strip("-")
        base = re.sub(r"[^a-z0-9]+", "-", item["name"].lower()).strip("-")
        uid = f"{folder_slug}-{base}"
        if uid in seen_names:
            seen_names[uid] += 1
            uid = f"{uid}-{seen_names[uid]}"
        else:
            seen_names[uid] = 1

        manual = MANUAL_RU.get(item["name"])
        translation = ru.get(item["id"]) or {}
        name_ru = translation.get("name_ru") or (manual[0] if manual else item["name"])
        summary = translation.get("summary") or (manual[1] if manual else "")

        categories = [CATEGORIES_RU.get(c, c) for c in item["categories"]]
        result.append(
            {
                "id": uid,
                "name": item["name"],
                "name_ru": name_ru,
                "summary": summary,
                "folder": item["folder"],
                "folder_ru": FOLDERS_RU.get(item["folder"], item["folder"]),
                "categories": categories,
                "paths": item["paths"][:12],
                "masks": item["masks"][:6],
                "author": item.get("author", ""),
                "url": item["url"],
                "kape": f"KAPE.exe --tsource C: --target {item['name']} --tdest D:\\out",
                "article": article_id_for(item["name"], known),
            }
        )
    result.sort(key=lambda x: (x["folder_ru"], x["name_ru"].lower()))
    return {"items": result}


def build_registry() -> dict:
    items = load_json(RAW / "registry.json")["items"]
    ru = load_ru("registry")
    merged: dict[str, dict] = {}
    for item in items:
        key = item["id"]
        target = merged.get(key)
        if target is None:
            target = {
                "id": key,
                "name": item.get("name", ""),
                "hive": item.get("hive", ""),
                "key": item.get("key", ""),
                "path": item.get("path", ""),
                "section": item.get("section", ""),
                "values": [],
                "valueNames": [],
                "url": item["url"],
            }
            merged[key] = target
        for value in item.get("values", []) or []:
            if value not in target["values"]:
                target["values"].append(value)
        for value in item.get("valueNames", []) or []:
            if value not in target["valueNames"]:
                target["valueNames"].append(value)

    result = []
    for key, item in merged.items():
        translation = ru.get(key, {})
        section = item["section"] or "N/A"
        result.append(
            {
                "id": key,
                "name": item["name"],
                "name_ru": translation.get("name_ru") or item["name"],
                "summary": translation.get("summary", ""),
                "hive": item["hive"],
                "key": item["key"],
                "path": item["path"],
                "section": section,
                "section_ru": SECTIONS_RU.get(section, section),
                "valueNames": item["valueNames"][:16],
                "values": item["values"][:16],
                "url": item["url"],
            }
        )
    result.sort(key=lambda x: (x["section_ru"], x["name"].lower()))
    return {"items": result}


def build_eventlogs() -> dict:
    items = load_json(RAW / "eventlogs.json")["items"]
    ru = load_ru("eventlogs")

    def clean(value: str) -> str:
        return (value or "").strip().strip('"').strip()

    result = []
    for item in items:
        translation = ru.get(item["id"], {})
        result.append(
            {
                "id": item["id"],
                "name_ru": translation.get("name_ru") or clean(item.get("description", "")),
                "summary": translation.get("summary", ""),
                "channel": clean(item["channel"]),
                "eventId": item["eventId"],
                "provider": clean(item.get("provider", "")),
                "description": clean(item.get("description", "")),
                "fields": item.get("fields", [])[:12],
                "url": item["url"],
            }
        )
    result.sort(key=lambda x: (x["channel"], x["eventId"] or 0))
    return {"items": result}


def sections_of(body: str) -> dict[str, str]:
    """Делит HTML руководства на разделы по заголовкам второго уровня."""
    parts: dict[str, str] = {}
    chunks = re.split(r"<h2[^>]*>(.*?)</h2>", body, flags=re.S)
    for index in range(1, len(chunks) - 1, 2):
        title = re.sub(r"<[^>]+>", "", chunks[index]).strip()
        parts[title] = chunks[index + 1]
    return parts


def pick_section(parts: dict[str, str], needle: str) -> str:
    for title, content in parts.items():
        if needle.lower() in title.lower():
            return content
    return ""


def build_guides() -> dict:
    items = load_json(RAW / "guides.json")["items"]
    by_id = {item["id"]: item for item in items}
    titles_path = RU / "guide-titles.json"
    titles = load_json(titles_path)["items"] if titles_path.exists() else {}
    result = []
    for path in sorted((RU / "guides").glob("*.md")):
        guide_id = path.stem
        source = by_id.get(guide_id)
        if source is None:
            continue
        text = path.read_text(encoding="utf-8")
        for old, new in HEADING_FIXES.items():
            text = re.sub(rf"^(#{{2,4}})\s+{re.escape(old)}\s*$", rf"\1 {new}", text, flags=re.M)
        for old, new in LABEL_FIXES.items():
            text = re.sub(rf"^(\s*[-*]\s+\[?x?\]?\s*){re.escape(old)}\s*$", rf"\1{new}", text, flags=re.M | re.I)
        body = markdown_to_html(text)
        title_match = re.search(r"^#\s+(.+)$", text, re.M)
        title_en = title_match.group(1).strip() if title_match else source["title"]
        # Заголовок карточки уже содержит имя артефакта — внутри текста он не нужен.
        body = re.sub(r'^<h2 class="dfir-doc__title">.*?</h2>\s*', "", body, count=1)

        parts = sections_of(body)
        location_html = pick_section(parts, "Расположение артефакта")
        locations = re.findall(r"<code>([^<]+)</code>", location_html)
        locations = [value for value in locations if len(value) > 2][:6]

        tools_html = pick_section(parts, "Средства разбора")
        tools = re.findall(r"<li>(.*?)</li>", tools_html, re.S)
        tools = [re.sub(r"<[^>]+>", "", tool).strip() for tool in tools][:8]

        result.append(
            {
                "id": guide_id,
                "title": titles.get(guide_id) or title_en,
                "title_en": title_en,
                "category": source["category"],
                "category_ru": GUIDE_CATEGORIES_RU.get(source["category"], source["category"]),
                "summary": first_paragraph_html(body),
                "locations": locations,
                "tools": tools,
                "html": body,
                "url": source["url"],
            }
        )
    result.sort(key=lambda x: (x["category_ru"], x["title"].lower()))
    return {"items": result}


def build_collections() -> dict:
    items = load_json(RAW / "collections.json")["items"]
    ru = load_json(RU / "collections.json")["items"] if (RU / "collections.json").exists() else {}
    result = []
    for item in items:
        translation = ru.get(item["id"], {})
        # «!KapeTriage» и «KapeTriage» — разные цели с одинаковым именем после нормализации.
        base = re.sub(r"[^a-z0-9]+", "-", item["name"].lstrip("!").lower()).strip("-")
        uid = f"disabled-{base}" if item["name"].startswith("!") else base
        result.append(
            {
                "id": uid,
                "name": item["name"],
                "name_ru": translation.get("name_ru") or item["name"],
                "summary": translation.get("summary", ""),
                "author": item.get("author", ""),
                "version": item.get("version", ""),
                "refs": item["refs"],
                "resolved": item["resolved"],
                "paths": item["paths"],
                "url": item["url"],
            }
        )
    result.sort(key=lambda x: (-len(x["resolved"]), x["name"].lower()))
    return {"items": result}


THEORY_FILES = [
    ("types", "Типы артефактов Windows", ["types.md"],
     "Четыре категории артефактов: реестр, файловая система, журналы событий и память — и что каждая из них даёт."),
    ("how-to-use", "Как пользоваться справочником", ["how-to-use.md"],
     "Как искать артефакт под конкретный вопрос и какие ограничения учитывать при интерпретации."),
    ("by-task", "Артефакты по задачам", ["by-task-1.md", "by-task-2.md", "by-task-3.md"],
     "Вопросы, которые возникают при разборе, и артефакты, которые на них отвечают."),
    ("attack", "Связь с MITRE ATT&CK", ["attack.md"],
     "Какие артефакты подтверждают техники выполнения, закрепления и горизонтального перемещения."),
]


def rewrite_theory_links(html_text: str, articles: dict[str, dict]) -> str:
    """Ссылки внутри теории ведут на страницы разборов, подписи — русские названия."""

    def repl(match: re.Match[str]) -> str:
        href, text = match.group(1), match.group(2)
        if href.startswith(("http://", "https://", "#", "mailto:")):
            return match.group(0)
        slug = href.split("#")[0].rsplit("/", 1)[-1].removesuffix(".md")
        article = articles.get(slug)
        if not article:
            return match.group(0)
        title = html.escape(article["title"], quote=False)
        # Внутренняя ссылка: без target, чтобы переход шёл внутри SPA.
        return f'<a href="#/theory/{slug}">{title}</a>'

    return re.sub(r'<a href="([^"]+)"[^>]*>(.*?)</a>', repl, html_text, flags=re.S)


def build_theory(articles: list[dict]) -> dict:
    index = {article["id"]: article for article in articles}
    chapters = []
    for chapter_id, title, files, summary in THEORY_FILES:
        parts = []
        for name in files:
            path = RU / "theory" / name
            if not path.exists():
                continue
            text = path.read_text(encoding="utf-8")
            # Заголовки первого уровня заменяются заголовком главы на сайте.
            text = re.sub(r"^\s*#\s+.*\n", "", text, count=1)
            parts.append(text.strip())
        if not parts:
            continue
        raw_text = "\n\n".join(parts)
        # Убираем служебные ссылки README GitHub: якоря оглавления и «back to top».
        raw_text = re.sub(r'<p align="right">.*?</p>', "", raw_text, flags=re.S)
        raw_text = re.sub(r"\[([^\]]+)\]\(#[^)]*\)", r"\1", raw_text)
        body = markdown_to_html(raw_text)
        body = rewrite_theory_links(body, index)
        chapters.append(
            {
                "id": chapter_id,
                "title": title,
                "summary": summary,
                "html": body,
                "url": "https://psmths.gitbook.io/windows-forensics",
            }
        )
    return {"chapters": chapters, "articles": articles}


def build_triagehound() -> dict:
    """README инструмента TriageHound: показываем как отдельный раздел."""
    path = RU / "triagehound.md"
    if not path.exists():
        return {"title": "TriageHound", "html": "", "url": "https://github.com/bangsv/TriageHound"}
    text = path.read_text(encoding="utf-8")
    title_match = re.search(r"^#\s+(.+)$", text, re.M)
    title = title_match.group(1).strip() if title_match else "TriageHound"
    body_md = re.sub(r"^\s*#\s+.*\n", "", text, count=1)
    body = markdown_to_html(body_md)
    # Картинки в README лежат относительно репозитория — ведём на raw-ссылки.
    body = re.sub(
        r'<img alt="([^"]*)" src="(?!#?https?:)([^"]+)"',
        r'<img alt="\1" src="https://raw.githubusercontent.com/bangsv/TriageHound/main/\2" loading="lazy"',
        body,
    )
    # Ссылки на файлы репозитория тоже делаем абсолютными.
    body = re.sub(
        r'<a href="(?!#|https?:)([^"]+)"',
        r'<a href="https://github.com/bangsv/TriageHound/blob/main/\1" target="_blank" rel="noreferrer"',
        body,
    )
    return {
        "title": title,
        "html": body,
        "url": "https://github.com/bangsv/TriageHound",
        "readme": "https://github.com/bangsv/TriageHound/blob/main/README.md",
    }


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    guides = build_guides()
    sets = {
        "targets": build_targets(guides["items"]),
        "registry": build_registry(),
        "eventlogs": build_eventlogs(),
        "collections": build_collections(),
    }

    details = load_details()
    old_ids = {entry["name"]: entry["id"] for entry in load_json(RAW / "targets.json")["items"]}
    details_by_artifact = {}
    for artifact in sets["targets"]["items"]:
        old_id = old_ids.get(artifact["name"])
        detail = details.get(old_id) if old_id else None
        if detail:
            details_by_artifact[artifact["id"]] = detail
    (OUT / "details.json").write_text(json.dumps({"items": details_by_artifact}, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
    counts = {}
    for name, data in sets.items():
        (OUT / f"{name}.json").write_text(json.dumps(data, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
        counts[name] = len(data["items"])

    theory = build_theory(guides["items"])
    (OUT / "theory.json").write_text(json.dumps(theory, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")

    triagehound = build_triagehound()
    (OUT / "triagehound.json").write_text(json.dumps(triagehound, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")

    stale = OUT / "guides.json"
    if stale.exists():
        stale.unlink()

    final_counts = {
        "collections": counts["collections"],
        "artifacts": counts["targets"],
        "registry": counts["registry"],
        "eventlogs": counts["eventlogs"],
        "theory": len(theory["chapters"]) + len(theory["articles"]),
    }
    (OUT / "index.json").write_text(json.dumps({"counts": final_counts}, ensure_ascii=False), encoding="utf-8")

    for name, count in counts.items():
        size = (OUT / f"{name}.json").stat().st_size / 1024
        print(f"{name}: {count} записей, {size:.0f} КБ")
    print(f"theory: {len(theory['chapters'])} глав, {len(theory['articles'])} разборов")
    print("всего:", sum(final_counts.values()))


if __name__ == "__main__":
    main()
