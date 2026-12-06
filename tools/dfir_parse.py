# -*- coding: utf-8 -*-
"""Разбор исходных репозиториев DFIR в промежуточные JSON.

Источники:
  dfir-src/KapeFiles/Targets/**/*.tkape      — артефакты (KAPE targets)
  dfir-src/RECmd/BatchExamples/DFIRBatch.reb — ключи реестра
  dfir-src/evtx/evtx/Maps/*.map              — события журналов (EvtxECmd maps)
  dfir-src/windows-forensic-artifacts/**/*.md — руководства по артефактам

Результат: dfir-src/raw/*.json (английский исходник), перевод делается отдельно.
"""
from __future__ import annotations

import json
import os
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = Path(os.environ.get("DFIR_SRC", ROOT.parent / "dfir-src"))
OUT = SRC / "raw"

KAPE = SRC / "KapeFiles" / "Targets"
RECMD = SRC / "RECmd" / "BatchExamples" / "DFIRBatch.reb"
MAPS = SRC / "evtx" / "evtx" / "Maps"
GUIDES = SRC / "windows-forensic-artifacts"


def slugify(text: str) -> str:
    text = text.lower().replace("ё", "е")
    text = re.sub(r"[^a-z0-9]+", "-", text)
    return text.strip("-")


def read_kape(path: Path) -> dict:
    """Разбирает .tkape: шапка (Description/Author) и список Targets."""
    text = path.read_text(encoding="utf-8-sig", errors="replace")
    lines = text.splitlines()
    head: dict[str, str] = {}
    entries: list[dict[str, str]] = []
    in_targets = False
    current: dict[str, str] | None = None

    for raw in lines:
        line = raw.rstrip()
        if not line.strip():
            continue
        if line.startswith("#"):
            continue
        if not in_targets:
            m = re.match(r"^(\w+):\s*(.*)$", line)
            if m:
                head[m.group(1)] = m.group(2).strip()
                if m.group(1) == "Targets":
                    in_targets = True
            continue

        stripped = line.strip()
        if stripped == "-":
            if current:
                entries.append(current)
            current = {}
            continue
        m = re.match(r"^(\w+):\s*(.*)$", stripped)
        if m and current is not None:
            current[m.group(1)] = m.group(2).strip().strip('"')
    if current:
        entries.append(current)

    return {"head": head, "entries": [e for e in entries if e.get("Path") or e.get("FileMask")]}


def build_targets() -> dict:
    items = []
    for path in sorted(KAPE.rglob("*.tkape")):
        rel = path.relative_to(KAPE).as_posix()
        data = read_kape(path)
        head, entries = data["head"], data["entries"]
        if not entries:
            continue
        folder = rel.split("/")[0] if "/" in rel else "Windows"
        name = path.stem
        categories = sorted({e.get("Category", "") for e in entries if e.get("Category")})
        paths = sorted({e.get("Path", "") for e in entries if e.get("Path")})
        masks = sorted({e.get("FileMask", "") for e in entries if e.get("FileMask")})
        items.append(
            {
                "id": slugify(name),
                "name": name,
                "file": rel,
                "folder": folder,
                "description": head.get("Description", name),
                "author": head.get("Author", ""),
                "version": head.get("Version", ""),
                "categories": categories,
                "paths": paths,
                "masks": masks,
                "source": "KapeFiles",
                "url": f"https://github.com/EricZimmerman/KapeFiles/blob/master/Targets/{rel}",
            }
        )
    items.sort(key=lambda x: x["name"].lower())
    return {"items": items}


def build_registry() -> dict:
    """Разбирает DFIRBatch.reb: Description, HiveType, KeyPath, Values, комментарии-разделы."""
    text = RECMD.read_text(encoding="utf-8-sig", errors="replace")
    lines = text.splitlines()
    items: list[dict] = []
    current: dict | None = None
    section = ""
    section_stack: list[str] = []

    def flush() -> None:
        nonlocal current
        if current and current.get("key"):
            items.append(current)
        current = None

    for raw in lines:
        line = raw.strip()
        if line.startswith("# --------------------"):
            continue
        if line.startswith("#"):
            comment = line.lstrip("# ").strip()
            if comment and comment.isupper() and len(comment) < 40:
                section = comment
            continue
        if line == "-":
            flush()
            current = {"section": section}
            continue
        if current is None:
            continue
        m = re.match(r"^(\w+):\s*(.*)$", line)
        if not m:
            # строка значения из блока Values (например, "    - %SystemRoot%\\...")
            if line.startswith("-") and current.get("values") is not None:
                value = line.lstrip("- ").strip()
                if value:
                    current["values"].append(value)
            continue
        key, value = m.group(1), m.group(2).strip()
        if key == "Description":
            current["description"] = value
        elif key == "HiveType":
            current["hive"] = value
        elif key == "KeyPath":
            current["key"] = value
        elif key == "ValueName":
            current.setdefault("valueNames", []).append(value)
        elif key == "Values":
            current["values"] = []
        elif key == "Comment":
            current["comment"] = value
    flush()

    for item in items:
        base = f"{item.get('hive', '')}\\{item.get('key', '')}"
        item["id"] = slugify(f"{item.get('hive', '')}-{item.get('key', '')}")[:90]
        item["name"] = item.get("description") or item.get("key", "")
        item["path"] = base
        item["source"] = "RECmd / DFIRBatch"
        item["url"] = "https://github.com/EricZimmerman/RECmd/blob/master/BatchExamples/DFIRBatch.reb"
    return {"items": items}


def build_eventlogs() -> dict:
    items = []
    for path in sorted(MAPS.glob("*.map")):
        text = path.read_text(encoding="utf-8-sig", errors="replace")
        head: dict[str, str] = {}
        fields: list[str] = []
        in_maps = False
        for raw in text.splitlines():
            line = raw.rstrip()
            if not in_maps:
                m = re.match(r"^(\w+):\s*(.*)$", line)
                if m:
                    head[m.group(1)] = m.group(2).strip()
                    if m.group(1) == "Maps":
                        in_maps = True
                continue
            m = re.match(r"^\s*-?\s*Property:\s*(.+)$", line)
            if m:
                fields.append(m.group(1).strip().strip('"'))
        items.append(
            {
                "id": slugify(path.stem),
                "file": path.name,
                "channel": head.get("Channel", path.stem.split("_")[0]),
                "eventId": int(head["EventId"]) if head.get("EventId", "").isdigit() else None,
                "provider": head.get("Provider", ""),
                "description": head.get("Description", ""),
                "author": head.get("Author", ""),
                "fields": fields[:14],
                "source": "EvtxECmd maps",
                "url": f"https://github.com/EricZimmerman/evtx/blob/master/evtx/Maps/{path.name}",
            }
        )
    items.sort(key=lambda x: (x["channel"], x["eventId"] or 0))
    return {"items": items}


def build_guides() -> dict:
    items = []
    for path in sorted(GUIDES.rglob("*.md")):
        rel = path.relative_to(GUIDES).as_posix()
        if rel == "README.md":
            continue
        text = path.read_text(encoding="utf-8-sig", errors="replace")
        title = ""
        for line in text.splitlines():
            if line.startswith("# "):
                title = line[2:].strip()
                break
        category = rel.split("/")[0] if "/" in rel else "other"
        locations = re.findall(r"`([^`]+)`", text.split("## Artifact Location(s)")[1].split("##")[0]) if "## Artifact Location(s)" in text else []
        items.append(
            {
                "id": slugify(path.stem),
                "title": title or path.stem,
                "file": rel,
                "category": category,
                "sections": re.findall(r"^##\s+(.+)$", text, re.M),
                "locations": locations[:8],
                "source": "windows-forensic-artifacts",
                "url": f"https://github.com/Psmths/windows-forensic-artifacts/blob/main/{rel}",
                "en": text,
            }
        )
    return {"items": items}


def build_collections(all_targets: list[dict]) -> dict:
    """Составные цели KAPE: каждая ссылается на другие цели и собирается одной командой."""
    by_path: dict[str, dict] = {item["file"].split("/")[-1]: item for item in all_targets}
    raw_compound = []

    for path in sorted((KAPE / "Compound").glob("*.tkape")):
        data = read_kape(path)
        head = data["head"]
        refs: list[str] = []
        for entry in data["entries"]:
            ref_path = entry.get("Path", "")
            name = entry.get("Name", "")
            ref_file = ref_path.split("\\")[-1].split("/")[-1]
            if ref_file.endswith(".tkape"):
                refs.append(ref_file)
            elif name:
                refs.append(f"{name}.tkape")
        raw_compound.append({"file": path.name, "head": head, "refs": refs})

    resolved_cache: dict[str, list[str]] = {}

    def resolve(file_name: str, seen: set[str] | None = None) -> list[str]:
        if file_name in resolved_cache:
            return resolved_cache[file_name]
        seen = seen or set()
        if file_name in seen:
            return []
        seen.add(file_name)
        target = by_path.get(file_name)
        if target is None:
            return []
        if target["folder"] == "Compound":
            nested = next((c for c in raw_compound if c["file"] == file_name), None)
            result: list[str] = []
            for ref in (nested or {}).get("refs", []):
                result.extend(resolve(ref, seen))
            resolved_cache[file_name] = sorted(set(result))
        else:
            resolved_cache[file_name] = [target["name"]]
        return resolved_cache[file_name]

    items = []
    for entry in raw_compound:
        head = entry["head"]
        name = entry["file"].removesuffix(".tkape")
        refs = [ref for ref in entry["refs"] if ref != entry["file"]]
        names = sorted({ref.removesuffix(".tkape") for ref in refs})
        resolved = sorted({item for ref in refs for item in resolve(ref)})
        paths = 0
        for target in all_targets:
            if target["name"] in resolved:
                paths += len(target["paths"])
        items.append(
            {
                "id": slugify(name),
                "name": name,
                "description": head.get("Description", ""),
                "author": head.get("Author", ""),
                "version": head.get("Version", ""),
                "refs": names,
                "resolved": resolved,
                "paths": paths,
                "url": f"https://github.com/EricZimmerman/KapeFiles/blob/master/Targets/Compound/{entry['file']}",
            }
        )
    items.sort(key=lambda x: (-len(x["resolved"]), x["name"].lower()))
    return {"items": items}


def build_theory() -> dict:
    """Теоретические главы из README справочника: типы артефактов, порядок работы, карта задач, ATT&CK."""
    text = (GUIDES / "README.md").read_text(encoding="utf-8-sig", errors="replace")
    lines = text.splitlines()

    def section(start_heading: str, stop_headings: list[str]) -> str:
        start = None
        for index, line in enumerate(lines):
            if line.strip() == start_heading:
                start = index + 1
                break
        if start is None:
            return ""
        body: list[str] = []
        for line in lines[start:]:
            if any(line.strip() == stop for stop in stop_headings):
                break
            body.append(line)
        return "\n".join(body).strip()

    chapters = [
        {
            "id": "types",
            "title": "Types of Windows Artifacts",
            "en": section("# Types of Windows Artifacts", ["# How to Use this Guide"]),
        },
        {
            "id": "how-to-use",
            "title": "How to Use this Guide",
            "en": section("# How to Use this Guide", ["# Artifacts by Category"]),
        },
        {
            "id": "by-task",
            "title": "Artifacts by Category",
            "en": section("# Artifacts by Category", ["# Artifact Behavioral Mappings"]),
        },
        {
            "id": "attack",
            "title": "Artifact Behavioral Mappings",
            "en": section("# Artifact Behavioral Mappings", []),
        },
    ]
    for chapter in chapters:
        chapter["url"] = "https://psmths.gitbook.io/windows-forensics"
    return {"items": chapters}


def main() -> None:
    OUT.mkdir(exist_ok=True)
    targets = build_targets()
    registry = build_registry()
    events = build_eventlogs()
    guides = build_guides()
    collections = build_collections(targets["items"])
    theory = build_theory()

    (OUT / "targets.json").write_text(json.dumps(targets, ensure_ascii=False, indent=1), encoding="utf-8")
    (OUT / "registry.json").write_text(json.dumps(registry, ensure_ascii=False, indent=1), encoding="utf-8")
    (OUT / "eventlogs.json").write_text(json.dumps(events, ensure_ascii=False, indent=1), encoding="utf-8")
    (OUT / "guides.json").write_text(json.dumps(guides, ensure_ascii=False, indent=1), encoding="utf-8")
    (OUT / "collections.json").write_text(json.dumps(collections, ensure_ascii=False, indent=1), encoding="utf-8")
    (OUT / "theory.json").write_text(json.dumps(theory, ensure_ascii=False, indent=1), encoding="utf-8")

    print("targets:", len(targets["items"]))
    print("registry:", len(registry["items"]))
    print("eventlogs:", len(events["items"]))
    print("guides:", len(guides["items"]))
    print("collections:", len(collections["items"]))
    print("theory:", [(c["id"], len(c["en"])) for c in theory["items"]])
    folders = sorted({i["folder"] for i in targets["items"]})
    print("папки targets:", folders)
    cats = sorted({c for i in targets["items"] for c in i["categories"]})
    print("категории targets:", cats[:40], "... всего", len(cats))
    print("разделы реестра:", sorted({i.get("section", "") for i in registry["items"]})[:25])
    print("каналы:", len({i["channel"] for i in events["items"]}))


if __name__ == "__main__":
    main()
