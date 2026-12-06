# -*- coding: utf-8 -*-
"""Готовит пачки артефактов для написания подробных описаний."""
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = Path("F:/Documents/deepseek-harness/default-workspace/dfir-src")
raw = json.loads((SRC / "raw" / "targets.json").read_text(encoding="utf-8"))["items"]
ru = {}
for path in sorted((ROOT / "dfir-src" / "ru").glob("targets-*.json")):
    ru.update(json.loads(path.read_text(encoding="utf-8"))["items"])

out = SRC / "raw" / "detail"
out.mkdir(parents=True, exist_ok=True)
for old in out.glob("in-*.json"):
    old.unlink()

records = []
for item in raw:
    translation = ru.get(item["id"], {})
    records.append(
        {
            "id": item["id"],
            "name": item["name"],
            "name_ru": translation.get("name_ru", item["name"]),
            "summary": translation.get("summary", ""),
            "folder": item["folder"],
            "categories": item["categories"],
            "paths": item["paths"][:8],
            "masks": item["masks"][:5],
        }
    )

size = 36
for index in range(0, len(records), size):
    chunk = records[index : index + size]
    number = index // size + 1
    (out / f"in-{number:02d}.json").write_text(json.dumps({"items": chunk}, ensure_ascii=False, indent=1), encoding="utf-8")
    print(f"in-{number:02d}: {len(chunk)} артефактов")
print("всего:", len(records))
