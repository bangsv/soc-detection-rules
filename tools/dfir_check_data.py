# -*- coding: utf-8 -*-
"""Проверка собранных данных раздела DFIR: полнота и наличие русских формулировок."""
import json
import re
from pathlib import Path

DATA = Path(__file__).resolve().parents[1] / "app" / "static" / "data" / "dfir"

index = json.loads((DATA / "index.json").read_text(encoding="utf-8"))
print("index.json:", index["counts"])

problems: list[str] = []

for name in ("targets", "registry", "eventlogs", "collections"):
    path = DATA / f"{name}.json"
    items = json.loads(path.read_text(encoding="utf-8"))["items"]
    empty = [item["id"] for item in items if not (item.get("summary") or "").strip()]
    no_ru = [
        item["id"]
        for item in items
        if not re.search("[А-Яа-яЁё]", (item.get("summary") or "") + (item.get("name_ru") or ""))
    ]
    print(f"{name}: {len(items)} записей, без описания: {len(empty)}, без кириллицы: {len(no_ru)}")
    if empty:
        problems.append(f"{name}: пустые описания {empty[:5]}")
    if no_ru:
        problems.append(f"{name}: без русского текста {no_ru[:5]}")

theory = json.loads((DATA / "theory.json").read_text(encoding="utf-8"))
print(f"theory: {len(theory['chapters'])} глав, {len(theory['articles'])} разборов")
for chapter in theory["chapters"]:
    if len(chapter["html"]) < 500:
        problems.append(f"theory: короткая глава {chapter['id']}")
for article in theory["articles"]:
    if len(article["html"]) < 200:
        problems.append(f"theory: короткий разбор {article['id']}")

details = json.loads((DATA / "details.json").read_text(encoding="utf-8"))["items"]
short = [key for key, value in details.items() if sum(len(p) for p in value.get("what", [])) < 400]
print(f"details: {len(details)} описаний, коротких: {len(short)}")
if short:
    problems.append(f"details: короткие тексты {short[:5]}")

artifacts = json.loads((DATA / "targets.json").read_text(encoding="utf-8"))["items"]
no_detail = [item["id"] for item in artifacts if item["id"] not in details]
print(f"артефактов без подробного описания: {len(no_detail)}")
if no_detail:
    problems.append(f"details: нет текста для {no_detail[:5]}")

if problems:
    print("\nПРОБЛЕМЫ:")
    print("\n".join(problems))
else:
    print("\nданные полные, все записи с русским текстом")
