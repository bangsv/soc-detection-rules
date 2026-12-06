# -*- coding: utf-8 -*-
"""Отчёт по связке артефактов KAPE со статьями справочника."""
import json
import re
from pathlib import Path

DATA = Path(__file__).resolve().parents[1] / "app" / "static" / "data" / "dfir"
items = json.loads((DATA / "targets.json").read_text(encoding="utf-8"))["items"]
theory = json.loads((DATA / "theory.json").read_text(encoding="utf-8"))["articles"]

with_detail = [item for item in items if item.get("what")]
with_article = [item for item in items if item.get("article")]
print("артефактов:", len(items))
print("с подробным описанием:", len(with_detail))
print("со статьёй справочника:", len(with_article))
print("статей не привязано:", len(theory) - len(with_article))

print("\nпривязки:")
for item in with_article:
    print(f"  {item['name']:32} → {item['article']}")

empty = [item["name"] for item in items if not item.get("what")]
print("\nбез описания:", len(empty), empty[:10])
