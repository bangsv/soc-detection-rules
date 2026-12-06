# -*- coding: utf-8 -*-
"""Ищет артефакты KAPE, похожие на непривязанные статьи справочника."""
import json
import re
from pathlib import Path

DATA = Path(__file__).resolve().parents[1] / "app" / "static" / "data" / "dfir"
items = json.loads((DATA / "targets.json").read_text(encoding="utf-8"))["items"]
articles = json.loads((DATA / "theory.json").read_text(encoding="utf-8"))["articles"]
linked = {item["article"] for item in items if item.get("article")}


def tokens(text: str) -> set[str]:
    return {token for token in re.split(r"[^a-z0-9]+", text.lower()) if len(token) > 3}


for article in articles:
    if article["id"] in linked:
        continue
    words = tokens(article["title_en"]) or tokens(article["id"])
    candidates = []
    for item in items:
        name = item["name"].lower()
        if any(word in name for word in words):
            candidates.append(item["name"])
    print(f"{article['id']:40} | {' '.join(sorted(words))[:40]:40} | {candidates[:6]}")
