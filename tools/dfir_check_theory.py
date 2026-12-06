# -*- coding: utf-8 -*-
"""Проверка теории: ссылки на разборы, подписи и отсутствие target у внутренних ссылок."""
import json
import re
from pathlib import Path

DATA = Path(__file__).resolve().parents[1] / "app" / "static" / "data" / "dfir"
theory = json.loads((DATA / "theory.json").read_text(encoding="utf-8"))

for chapter in theory["chapters"]:
    html_text = chapter["html"]
    internal = re.findall(r'<a href="#/theory/[^"]+"[^>]*>(.*?)</a>', html_text, re.S)
    with_target = re.findall(r'<a href="#/theory/[^"]+"[^>]*target=', html_text)
    latin = [label for label in internal if not re.search("[А-Яа-яЁё]", label)]
    print(f"{chapter['id']}: ссылок {len(internal)}, с target: {len(with_target)}, без кириллицы: {len(latin)}")
    if latin[:3]:
        print("   примеры:", latin[:3])

articles = theory["articles"]
print("статей:", len(articles), "| русских заголовков:", sum(1 for item in articles if re.search("[А-Яа-яЁё]", item["title"])))
print("примеры:", [item["title"] for item in articles[:4]])
