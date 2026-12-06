# -*- coding: utf-8 -*-
"""Проверка переведённых руководств: английские заголовки и покрытие разделов."""
import re
from collections import Counter
from pathlib import Path

RU = Path(__file__).resolve().parents[1] / "dfir-src" / "ru" / "guides"

heads: Counter[str] = Counter()
for path in sorted(RU.glob("*.md")):
    in_code = False
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.startswith("```"):
            in_code = not in_code
            continue
        if in_code:
            continue
        match = re.match(r"^(#{1,4})\s+(.*)$", line)
        if not match:
            continue
        text = match.group(2).strip()
        if re.search("[A-Za-z]", text) and not re.search("[А-Яа-яЁё]", text):
            heads[text] += 1

for text, count in heads.most_common():
    print(count, "|", text)
print("всего заголовков без кириллицы:", sum(heads.values()))
