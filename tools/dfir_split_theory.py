# -*- coding: utf-8 -*-
"""Раскладывает теоретические главы README по файлам для перевода."""
import json
from pathlib import Path

SRC = Path("F:/Documents/deepseek-harness/default-workspace/dfir-src")
raw = json.loads((SRC / "raw" / "theory.json").read_text(encoding="utf-8"))["items"]
out = SRC / "raw" / "theory"
out.mkdir(parents=True, exist_ok=True)

for chapter in raw:
    body = chapter["en"].strip()
    if chapter["id"] == "by-task":
        # Глава большая: делим по разделам, чтобы переводить частями.
        parts: list[tuple[str, str]] = []
        current_title = ""
        current: list[str] = []
        for line in body.splitlines():
            if line.startswith("## ") or line.startswith("# "):
                if current_title:
                    parts.append((current_title, "\n".join(current).strip()))
                current_title = line.lstrip("#").strip()
                current = []
            else:
                current.append(line)
        if current_title:
            parts.append((current_title, "\n".join(current).strip()))

        groups = [
            ("by-task-1", ["Execution", "Account Activity", "File Activity"]),
            ("by-task-2", ["Network Activity", "Browser Activity"]),
            ("by-task-3", ["User Activity", "Group Policy Activity", "Enumeration Artifacts"]),
        ]
        for name, titles in groups:
            chunk = [f"# Артефакты по задачам — часть {name[-1]}", ""]
            for title, text in parts:
                if title in titles:
                    chunk.append(f"## {title}")
                    chunk.append("")
                    chunk.append(text)
                    chunk.append("")
            (out / f"{name}.md").write_text("\n".join(chunk).strip() + "\n", encoding="utf-8")
            print(name, len("\n".join(chunk)))
    else:
        (out / f"{chapter['id']}.md").write_text(f"# {chapter['title']}\n\n{body}\n", encoding="utf-8")
        print(chapter["id"], len(body))
