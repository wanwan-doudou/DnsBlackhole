# -*- coding: utf-8 -*-
"""检查前端 TSX/TS 源码不再使用未封装的原生 <select>，统一使用 CustomSelect 组件。"""

import glob
import io
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RAW_SELECT = re.compile(r"<select\b", re.IGNORECASE)


def main():
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")

    files = sorted(
        set(
            glob.glob(os.path.join(ROOT, "src", "**", "*.ts"), recursive=True)
            + glob.glob(os.path.join(ROOT, "src", "**", "*.tsx"), recursive=True)
        )
    )
    violations = []
    for path in files:
        rel = os.path.relpath(path, ROOT).replace(os.sep, "/")
        if rel.endswith(".test.ts") or rel.endswith(".test.tsx"):
            continue
        content = io.open(path, encoding="utf-8").read()
        for match in RAW_SELECT.finditer(content):
            line_no = content.count("\n", 0, match.start()) + 1
            violations.append(f"{rel}:{line_no} 使用了原生 <select>，请改用 CustomSelect")

    if violations:
        print("控件一致性检查失败：")
        for item in violations:
            print(f"  - {item}")
        return 1

    print("检查通过：全部下拉控件均已统一使用 CustomSelect")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
