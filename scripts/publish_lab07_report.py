#!/usr/bin/env python3
"""Create one gist, or update the recorded gist, and verify its returned contents."""
import argparse
import hashlib
import json
import re
import subprocess
from datetime import datetime
from pathlib import Path
from zoneinfo import ZoneInfo
from build_lab07_final_report import build, FILENAME

ROOT = Path(__file__).resolve().parents[1]


def publish(root, update_only=False):
    report = build(root)
    folder = root / "evidence/22-report"
    url_file = folder / "gist-url.txt"
    pending = folder / "gist-create-pending.txt"
    if url_file.exists():
        url = url_file.read_text().strip()
    else:
        if update_only:
            raise ValueError("Сначала опубликуйте отчёт: ссылка gist ещё не сохранена")
        if pending.exists():
            raise ValueError("Предыдущая попытка создания gist не подтверждена. Проверьте gh gist list и сохраните URL в evidence/22-report/gist-url.txt; повторное создание остановлено")
        pending.write_text("A create request was started; do not create a duplicate if its outcome is uncertain.\n")
        process = subprocess.run(["gh", "gist", "create", "--public", str(report), "--desc",
                                  "Лабораторная №7 — SAST, SCA и поиск секретов — Акиньшин Никита"],
                                 cwd=root, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        (folder / "gist-create.log").write_text(process.stdout + "\n" + process.stderr)
        if process.returncode:
            raise ValueError("GitHub CLI не подтвердил создание gist; подробности в evidence/22-report/gist-create.log")
        matches = re.findall(r"https://gist\.github\.com/(?:[A-Za-z0-9-]+/)?[0-9a-f]{20,}", process.stdout)
        if len(matches) != 1:
            raise ValueError("Не удалось однозначно определить URL созданного gist; повторное создание остановлено")
        url = matches[0]
        url_file.write_text(url + "\n")
        pending.unlink()
    if not re.fullmatch(r"https://gist\.github\.com/(?:[A-Za-z0-9-]+/)?[0-9a-f]{20,}", url):
        raise ValueError("Некорректный gist URL")
    # Rebuild with the actual URL and any verified cleanup result.
    report = build(root)
    subprocess.run(["gh", "gist", "edit", url, "--filename", FILENAME, str(report)], cwd=root, check=True)
    returned = subprocess.check_output(["gh", "gist", "view", url, "--raw", "--filename", FILENAME], cwd=root, text=True)
    if returned.rstrip("\n") != report.read_text().rstrip("\n"):
        raise ValueError("GitHub вернул содержимое, отличающееся от отчёта")
    receipt = dict(gist_url=url, file=FILENAME, content_verified=True,
                   report_sha256=hashlib.sha256(report.read_bytes()).hexdigest(),
                   updated_at=datetime.now(ZoneInfo("Europe/Moscow")).isoformat())
    (folder / "published.json").write_text(json.dumps(receipt, ensure_ascii=False, indent=2))
    print(json.dumps(receipt, ensure_ascii=False, indent=2))
    return receipt


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--update-only", action="store_true")
    args = parser.parse_args()
    try:
        publish(ROOT, args.update_only)
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        raise SystemExit("Публикация не подтверждена: " + str(error))
