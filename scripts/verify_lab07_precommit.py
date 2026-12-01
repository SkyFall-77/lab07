#!/usr/bin/env python3
"""Exercise the actual Git hook with an ephemeral, nonfunctional test value."""
import json
import math
import os
import secrets
import subprocess
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def git(*args):
    return subprocess.check_output(["git", *args], cwd=ROOT, text=True).strip()


def main():
    if os.environ.get("SKIP"):
        raise ValueError("Уберите переменную SKIP перед проверкой хука")
    if git("diff", "--cached", "--name-only"):
        raise ValueError("Индекс занят: сначала завершите коммит настройки хука")
    if not (ROOT / ".pre-commit-config.yaml").is_file():
        raise ValueError("Нет конфигурации pre-commit")
    hook_path = Path(git("rev-parse", "--git-path", "hooks/pre-commit"))
    if not hook_path.is_absolute():
        hook_path = ROOT / hook_path
    if not hook_path.is_file() or not os.access(hook_path, os.X_OK) or "pre_commit" not in hook_path.read_text():
        raise ValueError("Не подтверждена установка хука; выполните pre-commit install --install-hooks")
    sample_path = ROOT / "test_secret.py"
    if sample_path.exists() or git("ls-files", "--", sample_path.name):
        raise ValueError("test_secret.py уже существует; чужой файл не изменён")
    evidence = ROOT / "evidence/20-precommit"
    evidence.mkdir(parents=True, exist_ok=True)
    if (evidence / "verification.json").exists():
        raise ValueError("Подтверждение уже существует: сохраните прежние результаты перед повторным тестом")
    before = git("rev-parse", "HEAD")
    sample = secrets.token_hex(32)
    entropy = lambda text: -sum((n / len(text)) * math.log2(n / len(text))
                               for n in Counter(text).values())
    while entropy(sample) < 3.8:
        sample = secrets.token_hex(32)
    sample_path.write_text('API_TOKEN = "' + sample + '"\n', encoding="utf-8")
    try:
        git("add", "--", sample_path.name)
        process = subprocess.run(["git", "commit", "-m", "test: should be blocked"],
                                 cwd=ROOT, text=True, stdout=subprocess.PIPE,
                                 stderr=subprocess.STDOUT)
        log = process.stdout
        (evidence / "blocked-commit.log").write_text(log, encoding="utf-8")
        print(log, end="", flush=True)
        after = git("rev-parse", "HEAD")
    finally:
        subprocess.run(["git", "restore", "--staged", "--", sample_path.name],
                       cwd=ROOT, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        sample_path.unlink(missing_ok=True)
    removed = not sample_path.exists() and not git("ls-files", "--", sample_path.name)
    detected = "generic-api-key" in log and sample_path.name in log
    failed_hook = "Failed" in log and "gitleaks" in log.lower()
    passed = process.returncode != 0 and before == after and detected and failed_hook and removed
    result = dict(passed=passed, commit_exit_code=process.returncode,
                  head_before=before, head_after=after, head_unchanged=before == after,
                  detector="generic-api-key", test_file_reported=detected,
                  hook_failed=failed_hook, test_file_removed=removed,
                  generated_test_value_length=len(sample), generated_test_value_entropy=round(entropy(sample), 4))
    (evidence / "verification.json").write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(result, ensure_ascii=False, indent=2))
    if not passed:
        raise ValueError("Блокировка коммита не подтверждена; смотрите лог. Результат не отправляйте в remote до разбора")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        print("Пункт 20 не пройден: " + str(error), file=sys.stderr)
        sys.exit(1)
