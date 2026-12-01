#!/usr/bin/env python3
"""Document measured secret scans and exclude only the confirmed README example."""
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def read(path):
    return json.loads(path.read_text(encoding="utf-8-sig"))


def finalize(root):
    original = read(root / "gitleaks-report.json")
    if not isinstance(original, list) or len(original) != 1:
        raise ValueError("Ожидалось одно исходное совпадение Gitleaks; нужен отдельный разбор изменений")
    item = original[0]
    if (item.get("RuleID"), item.get("File"), item.get("StartLine")) != ("generic-api-key", "README.md", 388):
        raise ValueError("Находка отличается от разобранного примера README")
    commit = item.get("Commit", "")
    if not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise ValueError("Некорректный коммит исходной находки")
    expected = f"{commit}:README.md:generic-api-key:388"
    if item.get("Fingerprint") != expected:
        raise ValueError("Fingerprint не совпадает с коммитом, файлом, правилом и строкой")
    source = subprocess.check_output(["git", "show", f"{commit}:README.md"], cwd=root, text=True)
    lines = source.splitlines()
    context = "\n".join(lines[382:392])
    if (len(lines) < 392 or 'API_TOKEN = "' not in lines[387]
            or "test_secret.py" not in lines[387] or "should be blocked" not in context
            or not re.search(r'API_TOKEN = "[0-9a-f]{32}"', lines[387])):
        raise ValueError("Исходный README не подтверждает учебный характер значения")
    hook = read(root / "evidence/20-precommit/verification.json")
    if not (hook.get("passed") is True and hook.get("head_before") == hook.get("head_after")
            and hook.get("head_unchanged") is True and hook.get("test_file_reported") is True
            and hook.get("hook_failed") is True and hook.get("test_file_removed") is True
            and hook.get("commit_exit_code") != 0):
        raise ValueError("Не подтверждена реальная блокировка тестового коммита")
    if (root / "test_secret.py").exists():
        raise ValueError("На диске остался тестовый файл")
    th_dir = root / "evidence/19-trufflehog"
    th_rows = [json.loads(line) for line in (th_dir / "report.jsonl").read_text().splitlines() if line.strip()]
    th_summary = read(th_dir / "summary.json")
    th_log = [json.loads(line) for line in (th_dir / "scan.log").read_text().splitlines() if line.strip()]
    completed = [line for line in th_log if line.get("msg") == "finished scanning"]
    if ((th_dir / "exit-code.txt").read_text().strip() != "0" or not completed
            or completed[-1].get("bytes", 0) <= 0 or completed[-1].get("chunks", 0) <= 0
            or th_summary.get("findings_count") != len(th_rows)):
        raise ValueError("Нет подтверждения полноценного сканирования TruffleHog")
    if th_rows:
        raise ValueError("TruffleHog нашёл новые совпадения: нужен отдельный разбор")
    app_text = (root / "evidence/18-manual/app-before.txt").read_text()
    cfg_text = (root / "evidence/18-manual/config-before.txt").read_text()
    assignments = []
    for path, text in (("vulnerable-app/app.py", app_text), ("vulnerable-app/config.yaml", cfg_text)):
        for number, line in enumerate(text.splitlines(), 1):
            match = re.search(r'\b(DB_PASSWORD|password|default_admin_password|jwt_secret)\s*[:=]\s*"([^"]+)"', line)
            if match:
                assignments.append(dict(file=path, line=number, name=match[1], value=match[2]))
    if len(assignments) != 4:
        raise ValueError("Ручной поиск не подтверждает четыре исходных вхождения")

    folder = root / "evidence/17-gitleaks"
    folder.mkdir(parents=True, exist_ok=True)
    backup = folder / "original-report.json"
    if backup.exists():
        if read(backup) != original:
            raise ValueError("Сохранённый исходный отчёт Gitleaks отличается; файл не заменён")
    else:
        shutil.copyfile(root / "gitleaks-report.json", backup)
    ignore = root / ".gitleaksignore"
    previous = ignore.read_text() if ignore.exists() else ""
    if expected not in previous.splitlines():
        ignore.write_text(previous.rstrip() + ("\n" if previous.strip() else "")
                          + "# Reviewed lab example in README; see docs/lab07_secret_detection.md\n"
                          + expected + "\n")
    after_path = folder / "report-after-fp.json"
    if after_path.exists():
        shutil.copyfile(after_path, folder / "previous-after-fp.json")
        after_path.unlink()
    process = subprocess.run(["gitleaks", "detect", "--source", ".", "--log-opts=--all",
                              "--redact=100", "--report-format", "json", "--report-path", str(after_path)],
                             cwd=root, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    (folder / "after-fp.log").write_text(process.stdout)
    (folder / "after-fp-exit-code.txt").write_text(str(process.returncode) + "\n")
    print(process.stdout, end="", flush=True)
    scanned = re.search(r"(\d+) commits scanned", process.stdout)
    if process.returncode != 0 or read(after_path) != [] or not scanned or int(scanned[1]) <= 0:
        raise ValueError("Исключение FP не подтверждено повторным сканированием")
    rationale = ("README содержит вымышленное значение для проверки блокировки коммита, а не ключ сервиса. "
                 "Сопоставление шаблону корректно; относительно действующих секретов это FP. "
                 "В .gitleaksignore добавлен только fingerprint этого коммита, файла, правила и строки. "
                 "Повторный скан завершился с кодом 0 и пустым отчётом; исходное срабатывание сохранено.")
    result = dict(gitleaks_original_findings=len(original), gitleaks_after_exclusion=0,
                  gitleaks_exclusion_verified=True, gitleaks_fingerprint=expected,
                  gitleaks_classification="FP (учебный пример)", gitleaks_rationale=rationale,
                  manual_occurrences=len(assignments), manual_distinct_values=len({row["value"] for row in assignments}),
                  manual_locations=[{k: row[k] for k in ("file", "line", "name")} for row in assignments],
                  trufflehog_findings=len(th_rows), trufflehog_version=completed[-1].get("trufflehog_version"),
                  trufflehog_bytes=completed[-1]["bytes"], trufflehog_chunks=completed[-1]["chunks"],
                  verification_enabled=False, precommit_verified=True,
                  precommit_head=hook["head_after"], post_exclusion_commits_scanned=int(scanned[1]))
    docs = root / "docs"
    docs.mkdir(exist_ok=True)
    (docs / "lab07_secret_detection.json").write_text(json.dumps(result, ensure_ascii=False, indent=2))
    table = "| Инструмент/проверка | Результат |\n|---|---|\n"
    table += "| Gitleaks 8.30.1, исходная история | 1 совпадение generic-api-key, README.md:388; учебный пример, FP |\n"
    table += "| Gitleaks после точного исключения | 0 совпадений; код завершения 0 |\n"
    table += f"| TruffleHog {result['trufflehog_version']} | {len(th_rows)} совпадений; {result['trufflehog_chunks']} chunks, {result['trufflehog_bytes']} bytes; verification отключена |\n"
    table += f"| Ручной поиск | {len(assignments)} вхождения, {result['manual_distinct_values']} разных учебных значения |\n"
    table += "| Pre-commit | Тестовый коммит заблокирован, HEAD не изменился, файл удалён |\n"
    md = "# 21. Результаты Secret Detection и порядок действий при утечке\n\n"
    md += "## Найденные значения и сравнение\n\nЯ сравнил сканеры на исходной истории лабораторной и сверил результаты с ручным просмотром app.py/config.yaml.\n\n" + table
    md += "\nGitleaks нашёл больше совпадений (1 против 0), однако это учебная строка документации, а не подтверждённая утечка действующего ключа. По одному репозиторию нельзя делать вывод об общей полноте инструментов. Четыре присваивания приложения сканеры не отметили; это ограничение покрытия стандартных правил. Фактическое использование этих значений не доказано: исходное приложение использует SQLite и не загружает YAML.\n\n"
    md += "| Исходное место | Имя |\n|---|---|\n"
    for row in assignments:
        md += f"| {row['file']}:{row['line']} | {row['name']} |\n"
    md += "\nЗначения и исходные строки сохранены в evidence/18-manual. В исправленном приложении эти неиспользуемые присваивания удалены. Наше собственное правило Semgrep давало 1 срабатывание на исходном app.py и 0 на исправленном.\n\n"
    md += "## Разница подходов\n\nGitleaks сопоставляет текст с регулярными выражениями и применяет дополнительные условия: длину, энтропию и allowlist. У generic-api-key версии 8.30.1 порог энтропии 3,5. У SuperSecret123 энтропия около 3,18; Admin123! имеет длину 9 при минимуме 10 в шаблоне; very-weak-jwt-secret имеет энтропию около 3,38 и подходит под allowlist буквенных строк с разделителями. Тестовое значение README проходило фильтры. Это не оценка стойкости пароля и не гарантия обнаружения всех секретов.\n\n"
    md += "TruffleHog v3 использует детекторы форматов конкретных сервисов и умеет проверять найденные ключи запросами к API. В моём запуске --no-verification отключал такие запросы: отсутствие результатов относится к детектированию, а не к успешной проверке недействительности всех ключей. Для произвольных password/secret-присваиваний могут требоваться дополнительные правила. Нулевой результат обоих сканеров не заменяет ручной просмотр.\n\n"
    md += "## Как работает pre-commit\n\nЯ закрепил Gitleaks v8.30.1 в .pre-commit-config.yaml и установил хук. При git commit он проверяет staged-изменения и возвращает ошибку, если находит совпадение. В проверке из пункта 20 обнаружено generic-api-key в test_secret.py:1, git commit вернул 1, HEAD до и после совпал, тестовый файл удалён из индекса и с диска. Доказательство: evidence/20-precommit/verification.json и blocked-commit.log. Локальный хук можно обойти, он не перепроверяет автоматически всю историю и не устанавливается сам у других участников; поэтому для команды нужна также проверка в CI/на сервере.\n\n"
    md += "## Что я сделаю при утечке действующего секрета\n\n1. Сначала отзову или сменю раскрытый ключ/пароль, обновлю использующие его приложения. Удаление строки из Git само по себе не прекращает доступ по ключу.\n2. Определю область воздействия: сервис, права ключа, момент публикации, журналы использования и возможные действия посторонних.\n3. Удалю секрет из текущих файлов и перенесу получение значения в переменную окружения или хранилище секретов.\n4. При необходимости согласованно очищу историю через git-filter-repo и обработаю копии, форки, артефакты и кэши. Переписывание истории не гарантирует удаление чужих копий и не заменяет ротацию. В учебной работе история не переписывалась.\n5. Повторно проверю результат и добавлю подходящие правила, pre-commit и CI-проверки, чтобы предотвратить повторение.\n\n"
    md += "## Источники и подтверждения\n\n- [Задание лабораторной](https://course.geminishkv.tech/labs/basic/lab07/)\n- [Gitleaks v8.30.1: стандартные правила](https://raw.githubusercontent.com/gitleaks/gitleaks/v8.30.1/config/gitleaks.toml)\n- [TruffleHog: детекторы и проверка ключей](https://github.com/trufflesecurity/trufflehog)\n- [GitHub: удаление чувствительных данных](https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/removing-sensitive-data-from-a-repository)\n\n"
    md += "Исходный gitleaks-report.json не изменялся. Повторный результат находится в evidence/17-gitleaks/report-after-fp.json; точное исключение — в .gitleaksignore. Низкая Severity для примера Gitleaks в сравнительной таблице — учебная экспертная оценка: сам JSON сканера её не задаёт.\n"
    (docs / "lab07_secret_detection.md").write_text(md)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return result


if __name__ == "__main__":
    try:
        finalize(ROOT)
    except (OSError, ValueError, KeyError, TypeError, subprocess.CalledProcessError) as error:
        raise SystemExit("Разбор Secret Detection не завершён: " + str(error))
