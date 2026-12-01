#!/usr/bin/env python3
"""Build the numbered report from actual scanner files, without running scanners."""
import argparse
import hashlib
import importlib.util
import json
import re
import subprocess
from collections import Counter
from datetime import datetime
from pathlib import Path
from zoneinfo import ZoneInfo

REPOSITORY = "https://github.com/SkyFall-77/lab07"
FILENAME = "lab07_report_final.md"


def load(path):
    return json.loads(path.read_text(encoding="utf-8-sig"))


def table(headers, rows):
    def cell(value):
        return str(value).replace("|", "\\|").replace("\n", " ")
    return "| " + " | ".join(headers) + " |\n|" + "|".join("---" for _ in headers) + "|\n" + "".join("| " + " | ".join(cell(x) for x in row) + " |\n" for row in rows) + "\n"


def code(text, language="bash"):
    return "```" + language + "\n" + text.strip() + "\n```\n\n"


def section(number, title, command, explanation, result):
    return f"## {number}. {title}\n\n" + ("**Команды:**\n\n" + code(command) if command else "") + "**Что я сделал:** " + explanation + "\n\n**Результат:**\n\n" + result.rstrip() + "\n\n"


def build(root):
    root = root.resolve()
    spec = importlib.util.spec_from_file_location("lab07_check_final", root / "scripts/verify_lab07_final.py")
    checker = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(checker)
    verified = checker.verify(root)
    original_sg = load(root / "evidence/10-semgrep/semgrep-before.json")
    current_sg = load(root / "sast/semgrep-report.json")
    original_ck = load(root / "evidence/09-checkov/checkov-report-before.json")
    current_ck = load(root / "sast/checkov-report.json")
    ck_blocks = current_ck if isinstance(current_ck, list) else [current_ck]
    ck_passed = sum(block["summary"]["passed"] for block in ck_blocks)
    annotations = load(root / "docs/lab07_sca_findings.json")["findings"]
    comparison = load(root / "docs/lab07_comparison.json")
    fp = load(root / "evidence/11-fp/comparison.json")
    sd = load(root / "docs/lab07_secret_detection.json")
    hook = load(root / "evidence/20-precommit/verification.json")
    before_dc = load(root / "evidence/11-fp/dependency-check-before.json")
    current_dc = load(root / "sca/dependency-check-report/dependency-check-report.json")
    positive = load(root / "evidence/12-custom/positive-report.json")
    negative = load(root / "sast/semgrep-custom-report.json")
    baseline_pairs = {(d["fileName"], v["name"]) for d in before_dc["dependencies"] for v in d.get("vulnerabilities", [])}
    current_pairs = {(d["fileName"], v["name"]) for d in current_dc["dependencies"] for v in d.get("vulnerabilities", [])}
    annotated_pairs = {(row["file"], row["cve"]) for row in annotations}
    expected_fp = {(row["file"], row["cve"]) for row in annotations if row["triage"] == "FP"}
    if baseline_pairs != annotated_pairs or current_pairs != baseline_pairs - expected_fp or not fp["passed"]:
        raise ValueError("Состав исходных и текущих SCA-находок не соответствует разобранным данным")
    if (len(current_pairs) != verified["sca_findings"] or len(current_dc["dependencies"]) != verified["dependencies_count"]
            or not sd["gitleaks_exclusion_verified"] or load(root / "evidence/17-gitleaks/report-after-fp.json") != []
            or not hook["passed"] or hook["head_before"] != hook["head_after"]
            or comparison["summary"]["historical_rows"] != len(comparison["findings"])
            or comparison["summary"]["statuses"].get("Pending", 0)
            or len(positive["results"]) != 1 or negative["results"]):
        raise ValueError("Итоговые отчёты или подтверждения не согласованы")
    selfchecks = sorted((root / "evidence/15-selfcheck").glob("run-*/verification.json"))
    passed_selfchecks = [p for p in selfchecks if load(p).get("passed")]
    if not passed_selfchecks:
        raise ValueError("Нет успешного подтверждения пункта 15")
    head = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=root, text=True).strip()
    today = datetime.now(ZoneInfo("Europe/Moscow")).strftime("%d.%m.%Y")
    link = lambda name, label=None: f"[{label or name}]({REPOSITORY}/blob/develop/{name})"
    gist_file = root / "evidence/22-report/gist-url.txt"
    gist_url = gist_file.read_text().strip() if gist_file.exists() else ""
    if gist_url and not re.fullmatch(r"https://gist\.github\.com/(?:[A-Za-z0-9-]+/)?[0-9a-f]{20,}", gist_url):
        raise ValueError("Некорректная ссылка на gist")
    cleanup_file = root / "evidence/23-cleanup/verification.json"
    cleanup = load(cleanup_file) if cleanup_file.exists() else None
    cleanup_ok = bool(cleanup and cleanup.get("passed") is True and cleanup.get("venv_removed") is True
                      and cleanup.get("containers_remaining") == 0 and cleanup.get("compose_down_exit_code") == 0
                      and cleanup.get("system_prune_exit_code") == 0 and cleanup.get("deactivated") is True)
    text = "# Лабораторная работа №7 — SAST, SCA и поиск секретов\n\n"
    text += f"**Автор:** Никита Акиньшин  \n**Группа:** ИУ10-96  \n**GitHub:** SkyFall-77  \n**Дата формирования:** {today}  \n**Репозиторий:** {REPOSITORY}/tree/develop  \n**HEAD при формировании отчёта:** `{head}`  \n**Задание:** https://course.geminishkv.tech/labs/basic/lab07/\n\n"
    text += "Я подготовил учебное приложение, выполнил анализ исходников, контейнерной конфигурации, зависимостей и истории Git. Исправил SAST-находки, обосновал адресные исключения FP и проверил блокировку нового тестового секрета. Номера разделов соответствуют пунктам задания. Числа относятся к сохранённым прогонам сканеров; формирование отчёта само по себе не запускает сканирование.\n\n"
    text += table(["Итоговая проверка", "Результат"], [
        ["Semgrep", f"{verified['semgrep_findings']} находок, {len(current_sg['paths']['scanned'])} проверенных файлов, ошибок нет"],
        ["Checkov", f"{ck_passed} PASSED, 0 FAILED, ошибок разбора нет"],
        ["Dependency-Check", f"{verified['dependencies_count']} компонентов, {verified['sca_findings']} пар компонент–CVE, {verified['sca_unique_cves']} уникальных CVE"],
        ["Gitleaks", f"{sd['gitleaks_original_findings']} исходное совпадение; {sd['gitleaks_after_exclusion']} после точного исключения учебного примера"],
        ["TruffleHog", f"{sd['trufflehog_findings']} совпадений; проверка API отключена"],
        ["Pre-commit", "Тестовый коммит заблокирован, HEAD не изменился, тестовый файл удалён"],
        ["Сравнительная таблица", f"{len(comparison['findings'])} исторических строк: {comparison['summary']['statuses']}"],
        ["Публикация gist", gist_url or "Подготовлено к публикации; URL ещё не получен"],
        ["Очистка", "Подтверждена" if cleanup_ok else "Ещё не подтверждена; выполняется после публикации"]])
    text += section(1, "Подготовка окружения", "python --version\npython -m pip check\nsemgrep --version\ncheckov --version\ndocker --version\ndocker compose version",
        "Развернул venv с Python 3.11.18 для устаревших учебных зависимостей; системный Python Kali — 3.14.7. Установил исходные зависимости приложения. Semgrep и Checkov установлены через pipx.",
        table(["Компонент", "Проверенная версия/состояние"], [["Python в venv", "3.11.18"], ["Flask / Werkzeug / PyYAML", "2.0.1 / 2.0.3 / 5.3.1"], ["pip check", "No broken requirements found"], ["Semgrep", current_sg.get("version")], ["Checkov", ck_blocks[0]["summary"].get("checkov_version")], ["Docker / Compose", "28.5.2 / 2.40.3"]]) + "Версии зависимостей сохранены для учебного SCA-анализа. " + link("vulnerable-app/requirements.txt"))
    text += section(2, "Запуск уязвимого приложения", "sudo docker compose -f docker-compose.yml up -d --build\nsudo docker compose ps",
        "Собрал образ Python 3.11-slim с исходными requirements.txt и запустил сервис на порту 8080.",
        "Исходный образ успешно собран, сеть и контейнер созданы. Предупреждение Compose об устаревшем поле version не блокировало запуск. После исправлений сервис проверен как healthy, HTTP 200; итоговый порт ограничен 127.0.0.1:8080.")
    explanations = {
        "py-info-version-disclosure": ("return \"Vulnerable lab07 app v1.0\"", "CWE-200", "Публичный ответ раскрывал версию приложения; это информационная находка и само по себе не доказательство эксплуатации.", "Заменил ответ нейтральной строкой."),
        "py-os-system-rce": ("os.system(...)", "CWE-78", "Параметр host попадал в строку shell-команды; метасимволы позволяли изменить команду.", "Проверяю loopback IP и запускаю subprocess.run списком аргументов с shell=False."),
        "py-arbitrary-file-read": ("open(..., \"r\")", "CWE-22", "Путь из запроса позволял читать произвольные доступные файлы контейнера.", "Ввёл whitelist имени и проверку разрешённого реального пути, включая symlink."),
        "py-unsafe-pickle-deserialization": ("pickle.loads(...)", "CWE-502", "Недоверенные байты обрабатывались pickle; специально подготовленный объект может исполнить код.", "Перешёл на JSON с ограничениями размера и вложенности."),
        "py-eval-user-input": ("eval(...)", "CWE-95", "Пользовательская строка интерпретировалась как Python-выражение.", "Разбираю только разрешённый арифметический AST с ограничениями сложности и чисел.")}
    rows = []
    for item in original_sg["results"]:
        rule = item["check_id"].split(".")[-1]
        pattern, cwe, why, fix = explanations[rule]
        cwe_number = cwe.split("-")[1]
        rows.append([item["check_id"], item["extra"]["severity"], f"{item['path']}:{item['start']['line']}", f"`{pattern}`", f"{why} [{cwe}](https://cwe.mitre.org/data/definitions/{cwe_number}.html)", fix])
    text += section(3, "Semgrep: исходный SAST и разбор каждой находки", "semgrep --config sast/semgrep-rules.yml --json --output sast/semgrep-report.json .",
        "Запустил сканирование из корня lab07 с целью '.', чтобы include-пути правил соответствовали файлам. Исправил синтаксическую ошибку исходного config.yaml и подтвердил отсутствие errors в повторном JSON.",
        f"Исходный подтверждённый запуск: {len(original_sg['results'])} находок, 16 правил, 2 файла, errors=[].\n\n" + table(["Rule ID", "Severity из JSON", "Файл:строка", "Паттерн", "Почему это проблема / CWE", "Исправление"], rows)
        + "В предоставленном наборе используются CRITICAL/HIGH/LOW; это фактические значения JSON, а не подставленные ERROR/WARNING/INFO. Полный набор: " + link("sast/semgrep-rules.yml") + ". Исходный отчёт: " + link("evidence/10-semgrep/semgrep-before.json") + ".\n\n"
        + "Я отдельно учитываю ограничения правил: несколько записей patterns объединяют условия через AND, хотя для альтернатив понадобился бы pattern-either. Паттерн прямого subprocess.call не совпал с вызовом через переменную cmd. Поэтому SQLi, XSS, часть hardcoded-секретов и опасных настроек были пропущены; 5 находок не означают, что в исходнике всего 5 проблем.")
    ck_old = original_ck if isinstance(original_ck, list) else [original_ck]
    ck_rows = [[row["check_id"], row["check_name"], row["check_result"]["result"], "HEALTHCHECK" if row["check_id"] == "CKV_DOCKER_2" else "Создание app и USER app:app"] for block in ck_old for row in block["results"]["failed_checks"]]
    text += section(4, "Checkov: Dockerfile и ручной аудит Compose", "checkov --framework dockerfile --file vulnerable-app/Dockerfile --output json --soft-fail > sast/checkov-report.json\ncat docker-compose.yml",
        "Проверил Dockerfile через Checkov, а Compose просмотрел вручную по чек-листу контейнерной безопасности.",
        "В исходном запуске: 50 PASSED, 2 FAILED, 0 SKIPPED, parsing_errors=0.\n\n" + table(["Check ID", "Что проверяет", "Исходный статус", "Исправление"], ck_rows)
        + table(["Compose: ручная проверка", "Принятое изменение"], [["Публикация порта", "127.0.0.1:8080:8080"], ["Секрет DB_PASSWORD в environment", "Удалён; резервное копирование получает токен извне, по умолчанию выключено"], ["Права контейнера", "USER app; cap_drop ALL; no-new-privileges"], ["Файловая система", "read_only и отдельный tmpfs /tmp"], ["Лимиты", "256m, 1 CPU, pids_limit 64"]]) + link("docker-compose.yml") + ". Compose не включался в Dockerfile-framework Checkov; ручной аудит не выдавался за автоматический.")
    text += section(5, "Maven и JDK", "mvn --version\njava --version", "Проверил установленный Maven и JDK для Java SCA.", "Apache Maven 3.9.14; OpenJDK 25.0.5.1. Maven запускался из каталога sca.")
    text += section(6, "Подготовка Java-зависимостей, NVD и Maven-скан", "read -rs NVD_API_KEY\nexport NVD_API_KEY\nbash sca/dependency-check.sh --update\ncd sca\nmvn dependency:resolve\nmvn dependency:copy-dependencies -DoutputDirectory=./lib\nmvn org.owasp:dependency-check-maven:check\ncd ..",
        "Передал NVD API key через окружение. Обновил базу, разрешил Maven-зависимости и скачал JAR. Согласовал плагин с CLI 13.0.0 и задал общий каталог ${user.home}/.dependency-check-data.",
        "Обновление NVD успешно завершилось. Три прямые зависимости pom.xml: groovy-all 2.1.6, jackson-jaxrs-json-provider 2.4.6 и commons-httpclient 3.1; вместе с транзитивными получено 10 JAR. Maven завершил анализ и создал отчёты; BUILD FAILURE был вызван failBuildOnCVSS=0.0 при наличии CVE, а не отсутствием результата. В общей самопроверке Maven пишет в отдельный каталог, чтобы не заменить CLI-отчёт. " + link("sca/pom.xml"))
    sca_rows = []
    for row in annotations:
        status = "Excluded (FP)" if (row["file"], row["cve"]) in expected_fp else "Accepted; проверить применимость" if row["triage"] == "REVIEW" else "Accepted на учебном стенде"
        sca_rows.append([row["package"], row["version"], f"[{row['cve']}]({row['source_nvd']})", f"{row['cvss']} (v{row['cvss_version']})", row["description_ru"], row["recommendation"], status])
    text += section(7, "CLI Dependency-Check: CPE, NVD и все найденные CVE", "bash sca/dependency-check.sh\njq '.dependencies | length' sca/dependency-check-report/dependency-check-report.json",
        "Исправил CLI-скрипт: каждому каталогу выделил отдельный --scan, включил --enableExperimental для Python-анализаторов и использовал загруженную базу через --noupdate.",
        "После исправления распознано 30 компонентов: 19 Python-пакетов, 10 отдельных Java JAR и один shaded commons-cli. До исключений: 79 пар компонент–CVE, 77 уникальных CVE, 9 компонентов со срабатываниями. После триажа: 76 пар и 76 уникальных CVE. Предыдущий пустой скан не считался успешным анализом.\n\n"
        + "**CPE и NVD.** Dependency-Check собирает evidence производителя, продукта и версии из имён и метаданных. Для JAR доступны manifest, встроенный POM и пакеты классов. Подобранный CPE сопоставляется с записями NVD и диапазонами затронутых версий. PURL идентифицирует пакет; корректный PURL не гарантирует корректный CPE.\n\n"
        + table(["Аспект", "Java / Maven / JAR", "Python / requirements.txt"], [["Состав", "Maven разрешает прямые и транзитивные зависимости", "В данном запуске читаются записанные pip-названия и версии"], ["Метаданные", "Manifest, POM, имена пакетов", "Python Package Analyzer и pip Analyzer"], ["Ограничения", "Ошибки CPE, shaded-зависимости, условия эксплуатации", "Экспериментальный анализ, пропуски CPE/CVE и широкие диапазоны"]])
        + "OSS Index был отключён из-за отсутствия отдельной аутентификации. Нулевые находки у части старых Python-пакетов не подтверждают их безопасность. В таблице ниже сохранены все 79 исходных связей, включая 3 FP; 11 спорных записей не объявлены доказанными уязвимостями приложения. Рекомендации относятся к конкретным CVE из подготовленного разбора; обновление зависимостей фактически не выполнялось.\n\n"
        + table(["Пакет", "Версия", "CVE", "CVSS", "Описание", "Рекомендуемое исправление/версия", "Решение"], sca_rows) + "Подробное обоснование диапазонов и спорных записей: " + link("docs/lab07_sca_analysis.md") + ".")
    text += section(8, "Единый отчёт HTML, CSV и JSON", "bash sca/generate_unified_report.sh", "Объединил Semgrep, Checkov и CLI SCA. Исправил передачу путей в генератор и включил SCA во все форматы.", "Первоначальная сводка: 86 строк = 5 Semgrep + 2 Checkov + 79 SCA. Итоговая сводка: только 76 SCA. Форматы: " + ", ".join(link("sca/unified-reports/unified-report." + ext) for ext in ("html", "csv", "json")) + ". Таблица истории и результатов Secret Detection ведётся отдельно в пункте 14.")
    text += section(9, "UNKNOWN, классификация Checkov и исправление", "checkov --framework dockerfile --file vulnerable-app/Dockerfile --output json --soft-fail > sast/checkov-report.json",
        "Установил, что UNKNOWN в исходной нормализации относится к отсутствующей Severity, а фактический check_result у двух нарушений — FAILED. Добавил HEALTHCHECK и непривилегированного пользователя. PASSED-проверки не включал в список уязвимостей.",
        f"Итог: {ck_passed} PASSED, 0 FAILED, 0 SKIPPED, parsing_errors=0. Нарушения устранены без skip-check. Рост числа PASSED связан с изменением инструкций Dockerfile. Учебная оценка Low/Medium в сравнении указана отдельно от отсутствующего scanner Severity. Исправленный файл: {link('vulnerable-app/Dockerfile')}; чистый JSON: {link('sast/checkov-report.json')}.")
    text += section(10, "Исправление app.py и повторный Semgrep", "semgrep --config sast/semgrep-rules.yml --json --output sast/semgrep-report-fixed.json .\npython scripts/verify_lab07_app.py\nsudo docker compose up -d --build --wait --wait-timeout 120\ncurl --fail-with-body 'http://127.0.0.1:8080/ping?host=127.0.0.1'",
        "Исправил пять найденных конструкций согласно таблице пункта 3. Дополнительно устранил пропущенные SQLi, XSS и shell-вызов backup: параметризовал SQL, экранировал HTML, применил SQLite backup API. Удалил /debug, чувствительные debug-логи и неиспользуемые hardcoded-значения; конфигурацию читаю через safe_load.",
        "Повторный Semgrep дал 0 находок и errors=[]. Функциональные проверки: 31 из 31; ping в тестовом клиенте замокан, реальный loopback ICMP отдельно проверен в Docker и вернул reachable=true. Контейнер healthy, процесс uid=999(app). Зависимости не обновлял. Исправленные файлы: " + ", ".join(link(p) for p in ("vulnerable-app/app.py", "vulnerable-app/config.yaml", "vulnerable-app/public/example.txt", "docker-compose.yml")) + ". Подтверждённые результаты терминала зафиксированы в " + link("docs/lab07_step10_result.md") + ".")
    text += section(11, "False positive и адресное исключение", "bash sca/dependency-check.sh\npython scripts/verify_lab07_fp.py",
        "Обосновал ошибку CPE для CVE-2018-1000873: дефект jackson-modules-java8 был приписан jackson-annotations 2.4.0, jackson-core 2.4.6 и jackson-databind 2.4.6. Добавил три точные пары packageUrl/cve в suppression XML для CLI и Maven.",
        "Изменение не является обновлением библиотеки: исключены только ошибочные связи. Поставщик связывает дефект с десериализаторами времени Java 8: [Jackson 2.9.8](https://github.com/FasterXML/jackson/wiki/Jackson-Release-2.9.8).\n\n" + code(json.dumps(fp, ensure_ascii=False, indent=2), "json") + "Состав компонентов сохранён, другие находки не изменились, новых не добавилось. " + link("sca/lab07-fp-suppression.xml") + ". Дополнительный FP Gitleaks разобран в пунктах 17–21.")
    text += section(12, "Собственное Semgrep-правило", "semgrep --config sast/custom-rules.yml --json --output sast/semgrep-custom-report.json vulnerable-app/",
        "Создал правило hardcoded-password. Метапеременная имени проверяется регистронезависимым regex с .* перед ключевыми словами: это позволяет найти DB_PASSWORD при сопоставлении с начала имени.",
        code((root / "sast/custom-rules.yml").read_text(), "yaml") + f"Положительный контроль на исходном app.py: {len(positive['results'])} находка DB_PASSWORD, строка 13, Severity ERROR. На исправленном app.py: {len(negative['results'])}, errors=[]. Исходник для контроля временно выносился за пределы проекта; тестовый уязвимый файл не оставлялся в активной области сканирования. " + link("evidence/12-custom/positive-report.json") + "; " + link("sast/semgrep-custom-report.json") + ".")
    text += section(13, "Финальный отчёт: только SCA", "bash sca/generate_unified_report.sh\npython scripts/verify_lab07_final.py", "Проверил сканирование обоих обязательных файлов, отсутствие ошибок и SAST-находок, а также непустой SCA-результат.", code(json.dumps(verified, ensure_ascii=False, indent=2), "json") + "Сохранение SCA в учебном стенде предусмотрено заданием; это не принятие риска для production и не доказательство эксплуатации каждого CVE.")
    summary = comparison["summary"]
    comparative_rows = [[r["tool"], r["type"], r["finding"] + " — " + r["component"] + ": " + r["description"], r["severity"], r["classification"], r["rationale"], r["status"]] for r in comparison["findings"]]
    text += section(14, "Сравнительная таблица всех исходных находок", "python scripts/build_lab07_comparison.py", "Сопоставил исходные срабатывания с текущими результатами и добавил разобранную находку Gitleaks.", code(json.dumps(summary, ensure_ascii=False, indent=2), "json") + "Fixed означает исправление, Excluded — обоснованное адресное исключение, Accepted — сохранение на учебном стенде. 11 спорных SCA-записей требуют дополнительного подтверждения, бинарный TP для них не выдумывается. Severity Checkov и Low для учебного примера Gitleaks — явно обозначенная экспертная оценка, а не поле исходного сканера. Положительный контроль собственного правила учитывается отдельно.\n\n" + table(["Инструмент", "Тип", "Что найдено", "Severity", "TP/FP", "Обоснование", "Статус"], comparative_rows))
    text += section(15, "Общая самопроверка", "sudo -v\nbash cheat_check_yourself.sh", "Исправил исходный проверочный скрипт: Semgrep получает корень проекта, Checkov пишет JSON через stdout, Maven использует временный POM и отдельный каталог отчётов, CLI запускается последним. Ненулевой Maven-код допускается только при завершённом анализе, новом непустом отчёте и сообщении о пороге CVSS.", "Самопроверка завершилась успешно: passed=true, Semgrep 0, Checkov 0, SCA 76; подтверждение: " + link(passed_selfchecks[-1].relative_to(root).as_posix()) + ". Последняя итоговая проверка после Secret Detection: " + link("evidence/21-secrets/final-verification.json") + ".")
    text += section(16, "Коммиты и удалённый репозиторий", "git status --short --branch\ngit push -u origin main\ngit push -u origin develop", "Сохранял изменения в develop и отправил обе ветки в SkyFall-77/lab07. Исходные отчёты включил в Git для воспроизводимости сравнения.", "Репозиторий: " + REPOSITORY + "/tree/develop. Коммиты по шагам видны в [истории develop](" + REPOSITORY + "/commits/develop/). Среди них 0b8f714 — самопроверка; c934a89 — baseline-отчёты; 23bbf3d — хук; d8b5b57 — результаты Secret Detection. Секреты из окружения в файлы отчёта не выгружались.")
    text += section(17, "Gitleaks: история Git", "gitleaks version\ngitleaks detect --source . --log-opts=\"--all\" --redact=100 --report-format json --report-path gitleaks-report.json", "Установил Gitleaks 8.30.1 из официального архива с проверкой SHA-256 и просканировал все ветки.", "Проверено 12 коммитов и около 7,93 MB. Код 1 соответствует найденному совпадению generic-api-key в README.md:388, коммит 698bcf5238aa853181cac50f26c4f1a25dec1ffa. Контекст git show подтвердил, что это тестовый токен для демонстрации хука, а не действующий ключ сервиса. Исходный результат сохранён в " + link("gitleaks-report.json") + ". После точного fingerprint-исключения проверено " + str(sd["post_exclusion_commits_scanned"]) + " коммитов, получено 0 находок и код 0. " + link(".gitleaksignore") + "; " + link("evidence/17-gitleaks/report-after-fp.json") + ". Правило целиком не отключалось.")
    text += section(18, "Ручной поиск hardcoded-секретов", "rg -n 'DB_PASSWORD|password:|jwt_secret:' evidence/18-manual/app-before.txt evidence/18-manual/config-before.txt",
        "Просмотрел исходные версии app.py/config.yaml из Git, поскольку активные файлы уже исправлены. Сопоставил найденные присваивания с отчётом Gitleaks.",
        table(["Исходное место", "Значение", "Результат Gitleaks"], [["app.py:13, DB_PASSWORD", "SuperSecret123", "Не обнаружено"], ["config.yaml:19, database.password", "SuperSecret123", "Не обнаружено"], ["config.yaml:26, default_admin_password", "Admin123!", "Не обнаружено"], ["config.yaml:27, jwt_secret", "very-weak-jwt-secret", "Не обнаружено"]]) + "Всего 4 вхождения и 3 разных значения. Для generic-api-key порог энтропии 3,5: SuperSecret123 ≈3,18; very-weak-jwt-secret ≈3,38 и подходит под allowlist букв с разделителями; Admin123! имеет длину 9 при минимуме 10 в шаблоне. Если такие значения реально используются, доступ к исходникам раскрывает их, а слабый JWT-секрет может позволить подделку подписей. В исходной демонстрации фактическое использование не доказано: SQLite не использует эти DB-реквизиты, YAML не загружается. " + link("evidence/18-manual/hardcoded-secrets.txt") + ".")
    text += section(19, "TruffleHog v3 и сравнение с Gitleaks", "sudo docker run --rm -v \"$PWD:/pwd:ro\" trufflesecurity/trufflehog:latest git file:///pwd --branch develop --no-verification --no-update --fail-on-scan-errors --json",
        "Запустил TruffleHog через Docker. Для воспроизводимости сохранил фактический image ID и версию; вывод JSONL и служебный лог разделены.",
        f"TruffleHog {sd['trufflehog_version']}: {sd['trufflehog_chunks']} chunks, {sd['trufflehog_bytes']} bytes, {sd['trufflehog_findings']} совпадений; скан завершён с кодом 0. Gitleaks на исходной истории нашёл больше — 1 против 0, однако его единственный результат оказался учебным примером. Оба инструмента пропустили простые присваивания приложения. Пустой JSONL здесь сопоставлен с логом завершённого непустого сканирования, а не принят за успех сам по себе. --no-verification отключает запросы к API: действительность ключей этим запуском не устанавливалась. " + link("evidence/19-trufflehog/summary.json") + "; " + link("evidence/19-trufflehog/scan.log") + ".")
    text += section(20, "Pre-commit hook и блокировка коммита", "pre-commit install --install-hooks\npython scripts/verify_lab07_precommit.py", "Установил pre-commit 4.7.0 через pipx. Закрепил Gitleaks v8.30.1, id gitleaks и language: system для уже установленного бинарника. Создал случайное нерабочее тестовое значение и выполнил настоящий git commit.", code(json.dumps(hook, ensure_ascii=False, indent=2), "json") + "В логе generic-api-key, test_secret.py:1 и Failed. Хук пропустил обычный коммит настройки и заблокировал тестовый. " + link(".pre-commit-config.yaml") + "; " + link("evidence/20-precommit/blocked-commit.log") + ".")
    sd_md = (root / "docs/lab07_secret_detection.md").read_text()
    sd_body = sd_md.split("\n", 1)[1].strip()
    sd_body = re.sub(r"^## ", "### ", sd_body, flags=re.MULTILINE)
    text += "## 21. Результаты Secret Detection, подходы и действия при утечке\n\n" + sd_body + "\n\n"
    pub_result = f"Я опубликовал отчёт: [{gist_url}]({gist_url}). Содержимое gist синхронизируется с файлом {FILENAME}." if gist_url else "Полный Markdown-отчёт подготовлен. Публикация ещё не подтверждена: после выполнения scripts/publish_lab07_report.py ссылка будет сохранена и вставлена в этот раздел."
    text += section(22, "Отчёт gist", "python3 scripts/build_lab07_final_report.py\npython3 scripts/publish_lab07_report.py", "Собрал отчёт от первого лица по пунктам 1–23. Включил команды, объяснения, измеренные результаты, все исходные CVE и сравнительную таблицу. Старый lab07_report.md не перезаписывал.", pub_result)
    cleanup_result = code(json.dumps(cleanup, ensure_ascii=False, indent=2), "json") + "Окружение venv удалено, контейнеры проекта остановлены и удалены, очистка неиспользуемого Docker-кэша завершена. Отчёт и gist обновляются после проверки результата." if cleanup_ok else "Очистка ещё не подтверждена и в этом отчёте не выдаётся за выполненную. После публикации gist необходимо деактивировать venv и запустить скрипт очистки. Он сохранит действительный результат в evidence/23-cleanup/verification.json; затем отчёт и тот же gist обновляются."
    text += section(23, "Деактивация окружения и остановка стенда", "deactivate\nbash scripts/cleanup_lab07.sh\npython3 scripts/build_lab07_final_report.py\npython3 scripts/publish_lab07_report.py --update-only", "Предусмотрел удаление только venv этой лабораторной, docker compose down и docker system prune -f из задания. Проверки SAST/SCA и их отчёты сохраняются до очистки; ключ NVD не выгружается в файлы.", cleanup_result)
    text += "## Подтверждающие файлы и ограничения\n\n"
    text += "Исходные и итоговые JSON находятся в evidence/, sast/ и sca/. При переносе файлов пути внутри сырых отчётов могут указывать на /home/kali/appsec/lab07 — это пути фактического запуска. Семантическое совпадение зависимости с CVE не равно доказанной эксплуатации; 11 SCA-записей сохранены для дополнительной проверки. Все четыре Excluded имеют обоснование; отсутствие находок относится к выбранным правилам и источникам данных.\n\n"
    text += "[Semgrep](https://semgrep.dev/docs/) · [Checkov](https://www.checkov.io/) · [Dependency-Check](https://dependency-check.github.io/DependencyCheck/) · [Gitleaks](https://github.com/gitleaks/gitleaks) · [TruffleHog](https://github.com/trufflesecurity/trufflehog)\n"
    headings = [int(x) for x in re.findall(r"^## (\d+)\. ", text, re.MULTILINE)]
    if headings != list(range(1, 24)):
        raise ValueError("Нарушена структура 23 пунктов")
    output = root / FILENAME
    output.write_text(text, encoding="utf-8")
    inputs = ["sast/semgrep-report.json", "sast/checkov-report.json", "evidence/10-semgrep/semgrep-before.json",
              "evidence/09-checkov/checkov-report-before.json", "evidence/11-fp/dependency-check-before.json",
              "sca/dependency-check-report/dependency-check-report.json", "docs/lab07_sca_findings.json",
              "docs/lab07_comparison.json", "docs/lab07_secret_detection.json", "evidence/20-precommit/verification.json"]
    manifest = dict(source_commit=head, report=FILENAME, numbered_sections=headings, sca_original_pairs=len(annotations),
                    comparison_rows=len(comparison["findings"]), summary=verified, gist_url=gist_url or None,
                    cleanup_verified=cleanup_ok, report_sha256=hashlib.sha256(output.read_bytes()).hexdigest(),
                    inputs=[dict(path=p, sha256=hashlib.sha256((root / p).read_bytes()).hexdigest()) for p in inputs])
    folder = root / "evidence/22-report"
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "report-manifest.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2))
    print(json.dumps({"report": str(output), "sections": 23, "original_sca_pairs": len(annotations),
                      "comparison_rows": len(comparison["findings"]), "sca_findings": verified["sca_findings"],
                      "gist_url": gist_url or None, "cleanup_verified": cleanup_ok}, ensure_ascii=False, indent=2))
    return output


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    args = parser.parse_args()
    try:
        build(args.root)
    except (OSError, ValueError, KeyError, TypeError, subprocess.CalledProcessError) as error:
        raise SystemExit("Отчёт не сформирован: " + str(error))
