#!/usr/bin/env python3
"""Build the step-14 table from actual baseline/current reports and reviewed annotations."""
import csv
import html
import json
from collections import Counter
from pathlib import Path


def read(path):
    return json.loads(path.read_text(encoding="utf-8-sig"))


def sca_rows(data):
    return {(dep["fileName"], vuln["name"]): (dep, vuln)
            for dep in data["dependencies"] for vuln in dep.get("vulnerabilities", [])}


def build(root):
    sg_before = read(root / "evidence/10-semgrep/semgrep-before.json")
    sg_after = read(root / "sast/semgrep-report.json")
    ck_before = read(root / "evidence/09-checkov/checkov-report-before.json")
    ck_after = read(root / "sast/checkov-report.json")
    before = sca_rows(read(root / "evidence/11-fp/dependency-check-before.json"))
    after = sca_rows(read(root / "sca/dependency-check-report/dependency-check-report.json"))
    comparison = read(root / "evidence/11-fp/comparison.json")
    if not comparison.get("passed") or sg_after.get("errors") or sg_after.get("results"):
        raise ValueError("Нужны подтверждённое исключение FP и чистый SAST")
    blocks = ck_after if isinstance(ck_after, list) else [ck_after]
    if any(b.get("summary", {}).get("failed") or b.get("summary", {}).get("parsing_errors") for b in blocks):
        raise ValueError("Текущий Checkov содержит ошибки или FAILED")
    annotations = {(item["file"], item["cve"]): item
                   for item in read(root / "docs/lab07_sca_findings.json")["findings"]}
    if set(annotations) != set(before) or set(after) - set(before):
        raise ValueError("Состав SCA отличается от разобранного исходного отчёта")
    expected_excluded = {key for key, item in annotations.items() if item["triage"] == "FP"}
    if set(before) - set(after) != expected_excluded:
        raise ValueError("Фактические исключения не совпадают с разобранными FP")
    rows = []
    labels = {
        "py-info-version-disclosure": "TP (информационное наблюдение)",
        "py-os-system-rce": "TP", "py-arbitrary-file-read": "TP",
        "py-unsafe-pickle-deserialization": "TP", "py-eval-user-input": "TP",
    }
    for item in sg_before["results"]:
        rule = item["check_id"].split(".")[-1]
        reason = "В исходном коде вход из HTTP-запроса достигал опасной операции; исправлено в пункте 10."
        if rule == "py-info-version-disclosure":
            reason = "Версия действительно присутствовала в HTTP-ответе. Информационное наблюдение само по себе не доказывает возможность эксплуатации; ответ изменён."
        rows.append(dict(tool="Semgrep", type="SAST", finding=item["check_id"],
                         component=item["path"] + ":" + str(item["start"]["line"]),
                         description=item["extra"]["message"], severity=item["extra"]["severity"].title(),
                         severity_source="Исходный Semgrep JSON", classification=labels.get(rule, "Требует разбора"),
                         rationale=reason, status="Fixed", phase="Исходный запуск"))
    blocks = ck_before if isinstance(ck_before, list) else [ck_before]
    for block in blocks:
        for item in block.get("results", {}).get("failed_checks", []):
            check = item["check_id"]
            rows.append(dict(tool="Checkov", type="SAST / IaC", finding=check,
                             component=item.get("file_path", "vulnerable-app/Dockerfile"),
                             description=item["check_name"], severity="Low" if check == "CKV_DOCKER_2" else "Medium",
                             severity_source="Учебная экспертная оценка; в исходном Checkov Severity не задана",
                             classification="TP (ошибка конфигурации)",
                             rationale="Отсутствовал HEALTHCHECK" if check == "CKV_DOCKER_2" else "Отсутствовал непривилегированный USER",
                             status="Fixed", phase="Исходный запуск"))
    for key, (_, vulnerability) in before.items():
        item = annotations[key]
        excluded = key not in after
        if excluded and item["triage"] != "FP":
            raise ValueError("Из отчёта исчезла находка без согласованного обоснования FP")
        classification = "FP" if excluded else "Требует подтверждения" if item["triage"] == "REVIEW" else "TP (совпадение пакета и версии)"
        reason = item["rationale"]
        if not excluded:
            reason += " Сохранено на изолированном учебном стенде по условию пункта 13; это не принятие риска для production."
        rows.append(dict(tool="OWASP Dependency-Check", type="SCA", finding=item["cve"],
                         component=item["package"] + " " + item["version"], description=item["description_ru"],
                         severity=vulnerability.get("severity", "UNKNOWN").title(), severity_source="Исходный Dependency-Check JSON",
                         classification=classification, rationale=reason,
                         status="Excluded" if excluded else "Accepted", phase="Исходный запуск → после триажа"))
    control = read(root / "evidence/12-custom/positive-report.json")
    negative = read(root / "sast/semgrep-custom-report.json")
    if not control.get("results") or negative.get("results") or control.get("errors") or negative.get("errors"):
        raise ValueError("Не подтверждены контрольные прогоны собственного правила")
    triage_path = root / "docs/lab07_secret_detection.json"
    triage = read(triage_path) if triage_path.exists() else {}
    secret_path = root / "gitleaks-report.json"
    gitleaks_status = "Не запускался: заполнить после пункта 17"
    if secret_path.exists():
        secrets = read(secret_path)
        if not isinstance(secrets, list):
            raise ValueError("Ожидается массив результатов Gitleaks")
        gitleaks_status = f"Исходный отчёт: {len(secrets)} находок; разбор и результат исключения указаны в строках"
        for item in secrets:
            fingerprints = set((root / ".gitleaksignore").read_text().splitlines()) if (root / ".gitleaksignore").exists() else set()
            excluded = (item.get("Fingerprint") == triage.get("gitleaks_fingerprint")
                        and item.get("Fingerprint") in fingerprints
                        and triage.get("gitleaks_exclusion_verified") is True
                        and read(root / "evidence/17-gitleaks/report-after-fp.json") == []
                        and (root / "evidence/17-gitleaks/after-fp-exit-code.txt").read_text().strip() == "0")
            rows.append(dict(tool="Gitleaks", type="Secret Detection", finding=item.get("RuleID", ""),
                             component=item.get("File", "") + ":" + str(item.get("StartLine", "")),
                             description=item.get("Description", ""), severity="Low" if excluded else "Не задана",
                             severity_source="Учебная экспертная оценка; исходный Gitleaks Severity не содержит" if excluded else "Gitleaks JSON не содержит оценки Critical/High/Medium/Low",
                             classification="FP (учебный пример)" if excluded else "Требует разбора",
                             rationale=triage["gitleaks_rationale"] if excluded else "Проверить реальность секрета и историю. Значение секрета не включено в таблицу.",
                             status="Excluded" if excluded else "Pending", phase="История Git"))
    summary = dict(historical_rows=len(rows), statuses=dict(Counter(row["status"] for row in rows)),
                   tools=dict(Counter(row["tool"] for row in rows)),
                   sca_requires_review=sum(row["type"] == "SCA" and row["classification"] == "Требует подтверждения" for row in rows),
                   custom_rule_positive=len(control["results"]), custom_rule_fixed=len(negative.get("results", [])),
                   gitleaks=gitleaks_status, trufflehog_findings=triage.get("trufflehog_findings"),
                   precommit_verified=triage.get("precommit_verified", False))
    columns = list(rows[0])
    output = root / "docs"
    output.mkdir(exist_ok=True)
    (output / "lab07_comparison.json").write_text(json.dumps({"summary": summary, "findings": rows}, ensure_ascii=False, indent=2))
    with (output / "lab07_comparison.csv").open("w", encoding="utf-8-sig", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=columns)
        writer.writeheader(); writer.writerows(rows)
    md = "# 14. Сравнительная таблица находок\n\n"
    md += "Исторические срабатывания сопоставлены с текущими результатами. Fixed — исправлено; Excluded — адресно исключено с обоснованием; Accepted — сохранено на учебном стенде по пункту 13. Для спорных SCA-записей бинарное TP/FP не выдумывается: требуется подтверждение. TP по пакету не означает доказанную эксплуатацию в приложении.\n\n"
    md += "Severity Low/Medium для Checkov и Low для учебного примера Gitleaks — экспертная учебная оценка, а не значение сканеров. UNKNOWN исходного поля не означает безопасное состояние.\n\n"
    md += "Собственное правило: исходный app.py — " + str(len(control["results"])) + " срабатывание; исправленный — " + str(len(negative.get("results", []))) + ". Положительный контроль не прибавляется к текущим уязвимостям.\n\n"
    md += "Gitleaks: " + gitleaks_status + ". Строки Pending требуют разбора. TruffleHog: " + str(triage.get("trufflehog_findings", "не проверен")) + " находок; проверка API отключена. Нулевой результат TruffleHog не добавляется как уязвимость.\n\n"
    md += "| Инструмент | Тип | Что нашёл | Severity | TP/FP | Обоснование | Статус |\n|---|---|---|---|---|---|---|\n"
    for row in rows:
        values = [row["tool"], row["type"], row["finding"] + " — " + row["component"] + ": " + row["description"], row["severity"], row["classification"], row["rationale"], row["status"]]
        md += "| " + " | ".join(str(value).replace("|", "\\|").replace("\n", " ") for value in values) + " |\n"
    (output / "lab07_comparison.md").write_text(md)
    esc = lambda value: html.escape(str(value), quote=True)
    page = '<!doctype html><html lang="ru"><meta charset="utf-8"><title>Лабораторная №7 — сравнение</title><style>body{font:15px/1.5 system-ui;margin:24px}table{border-collapse:collapse}th,td{border:1px solid #ccd5df;padding:8px;vertical-align:top;min-width:100px}th{position:sticky;top:0;background:#e8eef5}td{overflow-wrap:anywhere}.scroll{overflow:auto;max-height:80vh}</style><h1>14. Сравнительная таблица</h1>'
    page += '<p>' + esc(gitleaks_status) + '</p><p>Accepted относится к учебному стенду. Спорные находки отмечены как требующие подтверждения. Подробные оговорки — в Markdown.</p><div class="scroll"><table><thead><tr>'
    page += ''.join('<th>'+esc(c)+'</th>' for c in columns)+'</tr></thead><tbody>'
    for row in rows: page += '<tr>' + ''.join('<td>'+esc(row[c])+'</td>' for c in columns) + '</tr>'
    page += '</tbody></table></div></html>'
    (output / "lab07_comparison.html").write_text(page)
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return summary


if __name__ == "__main__":
    try:
        build(Path(__file__).resolve().parents[1])
    except (OSError, ValueError, KeyError, TypeError) as error:
        raise SystemExit("Ошибка таблицы: " + str(error))
