#!/usr/bin/env python3
"""Combine actual lab07 scanner reports; requires only the Python standard library."""
import argparse
import csv
import hashlib
import html
import json
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import unquote


def load_report(path):
    with path.open(encoding="utf-8-sig") as stream:
        return json.load(stream)


def get_cvss(vulnerability):
    for key, field, fallback in (("cvssv4", "baseScore", "4.0"),
                                 ("cvssv3", "baseScore", "3.x"),
                                 ("cvssv2", "score", "2.0")):
        value = vulnerability.get(key) or {}
        if value.get(field) is not None:
            return value[field], value.get("version", fallback)
    return None, ""


def get_package(dependency):
    packages = dependency.get("packages") or []
    for package in packages:
        purl = package.get("id", "")
        if purl.startswith("pkg:"):
            name, marker, version = purl.partition("@");
            return unquote(name[4:]), unquote(version.split("?")[0]) if marker else ""
    return dependency.get("fileName", ""), ""


def generate(root, output):
    paths = {
        "semgrep": root / "sast/semgrep-report.json",
        "checkov": root / "sast/checkov-report.json",
        "dependency_check": root / "sca/dependency-check-report/dependency-check-report.json",
    }
    sources = {key: load_report(path) for key, path in paths.items()}
    semgrep = sources["semgrep"]
    sca = sources["dependency_check"]
    checkov_blocks = sources["checkov"]
    if not isinstance(checkov_blocks, list):
        checkov_blocks = [checkov_blocks]
    checkov_blocks = [block for block in checkov_blocks
                      if block.get("check_type") == "dockerfile" or
                      (not block.get("check_type") and "results" in block)]
    if not checkov_blocks:
        raise ValueError("В отчёте Checkov не найден результат проверки Dockerfile")
    dependencies = sca.get("dependencies")
    if not isinstance(dependencies, list) or not dependencies:
        raise ValueError("Dependency-Check не распознал зависимости. Пустой скан не считается чистым результатом")

    failed, passed, skipped = [], [], []
    for block in checkov_blocks:
        results = block.get("results") or {}
        failed.extend(results.get("failed_checks") or [])
        passed.extend(results.get("passed_checks") or [])
        skipped.extend(results.get("skipped_checks") or [])
    rows = []
    for finding in semgrep.get("results") or []:
        extra = finding.get("extra") or {}
        rows.append(dict(tool="Semgrep", type="SAST", rule_id=finding.get("check_id", ""),
                         severity=extra.get("severity") or "UNKNOWN", status="FOUND",
                         file=finding.get("path", ""), line=(finding.get("start") or {}).get("line", ""),
                         package="", version="", cvss=None, cvss_version="",
                         description=extra.get("message", "")))
    for finding in failed:
        severity = finding.get("severity")
        if isinstance(severity, dict):
            severity = severity.get("name") or severity.get("level")
        line_range = finding.get("file_line_range") or []
        rows.append(dict(tool="Checkov", type="SAST", rule_id=finding.get("check_id", ""),
                         severity=severity or "UNKNOWN",
                         status=(finding.get("check_result") or {}).get("result") or "FAILED",
                         file=finding.get("file_path", ""), line=line_range[0] if line_range else "",
                         package="", version="", cvss=None, cvss_version="",
                         description=finding.get("check_name", "")))
    for dependency in dependencies:
        package, version = get_package(dependency)
        for vulnerability in dependency.get("vulnerabilities") or []:
            score, cvss_version = get_cvss(vulnerability)
            rows.append(dict(tool="Dependency-Check", type="SCA", rule_id=vulnerability.get("name", ""),
                             severity=vulnerability.get("severity") or "UNKNOWN", status="FOUND",
                             file=dependency.get("filePath") or dependency.get("fileName", ""), line="",
                             package=package, version=version, cvss=score, cvss_version=cvss_version,
                             description=vulnerability.get("description", "")))
    errors = semgrep.get("errors") or []
    checkov_errors = [error for block in checkov_blocks for error in (block.get("parsing_errors") or [])]
    unique_cves = sorted({row["rule_id"] for row in rows
                          if row["type"] == "SCA" and row["rule_id"].startswith("CVE-")})
    counts = Counter(row["tool"] for row in rows)
    summary = dict(findings_count=len(rows), semgrep_findings=counts["Semgrep"],
                   checkov_failed=counts["Checkov"], sca_findings=counts["Dependency-Check"],
                   sca_unique_cves=len(unique_cves), dependencies_count=len(dependencies),
                   semgrep_errors=len(errors), checkov_parsing_errors=len(checkov_errors))
    warnings = []
    if any(row["tool"] == "Checkov" and row["severity"] == "UNKNOWN" for row in rows):
        warnings.append("UNKNOWN в поле Severity означает, что критичность не задана в исходном JSON. "
                        "Статус проверки Checkov хранится отдельно; FAILED остаётся нарушением.")
    if errors or checkov_errors:
        warnings.append("Во входных отчётах есть ошибки сканирования/разбора. Отсутствие находок не подтверждает полноту проверки.")
    unified = dict(timestamp=datetime.now(timezone.utc).isoformat(), summary=summary, warnings=warnings,
                   sources={key: dict(path=str(path.relative_to(root)),
                                      sha256=hashlib.sha256(path.read_bytes()).hexdigest())
                            for key, path in paths.items()},
                   semgrep=dict(findings_count=counts["Semgrep"], results=semgrep.get("results") or [], errors=errors),
                   checkov=dict(passed=len(passed), failed=len(failed), skipped=len(skipped),
                                failed_checks=failed, parsing_errors=checkov_errors),
                   dependency_check=dict(dependencies_count=len(dependencies), findings_count=counts["Dependency-Check"],
                                         unique_cves=unique_cves, scan_info=sca.get("scanInfo"), dependencies=dependencies),
                   findings=rows)
    output.mkdir(parents=True, exist_ok=True)
    (output / "unified-report.json").write_text(json.dumps(unified, ensure_ascii=False, indent=2), encoding="utf-8")
    fields = ["tool", "type", "rule_id", "severity", "status", "file", "line", "package", "version", "cvss", "cvss_version", "description"]
    with (output / "unified-report.csv").open("w", encoding="utf-8-sig", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)
    esc = lambda value: html.escape("" if value is None else str(value), quote=True)
    body = "".join("<tr>" + "".join("<td>" + esc(row[field]) + "</td>" for field in fields) + "</tr>" for row in rows)
    page = """<!doctype html><html lang="ru"><meta charset="utf-8">
<title>Лабораторная №7 — единый отчёт</title><style>
body{font:15px/1.5 system-ui,sans-serif;margin:28px;color:#172131;background:#f7f9fc}
h1{font-size:26px}table{border-collapse:collapse;background:white;width:100%}td,th{border:1px solid #d5deea;padding:9px;text-align:left;vertical-align:top}
th{background:#e7eef9;position:sticky;top:0}td{overflow-wrap:anywhere;min-width:100px}td:last-child{min-width:360px}
.scroll{overflow:auto;max-height:78vh}.note{background:#fff2c9;padding:12px}.summary{display:flex;flex-wrap:wrap;gap:12px}.card{background:white;border:1px solid #d5deea;padding:12px}
</style><h1>Лабораторная №7 — единый отчёт</h1>"""
    page += '<div class="summary">' + "".join('<div class="card">' + esc(key) + ": <b>" + esc(value) + "</b></div>" for key, value in summary.items()) + "</div>"
    page += "".join('<p class="note">' + esc(warning) + "</p>" for warning in warnings)
    page += "<p>Единица учёта SCA — пара «компонент — CVE». Уникальные CVE считаются отдельно. "
    page += "Отчёт объединяет исходные результаты; обоснованные исключения выполняются в сканерах на шаге триажа.</p>"
    page += '<div class="scroll"><table><thead><tr>' + "".join("<th>" + esc(field) + "</th>" for field in fields) + "</tr></thead><tbody>" + body + "</tbody></table></div></html>"
    (output / "unified-report.html").write_text(page, encoding="utf-8")
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    for warning in warnings:
        print("Примечание: " + warning)
    print("Отчёты: " + str(output))
    return unified


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()
    root = args.root.resolve()
    try:
        generate(root, args.out.resolve() if args.out else root / "sca/unified-reports")
    except (OSError, ValueError, TypeError, KeyError) as error:
        print("Ошибка объединения отчётов: " + str(error), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
