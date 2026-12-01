#!/usr/bin/env python3
import argparse
import json
from pathlib import Path


def verify(root):
    semgrep = json.loads((root / "sast/semgrep-report.json").read_text())
    checkov = json.loads((root / "sast/checkov-report.json").read_text())
    unified = json.loads((root / "sca/unified-reports/unified-report.json").read_text())
    summary = unified["summary"]
    needed = {"vulnerable-app/app.py", "vulnerable-app/config.yaml"}
    if not needed <= set(semgrep.get("paths", {}).get("scanned", [])):
        raise ValueError("Semgrep не проверил обязательные файлы")
    if semgrep.get("errors") or semgrep.get("results"):
        raise ValueError("Semgrep содержит ошибки или находки")
    if summary["checkov_failed"] or summary["checkov_parsing_errors"]:
        raise ValueError("Checkov содержит проваленные проверки или ошибки разбора")
    blocks = checkov if isinstance(checkov, list) else [checkov]
    if not blocks or not sum(block.get("summary", {}).get("passed", 0) for block in blocks):
        raise ValueError("Checkov не подтвердил выполнение проверок")
    if any(block.get("summary", {}).get("failed") or block.get("summary", {}).get("parsing_errors")
           or block.get("results", {}).get("failed_checks")
           or block.get("results", {}).get("parsing_errors") for block in blocks):
        raise ValueError("Исходный Checkov JSON содержит нарушения или ошибки")
    if summary["semgrep_findings"] or summary["semgrep_errors"]:
        raise ValueError("Сводка Semgrep не соответствует чистому исходному отчёту")
    if not summary["dependencies_count"] or not summary["sca_findings"]:
        raise ValueError("SCA-результат пустой")
    if summary["findings_count"] != summary["sca_findings"] or len(unified["findings"]) != summary["findings_count"] or not all(row["type"] == "SCA" for row in unified["findings"]):
        raise ValueError("В итоговом отчёте остались находки другого типа")
    return {"passed": True, **summary}


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    try:
        result = verify(root)
    except (OSError, ValueError, KeyError) as error:
        parser.exit(1, str(error) + "\n")
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(result, ensure_ascii=False, indent=2))
    print(json.dumps(result, ensure_ascii=False, indent=2))
