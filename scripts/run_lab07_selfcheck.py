#!/usr/bin/env python3
"""Step 15: run the lab scanners, preserving CLI/Maven report separation."""
import json
import shutil
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def run(command, log, cwd=ROOT, json_output=None):
    print("Запуск: " + " ".join(map(str, command)), flush=True)
    process = subprocess.run([str(x) for x in command], cwd=cwd, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    log.write_text(process.stdout + "\n" + process.stderr)
    if json_output:
        json_output.write_text(process.stdout)
        print(process.stderr[-3000:], end="", flush=True)
    else:
        print((process.stdout + process.stderr)[-9000:], end="", flush=True)
    return process


def main():
    for command in ("python3", "docker", "semgrep", "checkov", "mvn", "dependency-check"):
        if not shutil.which(command):
            raise ValueError("Не найдена команда " + command)
    parent = ROOT / "evidence/15-selfcheck"
    parent.mkdir(parents=True, exist_ok=True)
    folder = Path(tempfile.mkdtemp(prefix=datetime.now().strftime("run-%Y%m%d-%H%M%S-"), dir=parent))
    initial = ROOT / "sca/dependency-check-report"
    if initial.exists():
        shutil.copytree(initial, folder / "cli-before")
    for name in ("semgrep-report.json", "checkov-report.json"):
        path = ROOT / "sast" / name
        if path.exists(): shutil.copyfile(path, folder / ("before-" + name))
    build = run(["sudo", "docker", "compose", "up", "-d", "--build", "--wait", "--wait-timeout", "120"], folder / "docker.log")
    if build.returncode: raise ValueError("Docker build/healthcheck завершился ошибкой")
    sg = run(["semgrep", "--config", "sast/semgrep-rules.yml", "--config", "sast/custom-rules.yml", "--json", "--output", "sast/semgrep-report.json", "."], folder / "semgrep.log")
    if sg.returncode: raise ValueError("Ошибка запуска Semgrep")
    ck = run(["checkov", "--framework", "dockerfile", "--file", "vulnerable-app/Dockerfile", "--output", "json", "--soft-fail"], folder / "checkov.log", json_output=ROOT / "sast/checkov-report.json")
    if ck.returncode: raise ValueError("Ошибка запуска Checkov")

    namespace = "http://maven.apache.org/POM/4.0.0"
    ET.register_namespace("", namespace)
    ET.register_namespace("xsi", "http://www.w3.org/2001/XMLSchema-instance")
    tree = ET.parse(ROOT / "sca/pom.xml")
    ns = {"m": namespace}
    plugins = [p for p in tree.getroot().findall(".//m:plugin", ns)
               if p.findtext("m:artifactId", namespaces=ns) == "dependency-check-maven"]
    if len(plugins) != 1: raise ValueError("Неоднозначная конфигурация Maven-плагина")
    configuration = plugins[0].find("m:configuration", ns)
    if configuration is None: raise ValueError("Отсутствует конфигурация Maven-плагина")
    output = configuration.find("m:outputDirectory", ns)
    if output is None: output = ET.SubElement(configuration, "{"+namespace+"}outputDirectory")
    output.text = str(folder / "maven-reports")
    # Keep the temporary POM beside the real one so project.basedir remains sca/.
    with tempfile.NamedTemporaryFile(prefix="lab07-selfcheck-", suffix=".xml", dir=ROOT / "sca", delete=False) as handle:
        temporary_pom = Path(handle.name)
    try:
        tree.write(temporary_pom, encoding="utf-8", xml_declaration=True)
        mvn = run(["mvn", "-f", temporary_pom, "org.owasp:dependency-check-maven:check"], folder / "maven.log", cwd=ROOT / "sca")
        data = json.loads((folder / "maven-reports/dependency-check-report.json").read_text())
        if not data.get("dependencies") or data.get("scanInfo", {}).get("analysisExceptions"):
            raise ValueError("Maven не выполнил полноценное сканирование")
        if mvn.returncode and ("CVSS score greater than or equal to" not in mvn.stdout + mvn.stderr or "Analysis Complete" not in mvn.stdout + mvn.stderr):
            raise ValueError("Maven завершился ошибкой, не объясняемой ожидаемым CVSS-порогом")
        if mvn.returncode not in (0, 1): raise ValueError("Неожиданный код завершения Maven")
    finally:
        temporary_pom.unlink(missing_ok=True)
    # The CLI is last; its Java+Python report is the input to the unified report.
    cli = run(["bash", "sca/dependency-check.sh"], folder / "cli.log")
    if cli.returncode: raise ValueError("Ошибка CLI Dependency-Check")
    fp = run(["python3", "scripts/verify_lab07_fp.py"], folder / "fp-comparison.log")
    if fp.returncode: raise ValueError("Набор исключённых/сохранённых находок изменился")
    unified = run(["bash", "sca/generate_unified_report.sh"], folder / "unified.log")
    if unified.returncode: raise ValueError("Ошибка генерации единого отчёта")
    verify = run(["python3", "scripts/verify_lab07_final.py", "--out", folder / "verification.json"], folder / "verification.log")
    if verify.returncode: raise ValueError("Итоговые проверки не пройдены")
    table = run(["python3", "scripts/build_lab07_comparison.py"], folder / "comparison-table.log")
    if table.returncode: raise ValueError("Ошибка сравнительной таблицы")
    print("Пункт 15: проверки пройдены. Подтверждение: " + str(folder / "verification.json"))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, ET.ParseError, KeyError) as error:
        print("Самопроверка не пройдена: " + str(error), file=sys.stderr)
        sys.exit(1)
