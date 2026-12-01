#!/usr/bin/env python3
"""Preserve a pre-suppression report and configure the same exact exceptions for CLI and Maven."""
import json
import shutil
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

EXPECTED_PURLS = {
    "pkg:maven/com.fasterxml.jackson.core/jackson-annotations@2.4.0",
    "pkg:maven/com.fasterxml.jackson.core/jackson-core@2.4.6",
    "pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.4.6",
}
CVE = "CVE-2018-1000873"


def backup_once(source, destination):
    if not destination.exists():
        shutil.copyfile(source, destination)


def setup(root):
    evidence = root / "evidence/11-fp"
    evidence.mkdir(parents=True, exist_ok=True)
    baseline = evidence / "dependency-check-before.json"
    source = baseline if baseline.exists() else root / "sca/dependency-check-report/dependency-check-report.json"
    data = json.loads(source.read_text(encoding="utf-8-sig"))
    found = set()
    for dependency in data.get("dependencies", []):
        if any(v.get("name") == CVE for v in dependency.get("vulnerabilities", [])):
            found.update(package.get("id") for package in dependency.get("packages", [])
                         if package.get("id") in EXPECTED_PURLS)
    if found != EXPECTED_PURLS:
        raise ValueError("В исходном отчёте не найдены все три ожидаемые пары пакет/CVE; настройка остановлена")

    suppression = root / "sca/lab07-fp-suppression.xml"
    xml = ET.parse(suppression).getroot()
    ns = {"s": "https://jeremylong.github.io/DependencyCheck/dependency-suppression.1.3.xsd"}
    entries = xml.findall("s:suppress", ns)
    values = {(entry.findtext("s:packageUrl", namespaces=ns), entry.findtext("s:cve", namespaces=ns))
              for entry in entries}
    if len(entries) != 3 or values != {(purl, CVE) for purl in EXPECTED_PURLS}:
        raise ValueError("Состав исключений отличается от трёх согласованных пар")
    if any(entry.find("s:packageUrl", ns).get("regex", "false") != "false" for entry in entries):
        raise ValueError("В этом задании ожидаются точные PURL без регулярных выражений")

    cli = root / "sca/dependency-check.sh"
    cli_text = cli.read_text(encoding="utf-8")
    argument = '--suppression "${ROOT_DIR}/sca/lab07-fp-suppression.xml"'
    if argument not in cli_text:
        marker = "  --noupdate"
        if cli_text.count(marker) != 1:
            raise ValueError("Не удалось однозначно определить место добавления --suppression")
        cli_text = cli_text.replace(marker, "  " + argument + " \\\n" + marker, 1)

    pom = root / "sca/pom.xml"
    namespace = "http://maven.apache.org/POM/4.0.0"
    ET.register_namespace("", namespace)
    ET.register_namespace("xsi", "http://www.w3.org/2001/XMLSchema-instance")
    tree = ET.parse(pom)
    m = {"m": namespace}
    plugins = [plugin for plugin in tree.getroot().findall(".//m:plugin", m)
               if plugin.findtext("m:artifactId", namespaces=m) == "dependency-check-maven"
               and plugin.findtext("m:groupId", namespaces=m) == "org.owasp"]
    if len(plugins) != 1:
        raise ValueError("Не удалось однозначно найти Maven-плагин Dependency-Check")
    tag = lambda name: "{" + namespace + "}" + name
    configuration = plugins[0].find("m:configuration", m)
    if configuration is None:
        configuration = ET.SubElement(plugins[0], tag("configuration"))
    files = configuration.find("m:suppressionFiles", m)
    if files is None:
        files = ET.SubElement(configuration, tag("suppressionFiles"))
    path = "${project.basedir}/lab07-fp-suppression.xml"
    if not any((item.text or "").strip() == path for item in files.findall("m:suppressionFile", m)):
        ET.SubElement(files, tag("suppressionFile")).text = path

    backup_once(source, baseline)
    backup_once(cli, evidence / "dependency-check.sh.before")
    backup_once(pom, evidence / "pom.xml.before")
    cli.write_text(cli_text, encoding="utf-8")
    ET.indent(tree, space="    ")
    tree.write(pom, encoding="utf-8", xml_declaration=True)
    print("Исходный SCA-отчёт сохранён: evidence/11-fp/dependency-check-before.json")
    print("Три точных исключения подключены к CLI и Maven")
    print("Запустите bash sca/dependency-check.sh, затем python scripts/verify_lab07_fp.py")


if __name__ == "__main__":
    try:
        setup(Path(__file__).resolve().parents[1])
    except (OSError, ValueError, ET.ParseError, KeyError) as error:
        print("Ошибка настройки FP: " + str(error), file=sys.stderr)
        sys.exit(1)
