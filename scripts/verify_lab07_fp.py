#!/usr/bin/env python3
"""Compare actual reports; never manufacture a suppressed report."""
import json
import sys
from collections import Counter
from pathlib import Path

PURLS = {
    "pkg:maven/com.fasterxml.jackson.core/jackson-annotations@2.4.0",
    "pkg:maven/com.fasterxml.jackson.core/jackson-core@2.4.6",
    "pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.4.6",
}
CVE = "CVE-2018-1000873"


def inventory(data):
    return Counter((dependency.get("fileName", ""),
                    tuple(sorted(package.get("id", "") for package in dependency.get("packages", []))))
                   for dependency in data.get("dependencies", []))


def findings(data):
    result = Counter()
    for dependency in data.get("dependencies", []):
        purls = sorted(package.get("id", "") for package in dependency.get("packages", []))
        package = purls[0] if purls else dependency.get("fileName", "")
        for vulnerability in dependency.get("vulnerabilities", []):
            result[(package, vulnerability.get("name", ""))] += 1
    return result


def compare(before, after):
    first, second = findings(before), findings(after)
    removed, added = first - second, second - first
    expected = Counter({(purl, CVE): 1 for purl in PURLS})
    same_inventory = inventory(before) == inventory(after)
    passed = removed == expected and not added and same_inventory and sum(second.values()) > 0
    return dict(passed=passed, components_before=len(before.get("dependencies", [])),
                components_after=len(after.get("dependencies", [])), findings_before=sum(first.values()),
                findings_after=sum(second.values()), unique_cves_before=len({key[1] for key in first}),
                unique_cves_after=len({key[1] for key in second}), same_component_inventory=same_inventory,
                other_findings_unchanged=first - expected == second,
                removed=[dict(package=package, cve=cve, count=count) for (package, cve), count in sorted(removed.items())],
                added=[dict(package=package, cve=cve, count=count) for (package, cve), count in sorted(added.items())])


def main():
    root = Path(__file__).resolve().parents[1]
    evidence = root / "evidence/11-fp"
    try:
        before = json.loads((evidence / "dependency-check-before.json").read_text(encoding="utf-8-sig"))
        after = json.loads((root / "sca/dependency-check-report/dependency-check-report.json").read_text(encoding="utf-8-sig"))
        result = compare(before, after)
        (evidence / "comparison.json").write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 0 if result["passed"] else 1
    except (OSError, ValueError, KeyError, TypeError) as error:
        print("Ошибка сравнения FP: " + str(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
