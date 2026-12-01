# 11. False positive: точное исключение и повторная проверка

Пункт 10 подтверждён выводом терминала: Semgrep 16 правил, app.py и config.yaml проверены, 0 находок, errors=[]; Checkov 3.4.14 — 80 PASSED, 0 FAILED, 0 SKIPPED, parsing_errors=0; 31 функциональная проверка прошла; контейнер healthy; опубликован 127.0.0.1:8080; реальный /ping?host=127.0.0.1 вернул reachable=true.

## Обоснование FP

CVE-2018-1000873 описывает обработку больших значений наносекунд в InstantDeserializer/DurationDeserializer отдельного модуля jackson-modules-java8. В исходном Dependency-Check JSON эта CVE ошибочно связана с тремя другими артефактами:

| Артефакт | Версия | Ошибочная CVE | Совпавший CPE |
|---|---|---|---|
| jackson-annotations | 2.4.0 | CVE-2018-1000873 | jackson-modules-java8 |
| jackson-core | 2.4.6 | CVE-2018-1000873 | jackson-modules-java8 |
| jackson-databind | 2.4.6 | CVE-2018-1000873 | jackson-modules-java8 |

Первичный источник: https://github.com/FasterXML/jackson/wiki/Jackson-Release-2.9.8 — раздел Changes, datatypes / Java 8. Список распознанных компонентов исходного отчёта не содержит отдельного jackson-modules-java8.

Для этих трёх точных пар «PURL пакета с версией — CVE» создан sca/lab07-fp-suppression.xml. Регулярные выражения и исключение компонента целиком не используются. CVE-2018-1000873 не исключается для настоящего jackson-modules-java8, если он появится. Другие CVE jackson-databind остаются в отчёте. Настройки подключаются к CLI и Maven, чтобы последующие запуски использовали одинаковые исключения.

Документация формата: https://dependency-check.github.io/DependencyCheck/general/suppression.html . XML проверен на соответствие официальной XSD 1.3. Скрипты настройки/сравнения проверены локально; фактическое применение исключения подтверждается новым запуском Dependency-Check на машине студента.

## Сохранение подтверждённого пункта 10

```bash
cd ~/appsec/lab07
cp sast/semgrep-report-fixed.json sast/semgrep-report.json
cp sast/checkov-report-fixed.json sast/checkov-report.json
bash sca/generate_unified_report.sh
git add vulnerable-app/app.py vulnerable-app/config.yaml vulnerable-app/Dockerfile vulnerable-app/public docker-compose.yml scripts/verify_lab07_app.py README_step10.md docs sast/semgrep-report.json sast/semgrep-report-fixed.json sast/checkov-report.json sast/checkov-report-fixed.json sca/generate_unified_report.sh sca/generate_unified_report.py README_points_07_08.md
git commit -m "Fix application vulnerabilities and record clean SAST scans"
```

## Настройка и повторное сканирование

После скачивания lab07_step11.zip в Downloads:

```bash
unzip -o ~/Downloads/lab07_step11.zip -d ~/appsec/lab07
cd ~/appsec/lab07
python scripts/setup_lab07_fp.py
bash -n sca/dependency-check.sh
git diff -- sca/dependency-check.sh sca/pom.xml
set -o pipefail
bash sca/dependency-check.sh 2>&1 | tee evidence/11-fp/cli-after.log
python scripts/verify_lab07_fp.py
```

Если какой-либо шаг завершился ошибкой, дальнейшие результаты не считаются подтверждёнными до её разбора.

setup_lab07_fp.py сохраняет исходный SCA JSON, CLI-скрипт и pom.xml в evidence/11-fp. Он проверяет наличие всех трёх исходных находок и добавляет параметры suppression, сохраняя исходные параметры сканирования, версию движка и каталог NVD. Повторный запуск настройки не дублирует параметры.

verify_lab07_fp.py читает два фактических JSON-отчёта и сравнивает пары «пакет — CVE». Он ничего не удаляет из отчётов. Проверка успешна только если исчезли три согласованные пары, остальные пары и состав компонентов сохранились, новые находки не появились.

## Ожидаемые значения, требующие подтверждения

| Показатель | До | После |
|---|---:|---:|
| Компонентов | 30 | 30 |
| Пар «компонент — CVE» | 79 | 76 |
| Уникальных CVE | 77 | 76 |
| Исключённых пар | 0 | 3 |

Число уникальных CVE уменьшается на одну, поскольку исключается один идентификатор, повторявшийся у трёх компонентов. Сохранение остальных находок не равнозначно подтверждению применимости каждой из них: остальные случаи продолжают требовать триажа по своему контексту.

Успешная проверка должна вывести passed=true, same_component_inventory=true, other_findings_unchanged=true, added=[] и три записи removed. Результат автоматически сохраняется в evidence/11-fp/comparison.json.

## После успешной проверки

```bash
bash sca/generate_unified_report.sh
jq '.summary' sca/unified-reports/unified-report.json
git add sca/dependency-check.sh sca/pom.xml sca/lab07-fp-suppression.xml scripts/setup_lab07_fp.py scripts/verify_lab07_fp.py README_step11.md docs/lab07_step10_result.md docs/lab07_step11_explanation.md evidence/11-fp/comparison.json
git commit -m "Suppress exact Jackson false positives and verify remaining findings"
```

Ожидаемая сводка единого отчёта: Semgrep 0, Checkov 0, SCA 76, уникальных CVE 76, компонентов 30. Это ожидаемые числа; фактические значения берутся из повторного запуска.

Пункт 12 с собственным Semgrep-правилом выполняется следующим отдельным шагом.
