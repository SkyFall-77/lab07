# Пункты 7 и 8 лабораторной №7

В docs/ — анализ приложенного Dependency-Check JSON: все 79 строк, 77 CVE, краткие русские описания, CVSS с версией, рекомендации и первичный триаж. Это дополнение к итоговому lab07_report.md; существующий отчёт не перезаписывается.

В sca/ — исправленный генератор единого отчёта. В исходном генераторе ROOT_DIR/OUT_DIR не передавались Python через окружение, а HTML не включал SCA-находки. Новый генератор вычисляет пути от скрипта, обрабатывает Checkov object/list и включает все три источника во все форматы. Используется стандартная библиотека Python.

Перед распаковкой сохраните текущий генератор и ранее созданные единые отчёты:

```bash
cd ~/appsec/lab07
mkdir -p evidence/08-unified
cp -n sca/generate_unified_report.sh evidence/08-unified/generate_unified_report.original.sh
if [ -d sca/unified-reports ]; then
    cp -a sca/unified-reports "evidence/08-unified/previous-$(date +%Y%m%d-%H%M%S)"
fi
unzip -o ~/Downloads/lab07_points_07_08.zip -d ~/appsec/lab07
bash sca/generate_unified_report.sh
jq '.summary' sca/unified-reports/unified-report.json
```

Входы: sast/semgrep-report.json, sast/checkov-report.json и sca/dependency-check-report/dependency-check-report.json. Выходы: sca/unified-reports/unified-report.html, .csv и .json. При исходных 5 Semgrep, 2 Checkov и 79 SCA ожидается 86 строк. Это ожидаемый результат, который надо подтвердить запуском на своей машине.

UNKNOWN в Severity Checkov — отсутствие оценки критичности в исходных данных; фактический FAILED хранится отдельно. Такие строки остаются в отчёте. Ошибки разбора Semgrep/Checkov отражаются в summary. Пустой Dependency-Check с нулём компонентов считается ошибкой подготовки сканирования.

После успешного запуска:

```bash
git add sca/generate_unified_report.sh sca/generate_unified_report.py docs
git commit -m "Add SCA analysis and generate complete unified reports"
```

Генератор на шаге 8 не применяет рекомендуемые обновления и исключения: они выполняются на соответствующих следующих шагах лабораторной.
