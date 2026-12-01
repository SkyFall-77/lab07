# Пункты 22–23: итоговый отчёт, gist и очистка

Архив содержит готовый lab07_report_final.md и три скрипта. Отчёт построен на опубликованных данных develop после d8b5b57: 23 раздела по заданиям, команды/объяснения/результаты, разбор 5 Semgrep-находок, двух Checkov FAILED, всех 79 исходных пар компонент–CVE, сравнительная таблица 87 строк, объяснения Secret Detection и доказательство блокировки коммита. Старый lab07_report.md не заменяется.

Пункты публикации и очистки не выданы за выполненные заранее: их статус зависит от фактических URL и verification.json. Перед публикацией обновляется Semgrep, поскольку добавлены новые Python-скрипты. SCA-зависимости не меняются и повторно не скачиваются.

## 22. Публикация

```bash
bash <<'BASH'
set -euo pipefail
cd ~/appsec/lab07
unzip -o ~/Downloads/lab07_finish.zip -d ~/appsec/lab07

semgrep --config sast/semgrep-rules.yml --config sast/custom-rules.yml \
    --json --output sast/semgrep-report.json .
bash sca/generate_unified_report.sh
python scripts/verify_lab07_final.py --out evidence/22-report/final-verification.json

python scripts/build_lab07_final_report.py
python scripts/publish_lab07_report.py

git add lab07_report_final.md README_finish.md \
    scripts/build_lab07_final_report.py scripts/publish_lab07_report.py \
    scripts/cleanup_lab07.sh evidence/22-report/ \
    sast/semgrep-report.json sca/unified-reports/
git commit -m "Publish lab07 report by all assignment points"
git push origin develop
BASH
```

Публикация использует имеющийся вход gh, создаёт один публичный gist и записывает URL в evidence/22-report/gist-url.txt. Затем вставляет настоящий URL в отчёт, обновляет тот же gist и проверяет полученное с GitHub содержимое. Повторный запуск обновляет сохранённый gist; если результат создания оказался неопределённым, новое создание блокируется до выяснения URL. Контент readback проверяется с допуском только конечных переводов строк.

## 23. Очистка после успешной публикации

```bash
deactivate
unset NVD_API_KEY LAB07_BACKUP_TOKEN

bash <<'BASH'
set -euo pipefail
cd ~/appsec/lab07
bash scripts/cleanup_lab07.sh
python3 scripts/build_lab07_final_report.py
python3 scripts/publish_lab07_report.py --update-only

git add lab07_report_final.md evidence/23-cleanup/ \
    evidence/22-report/report-manifest.json evidence/22-report/published.json
git commit -m "Record lab07 cleanup and update the final report"
git push origin develop

cat evidence/22-report/gist-url.txt
cat evidence/23-cleanup/verification.json
BASH
```

Скрипт очистки требует предварительной публикации и деактивированного venv. Он удаляет только каталог venv лабораторной, выполняет docker compose down и предусмотренный заданием docker system prune -f. Результат проверяется по отсутствию venv и контейнеров проекта. Git, исходники и отчёты сохраняются. После этого генератор и публикация работают на системном Python 3 без пакетов из venv; pre-commit остаётся в pipx.

## Проверки подготовки

Готовый отчёт сформирован из реальных JSON/логов репозитория, числа и структура проверены. Успешная публикация и очистка на Kali подтверждаются только после выполнения соответствующих команд: эти действия не выполнялись на чужой машине при подготовке архива.
