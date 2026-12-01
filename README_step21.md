# Пункт 21 и завершение сравнительной таблицы

Пункт 20 подтверждён настоящим запуском на Kali: Gitleaks обнаружил generic-api-key в test_secret.py:1, коммит вернул 1, HEAD сохранился на 23bbf3d641bb91aae0e1f2a70c6ec59a39d67a3a, тестовый файл удалён. pre-commit 4.7.0 установлен через pipx, Gitleaks 8.30.1 работает через официальный хук с language: system.

Архив содержит генератор описания пункта 21 и обновление сравнительной таблицы пункта 14. Новые результаты сканеров не подставляются из готовых JSON: скрипт читает ваши исходные отчёты, проверяет контекст README через git show, подтверждение хука и завершённый TruffleHog-скан. Затем добавляет в .gitleaksignore только fingerprint учебного примера README и действительно повторяет Gitleaks. Исходный gitleaks-report.json сохраняется без изменения.

```bash
cd ~/appsec/lab07
mkdir -p evidence/21-secrets
cp -n scripts/build_lab07_comparison.py evidence/21-secrets/build_comparison.before.txt
unzip -o ~/Downloads/lab07_step21.zip -d ~/appsec/lab07

python scripts/finalize_lab07_secrets.py

semgrep --config sast/semgrep-rules.yml \
    --config sast/custom-rules.yml \
    --json --output sast/semgrep-report.json .

bash sca/generate_unified_report.sh
python scripts/verify_lab07_final.py --out evidence/21-secrets/final-verification.json
python scripts/build_lab07_comparison.py
```

Ожидаемые результаты при неизменных исходных данных: Gitleaks 1 до исключения и 0 после, TruffleHog 0, manual_occurrences 4, precommit_verified true; итоговый активный отчёт — 76 SCA и 0 SAST; сравнительная таблица — 87 исторических строк: 7 Fixed, 76 Accepted, 4 Excluded. Дополнительная строка — сохранённый и разобранный FP Gitleaks. 11 спорных SCA-записей остаются помечены как требующие подтверждения.

Объяснения четырёх вопросов пункта 21 будут в docs/lab07_secret_detection.md; машинные подтверждения — в соседнем JSON. Это дополнение к итоговому отчёту, а не замена всех пунктов 1–23. Пункт 22 (gist) и пункт 23 (очистка) ещё не заявляются выполненными.

После успешных проверок:

```bash
git add .gitleaksignore \
    scripts/verify_lab07_precommit.py scripts/finalize_lab07_secrets.py \
    scripts/build_lab07_comparison.py README_step20.md README_step21.md \
    docs/lab07_secret_detection.* docs/lab07_comparison.* \
    gitleaks-report.json evidence/17-gitleaks/ evidence/18-manual/ \
    evidence/19-trufflehog/ evidence/20-precommit/ \
    evidence/21-secrets/final-verification.json \
    sast/semgrep-report.json sca/unified-reports/

git diff --cached --stat
git commit -m "Document secret scans, verify hook and exclude the README example"
git push origin develop
```

Хук продолжает проверять новые staged-изменения; правило generic-api-key и каталог README целиком не отключаются. Исходное срабатывание хранится для отчёта, а полная история повторно проверяется после добавления точного исключения. Все активные версии SAST/SCA JSON по-прежнему проверяются отдельно.
