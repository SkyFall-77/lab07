# 9. Разбор UNKNOWN и исправление результатов Checkov

Я разобрал исходный отчёт Checkov. В нём было 50 успешных и 2 проваленных проверки, пропусков и ошибок разбора не было. В едином отчёте UNKNOWN относился к отсутствующей оценке Severity, тогда как фактический статус обеих проверок оставался FAILED. Поэтому я не исключал эти нарушения на основании UNKNOWN.

| Check ID | Классификация | Принятое решение |
|---|---|---|
| CKV_DOCKER_2 | Отсутствие контроля работоспособности контейнера | Добавил HEALTHCHECK с HTTP-запросом к корневому маршруту приложения |
| CKV_DOCKER_3 | Не настроен непривилегированный пользователь | Создал app, назначил права на /app и установил USER app:app |

PASSED — успешные проверки; они не должны отображаться как уязвимости. UNKNOWN Severity — отсутствие метаданных критичности, а не обоснование для исключения реального FAILED. В этом запуске false positive среди двух проваленных Dockerfile-проверок не установлен.

Исходный Dockerfile и JSON сохранены в evidence/09-checkov. После изменений я запустил повторную проверку:

```bash
checkov --framework dockerfile --file vulnerable-app/Dockerfile --output json --soft-fail > sast/checkov-report-fixed.json
sudo docker compose up -d --build --wait --wait-timeout 120
sudo docker compose ps
sudo docker compose exec -T vulnerable-app id
curl --fail-with-body --show-error --include http://127.0.0.1:8080/
```

## Фактический результат, подтверждённый выводом терминала

| Показатель | Результат |
|---|---|
| Checkov | 3.4.14 |
| PASSED | 70 |
| FAILED | 0 |
| SKIPPED | 0 |
| parsing_errors | 0 |
| Контейнер | healthy |
| Пользователь процесса | uid=999(app), gid=999(app), groups=999(app) |
| HTTP | 200 OK |

Количество PASSED выросло из-за добавленных инструкций и дополнительных проверяемых элементов Dockerfile. Ошибки устранены изменениями конфигурации, без skip-check и исключений. Эти результаты относятся к состоянию после пункта 9; дальнейшие изменения в пункте 10 требуют повторной проверки Dockerfile.

Исправленный файл: vulnerable-app/Dockerfile. Отчёт без проваленных проверок: sast/checkov-report-fixed.json. Проверка не утверждает отсутствие CVE в зависимостях приложения: их анализируется отдельно в SCA.
