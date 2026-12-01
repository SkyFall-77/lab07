# 10. Исправление приложения и повторный Semgrep

Я устранил обнаруженные опасные конструкции: выполнение команды через os.system заменил запуском ping без shell с проверкой loopback IP; произвольное чтение файлов заменил разрешённым example.txt и проверкой реального пути; pickle.loads заменил JSON; eval заменил ограниченным разбором арифметического AST; публичную строку с версией заменил нейтральным ответом.

Дополнительно исправил пропущенные исходными правилами SQL-инъекцию, XSS и shell-вызов backup: SQL использует отдельные параметры, HTML-ввод экранируется, резервная копия создаётся через SQLite API с проверкой токена и имени файла. Отладка, SQL debug-логи и /debug удалены. Неиспользуемые учётные данные SQLite и секреты конфигураций удалены. Версии зависимостей сохранены для анализа SCA.

Я повторно выполнил:

```bash
semgrep --config sast/semgrep-rules.yml --json --output sast/semgrep-report-fixed.json .
python scripts/verify_lab07_app.py > evidence/10-semgrep/functional-checks.json
checkov --framework dockerfile --file vulnerable-app/Dockerfile --output json --soft-fail > sast/checkov-report-fixed.json
sudo docker compose up -d --build --wait --wait-timeout 120
sudo docker compose ps
curl --fail-with-body --show-error 'http://127.0.0.1:8080/ping?host=127.0.0.1'
```

## Фактические результаты из вывода терминала

| Проверка | Результат |
|---|---|
| Semgrep | 16 правил, 2 целевых файла, 0 находок |
| Файлы Semgrep | vulnerable-app/app.py, vulnerable-app/config.yaml |
| Ошибки Semgrep | errors=[] |
| Проверки поведения | 31 выполнена, 31 пройдена, 0 ошибок |
| Checkov 3.4.14 | 80 PASSED, 0 FAILED, 0 SKIPPED, parsing_errors=0 |
| Контейнер | healthy |
| Публикация порта | 127.0.0.1:8080 -> 8080/tcp |
| Реальный ping | {"host":"127.0.0.1","reachable":true} |

Предупреждения Semgrep о будущей трактовке include-путей не являлись ошибкой разбора: оба нужных файла действительно проверены. Отсутствие срабатываний относится к заданному набору правил и дополняется проверками поведения; оно не доказывает абсолютную безопасность приложения. SCA-уязвимости зависимостей этим исправлением не устранялись.

Исправленные файлы: vulnerable-app/app.py, vulnerable-app/config.yaml, vulnerable-app/Dockerfile, vulnerable-app/public/example.txt, docker-compose.yml. Отчёт без находок: sast/semgrep-report-fixed.json. Подробные причины и способы исправления описаны в README_step10.md.
