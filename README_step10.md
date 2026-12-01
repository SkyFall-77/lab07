# Пункт 10 — исправление приложения и повторный SAST

Пункт 9 уже подтверждён фактическим выводом: Checkov 3.4.14 — 70 PASSED, 0 FAILED, 0 SKIPPED, parsing_errors=0; контейнер healthy; uid=999(app), gid=999(app); HTTP 200.

## Что исправлено

| Исходная проблема | Исправление |
|---|---|
| os.system с host из запроса, CRITICAL, исходная строка 52 | IP-адрес валидируется, разрешён только loopback; ping запускается отдельными аргументами с shell=False и таймаутом |
| open с путём из запроса, CRITICAL, строка 68 | Разрешён только example.txt из public; проверяется реальный путь, симлинки наружу запрещены; ответ text/plain с nosniff |
| pickle.loads, CRITICAL, строка 79 | Принимается JSON с ограничениями размера, глубины и числа элементов; старый pickle/hex формат больше не поддерживается |
| eval, HIGH, строка 88 | Арифметический AST с разрешёнными +, -, *, / и унарными знаками; запрещены вызовы, атрибуты, степень и чрезмерные значения |
| Публичная строка с версией приложения, LOW, строка 26 | Нейтральный ответ без версии |
| SQL-инъекция, пропущенная исходными правилами | Параметризованный SQL, отдельные параметры; добавлена инициализация учебной таблицы users с alice и bob |
| XSS, пропущенный правилами | Пользовательский текст экранируется через markupsafe.escape |
| Shell в /backup, пропущенный правилами | SQLite backup API вместо sh/pg_dump; POST, токен X-Lab-Token из окружения и единственное разрешённое имя файла |
| DEBUG, подробные SQL-логи, /debug | Отладка выключена, запросы и окружение не выводятся, маршрут /debug удалён |
| Неиспользуемые DB_USER/DB_PASSWORD и секреты YAML | Удалены: SQLite здесь не использует эти учётные данные. Для backup применяется отдельный токен окружения без значения по умолчанию |
| Docker и Compose | Сохранены USER/HEALTHCHECK; отключена отладка, удалён пароль из Compose, публикация только на 127.0.0.1, read-only FS и ограниченные ресурсы |

В config.yaml оставлены реально используемые настройки; приложение читает файл через yaml.safe_load. Фиктивные флаги включения CSRF/rate limiting и неиспользуемые секреты не подменяют реализованные проверки. Backup использует явный заголовок, а не cookie-аутентификацию. Без LAB07_BACKUP_TOKEN он возвращает 503 и не выполняет действие.

У /ping разрешены только loopback IP. В Docker установлен iputils-ping. При снятых capabilities для непривилегированного ICMP используется namespaced net.ipv4.ping_group_range. Фактический ICMP проверяется после сборки. Данные учебной SQLite-базы и backup хранятся в tmpfs /tmp и не сохраняются после пересоздания контейнера.

Версии requirements.txt и Java-зависимостей не менялись: SCA-находки остаются для итогового сравнения по пункту 13. Ноль Semgrep не доказывает отсутствия всех дефектов: исходный набор правил имеет ограничения patterns/AND, которые были разобраны ранее. Проверка поведения дополняет сканирование.

## Установка

Сначала зафиксируйте фактически выполненные пункты 8 и 9, затем сохраните исходники для сравнения:

```bash
cd ~/appsec/lab07
cp sast/checkov-report-fixed.json sast/checkov-report.json
git add vulnerable-app/Dockerfile sast/checkov-report.json sast/checkov-report-fixed.json sca/generate_unified_report.sh sca/generate_unified_report.py README_points_07_08.md docs
git commit -m "Generate unified reports and fix Dockerfile checks"

mkdir -p evidence/10-semgrep
cp -n vulnerable-app/app.py evidence/10-semgrep/app-before.py
cp -n vulnerable-app/config.yaml evidence/10-semgrep/config-before.yaml
cp -n vulnerable-app/Dockerfile evidence/10-semgrep/Dockerfile-before
cp -n docker-compose.yml evidence/10-semgrep/docker-compose-before.yml
cp -n sast/semgrep-report.json evidence/10-semgrep/semgrep-before.json
unzip -o ~/Downloads/lab07_step10.zip -d ~/appsec/lab07
```

## Повторное сканирование по пункту 10

```bash
semgrep --config sast/semgrep-rules.yml --json --output sast/semgrep-report-fixed.json .
jq '{scanned_files: .paths.scanned, errors: .errors, findings_count: (.results | length)}' sast/semgrep-report-fixed.json

checkov --framework dockerfile --file vulnerable-app/Dockerfile --output json --soft-fail > sast/checkov-report-fixed.json
jq '(if type == "array" then .[] else . end) | {summary, failed_checks: [.results.failed_checks[]? | {check_id, check_name}]}' sast/checkov-report-fixed.json
```

Ожидается: оба исходных файла app.py/config.yaml проверены, ошибок разбора Semgrep нет, findings_count=0; Checkov failed=0 и parsing_errors=0. Точные значения подтверждаются запуском на машине студента, а не этим текстом.

## Проверки приложения

```bash
python scripts/verify_lab07_app.py | tee evidence/10-semgrep/functional-checks.json

sudo docker compose up -d --build --wait --wait-timeout 120
sudo docker compose ps
curl --fail-with-body --show-error 'http://127.0.0.1:8080/'
curl --fail-with-body --show-error --get --data-urlencode 'expr=(2+3)*4' 'http://127.0.0.1:8080/calc'
curl --fail-with-body --show-error --get --data-urlencode 'host=127.0.0.1' 'http://127.0.0.1:8080/ping'
```

Проверочный скрипт использует Flask test client и отдельную временную базу. Ping в нём замокан; он проверяет валидацию и параметры запуска, а не реальный ICMP. Остальные проверки используют реальные маршруты, параметризованный SQL, JSON/AST и SQLite backup. Проверяются нормальный ввод, SQLi, XSS, path traversal/симлинки, недопустимые вычисления, контроль backup и лимиты.

Для реальной проверки backup можно опционально задать токен только в текущем shell и пересоздать контейнер:

```bash
export LAB07_BACKUP_TOKEN=$(python -c 'import secrets; print(secrets.token_urlsafe(32))')
sudo --preserve-env=LAB07_BACKUP_TOKEN docker compose up -d --wait --wait-timeout 120
curl --fail-with-body --show-error -X POST -H "X-Lab-Token: $LAB07_BACKUP_TOKEN" http://127.0.0.1:8080/backup
```

Токен не записывается в исходники и отчёт. Для выполнения базового пункта 10 включать backup необязательно; закрытое состояние без конфигурации проверено отдельным тестом.

## Сохранение подтверждённых результатов

Только после проверки сканеров и приложения:

```bash
cp sast/semgrep-report-fixed.json sast/semgrep-report.json
cp sast/checkov-report-fixed.json sast/checkov-report.json
bash sca/generate_unified_report.sh
git add vulnerable-app/app.py vulnerable-app/config.yaml vulnerable-app/Dockerfile vulnerable-app/public docker-compose.yml scripts/verify_lab07_app.py README_step10.md sast/semgrep-report.json sast/semgrep-report-fixed.json sast/checkov-report.json sast/checkov-report-fixed.json
git commit -m "Fix application input handling and verify SAST results"
```

## Первичные источники для пояснений

- https://docs.python.org/3.11/library/sqlite3.html — параметры SQL и backup API.
- https://docs.python.org/3.11/library/subprocess.html — shell=False и передача отдельных аргументов.
- https://docs.python.org/3.11/library/pickle.html — опасность десериализации недоверенных данных.
- https://docs.python.org/3.11/library/ast.html — синтаксическое дерево; список допустимых узлов и лимиты реализованы приложением.
- https://markupsafe.palletsprojects.com/ — экранирование HTML.

Отчёт Checkov без нарушений относится к проверенному Dockerfile; он не означает отсутствие SCA-уязвимостей зависимостей или полный аудит системы.

## Проверка перед передачей

31 проверка Flask test client прошла на Python 3.11.18 с Flask 2.0.1, Werkzeug 2.0.3 и PyYAML 5.3.1. Сводка и SHA-256 app.py сохранены в docs/step10_pre_delivery_verification.json. Запуски Semgrep/Checkov и Docker на машине студента ещё требуются по командам выше; их результаты не подменены локальными тестами.
