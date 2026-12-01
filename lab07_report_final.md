# Лабораторная работа №7 — SAST, SCA и поиск секретов

**Автор:** Никита Акиньшин  
**Группа:** ИУ10-96  
**GitHub:** SkyFall-77  
**Дата формирования:** 02.12.2026  
**Репозиторий:** https://github.com/SkyFall-77/lab07/tree/develop  
**HEAD при формировании отчёта:** `d8b5b573d863a857d22006987230a2aa716d797c`  
**Задание:** https://course.geminishkv.tech/labs/basic/lab07/

Я подготовил учебное приложение, выполнил анализ исходников, контейнерной конфигурации, зависимостей и истории Git. Исправил SAST-находки, обосновал адресные исключения FP и проверил блокировку нового тестового секрета. Номера разделов соответствуют пунктам задания. Числа относятся к сохранённым прогонам сканеров; формирование отчёта само по себе не запускает сканирование.

| Итоговая проверка | Результат |
|---|---|
| Semgrep | 0 находок, 13 проверенных файлов, ошибок нет |
| Checkov | 80 PASSED, 0 FAILED, ошибок разбора нет |
| Dependency-Check | 30 компонентов, 76 пар компонент–CVE, 76 уникальных CVE |
| Gitleaks | 1 исходное совпадение; 0 после точного исключения учебного примера |
| TruffleHog | 0 совпадений; проверка API отключена |
| Pre-commit | Тестовый коммит заблокирован, HEAD не изменился, тестовый файл удалён |
| Сравнительная таблица | 87 исторических строк: {'Fixed': 7, 'Accepted': 76, 'Excluded': 4} |
| Публикация gist | https://gist.github.com/SkyFall-77/bf3600c2c9ae969fd5ef54e5f1157116 |
| Очистка | Ещё не подтверждена; выполняется после публикации |

## 1. Подготовка окружения

**Команды:**

```bash
python --version
python -m pip check
semgrep --version
checkov --version
docker --version
docker compose version
```

**Что я сделал:** Развернул venv с Python 3.11.18 для устаревших учебных зависимостей; системный Python Kali — 3.14.7. Установил исходные зависимости приложения. Semgrep и Checkov установлены через pipx.

**Результат:**

| Компонент | Проверенная версия/состояние |
|---|---|
| Python в venv | 3.11.18 |
| Flask / Werkzeug / PyYAML | 2.0.1 / 2.0.3 / 5.3.1 |
| pip check | No broken requirements found |
| Semgrep | 1.187.0 |
| Checkov | 3.4.14 |
| Docker / Compose | 28.5.2 / 2.40.3 |

Версии зависимостей сохранены для учебного SCA-анализа. [vulnerable-app/requirements.txt](https://github.com/SkyFall-77/lab07/blob/develop/vulnerable-app/requirements.txt)

## 2. Запуск уязвимого приложения

**Команды:**

```bash
sudo docker compose -f docker-compose.yml up -d --build
sudo docker compose ps
```

**Что я сделал:** Собрал образ Python 3.11-slim с исходными requirements.txt и запустил сервис на порту 8080.

**Результат:**

Исходный образ успешно собран, сеть и контейнер созданы. Предупреждение Compose об устаревшем поле version не блокировало запуск. После исправлений сервис проверен как healthy, HTTP 200; итоговый порт ограничен 127.0.0.1:8080.

## 3. Semgrep: исходный SAST и разбор каждой находки

**Команды:**

```bash
semgrep --config sast/semgrep-rules.yml --json --output sast/semgrep-report.json .
```

**Что я сделал:** Запустил сканирование из корня lab07 с целью '.', чтобы include-пути правил соответствовали файлам. Исправил синтаксическую ошибку исходного config.yaml и подтвердил отсутствие errors в повторном JSON.

**Результат:**

Исходный подтверждённый запуск: 5 находок, 16 правил, 2 файла, errors=[].

| Rule ID | Severity из JSON | Файл:строка | Паттерн | Почему это проблема / CWE | Исправление |
|---|---|---|---|---|---|
| sast.py-info-version-disclosure | LOW | vulnerable-app/app.py:26 | `return "Vulnerable lab07 app v1.0"` | Публичный ответ раскрывал версию приложения; это информационная находка и само по себе не доказательство эксплуатации. [CWE-200](https://cwe.mitre.org/data/definitions/200.html) | Заменил ответ нейтральной строкой. |
| sast.py-os-system-rce | CRITICAL | vulnerable-app/app.py:52 | `os.system(...)` | Параметр host попадал в строку shell-команды; метасимволы позволяли изменить команду. [CWE-78](https://cwe.mitre.org/data/definitions/78.html) | Проверяю loopback IP и запускаю subprocess.run списком аргументов с shell=False. |
| sast.py-arbitrary-file-read | CRITICAL | vulnerable-app/app.py:68 | `open(..., "r")` | Путь из запроса позволял читать произвольные доступные файлы контейнера. [CWE-22](https://cwe.mitre.org/data/definitions/22.html) | Ввёл whitelist имени и проверку разрешённого реального пути, включая symlink. |
| sast.py-unsafe-pickle-deserialization | CRITICAL | vulnerable-app/app.py:79 | `pickle.loads(...)` | Недоверенные байты обрабатывались pickle; специально подготовленный объект может исполнить код. [CWE-502](https://cwe.mitre.org/data/definitions/502.html) | Перешёл на JSON с ограничениями размера и вложенности. |
| sast.py-eval-user-input | HIGH | vulnerable-app/app.py:88 | `eval(...)` | Пользовательская строка интерпретировалась как Python-выражение. [CWE-95](https://cwe.mitre.org/data/definitions/95.html) | Разбираю только разрешённый арифметический AST с ограничениями сложности и чисел. |

В предоставленном наборе используются CRITICAL/HIGH/LOW; это фактические значения JSON, а не подставленные ERROR/WARNING/INFO. Полный набор: [sast/semgrep-rules.yml](https://github.com/SkyFall-77/lab07/blob/develop/sast/semgrep-rules.yml). Исходный отчёт: [evidence/10-semgrep/semgrep-before.json](https://github.com/SkyFall-77/lab07/blob/develop/evidence/10-semgrep/semgrep-before.json).

Я отдельно учитываю ограничения правил: несколько записей patterns объединяют условия через AND, хотя для альтернатив понадобился бы pattern-either. Паттерн прямого subprocess.call не совпал с вызовом через переменную cmd. Поэтому SQLi, XSS, часть hardcoded-секретов и опасных настроек были пропущены; 5 находок не означают, что в исходнике всего 5 проблем.

## 4. Checkov: Dockerfile и ручной аудит Compose

**Команды:**

```bash
checkov --framework dockerfile --file vulnerable-app/Dockerfile --output json --soft-fail > sast/checkov-report.json
cat docker-compose.yml
```

**Что я сделал:** Проверил Dockerfile через Checkov, а Compose просмотрел вручную по чек-листу контейнерной безопасности.

**Результат:**

В исходном запуске: 50 PASSED, 2 FAILED, 0 SKIPPED, parsing_errors=0.

| Check ID | Что проверяет | Исходный статус | Исправление |
|---|---|---|---|
| CKV_DOCKER_2 | Ensure that HEALTHCHECK instructions have been added to container images | FAILED | HEALTHCHECK |
| CKV_DOCKER_3 | Ensure that a user for the container has been created | FAILED | Создание app и USER app:app |

| Compose: ручная проверка | Принятое изменение |
|---|---|
| Публикация порта | 127.0.0.1:8080:8080 |
| Секрет DB_PASSWORD в environment | Удалён; резервное копирование получает токен извне, по умолчанию выключено |
| Права контейнера | USER app; cap_drop ALL; no-new-privileges |
| Файловая система | read_only и отдельный tmpfs /tmp |
| Лимиты | 256m, 1 CPU, pids_limit 64 |

[docker-compose.yml](https://github.com/SkyFall-77/lab07/blob/develop/docker-compose.yml). Compose не включался в Dockerfile-framework Checkov; ручной аудит не выдавался за автоматический.

## 5. Maven и JDK

**Команды:**

```bash
mvn --version
java --version
```

**Что я сделал:** Проверил установленный Maven и JDK для Java SCA.

**Результат:**

Apache Maven 3.9.14; OpenJDK 25.0.5.1. Maven запускался из каталога sca.

## 6. Подготовка Java-зависимостей, NVD и Maven-скан

**Команды:**

```bash
read -rs NVD_API_KEY
export NVD_API_KEY
bash sca/dependency-check.sh --update
cd sca
mvn dependency:resolve
mvn dependency:copy-dependencies -DoutputDirectory=./lib
mvn org.owasp:dependency-check-maven:check
cd ..
```

**Что я сделал:** Передал NVD API key через окружение. Обновил базу, разрешил Maven-зависимости и скачал JAR. Согласовал плагин с CLI 13.0.0 и задал общий каталог ${user.home}/.dependency-check-data.

**Результат:**

Обновление NVD успешно завершилось. Три прямые зависимости pom.xml: groovy-all 2.1.6, jackson-jaxrs-json-provider 2.4.6 и commons-httpclient 3.1; вместе с транзитивными получено 10 JAR. Maven завершил анализ и создал отчёты; BUILD FAILURE был вызван failBuildOnCVSS=0.0 при наличии CVE, а не отсутствием результата. В общей самопроверке Maven пишет в отдельный каталог, чтобы не заменить CLI-отчёт. [sca/pom.xml](https://github.com/SkyFall-77/lab07/blob/develop/sca/pom.xml)

## 7. CLI Dependency-Check: CPE, NVD и все найденные CVE

**Команды:**

```bash
bash sca/dependency-check.sh
jq '.dependencies | length' sca/dependency-check-report/dependency-check-report.json
```

**Что я сделал:** Исправил CLI-скрипт: каждому каталогу выделил отдельный --scan, включил --enableExperimental для Python-анализаторов и использовал загруженную базу через --noupdate.

**Результат:**

После исправления распознано 30 компонентов: 19 Python-пакетов, 10 отдельных Java JAR и один shaded commons-cli. До исключений: 79 пар компонент–CVE, 77 уникальных CVE, 9 компонентов со срабатываниями. После триажа: 76 пар и 76 уникальных CVE. Предыдущий пустой скан не считался успешным анализом.

**CPE и NVD.** Dependency-Check собирает evidence производителя, продукта и версии из имён и метаданных. Для JAR доступны manifest, встроенный POM и пакеты классов. Подобранный CPE сопоставляется с записями NVD и диапазонами затронутых версий. PURL идентифицирует пакет; корректный PURL не гарантирует корректный CPE.

| Аспект | Java / Maven / JAR | Python / requirements.txt |
|---|---|---|
| Состав | Maven разрешает прямые и транзитивные зависимости | В данном запуске читаются записанные pip-названия и версии |
| Метаданные | Manifest, POM, имена пакетов | Python Package Analyzer и pip Analyzer |
| Ограничения | Ошибки CPE, shaded-зависимости, условия эксплуатации | Экспериментальный анализ, пропуски CPE/CVE и широкие диапазоны |

OSS Index был отключён из-за отсутствия отдельной аутентификации. Нулевые находки у части старых Python-пакетов не подтверждают их безопасность. В таблице ниже сохранены все 79 исходных связей, включая 3 FP; 11 спорных записей не объявлены доказанными уязвимостями приложения. Рекомендации относятся к конкретным CVE из подготовленного разбора; обновление зависимостей фактически не выполнялось.

| Пакет | Версия | CVE | CVSS | Описание | Рекомендуемое исправление/версия | Решение |
|---|---|---|---|---|---|---|
| pyyaml | 5.3.1 | [CVE-2020-14343](https://nvd.nist.gov/vuln/detail/CVE-2020-14343) | 9.8 (v3.1) | Выполнение кода при обработке недоверенного YAML через FullLoader/full_load; неполное исправление прежней уязвимости. | Для данной CVE: PyYAML >=5.4; использовать safe_load для недоверенного YAML. Старую ветку заменить совместимой поддерживаемой версией. | Accepted на учебном стенде |
| certifi | 2018.4.16 | [CVE-2023-37920](https://nvd.nist.gov/vuln/detail/CVE-2023-37920) | 9.8 (v3.1) | В наборе доверенных корневых сертификатов остаются отозванные из доверия сертификаты e-Tugra. | Для обеих найденных CVE: certifi >=2023.7.22; далее поддерживать актуальный набор CA. | Accepted на учебном стенде |
| certifi | 2018.4.16 | [CVE-2022-23491](https://nvd.nist.gov/vuln/detail/CVE-2022-23491) | 7.5 (v3.1) | В наборе доверенных корневых сертификатов остаются сертификаты TrustCor, исключённые из доверия. | Для обеих найденных CVE: certifi >=2023.7.22; далее поддерживать актуальный набор CA. | Accepted на учебном стенде |
| commons-httpclient/commons-httpclient | 3.1 | [CVE-2012-5783](https://nvd.nist.gov/vuln/detail/CVE-2012-5783) | 5.8 (v2.0) | Недостаточная проверка имени TLS-сервера в Commons HttpClient 3.x создаёт возможность MITM. | Commons HttpClient 3.x снят с поддержки: миграция на HttpComponents Client 5.x (не ниже 5.0.3 для CVE-2020-13956), с заменой координат и адаптацией API. | Accepted на учебном стенде |
| commons-httpclient/commons-httpclient | 3.1 | [CVE-2020-13956](https://nvd.nist.gov/vuln/detail/CVE-2020-13956) | 5.3 (v3.1) | Неверный разбор authority в URI может направить запрос на другой узел. Применимость к Commons HttpClient 3.1 требует проверки. | Commons HttpClient 3.x снят с поддержки: миграция на HttpComponents Client 5.x (не ниже 5.0.3 для CVE-2020-13956), с заменой координат и адаптацией API. | Accepted; проверить применимость |
| org.codehaus.groovy/groovy-all | 2.1.6 | [CVE-2015-3253](https://nvd.nist.gov/vuln/detail/CVE-2015-3253) | 9.8 (v3.0) | Десериализация объекта MethodClosure в Groovy может выполнить недоверенный код или вызвать DoS. | Минимальное исправление этой CVE в ветке 2.4: 2.4.4; для эксплуатации выбрать поддерживаемую ветку Groovy и проверить миграцию. | Accepted на учебном стенде |
| org.codehaus.groovy/groovy-all | 2.1.6 | [CVE-2016-6814](https://nvd.nist.gov/vuln/detail/CVE-2016-6814) | 9.8 (v3.0) | Обход защиты при стандартной Java-десериализации объектов Groovy; возможны выполнение кода и DoS. | Минимальное исправление этой CVE в ветке 2.4: 2.4.8; для эксплуатации выбрать поддерживаемую ветку Groovy и проверить миграцию. | Accepted на учебном стенде |
| org.codehaus.groovy/groovy-all | 2.1.6 | [CVE-2020-17521](https://nvd.nist.gov/vuln/detail/CVE-2020-17521) | 5.5 (v3.1) | Создание временных каталогов Groovy может использовать небезопасные права на некоторых ОС. | Минимальное исправление этой CVE в ветке 2.4: 2.4.21; для эксплуатации выбрать поддерживаемую ветку Groovy и проверить миграцию. | Accepted на учебном стенде |
| com.fasterxml.jackson.core/jackson-annotations | 2.4.0 | [CVE-2018-1000873](https://nvd.nist.gov/vuln/detail/CVE-2018-1000873) | 6.5 (v3.1) | DoS при десериализации очень большого значения наносекунд в модуле jackson-modules-java8; компонент сопоставлен ошибочно. | Не обновлять этот модуль ради данной ошибочной связи: исключить только пару «компонент — CVE». Сам jackson-modules-java8, если он присутствует отдельно, требует >=2.9.8. | Excluded (FP) |
| com.fasterxml.jackson.core/jackson-core | 2.4.6 | [CVE-2018-1000873](https://nvd.nist.gov/vuln/detail/CVE-2018-1000873) | 6.5 (v3.1) | DoS при десериализации очень большого значения наносекунд в модуле jackson-modules-java8; компонент сопоставлен ошибочно. | Не обновлять этот модуль ради данной ошибочной связи: исключить только пару «компонент — CVE». Сам jackson-modules-java8, если он присутствует отдельно, требует >=2.9.8. | Excluded (FP) |
| com.fasterxml.jackson.core/jackson-databind | 2.4.6 | [CVE-2017-15095](https://nvd.nist.gov/vuln/detail/CVE-2017-15095) | 9.8 (v3.1) | Недостаточный запрет классов при десериализации ObjectMapper.readValue позволяет выполнение кода при соответствующей конфигурации. | Миграция всех Jackson-модулей согласованно через BOM на 2.21.4 или более новую исправленную совместимую версию; ограничить polymorphic typing. | Accepted на учебном стенде |
| com.fasterxml.jackson.core/jackson-databind | 2.4.6 | [CVE-2017-17485](https://nvd.nist.gov/vuln/detail/CVE-2017-17485) | 9.8 (v3.1) | Неполное исправление десериализации; обход списка запрещённых классов при наличии Spring-гаджетов. | Миграция всех Jackson-модулей согласованно через BOM на 2.21.4 или более новую исправленную совместимую версию; ограничить polymorphic typing. | Accepted на учебном стенде |
| com.fasterxml.jackson.core/jackson-databind | 2.4.6 | [CVE-2017-7525](https://nvd.nist.gov/vuln/detail/CVE-2017-7525) | 9.8 (v3.1) | Небезопасная десериализация JSON в ObjectMapper.readValue может привести к выполнению кода. | Миграция всех Jackson-модулей согласованно через BOM на 2.21.4 или более новую исправленную совместимую версию; ограничить polymorphic typing. | Accepted на учебном стенде |
| com.fasterxml.jackson.core/jackson-databind | 2.4.6 | [CVE-2018-11307](https://nvd.nist.gov/vuln/detail/CVE-2018-11307) | 9.8 (v3.1) | Полиморфная десериализация с Default Typing и гаджетами iBatis позволяет утечку содержимого. | Миграция всех Jackson-модулей согласованно через BOM на 2.21.4 или более новую исправленную совместимую версию; ограничить polymorphic typing. | Accepted на учебном стенде |
| com.fasterxml.jackson.core/jackson-databind | 2.4.6 | [CVE-2018-14718](https://nvd.nist.gov/vuln/detail/CVE-2018-14718) | 9.8 (v3.1) | Недостаточная блокировка гаджета slf4j-ext при полиморфной десериализации; применимость зависит от typing и classpath. | Миграция всех Jackson-модулей согласованно через BOM на 2.21.4 или более новую исправленную совместимую версию; ограничить polymorphic typing. | Accepted на учебном стенде |
| com.fasterxml.jackson.core/jackson-databind | 2.4.6 | [CVE-2018-14719](https://nvd.nist.gov/vuln/detail/CVE-2018-14719) | 9.8 (v3.1) | Недостаточная блокировка гаджета BlazeDS (blaze-ds-opt/core) при полиморфной десериализации; применимость зависит от typing и classpath. | Миграция всех Jackson-модулей согласованно через BOM на 2.21.4 или более новую исправленную совместимую версию; ограничить polymorphic typing. | Accepted на учебном стенде |
| com.fasterxml.jackson.core/jackson-databind | 2.4.6 | [CVE-2018-7489](https://nvd.nist.gov/vuln/detail/CVE-2018-7489) | 9.8 (v3.0) | Обход списка запрещённых классов десериализации через c3p0 при наличии необходимых условий. | Миграция всех Jackson-модулей согласованно через BOM на 2.21.4 или более новую исправленную совместимую версию; ограничить polymorphic typing. | Accepted на учебном стенде |
| com.fasterxml.jackson.core/jackson-databind | 2.4.6 | [CVE-2019-14379](https://nvd.nist.gov/vuln/detail/CVE-2019-14379) | 9.8 (v3.1) | Недостаточная блокировка гаджета Ehcache DefaultTransactionManagerLookup при полиморфной десериализации; применимость зависит от typing и classpath. | Миграция всех Jackson-модулей согласованно через BOM на 2.21.4 или более новую исправленную совместимую версию; ограничить polymorphic typing. | Accepted на учебном стенде |
| com.fasterxml.jackson.core/jackson-databind | 2.4.6 | [CVE-2019-14540](https://nvd.nist.gov/vuln/detail/CVE-2019-14540) | 9.8 (v3.1) | Недостаточная блокировка гаджета HikariConfig при полиморфной десериализации; применимость зависит от typing и classpath. | Миграция всех Jackson-модулей согласованно через BOM на 2.21.4 или более новую исправленную совместимую версию; ограничить polymorphic typing. | Accepted на учебном стенде |
| com.fasterxml.jackson.core/jackson-databind | 2.4.6 | [CVE-2019-14892](https://nvd.nist.gov/vuln/detail/CVE-2019-14892) | 9.8 (v3.1) | Полиморфная десериализация через JNDI-классы commons-configuration 1/2 может выполнить код. | Миграция всех Jackson-модулей согласованно через BOM на 2.21.4 или более новую исправленную совместимую версию; ограничить polymorphic typing. | Accepted на учебном стенде |
| com.fasterxml.jackson.core/jackson-databind | 2.4.6 | [CVE-2019-16335](https://nvd.nist.gov/vuln/detail/CVE-2019-16335) | 9.8 (v3.1) | Недостаточная блокировка гаджета HikariDataSource при полиморфной десериализации; применимость зависит от typing и classpath. | Миграция всех Jackson-модулей согласованно через BOM на 2.21.4 или более новую исправленную совместимую версию; ограничить polymorphic typing. | Accepted на учебном стенде |
| com.fasterxml.jackson.core/jackson-databind | 2.4.6 | [CVE-2019-16942](https://nvd.nist.gov/vuln/detail/CVE-2019-16942) | 9.8 (v3.1) | Default Typing и гаджеты commons-dbcp позволяют загрузку вредоносного содержимого через доступный RMI-узел. | Миграция всех Jackson-модулей согласованно через BOM на 2.21.4 или более новую исправленную совместимую версию; ограничить polymorphic typing. | Accepted на учебном стенде |
| com.fasterxml.jackson.core/jackson-databind | 2.4.6 | [CVE-2019-16943](https://nvd.nist.gov/vuln/detail/CVE-2019-16943) | 9.8 (v3.1) | Default Typing и гаджет P6DataSource из p6spy позволяют обращение к вредоносному RMI-узлу. | Миграция всех Jackson-модулей согласованно через BOM на 2.21.4 или более новую исправленную совместимую версию; ограничить polymorphic typing. | Accepted на учебном стенде |
| com.fasterxml.jackson.core/jackson-databind | 2.4.6 | [CVE-2019-17267](https://nvd.nist.gov/vuln/detail/CVE-2019-17267) | 9.8 (v3.1) | Недостаточная блокировка гаджета EhcacheJtaTransactionManagerLookup при полиморфной десериализации; применимость зависит от typing и classpath. | Миграция всех Jackson-модулей согласованно через BOM на 2.21.4 или более новую исправленную совместимую версию; ограничить polymorphic typing. | Accepted на учебном стенде |
| com.fasterxml.jackson.core/jackson-databind | 2.4.6 | [CVE-2019-17531](https://nvd.nist.gov/vuln/detail/CVE-2019-17531) | 9.8 (v3.1) | Default Typing и apache-log4j-extra позволяют использовать контролируемый атакующим JNDI-сервис. | Миграция всех Jackson-модулей согласованно через BOM на 2.21.4 или более новую исправленную совместимую версию; ограничить polymorphic typing. | Accepted на учебном стенде |
| com.fasterxml.jackson.core/jackson-databind | 2.4.6 | [CVE-2019-20330](https://nvd.nist.gov/vuln/detail/CVE-2019-20330) | 9.8 (v3.1) | Недостаточная блокировка гаджета net.sf.ehcache при полиморфной десериализации; применимость зависит от typing и classpath. | Миграция всех Jackson-модулей согласованно через BOM на 2.21.4 или более новую исправленную совместимую версию; ограничить polymorphic typing. | Accepted на учебном стенде |
| com.fasterxml.jackson.core/jackson-databind | 2.4.6 | [CVE-2020-8840](https://nvd.nist.gov/vuln/detail/CVE-2020-8840) | 9.8 (v3.1) | Недостаточная блокировка гаджета xbean-reflect JndiConverter при полиморфной десериализации; применимость зависит от typing и classpath. | Миграция всех Jackson-модулей согласованно через BOM на 2.21.4 или более новую исправленную совместимую версию; ограничить polymorphic typing. | Accepted на учебном стенде |
| com.fasterxml.jackson.core/jackson-databind | 2.4.6 | [CVE-2020-9546](https://nvd.nist.gov/vuln/detail/CVE-2020-9546) | 9.8 (v3.1) | Недостаточная блокировка гаджета shaded HikariConfig в Hadoop при полиморфной десериализации; применимость зависит от typing и classpath. | Миграция всех Jackson-модулей согласованно через BOM на 2.21.4 или более новую исправленную совместимую версию; ограничить polymorphic typing. | Accepted на учебном стенде |
| com.fasterxml.jackson.core/jackson-databind | 2.4.6 | [CVE-2020-9547](https://nvd.nist.gov/vuln/detail/CVE-2020-9547) | 9.8 (v3.1) | Недостаточная блокировка гаджета iBatis JtaTransactionConfig при полиморфной десериализации; применимость зависит от typing и classpath. | Миграция всех Jackson-модулей согласованно через BOM на 2.21.4 или более новую исправленную совместимую версию; ограничить polymorphic typing. | Accepted на учебном стенде |
| com.fasterxml.jackson.core/jackson-databind | 2.4.6 | [CVE-2020-9548](https://nvd.nist.gov/vuln/detail/CVE-2020-9548) | 9.8 (v3.1) | Недостаточная блокировка гаджета AnterosDBCPConfig при полиморфной десериализации; применимость зависит от typing и classpath. | Миграция всех Jackson-модулей согласованно через BOM на 2.21.4 или более новую исправленную совместимую версию; ограничить polymorphic typing. | Accepted на учебном стенде |
| com.fasterxml.jackson.core/jackson-databind | 2.4.6 | [CVE-2020-10673](https://nvd.nist.gov/vuln/detail/CVE-2020-10673) | 8.8 (v3.1) | Недостаточная блокировка гаджета Caucho ResourceRef при полиморфной десериализации; применимость зависит от typing и classpath. | Миграция всех Jackson-модулей согласованно через BOM на 2.21.4 или более новую исправленную совместимую версию; ограничить polymorphic typing. | Accepted на учебном стенде |
| com.fasterxml.jackson.core/jackson-databind | 2.4.6 | [CVE-2020-11112](https://nvd.nist.gov/vuln/detail/CVE-2020-11112) | 8.8 (v3.1) | Недостаточная блокировка гаджета Commons Proxy RmiProvider при полиморфной десериализации; применимость зависит от typing и classpath. | Миграция всех Jackson-модулей согласованно через BOM на 2.21.4 или более новую исправленную совместимую версию; ограничить polymorphic typing. | Accepted на учебном стенде |
| com.fasterxml.jackson.core/jackson-databind | 2.4.6 | [CVE-2020-11113](https://nvd.nist.gov/vuln/detail/CVE-2020-11113) | 8.8 (v3.1) | Недостаточная блокировка гаджета OpenJPA WASRegistryManagedRuntime при полиморфной десериализации; применимость зависит от typing и classpath. | Миграция всех Jackson-модулей согласованно через BOM на 2.21.4 или более новую исправленную совместимую версию; ограничить polymorphic typing. | Accepted на учебном стенде |
| com.fasterxml.jackson.core/jackson-databind | 2.4.6 | [CVE-2018-5968](https://nvd.nist.gov/vuln/detail/CVE-2018-5968) | 8.1 (v3.1) | Обход неполного исправления небезопасной десериализации двумя дополнительными гаджетами. | Миграция всех Jackson-модулей согласованно через BOM на 2.21.4 или более новую исправленную совместимую версию; ограничить polymorphic typing. | Accepted на учебном стенде |
| com.fasterxml.jackson.core/jackson-databind | 2.4.6 | [CVE-2020-10650](https://nvd.nist.gov/vuln/detail/CVE-2020-10650) | 8.1 (v3.1) | Небезопасная десериализация с JNDI-гаджетами ignite-jta/quartz-core может выполнить код. | Миграция всех Jackson-модулей согласованно через BOM на 2.21.4 или более новую исправленную совместимую версию; ограничить polymorphic typing. | Accepted на учебном стенде |
| com.fasterxml.jackson.core/jackson-databind | 2.4.6 | [CVE-2020-11619](https://nvd.nist.gov/vuln/detail/CVE-2020-11619) | 8.1 (v3.1) | Недостаточная блокировка гаджета Spring AOP MethodLocatingFactoryBean при полиморфной десериализации; применимость зависит от typing и classpath. | Миграция всех Jackson-модулей согласованно через BOM на 2.21.4 или более новую исправленную совместимую версию; ограничить polymorphic typing. | Accepted на учебном стенде |
| com.fasterxml.jackson.core/jackson-databind | 2.4.6 | [CVE-2020-14060](https://nvd.nist.gov/vuln/detail/CVE-2020-14060) | 8.1 (v3.1) | Недостаточная блокировка гаджета Apache Drill JNDIConnectionPool при полиморфной десериализации; применимость зависит от typing и classpath. | Миграция всех Jackson-модулей согласованно через BOM на 2.21.4 или более новую исправленную совместимую версию; ограничить polymorphic typing. | Accepted на учебном стенде |
| com.fasterxml.jackson.core/jackson-databind | 2.4.6 | [CVE-2020-14062](https://nvd.nist.gov/vuln/detail/CVE-2020-14062) | 8.1 (v3.1) | Недостаточная блокировка гаджета Xalan JNDIConnectionPool при полиморфной десериализации; применимость зависит от typing и classpath. | Миграция всех Jackson-модулей согласованно через BOM на 2.21.4 или более новую исправленную совместимую версию; ограничить polymorphic typing. | Accepted на учебном стенде |
| com.fasterxml.jackson.core/jackson-databind | 2.4.6 | [CVE-2020-24616](https://nvd.nist.gov/vuln/detail/CVE-2020-24616) | 8.1 (v3.1) | Недостаточная блокировка гаджета AnterosDBCPDataSource при полиморфной десериализации; применимость зависит от typing и classpath. | Миграция всех Jackson-модулей согласованно через BOM на 2.21.4 или более новую исправленную совместимую версию; ограничить polymorphic typing. | Accepted на учебном стенде |
| com.fasterxml.jackson.core/jackson-databind | 2.4.6 | [CVE-2020-24750](https://nvd.nist.gov/vuln/detail/CVE-2020-24750) | 8.1 (v3.1) | Недостаточная блокировка гаджета PastDev JndiConfiguration при полиморфной десериализации; применимость зависит от typing и classpath. | Миграция всех Jackson-модулей согласованно через BOM на 2.21.4 или более новую исправленную совместимую версию; ограничить polymorphic typing. | Accepted на учебном стенде |
| com.fasterxml.jackson.core/jackson-databind | 2.4.6 | [CVE-2020-35490](https://nvd.nist.gov/vuln/detail/CVE-2020-35490) | 8.1 (v3.1) | Недостаточная блокировка гаджета Commons DBCP2 PerUserPoolDataSource при полиморфной десериализации; применимость зависит от typing и classpath. | Миграция всех Jackson-модулей согласованно через BOM на 2.21.4 или более новую исправленную совместимую версию; ограничить polymorphic typing. | Accepted на учебном стенде |
| com.fasterxml.jackson.core/jackson-databind | 2.4.6 | [CVE-2020-35491](https://nvd.nist.gov/vuln/detail/CVE-2020-35491) | 8.1 (v3.1) | Недостаточная блокировка гаджета Commons DBCP2 SharedPoolDataSource при полиморфной десериализации; применимость зависит от typing и classpath. | Миграция всех Jackson-модулей согласованно через BOM на 2.21.4 или более новую исправленную совместимую версию; ограничить polymorphic typing. | Accepted на учебном стенде |
| com.fasterxml.jackson.core/jackson-databind | 2.4.6 | [CVE-2020-35728](https://nvd.nist.gov/vuln/detail/CVE-2020-35728) | 8.1 (v3.1) | Недостаточная блокировка гаджета встроенный Xalan JNDIConnectionPool в GlassFish при полиморфной десериализации; применимость зависит от typing и classpath. | Миграция всех Jackson-модулей согласованно через BOM на 2.21.4 или более новую исправленную совместимую версию; ограничить polymorphic typing. | Accepted на учебном стенде |
| com.fasterxml.jackson.core/jackson-databind | 2.4.6 | [CVE-2020-36179](https://nvd.nist.gov/vuln/detail/CVE-2020-36179) | 8.1 (v3.1) | Недостаточная блокировка гаджета shaded Commons DBCP DriverAdapterCPDS при полиморфной десериализации; применимость зависит от typing и classpath. | Миграция всех Jackson-модулей согласованно через BOM на 2.21.4 или более новую исправленную совместимую версию; ограничить polymorphic typing. | Accepted на учебном стенде |
| com.fasterxml.jackson.core/jackson-databind | 2.4.6 | [CVE-2020-36180](https://nvd.nist.gov/vuln/detail/CVE-2020-36180) | 8.1 (v3.1) | Недостаточная блокировка гаджета Commons DBCP2 DriverAdapterCPDS при полиморфной десериализации; применимость зависит от typing и classpath. | Миграция всех Jackson-модулей согласованно через BOM на 2.21.4 или более новую исправленную совместимую версию; ограничить polymorphic typing. | Accepted на учебном стенде |
| com.fasterxml.jackson.core/jackson-databind | 2.4.6 | [CVE-2020-36181](https://nvd.nist.gov/vuln/detail/CVE-2020-36181) | 8.1 (v3.1) | Недостаточная блокировка гаджета Tomcat DBCP DriverAdapterCPDS при полиморфной десериализации; применимость зависит от typing и classpath. | Миграция всех Jackson-модулей согласованно через BOM на 2.21.4 или более новую исправленную совместимую версию; ограничить polymorphic typing. | Accepted на учебном стенде |
| com.fasterxml.jackson.core/jackson-databind | 2.4.6 | [CVE-2020-36182](https://nvd.nist.gov/vuln/detail/CVE-2020-36182) | 8.1 (v3.1) | Недостаточная блокировка гаджета Tomcat DBCP2 DriverAdapterCPDS при полиморфной десериализации; применимость зависит от typing и classpath. | Миграция всех Jackson-модулей согласованно через BOM на 2.21.4 или более новую исправленную совместимую версию; ограничить polymorphic typing. | Accepted на учебном стенде |
| com.fasterxml.jackson.core/jackson-databind | 2.4.6 | [CVE-2020-36183](https://nvd.nist.gov/vuln/detail/CVE-2020-36183) | 8.1 (v3.1) | Недостаточная блокировка гаджета docx4j JNDIConnectionPool при полиморфной десериализации; применимость зависит от typing и classpath. | Миграция всех Jackson-модулей согласованно через BOM на 2.21.4 или более новую исправленную совместимую версию; ограничить polymorphic typing. | Accepted на учебном стенде |
| com.fasterxml.jackson.core/jackson-databind | 2.4.6 | [CVE-2020-36184](https://nvd.nist.gov/vuln/detail/CVE-2020-36184) | 8.1 (v3.1) | Недостаточная блокировка гаджета Tomcat DBCP2 PerUserPoolDataSource при полиморфной десериализации; применимость зависит от typing и classpath. | Миграция всех Jackson-модулей согласованно через BOM на 2.21.4 или более новую исправленную совместимую версию; ограничить polymorphic typing. | Accepted на учебном стенде |
| com.fasterxml.jackson.core/jackson-databind | 2.4.6 | [CVE-2020-36185](https://nvd.nist.gov/vuln/detail/CVE-2020-36185) | 8.1 (v3.1) | Недостаточная блокировка гаджета Tomcat DBCP2 SharedPoolDataSource при полиморфной десериализации; применимость зависит от typing и classpath. | Миграция всех Jackson-модулей согласованно через BOM на 2.21.4 или более новую исправленную совместимую версию; ограничить polymorphic typing. | Accepted на учебном стенде |
| com.fasterxml.jackson.core/jackson-databind | 2.4.6 | [CVE-2020-36186](https://nvd.nist.gov/vuln/detail/CVE-2020-36186) | 8.1 (v3.1) | Недостаточная блокировка гаджета Tomcat DBCP PerUserPoolDataSource при полиморфной десериализации; применимость зависит от typing и classpath. | Миграция всех Jackson-модулей согласованно через BOM на 2.21.4 или более новую исправленную совместимую версию; ограничить polymorphic typing. | Accepted на учебном стенде |
| com.fasterxml.jackson.core/jackson-databind | 2.4.6 | [CVE-2020-36187](https://nvd.nist.gov/vuln/detail/CVE-2020-36187) | 8.1 (v3.1) | Недостаточная блокировка гаджета Tomcat DBCP SharedPoolDataSource при полиморфной десериализации; применимость зависит от typing и classpath. | Миграция всех Jackson-модулей согласованно через BOM на 2.21.4 или более новую исправленную совместимую версию; ограничить polymorphic typing. | Accepted на учебном стенде |
| com.fasterxml.jackson.core/jackson-databind | 2.4.6 | [CVE-2020-36188](https://nvd.nist.gov/vuln/detail/CVE-2020-36188) | 8.1 (v3.1) | Недостаточная блокировка гаджета New Relic JNDIConnectionSource при полиморфной десериализации; применимость зависит от typing и classpath. | Миграция всех Jackson-модулей согласованно через BOM на 2.21.4 или более новую исправленную совместимую версию; ограничить polymorphic typing. | Accepted на учебном стенде |
| com.fasterxml.jackson.core/jackson-databind | 2.4.6 | [CVE-2020-36189](https://nvd.nist.gov/vuln/detail/CVE-2020-36189) | 8.1 (v3.1) | Недостаточная блокировка гаджета New Relic DriverManagerConnectionSource при полиморфной десериализации; применимость зависит от typing и classpath. | Миграция всех Jackson-модулей согласованно через BOM на 2.21.4 или более новую исправленную совместимую версию; ограничить polymorphic typing. | Accepted на учебном стенде |
| com.fasterxml.jackson.core/jackson-databind | 2.4.6 | [CVE-2021-20190](https://nvd.nist.gov/vuln/detail/CVE-2021-20190) | 8.1 (v3.1) | Недостаточная защита взаимодействия serialization gadgets и typing угрожает конфиденциальности, целостности и доступности. | Миграция всех Jackson-модулей согласованно через BOM на 2.21.4 или более новую исправленную совместимую версию; ограничить polymorphic typing. | Accepted на учебном стенде |
| com.fasterxml.jackson.core/jackson-databind | 2.4.6 | [CVE-2018-12022](https://nvd.nist.gov/vuln/detail/CVE-2018-12022) | 7.5 (v3.1) | Default Typing с Jodd-db и доступным LDAP-сервисом позволяет обработку вредоносного содержимого. | Миграция всех Jackson-модулей согласованно через BOM на 2.21.4 или более новую исправленную совместимую версию; ограничить polymorphic typing. | Accepted на учебном стенде |
| com.fasterxml.jackson.core/jackson-databind | 2.4.6 | [CVE-2019-12086](https://nvd.nist.gov/vuln/detail/CVE-2019-12086) | 7.5 (v3.1) | При Default Typing и mysql-connector-java вредоносный MySQL-сервер может добиться чтения локальных файлов. | Миграция всех Jackson-модулей согласованно через BOM на 2.21.4 или более новую исправленную совместимую версию; ограничить polymorphic typing. | Accepted на учебном стенде |
| com.fasterxml.jackson.core/jackson-databind | 2.4.6 | [CVE-2019-14439](https://nvd.nist.gov/vuln/detail/CVE-2019-14439) | 7.5 (v3.1) | Недостаточная блокировка гаджета logback при полиморфной десериализации; применимость зависит от typing и classpath. | Миграция всех Jackson-модулей согласованно через BOM на 2.21.4 или более новую исправленную совместимую версию; ограничить polymorphic typing. | Accepted на учебном стенде |
| com.fasterxml.jackson.core/jackson-databind | 2.4.6 | [CVE-2020-36518](https://nvd.nist.gov/vuln/detail/CVE-2020-36518) | 7.5 (v3.1) | Глубоко вложенный JSON может вызвать StackOverflow и отказ в обслуживании. | Миграция всех Jackson-модулей согласованно через BOM на 2.21.4 или более новую исправленную совместимую версию; ограничить polymorphic typing. | Accepted на учебном стенде |
| com.fasterxml.jackson.core/jackson-databind | 2.4.6 | [CVE-2022-42003](https://nvd.nist.gov/vuln/detail/CVE-2022-42003) | 7.5 (v3.1) | Глубоко вложенные массивы при UNWRAP_SINGLE_VALUE_ARRAYS приводят к исчерпанию ресурсов. | Миграция всех Jackson-модулей согласованно через BOM на 2.21.4 или более новую исправленную совместимую версию; ограничить polymorphic typing. | Accepted на учебном стенде |
| com.fasterxml.jackson.core/jackson-databind | 2.4.6 | [CVE-2022-42004](https://nvd.nist.gov/vuln/detail/CVE-2022-42004) | 7.5 (v3.1) | Глубоко вложенные массивы могут исчерпать ресурсы в BeanDeserializer при определённых настройках. | Миграция всех Jackson-модулей согласованно через BOM на 2.21.4 или более новую исправленную совместимую версию; ограничить polymorphic typing. | Accepted на учебном стенде |
| com.fasterxml.jackson.core/jackson-databind | 2.4.6 | [CVE-2018-1000873](https://nvd.nist.gov/vuln/detail/CVE-2018-1000873) | 6.5 (v3.1) | DoS при десериализации очень большого значения наносекунд в модуле jackson-modules-java8; компонент сопоставлен ошибочно. | Не обновлять этот модуль ради данной ошибочной связи: исключить только пару «компонент — CVE». Сам jackson-modules-java8, если он присутствует отдельно, требует >=2.9.8. | Excluded (FP) |
| com.fasterxml.jackson.core/jackson-databind | 2.4.6 | [CVE-2019-12384](https://nvd.nist.gov/vuln/detail/CVE-2019-12384) | 5.9 (v3.1) | Недостаточная блокировка logback-core при полиморфной десериализации; последствия зависят от classpath. | Миграция всех Jackson-модулей согласованно через BOM на 2.21.4 или более новую исправленную совместимую версию; ограничить polymorphic typing. | Accepted на учебном стенде |
| com.fasterxml.jackson.core/jackson-databind | 2.4.6 | [CVE-2019-12814](https://nvd.nist.gov/vuln/detail/CVE-2019-12814) | 5.9 (v3.1) | Default Typing и JDOM 1.x/2.x позволяют чтение произвольных локальных файлов. | Миграция всех Jackson-модулей согласованно через BOM на 2.21.4 или более новую исправленную совместимую версию; ограничить polymorphic typing. | Accepted на учебном стенде |
| com.fasterxml.jackson.core/jackson-databind | 2.4.6 | [CVE-2026-54514](https://nvd.nist.gov/vuln/detail/CVE-2026-54514) | 5.3 (v3.1) | Десериализация InetSocketAddress вызывает DNS-разрешение недоверенного имени до проверки приложением. | Миграция всех Jackson-модулей согласованно через BOM на 2.21.4 или более новую исправленную совместимую версию; ограничить polymorphic typing. | Accepted на учебном стенде |
| com.fasterxml.jackson.core/jackson-databind | 2.4.6 | [CVE-2023-35116](https://nvd.nist.gov/vuln/detail/CVE-2023-35116) | 4.7 (v3.1) | DoS при сериализации циклических объектов; поставщик оспаривает применимость как внешне эксплуатируемой CVE. | Проверить модель угроз и позицию поставщика; отдельное гарантированное исправление этой спорной CVE не утверждается. Jackson обновлять по остальным подтверждённым проблемам. | Accepted; проверить применимость |
| paramiko | 2.4.1 | [CVE-2018-1000805](https://nvd.nist.gov/vuln/detail/CVE-2018-1000805) | 8.8 (v3.1) | Обход аутентификации в серверном режиме Paramiko; клиентский режим данной проблемой не затронут. | Минимум для этой CVE: Paramiko 2.4.2; для трёх найденных проблем — не ниже 3.4.0. Обновить совместимо с cryptography; для Terrapin важна поддержка strict KEX второй стороной. | Accepted на учебном стенде |
| paramiko | 2.4.1 | [CVE-2022-24302](https://nvd.nist.gov/vuln/detail/CVE-2022-24302) | 5.9 (v3.1) | Гонка между созданием файла закрытого ключа и установкой его прав может раскрыть ключ. | Минимум для этой CVE: Paramiko 2.10.1; для трёх найденных проблем — не ниже 3.4.0. Обновить совместимо с cryptography; для Terrapin важна поддержка strict KEX второй стороной. | Accepted на учебном стенде |
| paramiko | 2.4.1 | [CVE-2023-48795](https://nvd.nist.gov/vuln/detail/CVE-2023-48795) | 5.9 (v3.1) | Terrapin: активный MITM может удалить часть SSH-handshake и ослабить согласованные параметры при уязвимых режимах. | Минимум для этой CVE: Paramiko 3.4.0; для трёх найденных проблем — не ниже 3.4.0. Обновить совместимо с cryptography; для Terrapin важна поддержка strict KEX второй стороной. | Accepted на учебном стенде |
| pyjwt | 1.7.1 | [CVE-2026-102267](https://nvd.nist.gov/vuln/detail/CVE-2026-102267) | 9.1 (v3.1) | PyJWKClient следует перенаправлениям JWKS без повторной проверки доверенной границы; возможны утечка заголовков и подмена ключей. | В отчёте граница исправления: 2.14.0. Общая цель миграции: PyJWT 2.15.1 или новее в совместимой исправленной ветке; проверить изменения API 1.x → 2.x. | Accepted; проверить применимость |
| pyjwt | 1.7.1 | [CVE-2026-102268](https://nvd.nist.gov/vuln/detail/CVE-2026-102268) | 9.1 (v3.1) | Нераспознанное представление асимметричного PEM-ключа может быть принято за HMAC-секрет при смешанных алгоритмах. | В отчёте граница исправления: 2.14.0. Общая цель миграции: PyJWT 2.15.1 или новее в совместимой исправленной ветке; проверить изменения API 1.x → 2.x. | Accepted; проверить применимость |
| pyjwt | 1.7.1 | [CVE-2022-29217](https://nvd.nist.gov/vuln/detail/CVE-2022-29217) | 7.5 (v3.1) | Смешение типов ключей и алгоритмов JWT при слишком широком наборе разрешённых алгоритмов может позволить подделку токена. | В отчёте граница исправления: 2.4.0. Общая цель миграции: PyJWT 2.15.1 или новее в совместимой исправленной ветке; проверить изменения API 1.x → 2.x. | Accepted на учебном стенде |
| pyjwt | 1.7.1 | [CVE-2026-101917](https://nvd.nist.gov/vuln/detail/CVE-2026-101917) | 7.5 (v3.1) | Неизвестные kid принуждают PyJWKClient многократно обновлять JWKS и усиливают исходящий трафик. | В отчёте граница исправления: 2.14.0. Общая цель миграции: PyJWT 2.15.1 или новее в совместимой исправленной ветке; проверить изменения API 1.x → 2.x. | Accepted; проверить применимость |
| pyjwt | 1.7.1 | [CVE-2026-32597](https://nvd.nist.gov/vuln/detail/CVE-2026-32597) | 7.5 (v3.1) | Неизвестные обязательные расширения из заголовка crit не отклоняются при проверке JWS. | В отчёте граница исправления: 2.12.0. Общая цель миграции: PyJWT 2.15.1 или новее в совместимой исправленной ветке; проверить изменения API 1.x → 2.x. | Accepted; проверить применимость |
| pyjwt | 1.7.1 | [CVE-2026-48526](https://nvd.nist.gov/vuln/detail/CVE-2026-48526) | 7.4 (v3.1) | Недостаточная проверка типа JWK-ключа в HMAC позволяет спутать публичный ключ с симметричным секретом. | В отчёте граница исправления: 2.13.0. Общая цель миграции: PyJWT 2.15.1 или новее в совместимой исправленной ветке; проверить изменения API 1.x → 2.x. | Accepted; проверить применимость |
| pyjwt | 1.7.1 | [CVE-2026-102269](https://nvd.nist.gov/vuln/detail/CVE-2026-102269) | 5.4 (v3.1) | Неканонические символы в Base64URL подписи дают эквивалентные токены с разным текстом и могут обойти отзыв по строке токена. | В отчёте граница исправления: 2.14.0. Общая цель миграции: PyJWT 2.15.1 или новее в совместимой исправленной ветке; проверить изменения API 1.x → 2.x. | Accepted; проверить применимость |
| pyjwt | 1.7.1 | [CVE-2026-102270](https://nvd.nist.gov/vuln/detail/CVE-2026-102270) | 4.9 (v3.1) | Регулярное выражение распознавания PEM может чрезмерно загружать CPU на специально подготовленном вводе. | В отчёте граница исправления: 2.14.0. Общая цель миграции: PyJWT 2.15.1 или новее в совместимой исправленной ветке; проверить изменения API 1.x → 2.x. | Accepted; проверить применимость |
| pyjwt | 1.7.1 | [CVE-2026-48522](https://nvd.nist.gov/vuln/detail/CVE-2026-48522) | 4.2 (v3.1) | PyJWKClient допускает схемы file/FTP/data в источнике JWKS; риск зависит от контроля URL и дополнительных условий приложения. | В отчёте граница исправления: 2.13.0. Общая цель миграции: PyJWT 2.15.1 или новее в совместимой исправленной ветке; проверить изменения API 1.x → 2.x. | Accepted; проверить применимость |
| pyjwt | 1.7.1 | [CVE-2026-48524](https://nvd.nist.gov/vuln/detail/CVE-2026-48524) | 3.7 (v3.1) | Неизвестные kid могут вызывать неограниченные HTTP-запросы к JWKS при сбоях загрузки; эффект зависит от поведения сервера. | В отчёте граница исправления: 2.13.0. Общая цель миграции: PyJWT 2.15.1 или новее в совместимой исправленной ветке; проверить изменения API 1.x → 2.x. | Accepted; проверить применимость |

Подробное обоснование диапазонов и спорных записей: [docs/lab07_sca_analysis.md](https://github.com/SkyFall-77/lab07/blob/develop/docs/lab07_sca_analysis.md).

## 8. Единый отчёт HTML, CSV и JSON

**Команды:**

```bash
bash sca/generate_unified_report.sh
```

**Что я сделал:** Объединил Semgrep, Checkov и CLI SCA. Исправил передачу путей в генератор и включил SCA во все форматы.

**Результат:**

Первоначальная сводка: 86 строк = 5 Semgrep + 2 Checkov + 79 SCA. Итоговая сводка: только 76 SCA. Форматы: [sca/unified-reports/unified-report.html](https://github.com/SkyFall-77/lab07/blob/develop/sca/unified-reports/unified-report.html), [sca/unified-reports/unified-report.csv](https://github.com/SkyFall-77/lab07/blob/develop/sca/unified-reports/unified-report.csv), [sca/unified-reports/unified-report.json](https://github.com/SkyFall-77/lab07/blob/develop/sca/unified-reports/unified-report.json). Таблица истории и результатов Secret Detection ведётся отдельно в пункте 14.

## 9. UNKNOWN, классификация Checkov и исправление

**Команды:**

```bash
checkov --framework dockerfile --file vulnerable-app/Dockerfile --output json --soft-fail > sast/checkov-report.json
```

**Что я сделал:** Установил, что UNKNOWN в исходной нормализации относится к отсутствующей Severity, а фактический check_result у двух нарушений — FAILED. Добавил HEALTHCHECK и непривилегированного пользователя. PASSED-проверки не включал в список уязвимостей.

**Результат:**

Итог: 80 PASSED, 0 FAILED, 0 SKIPPED, parsing_errors=0. Нарушения устранены без skip-check. Рост числа PASSED связан с изменением инструкций Dockerfile. Учебная оценка Low/Medium в сравнении указана отдельно от отсутствующего scanner Severity. Исправленный файл: [vulnerable-app/Dockerfile](https://github.com/SkyFall-77/lab07/blob/develop/vulnerable-app/Dockerfile); чистый JSON: [sast/checkov-report.json](https://github.com/SkyFall-77/lab07/blob/develop/sast/checkov-report.json).

## 10. Исправление app.py и повторный Semgrep

**Команды:**

```bash
semgrep --config sast/semgrep-rules.yml --json --output sast/semgrep-report-fixed.json .
python scripts/verify_lab07_app.py
sudo docker compose up -d --build --wait --wait-timeout 120
curl --fail-with-body 'http://127.0.0.1:8080/ping?host=127.0.0.1'
```

**Что я сделал:** Исправил пять найденных конструкций согласно таблице пункта 3. Дополнительно устранил пропущенные SQLi, XSS и shell-вызов backup: параметризовал SQL, экранировал HTML, применил SQLite backup API. Удалил /debug, чувствительные debug-логи и неиспользуемые hardcoded-значения; конфигурацию читаю через safe_load.

**Результат:**

Повторный Semgrep дал 0 находок и errors=[]. Функциональные проверки: 31 из 31; ping в тестовом клиенте замокан, реальный loopback ICMP отдельно проверен в Docker и вернул reachable=true. Контейнер healthy, процесс uid=999(app). Зависимости не обновлял. Исправленные файлы: [vulnerable-app/app.py](https://github.com/SkyFall-77/lab07/blob/develop/vulnerable-app/app.py), [vulnerable-app/config.yaml](https://github.com/SkyFall-77/lab07/blob/develop/vulnerable-app/config.yaml), [vulnerable-app/public/example.txt](https://github.com/SkyFall-77/lab07/blob/develop/vulnerable-app/public/example.txt), [docker-compose.yml](https://github.com/SkyFall-77/lab07/blob/develop/docker-compose.yml). Подтверждённые результаты терминала зафиксированы в [docs/lab07_step10_result.md](https://github.com/SkyFall-77/lab07/blob/develop/docs/lab07_step10_result.md).

## 11. False positive и адресное исключение

**Команды:**

```bash
bash sca/dependency-check.sh
python scripts/verify_lab07_fp.py
```

**Что я сделал:** Обосновал ошибку CPE для CVE-2018-1000873: дефект jackson-modules-java8 был приписан jackson-annotations 2.4.0, jackson-core 2.4.6 и jackson-databind 2.4.6. Добавил три точные пары packageUrl/cve в suppression XML для CLI и Maven.

**Результат:**

Изменение не является обновлением библиотеки: исключены только ошибочные связи. Поставщик связывает дефект с десериализаторами времени Java 8: [Jackson 2.9.8](https://github.com/FasterXML/jackson/wiki/Jackson-Release-2.9.8).

```json
{
  "passed": true,
  "components_before": 30,
  "components_after": 30,
  "findings_before": 79,
  "findings_after": 76,
  "unique_cves_before": 77,
  "unique_cves_after": 76,
  "same_component_inventory": true,
  "other_findings_unchanged": true,
  "removed": [
    {
      "package": "pkg:maven/com.fasterxml.jackson.core/jackson-annotations@2.4.0",
      "cve": "CVE-2018-1000873",
      "count": 1
    },
    {
      "package": "pkg:maven/com.fasterxml.jackson.core/jackson-core@2.4.6",
      "cve": "CVE-2018-1000873",
      "count": 1
    },
    {
      "package": "pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.4.6",
      "cve": "CVE-2018-1000873",
      "count": 1
    }
  ],
  "added": []
}
```

Состав компонентов сохранён, другие находки не изменились, новых не добавилось. [sca/lab07-fp-suppression.xml](https://github.com/SkyFall-77/lab07/blob/develop/sca/lab07-fp-suppression.xml). Дополнительный FP Gitleaks разобран в пунктах 17–21.

## 12. Собственное Semgrep-правило

**Команды:**

```bash
semgrep --config sast/custom-rules.yml --json --output sast/semgrep-custom-report.json vulnerable-app/
```

**Что я сделал:** Создал правило hardcoded-password. Метапеременная имени проверяется регистронезависимым regex с .* перед ключевыми словами: это позволяет найти DB_PASSWORD при сопоставлении с начала имени.

**Результат:**

```yaml
rules:
  - id: hardcoded-password
    patterns:
      - pattern: $VAR = "..."
      - metavariable-regex:
          metavariable: $VAR
          regex: '(?i).*(password|passwd|secret|api_key|token).*'
    message: "Hardcoded secret in variable '$VAR'"
    languages: [python]
    severity: ERROR
```

Положительный контроль на исходном app.py: 1 находка DB_PASSWORD, строка 13, Severity ERROR. На исправленном app.py: 0, errors=[]. Исходник для контроля временно выносился за пределы проекта; тестовый уязвимый файл не оставлялся в активной области сканирования. [evidence/12-custom/positive-report.json](https://github.com/SkyFall-77/lab07/blob/develop/evidence/12-custom/positive-report.json); [sast/semgrep-custom-report.json](https://github.com/SkyFall-77/lab07/blob/develop/sast/semgrep-custom-report.json).

## 13. Финальный отчёт: только SCA

**Команды:**

```bash
bash sca/generate_unified_report.sh
python scripts/verify_lab07_final.py
```

**Что я сделал:** Проверил сканирование обоих обязательных файлов, отсутствие ошибок и SAST-находок, а также непустой SCA-результат.

**Результат:**

```json
{
  "passed": true,
  "findings_count": 76,
  "semgrep_findings": 0,
  "checkov_failed": 0,
  "sca_findings": 76,
  "sca_unique_cves": 76,
  "dependencies_count": 30,
  "semgrep_errors": 0,
  "checkov_parsing_errors": 0
}
```

Сохранение SCA в учебном стенде предусмотрено заданием; это не принятие риска для production и не доказательство эксплуатации каждого CVE.

## 14. Сравнительная таблица всех исходных находок

**Команды:**

```bash
python scripts/build_lab07_comparison.py
```

**Что я сделал:** Сопоставил исходные срабатывания с текущими результатами и добавил разобранную находку Gitleaks.

**Результат:**

```json
{
  "historical_rows": 87,
  "statuses": {
    "Fixed": 7,
    "Accepted": 76,
    "Excluded": 4
  },
  "tools": {
    "Semgrep": 5,
    "Checkov": 2,
    "OWASP Dependency-Check": 79,
    "Gitleaks": 1
  },
  "sca_requires_review": 11,
  "custom_rule_positive": 1,
  "custom_rule_fixed": 0,
  "gitleaks": "Исходный отчёт: 1 находок; разбор и результат исключения указаны в строках",
  "trufflehog_findings": 0,
  "precommit_verified": true
}
```

Fixed означает исправление, Excluded — обоснованное адресное исключение, Accepted — сохранение на учебном стенде. 11 спорных SCA-записей требуют дополнительного подтверждения, бинарный TP для них не выдумывается. Severity Checkov и Low для учебного примера Gitleaks — явно обозначенная экспертная оценка, а не поле исходного сканера. Положительный контроль собственного правила учитывается отдельно.

| Инструмент | Тип | Что найдено | Severity | TP/FP | Обоснование | Статус |
|---|---|---|---|---|---|---|
| Semgrep | SAST | sast.py-info-version-disclosure — vulnerable-app/app.py:26: Раскрытие версии приложения в ответе. | Low | TP (информационное наблюдение) | Версия действительно присутствовала в HTTP-ответе. Информационное наблюдение само по себе не доказывает возможность эксплуатации; ответ изменён. | Fixed |
| Semgrep | SAST | sast.py-os-system-rce — vulnerable-app/app.py:52: RCE через os.system с данными пользователя. | Critical | TP | В исходном коде вход из HTTP-запроса достигал опасной операции; исправлено в пункте 10. | Fixed |
| Semgrep | SAST | sast.py-arbitrary-file-read — vulnerable-app/app.py:68: Чтение произвольного файла по пути из запроса (LFI/Path Traversal). | Critical | TP | В исходном коде вход из HTTP-запроса достигал опасной операции; исправлено в пункте 10. | Fixed |
| Semgrep | SAST | sast.py-unsafe-pickle-deserialization — vulnerable-app/app.py:79: Небезопасная десериализация через pickle.loads. | Critical | TP | В исходном коде вход из HTTP-запроса достигал опасной операции; исправлено в пункте 10. | Fixed |
| Semgrep | SAST | sast.py-eval-user-input — vulnerable-app/app.py:88: Опасное использование eval на пользовательском вводе. | High | TP | В исходном коде вход из HTTP-запроса достигал опасной операции; исправлено в пункте 10. | Fixed |
| Checkov | SAST / IaC | CKV_DOCKER_2 — vulnerable-app/Dockerfile: Ensure that HEALTHCHECK instructions have been added to container images | Low | TP (ошибка конфигурации) | Отсутствовал HEALTHCHECK | Fixed |
| Checkov | SAST / IaC | CKV_DOCKER_3 — vulnerable-app/Dockerfile: Ensure that a user for the container has been created | Medium | TP (ошибка конфигурации) | Отсутствовал непривилегированный USER | Fixed |
| OWASP Dependency-Check | SCA | CVE-2020-14343 — pyyaml 5.3.1: Выполнение кода при обработке недоверенного YAML через FullLoader/full_load; неполное исправление прежней уязвимости. | Critical | TP (совпадение пакета и версии) | Совпадение пакета/версии по данным сканера; условия эксплуатации в приложении не проверялись. Сохранено на изолированном учебном стенде по условию пункта 13; это не принятие риска для production. | Accepted |
| OWASP Dependency-Check | SCA | CVE-2023-37920 — certifi 2018.4.16: В наборе доверенных корневых сертификатов остаются отозванные из доверия сертификаты e-Tugra. | Critical | TP (совпадение пакета и версии) | Совпадение пакета/версии по данным сканера; условия эксплуатации в приложении не проверялись. Сохранено на изолированном учебном стенде по условию пункта 13; это не принятие риска для production. | Accepted |
| OWASP Dependency-Check | SCA | CVE-2022-23491 — certifi 2018.4.16: В наборе доверенных корневых сертификатов остаются сертификаты TrustCor, исключённые из доверия. | High | TP (совпадение пакета и версии) | Совпадение пакета/версии по данным сканера; условия эксплуатации в приложении не проверялись. Сохранено на изолированном учебном стенде по условию пункта 13; это не принятие риска для production. | Accepted |
| OWASP Dependency-Check | SCA | CVE-2012-5783 — commons-httpclient/commons-httpclient 3.1: Недостаточная проверка имени TLS-сервера в Commons HttpClient 3.x создаёт возможность MITM. | Medium | TP (совпадение пакета и версии) | Совпадение пакета/версии по данным сканера; условия эксплуатации в приложении не проверялись. Сохранено на изолированном учебном стенде по условию пункта 13; это не принятие риска для production. | Accepted |
| OWASP Dependency-Check | SCA | CVE-2020-13956 — commons-httpclient/commons-httpclient 3.1: Неверный разбор authority в URI может направить запрос на другой узел. Применимость к Commons HttpClient 3.1 требует проверки. | Medium | Требует подтверждения | CPE apache:httpclient объединяет разные поколения. Требуется подтвердить наличие затронутого URI-парсера в Commons HttpClient 3.1. Сохранено на изолированном учебном стенде по условию пункта 13; это не принятие риска для production. | Accepted |
| OWASP Dependency-Check | SCA | CVE-2015-3253 — org.codehaus.groovy/groovy-all 2.1.6: Десериализация объекта MethodClosure в Groovy может выполнить недоверенный код или вызвать DoS. | Critical | TP (совпадение пакета и версии) | Совпадение пакета/версии по данным сканера; условия эксплуатации в приложении не проверялись. Сохранено на изолированном учебном стенде по условию пункта 13; это не принятие риска для production. | Accepted |
| OWASP Dependency-Check | SCA | CVE-2016-6814 — org.codehaus.groovy/groovy-all 2.1.6: Обход защиты при стандартной Java-десериализации объектов Groovy; возможны выполнение кода и DoS. | Critical | TP (совпадение пакета и версии) | Совпадение пакета/версии по данным сканера; условия эксплуатации в приложении не проверялись. Сохранено на изолированном учебном стенде по условию пункта 13; это не принятие риска для production. | Accepted |
| OWASP Dependency-Check | SCA | CVE-2020-17521 — org.codehaus.groovy/groovy-all 2.1.6: Создание временных каталогов Groovy может использовать небезопасные права на некоторых ОС. | Medium | TP (совпадение пакета и версии) | Совпадение пакета/версии по данным сканера; условия эксплуатации в приложении не проверялись. Сохранено на изолированном учебном стенде по условию пункта 13; это не принятие риска для production. | Accepted |
| OWASP Dependency-Check | SCA | CVE-2018-1000873 — com.fasterxml.jackson.core/jackson-annotations 2.4.0: DoS при десериализации очень большого значения наносекунд в модуле jackson-modules-java8; компонент сопоставлен ошибочно. | Medium | FP | Совпавший CPE относится к jackson-modules-java8, а проверяемый артефакт — другой модуль. Дефект InstantDeserializer/DurationDeserializer не относится к этому компоненту. | Excluded |
| OWASP Dependency-Check | SCA | CVE-2018-1000873 — com.fasterxml.jackson.core/jackson-core 2.4.6: DoS при десериализации очень большого значения наносекунд в модуле jackson-modules-java8; компонент сопоставлен ошибочно. | Medium | FP | Совпавший CPE относится к jackson-modules-java8, а проверяемый артефакт — другой модуль. Дефект InstantDeserializer/DurationDeserializer не относится к этому компоненту. | Excluded |
| OWASP Dependency-Check | SCA | CVE-2017-15095 — com.fasterxml.jackson.core/jackson-databind 2.4.6: Недостаточный запрет классов при десериализации ObjectMapper.readValue позволяет выполнение кода при соответствующей конфигурации. | Critical | TP (совпадение пакета и версии) | Совпадение пакета/версии по данным сканера; условия эксплуатации в приложении не проверялись. Сохранено на изолированном учебном стенде по условию пункта 13; это не принятие риска для production. | Accepted |
| OWASP Dependency-Check | SCA | CVE-2017-17485 — com.fasterxml.jackson.core/jackson-databind 2.4.6: Неполное исправление десериализации; обход списка запрещённых классов при наличии Spring-гаджетов. | Critical | TP (совпадение пакета и версии) | Совпадение пакета/версии по данным сканера; условия эксплуатации в приложении не проверялись. Сохранено на изолированном учебном стенде по условию пункта 13; это не принятие риска для production. | Accepted |
| OWASP Dependency-Check | SCA | CVE-2017-7525 — com.fasterxml.jackson.core/jackson-databind 2.4.6: Небезопасная десериализация JSON в ObjectMapper.readValue может привести к выполнению кода. | Critical | TP (совпадение пакета и версии) | Совпадение пакета/версии по данным сканера; условия эксплуатации в приложении не проверялись. Сохранено на изолированном учебном стенде по условию пункта 13; это не принятие риска для production. | Accepted |
| OWASP Dependency-Check | SCA | CVE-2018-11307 — com.fasterxml.jackson.core/jackson-databind 2.4.6: Полиморфная десериализация с Default Typing и гаджетами iBatis позволяет утечку содержимого. | Critical | TP (совпадение пакета и версии) | Совпадение пакета/версии по данным сканера; условия эксплуатации в приложении не проверялись. Сохранено на изолированном учебном стенде по условию пункта 13; это не принятие риска для production. | Accepted |
| OWASP Dependency-Check | SCA | CVE-2018-14718 — com.fasterxml.jackson.core/jackson-databind 2.4.6: Недостаточная блокировка гаджета slf4j-ext при полиморфной десериализации; применимость зависит от typing и classpath. | Critical | TP (совпадение пакета и версии) | Совпадение пакета/версии по данным сканера; условия эксплуатации в приложении не проверялись. Сохранено на изолированном учебном стенде по условию пункта 13; это не принятие риска для production. | Accepted |
| OWASP Dependency-Check | SCA | CVE-2018-14719 — com.fasterxml.jackson.core/jackson-databind 2.4.6: Недостаточная блокировка гаджета BlazeDS (blaze-ds-opt/core) при полиморфной десериализации; применимость зависит от typing и classpath. | Critical | TP (совпадение пакета и версии) | Совпадение пакета/версии по данным сканера; условия эксплуатации в приложении не проверялись. Сохранено на изолированном учебном стенде по условию пункта 13; это не принятие риска для production. | Accepted |
| OWASP Dependency-Check | SCA | CVE-2018-7489 — com.fasterxml.jackson.core/jackson-databind 2.4.6: Обход списка запрещённых классов десериализации через c3p0 при наличии необходимых условий. | Critical | TP (совпадение пакета и версии) | Совпадение пакета/версии по данным сканера; условия эксплуатации в приложении не проверялись. Сохранено на изолированном учебном стенде по условию пункта 13; это не принятие риска для production. | Accepted |
| OWASP Dependency-Check | SCA | CVE-2019-14379 — com.fasterxml.jackson.core/jackson-databind 2.4.6: Недостаточная блокировка гаджета Ehcache DefaultTransactionManagerLookup при полиморфной десериализации; применимость зависит от typing и classpath. | Critical | TP (совпадение пакета и версии) | Совпадение пакета/версии по данным сканера; условия эксплуатации в приложении не проверялись. Сохранено на изолированном учебном стенде по условию пункта 13; это не принятие риска для production. | Accepted |
| OWASP Dependency-Check | SCA | CVE-2019-14540 — com.fasterxml.jackson.core/jackson-databind 2.4.6: Недостаточная блокировка гаджета HikariConfig при полиморфной десериализации; применимость зависит от typing и classpath. | Critical | TP (совпадение пакета и версии) | Совпадение пакета/версии по данным сканера; условия эксплуатации в приложении не проверялись. Сохранено на изолированном учебном стенде по условию пункта 13; это не принятие риска для production. | Accepted |
| OWASP Dependency-Check | SCA | CVE-2019-14892 — com.fasterxml.jackson.core/jackson-databind 2.4.6: Полиморфная десериализация через JNDI-классы commons-configuration 1/2 может выполнить код. | Critical | TP (совпадение пакета и версии) | Совпадение пакета/версии по данным сканера; условия эксплуатации в приложении не проверялись. Сохранено на изолированном учебном стенде по условию пункта 13; это не принятие риска для production. | Accepted |
| OWASP Dependency-Check | SCA | CVE-2019-16335 — com.fasterxml.jackson.core/jackson-databind 2.4.6: Недостаточная блокировка гаджета HikariDataSource при полиморфной десериализации; применимость зависит от typing и classpath. | Critical | TP (совпадение пакета и версии) | Совпадение пакета/версии по данным сканера; условия эксплуатации в приложении не проверялись. Сохранено на изолированном учебном стенде по условию пункта 13; это не принятие риска для production. | Accepted |
| OWASP Dependency-Check | SCA | CVE-2019-16942 — com.fasterxml.jackson.core/jackson-databind 2.4.6: Default Typing и гаджеты commons-dbcp позволяют загрузку вредоносного содержимого через доступный RMI-узел. | Critical | TP (совпадение пакета и версии) | Совпадение пакета/версии по данным сканера; условия эксплуатации в приложении не проверялись. Сохранено на изолированном учебном стенде по условию пункта 13; это не принятие риска для production. | Accepted |
| OWASP Dependency-Check | SCA | CVE-2019-16943 — com.fasterxml.jackson.core/jackson-databind 2.4.6: Default Typing и гаджет P6DataSource из p6spy позволяют обращение к вредоносному RMI-узлу. | Critical | TP (совпадение пакета и версии) | Совпадение пакета/версии по данным сканера; условия эксплуатации в приложении не проверялись. Сохранено на изолированном учебном стенде по условию пункта 13; это не принятие риска для production. | Accepted |
| OWASP Dependency-Check | SCA | CVE-2019-17267 — com.fasterxml.jackson.core/jackson-databind 2.4.6: Недостаточная блокировка гаджета EhcacheJtaTransactionManagerLookup при полиморфной десериализации; применимость зависит от typing и classpath. | Critical | TP (совпадение пакета и версии) | Совпадение пакета/версии по данным сканера; условия эксплуатации в приложении не проверялись. Сохранено на изолированном учебном стенде по условию пункта 13; это не принятие риска для production. | Accepted |
| OWASP Dependency-Check | SCA | CVE-2019-17531 — com.fasterxml.jackson.core/jackson-databind 2.4.6: Default Typing и apache-log4j-extra позволяют использовать контролируемый атакующим JNDI-сервис. | Critical | TP (совпадение пакета и версии) | Совпадение пакета/версии по данным сканера; условия эксплуатации в приложении не проверялись. Сохранено на изолированном учебном стенде по условию пункта 13; это не принятие риска для production. | Accepted |
| OWASP Dependency-Check | SCA | CVE-2019-20330 — com.fasterxml.jackson.core/jackson-databind 2.4.6: Недостаточная блокировка гаджета net.sf.ehcache при полиморфной десериализации; применимость зависит от typing и classpath. | Critical | TP (совпадение пакета и версии) | Совпадение пакета/версии по данным сканера; условия эксплуатации в приложении не проверялись. Сохранено на изолированном учебном стенде по условию пункта 13; это не принятие риска для production. | Accepted |
| OWASP Dependency-Check | SCA | CVE-2020-8840 — com.fasterxml.jackson.core/jackson-databind 2.4.6: Недостаточная блокировка гаджета xbean-reflect JndiConverter при полиморфной десериализации; применимость зависит от typing и classpath. | Critical | TP (совпадение пакета и версии) | Совпадение пакета/версии по данным сканера; условия эксплуатации в приложении не проверялись. Сохранено на изолированном учебном стенде по условию пункта 13; это не принятие риска для production. | Accepted |
| OWASP Dependency-Check | SCA | CVE-2020-9546 — com.fasterxml.jackson.core/jackson-databind 2.4.6: Недостаточная блокировка гаджета shaded HikariConfig в Hadoop при полиморфной десериализации; применимость зависит от typing и classpath. | Critical | TP (совпадение пакета и версии) | Совпадение пакета/версии по данным сканера; условия эксплуатации в приложении не проверялись. Сохранено на изолированном учебном стенде по условию пункта 13; это не принятие риска для production. | Accepted |
| OWASP Dependency-Check | SCA | CVE-2020-9547 — com.fasterxml.jackson.core/jackson-databind 2.4.6: Недостаточная блокировка гаджета iBatis JtaTransactionConfig при полиморфной десериализации; применимость зависит от typing и classpath. | Critical | TP (совпадение пакета и версии) | Совпадение пакета/версии по данным сканера; условия эксплуатации в приложении не проверялись. Сохранено на изолированном учебном стенде по условию пункта 13; это не принятие риска для production. | Accepted |
| OWASP Dependency-Check | SCA | CVE-2020-9548 — com.fasterxml.jackson.core/jackson-databind 2.4.6: Недостаточная блокировка гаджета AnterosDBCPConfig при полиморфной десериализации; применимость зависит от typing и classpath. | Critical | TP (совпадение пакета и версии) | Совпадение пакета/версии по данным сканера; условия эксплуатации в приложении не проверялись. Сохранено на изолированном учебном стенде по условию пункта 13; это не принятие риска для production. | Accepted |
| OWASP Dependency-Check | SCA | CVE-2020-10673 — com.fasterxml.jackson.core/jackson-databind 2.4.6: Недостаточная блокировка гаджета Caucho ResourceRef при полиморфной десериализации; применимость зависит от typing и classpath. | High | TP (совпадение пакета и версии) | Совпадение пакета/версии по данным сканера; условия эксплуатации в приложении не проверялись. Сохранено на изолированном учебном стенде по условию пункта 13; это не принятие риска для production. | Accepted |
| OWASP Dependency-Check | SCA | CVE-2020-11112 — com.fasterxml.jackson.core/jackson-databind 2.4.6: Недостаточная блокировка гаджета Commons Proxy RmiProvider при полиморфной десериализации; применимость зависит от typing и classpath. | High | TP (совпадение пакета и версии) | Совпадение пакета/версии по данным сканера; условия эксплуатации в приложении не проверялись. Сохранено на изолированном учебном стенде по условию пункта 13; это не принятие риска для production. | Accepted |
| OWASP Dependency-Check | SCA | CVE-2020-11113 — com.fasterxml.jackson.core/jackson-databind 2.4.6: Недостаточная блокировка гаджета OpenJPA WASRegistryManagedRuntime при полиморфной десериализации; применимость зависит от typing и classpath. | High | TP (совпадение пакета и версии) | Совпадение пакета/версии по данным сканера; условия эксплуатации в приложении не проверялись. Сохранено на изолированном учебном стенде по условию пункта 13; это не принятие риска для production. | Accepted |
| OWASP Dependency-Check | SCA | CVE-2018-5968 — com.fasterxml.jackson.core/jackson-databind 2.4.6: Обход неполного исправления небезопасной десериализации двумя дополнительными гаджетами. | High | TP (совпадение пакета и версии) | Совпадение пакета/версии по данным сканера; условия эксплуатации в приложении не проверялись. Сохранено на изолированном учебном стенде по условию пункта 13; это не принятие риска для production. | Accepted |
| OWASP Dependency-Check | SCA | CVE-2020-10650 — com.fasterxml.jackson.core/jackson-databind 2.4.6: Небезопасная десериализация с JNDI-гаджетами ignite-jta/quartz-core может выполнить код. | High | TP (совпадение пакета и версии) | Совпадение пакета/версии по данным сканера; условия эксплуатации в приложении не проверялись. Сохранено на изолированном учебном стенде по условию пункта 13; это не принятие риска для production. | Accepted |
| OWASP Dependency-Check | SCA | CVE-2020-11619 — com.fasterxml.jackson.core/jackson-databind 2.4.6: Недостаточная блокировка гаджета Spring AOP MethodLocatingFactoryBean при полиморфной десериализации; применимость зависит от typing и classpath. | High | TP (совпадение пакета и версии) | Совпадение пакета/версии по данным сканера; условия эксплуатации в приложении не проверялись. Сохранено на изолированном учебном стенде по условию пункта 13; это не принятие риска для production. | Accepted |
| OWASP Dependency-Check | SCA | CVE-2020-14060 — com.fasterxml.jackson.core/jackson-databind 2.4.6: Недостаточная блокировка гаджета Apache Drill JNDIConnectionPool при полиморфной десериализации; применимость зависит от typing и classpath. | High | TP (совпадение пакета и версии) | Совпадение пакета/версии по данным сканера; условия эксплуатации в приложении не проверялись. Сохранено на изолированном учебном стенде по условию пункта 13; это не принятие риска для production. | Accepted |
| OWASP Dependency-Check | SCA | CVE-2020-14062 — com.fasterxml.jackson.core/jackson-databind 2.4.6: Недостаточная блокировка гаджета Xalan JNDIConnectionPool при полиморфной десериализации; применимость зависит от typing и classpath. | High | TP (совпадение пакета и версии) | Совпадение пакета/версии по данным сканера; условия эксплуатации в приложении не проверялись. Сохранено на изолированном учебном стенде по условию пункта 13; это не принятие риска для production. | Accepted |
| OWASP Dependency-Check | SCA | CVE-2020-24616 — com.fasterxml.jackson.core/jackson-databind 2.4.6: Недостаточная блокировка гаджета AnterosDBCPDataSource при полиморфной десериализации; применимость зависит от typing и classpath. | High | TP (совпадение пакета и версии) | Совпадение пакета/версии по данным сканера; условия эксплуатации в приложении не проверялись. Сохранено на изолированном учебном стенде по условию пункта 13; это не принятие риска для production. | Accepted |
| OWASP Dependency-Check | SCA | CVE-2020-24750 — com.fasterxml.jackson.core/jackson-databind 2.4.6: Недостаточная блокировка гаджета PastDev JndiConfiguration при полиморфной десериализации; применимость зависит от typing и classpath. | High | TP (совпадение пакета и версии) | Совпадение пакета/версии по данным сканера; условия эксплуатации в приложении не проверялись. Сохранено на изолированном учебном стенде по условию пункта 13; это не принятие риска для production. | Accepted |
| OWASP Dependency-Check | SCA | CVE-2020-35490 — com.fasterxml.jackson.core/jackson-databind 2.4.6: Недостаточная блокировка гаджета Commons DBCP2 PerUserPoolDataSource при полиморфной десериализации; применимость зависит от typing и classpath. | High | TP (совпадение пакета и версии) | Совпадение пакета/версии по данным сканера; условия эксплуатации в приложении не проверялись. Сохранено на изолированном учебном стенде по условию пункта 13; это не принятие риска для production. | Accepted |
| OWASP Dependency-Check | SCA | CVE-2020-35491 — com.fasterxml.jackson.core/jackson-databind 2.4.6: Недостаточная блокировка гаджета Commons DBCP2 SharedPoolDataSource при полиморфной десериализации; применимость зависит от typing и classpath. | High | TP (совпадение пакета и версии) | Совпадение пакета/версии по данным сканера; условия эксплуатации в приложении не проверялись. Сохранено на изолированном учебном стенде по условию пункта 13; это не принятие риска для production. | Accepted |
| OWASP Dependency-Check | SCA | CVE-2020-35728 — com.fasterxml.jackson.core/jackson-databind 2.4.6: Недостаточная блокировка гаджета встроенный Xalan JNDIConnectionPool в GlassFish при полиморфной десериализации; применимость зависит от typing и classpath. | High | TP (совпадение пакета и версии) | Совпадение пакета/версии по данным сканера; условия эксплуатации в приложении не проверялись. Сохранено на изолированном учебном стенде по условию пункта 13; это не принятие риска для production. | Accepted |
| OWASP Dependency-Check | SCA | CVE-2020-36179 — com.fasterxml.jackson.core/jackson-databind 2.4.6: Недостаточная блокировка гаджета shaded Commons DBCP DriverAdapterCPDS при полиморфной десериализации; применимость зависит от typing и classpath. | High | TP (совпадение пакета и версии) | Совпадение пакета/версии по данным сканера; условия эксплуатации в приложении не проверялись. Сохранено на изолированном учебном стенде по условию пункта 13; это не принятие риска для production. | Accepted |
| OWASP Dependency-Check | SCA | CVE-2020-36180 — com.fasterxml.jackson.core/jackson-databind 2.4.6: Недостаточная блокировка гаджета Commons DBCP2 DriverAdapterCPDS при полиморфной десериализации; применимость зависит от typing и classpath. | High | TP (совпадение пакета и версии) | Совпадение пакета/версии по данным сканера; условия эксплуатации в приложении не проверялись. Сохранено на изолированном учебном стенде по условию пункта 13; это не принятие риска для production. | Accepted |
| OWASP Dependency-Check | SCA | CVE-2020-36181 — com.fasterxml.jackson.core/jackson-databind 2.4.6: Недостаточная блокировка гаджета Tomcat DBCP DriverAdapterCPDS при полиморфной десериализации; применимость зависит от typing и classpath. | High | TP (совпадение пакета и версии) | Совпадение пакета/версии по данным сканера; условия эксплуатации в приложении не проверялись. Сохранено на изолированном учебном стенде по условию пункта 13; это не принятие риска для production. | Accepted |
| OWASP Dependency-Check | SCA | CVE-2020-36182 — com.fasterxml.jackson.core/jackson-databind 2.4.6: Недостаточная блокировка гаджета Tomcat DBCP2 DriverAdapterCPDS при полиморфной десериализации; применимость зависит от typing и classpath. | High | TP (совпадение пакета и версии) | Совпадение пакета/версии по данным сканера; условия эксплуатации в приложении не проверялись. Сохранено на изолированном учебном стенде по условию пункта 13; это не принятие риска для production. | Accepted |
| OWASP Dependency-Check | SCA | CVE-2020-36183 — com.fasterxml.jackson.core/jackson-databind 2.4.6: Недостаточная блокировка гаджета docx4j JNDIConnectionPool при полиморфной десериализации; применимость зависит от typing и classpath. | High | TP (совпадение пакета и версии) | Совпадение пакета/версии по данным сканера; условия эксплуатации в приложении не проверялись. Сохранено на изолированном учебном стенде по условию пункта 13; это не принятие риска для production. | Accepted |
| OWASP Dependency-Check | SCA | CVE-2020-36184 — com.fasterxml.jackson.core/jackson-databind 2.4.6: Недостаточная блокировка гаджета Tomcat DBCP2 PerUserPoolDataSource при полиморфной десериализации; применимость зависит от typing и classpath. | High | TP (совпадение пакета и версии) | Совпадение пакета/версии по данным сканера; условия эксплуатации в приложении не проверялись. Сохранено на изолированном учебном стенде по условию пункта 13; это не принятие риска для production. | Accepted |
| OWASP Dependency-Check | SCA | CVE-2020-36185 — com.fasterxml.jackson.core/jackson-databind 2.4.6: Недостаточная блокировка гаджета Tomcat DBCP2 SharedPoolDataSource при полиморфной десериализации; применимость зависит от typing и classpath. | High | TP (совпадение пакета и версии) | Совпадение пакета/версии по данным сканера; условия эксплуатации в приложении не проверялись. Сохранено на изолированном учебном стенде по условию пункта 13; это не принятие риска для production. | Accepted |
| OWASP Dependency-Check | SCA | CVE-2020-36186 — com.fasterxml.jackson.core/jackson-databind 2.4.6: Недостаточная блокировка гаджета Tomcat DBCP PerUserPoolDataSource при полиморфной десериализации; применимость зависит от typing и classpath. | High | TP (совпадение пакета и версии) | Совпадение пакета/версии по данным сканера; условия эксплуатации в приложении не проверялись. Сохранено на изолированном учебном стенде по условию пункта 13; это не принятие риска для production. | Accepted |
| OWASP Dependency-Check | SCA | CVE-2020-36187 — com.fasterxml.jackson.core/jackson-databind 2.4.6: Недостаточная блокировка гаджета Tomcat DBCP SharedPoolDataSource при полиморфной десериализации; применимость зависит от typing и classpath. | High | TP (совпадение пакета и версии) | Совпадение пакета/версии по данным сканера; условия эксплуатации в приложении не проверялись. Сохранено на изолированном учебном стенде по условию пункта 13; это не принятие риска для production. | Accepted |
| OWASP Dependency-Check | SCA | CVE-2020-36188 — com.fasterxml.jackson.core/jackson-databind 2.4.6: Недостаточная блокировка гаджета New Relic JNDIConnectionSource при полиморфной десериализации; применимость зависит от typing и classpath. | High | TP (совпадение пакета и версии) | Совпадение пакета/версии по данным сканера; условия эксплуатации в приложении не проверялись. Сохранено на изолированном учебном стенде по условию пункта 13; это не принятие риска для production. | Accepted |
| OWASP Dependency-Check | SCA | CVE-2020-36189 — com.fasterxml.jackson.core/jackson-databind 2.4.6: Недостаточная блокировка гаджета New Relic DriverManagerConnectionSource при полиморфной десериализации; применимость зависит от typing и classpath. | High | TP (совпадение пакета и версии) | Совпадение пакета/версии по данным сканера; условия эксплуатации в приложении не проверялись. Сохранено на изолированном учебном стенде по условию пункта 13; это не принятие риска для production. | Accepted |
| OWASP Dependency-Check | SCA | CVE-2021-20190 — com.fasterxml.jackson.core/jackson-databind 2.4.6: Недостаточная защита взаимодействия serialization gadgets и typing угрожает конфиденциальности, целостности и доступности. | High | TP (совпадение пакета и версии) | Совпадение пакета/версии по данным сканера; условия эксплуатации в приложении не проверялись. Сохранено на изолированном учебном стенде по условию пункта 13; это не принятие риска для production. | Accepted |
| OWASP Dependency-Check | SCA | CVE-2018-12022 — com.fasterxml.jackson.core/jackson-databind 2.4.6: Default Typing с Jodd-db и доступным LDAP-сервисом позволяет обработку вредоносного содержимого. | High | TP (совпадение пакета и версии) | Совпадение пакета/версии по данным сканера; условия эксплуатации в приложении не проверялись. Сохранено на изолированном учебном стенде по условию пункта 13; это не принятие риска для production. | Accepted |
| OWASP Dependency-Check | SCA | CVE-2019-12086 — com.fasterxml.jackson.core/jackson-databind 2.4.6: При Default Typing и mysql-connector-java вредоносный MySQL-сервер может добиться чтения локальных файлов. | High | TP (совпадение пакета и версии) | Совпадение пакета/версии по данным сканера; условия эксплуатации в приложении не проверялись. Сохранено на изолированном учебном стенде по условию пункта 13; это не принятие риска для production. | Accepted |
| OWASP Dependency-Check | SCA | CVE-2019-14439 — com.fasterxml.jackson.core/jackson-databind 2.4.6: Недостаточная блокировка гаджета logback при полиморфной десериализации; применимость зависит от typing и classpath. | High | TP (совпадение пакета и версии) | Совпадение пакета/версии по данным сканера; условия эксплуатации в приложении не проверялись. Сохранено на изолированном учебном стенде по условию пункта 13; это не принятие риска для production. | Accepted |
| OWASP Dependency-Check | SCA | CVE-2020-36518 — com.fasterxml.jackson.core/jackson-databind 2.4.6: Глубоко вложенный JSON может вызвать StackOverflow и отказ в обслуживании. | High | TP (совпадение пакета и версии) | Совпадение пакета/версии по данным сканера; условия эксплуатации в приложении не проверялись. Сохранено на изолированном учебном стенде по условию пункта 13; это не принятие риска для production. | Accepted |
| OWASP Dependency-Check | SCA | CVE-2022-42003 — com.fasterxml.jackson.core/jackson-databind 2.4.6: Глубоко вложенные массивы при UNWRAP_SINGLE_VALUE_ARRAYS приводят к исчерпанию ресурсов. | High | TP (совпадение пакета и версии) | Совпадение пакета/версии по данным сканера; условия эксплуатации в приложении не проверялись. Сохранено на изолированном учебном стенде по условию пункта 13; это не принятие риска для production. | Accepted |
| OWASP Dependency-Check | SCA | CVE-2022-42004 — com.fasterxml.jackson.core/jackson-databind 2.4.6: Глубоко вложенные массивы могут исчерпать ресурсы в BeanDeserializer при определённых настройках. | High | TP (совпадение пакета и версии) | Совпадение пакета/версии по данным сканера; условия эксплуатации в приложении не проверялись. Сохранено на изолированном учебном стенде по условию пункта 13; это не принятие риска для production. | Accepted |
| OWASP Dependency-Check | SCA | CVE-2018-1000873 — com.fasterxml.jackson.core/jackson-databind 2.4.6: DoS при десериализации очень большого значения наносекунд в модуле jackson-modules-java8; компонент сопоставлен ошибочно. | Medium | FP | Совпавший CPE относится к jackson-modules-java8, а проверяемый артефакт — другой модуль. Дефект InstantDeserializer/DurationDeserializer не относится к этому компоненту. | Excluded |
| OWASP Dependency-Check | SCA | CVE-2019-12384 — com.fasterxml.jackson.core/jackson-databind 2.4.6: Недостаточная блокировка logback-core при полиморфной десериализации; последствия зависят от classpath. | Medium | TP (совпадение пакета и версии) | Совпадение пакета/версии по данным сканера; условия эксплуатации в приложении не проверялись. Сохранено на изолированном учебном стенде по условию пункта 13; это не принятие риска для production. | Accepted |
| OWASP Dependency-Check | SCA | CVE-2019-12814 — com.fasterxml.jackson.core/jackson-databind 2.4.6: Default Typing и JDOM 1.x/2.x позволяют чтение произвольных локальных файлов. | Medium | TP (совпадение пакета и версии) | Совпадение пакета/версии по данным сканера; условия эксплуатации в приложении не проверялись. Сохранено на изолированном учебном стенде по условию пункта 13; это не принятие риска для production. | Accepted |
| OWASP Dependency-Check | SCA | CVE-2026-54514 — com.fasterxml.jackson.core/jackson-databind 2.4.6: Десериализация InetSocketAddress вызывает DNS-разрешение недоверенного имени до проверки приложением. | Medium | TP (совпадение пакета и версии) | Совпадение пакета/версии по данным сканера; условия эксплуатации в приложении не проверялись. Сохранено на изолированном учебном стенде по условию пункта 13; это не принятие риска для production. | Accepted |
| OWASP Dependency-Check | SCA | CVE-2023-35116 — com.fasterxml.jackson.core/jackson-databind 2.4.6: DoS при сериализации циклических объектов; поставщик оспаривает применимость как внешне эксплуатируемой CVE. | Medium | Требует подтверждения | Поставщик оспаривает CVE: создание циклической структуры и её сериализация само по себе не доказывают внешнюю атаку. Сохранено на изолированном учебном стенде по условию пункта 13; это не принятие риска для production. | Accepted |
| OWASP Dependency-Check | SCA | CVE-2018-1000805 — paramiko 2.4.1: Обход аутентификации в серверном режиме Paramiko; клиентский режим данной проблемой не затронут. | High | TP (совпадение пакета и версии) | Совпадение пакета/версии по данным сканера; условия эксплуатации в приложении не проверялись. Сохранено на изолированном учебном стенде по условию пункта 13; это не принятие риска для production. | Accepted |
| OWASP Dependency-Check | SCA | CVE-2022-24302 — paramiko 2.4.1: Гонка между созданием файла закрытого ключа и установкой его прав может раскрыть ключ. | Medium | TP (совпадение пакета и версии) | Совпадение пакета/версии по данным сканера; условия эксплуатации в приложении не проверялись. Сохранено на изолированном учебном стенде по условию пункта 13; это не принятие риска для production. | Accepted |
| OWASP Dependency-Check | SCA | CVE-2023-48795 — paramiko 2.4.1: Terrapin: активный MITM может удалить часть SSH-handshake и ослабить согласованные параметры при уязвимых режимах. | Medium | TP (совпадение пакета и версии) | Совпадение пакета/версии по данным сканера; условия эксплуатации в приложении не проверялись. Сохранено на изолированном учебном стенде по условию пункта 13; это не принятие риска для production. | Accepted |
| OWASP Dependency-Check | SCA | CVE-2026-102267 — pyjwt 1.7.1: PyJWKClient следует перенаправлениям JWKS без повторной проверки доверенной границы; возможны утечка заголовков и подмена ключей. | Critical | Требует подтверждения | FP-кандидат: дефект описывает PyJWKClient, который появился в PyJWT 2.0.0, тогда как обнаружена 1.7.1. Подтвердить состав установленного пакета перед исключением. Сохранено на изолированном учебном стенде по условию пункта 13; это не принятие риска для production. | Accepted |
| OWASP Dependency-Check | SCA | CVE-2026-102268 — pyjwt 1.7.1: Нераспознанное представление асимметричного PEM-ключа может быть принято за HMAC-секрет при смешанных алгоритмах. | Critical | Требует подтверждения | Диапазон CPE не имеет нижней границы. Необходимо проверить наличие конкретной затронутой функции и уязвимого поведения в ветке 1.7.1. Сохранено на изолированном учебном стенде по условию пункта 13; это не принятие риска для production. | Accepted |
| OWASP Dependency-Check | SCA | CVE-2022-29217 — pyjwt 1.7.1: Смешение типов ключей и алгоритмов JWT при слишком широком наборе разрешённых алгоритмов может позволить подделку токена. | High | TP (совпадение пакета и версии) | Совпадение пакета/версии по данным сканера; условия эксплуатации в приложении не проверялись. Сохранено на изолированном учебном стенде по условию пункта 13; это не принятие риска для production. | Accepted |
| OWASP Dependency-Check | SCA | CVE-2026-101917 — pyjwt 1.7.1: Неизвестные kid принуждают PyJWKClient многократно обновлять JWKS и усиливают исходящий трафик. | High | Требует подтверждения | FP-кандидат: дефект описывает PyJWKClient, который появился в PyJWT 2.0.0, тогда как обнаружена 1.7.1. Подтвердить состав установленного пакета перед исключением. Сохранено на изолированном учебном стенде по условию пункта 13; это не принятие риска для production. | Accepted |
| OWASP Dependency-Check | SCA | CVE-2026-32597 — pyjwt 1.7.1: Неизвестные обязательные расширения из заголовка crit не отклоняются при проверке JWS. | High | Требует подтверждения | Диапазон CPE не имеет нижней границы. Необходимо проверить наличие конкретной затронутой функции и уязвимого поведения в ветке 1.7.1. Сохранено на изолированном учебном стенде по условию пункта 13; это не принятие риска для production. | Accepted |
| OWASP Dependency-Check | SCA | CVE-2026-48526 — pyjwt 1.7.1: Недостаточная проверка типа JWK-ключа в HMAC позволяет спутать публичный ключ с симметричным секретом. | High | Требует подтверждения | Диапазон CPE не имеет нижней границы. Необходимо проверить наличие конкретной затронутой функции и уязвимого поведения в ветке 1.7.1. Сохранено на изолированном учебном стенде по условию пункта 13; это не принятие риска для production. | Accepted |
| OWASP Dependency-Check | SCA | CVE-2026-102269 — pyjwt 1.7.1: Неканонические символы в Base64URL подписи дают эквивалентные токены с разным текстом и могут обойти отзыв по строке токена. | Medium | Требует подтверждения | Диапазон CPE не имеет нижней границы. Необходимо проверить наличие конкретной затронутой функции и уязвимого поведения в ветке 1.7.1. Сохранено на изолированном учебном стенде по условию пункта 13; это не принятие риска для production. | Accepted |
| OWASP Dependency-Check | SCA | CVE-2026-102270 — pyjwt 1.7.1: Регулярное выражение распознавания PEM может чрезмерно загружать CPU на специально подготовленном вводе. | Medium | Требует подтверждения | Диапазон CPE не имеет нижней границы. Необходимо проверить наличие конкретной затронутой функции и уязвимого поведения в ветке 1.7.1. Сохранено на изолированном учебном стенде по условию пункта 13; это не принятие риска для production. | Accepted |
| OWASP Dependency-Check | SCA | CVE-2026-48522 — pyjwt 1.7.1: PyJWKClient допускает схемы file/FTP/data в источнике JWKS; риск зависит от контроля URL и дополнительных условий приложения. | Medium | Требует подтверждения | FP-кандидат: дефект описывает PyJWKClient, который появился в PyJWT 2.0.0, тогда как обнаружена 1.7.1. Подтвердить состав установленного пакета перед исключением. Сохранено на изолированном учебном стенде по условию пункта 13; это не принятие риска для production. | Accepted |
| OWASP Dependency-Check | SCA | CVE-2026-48524 — pyjwt 1.7.1: Неизвестные kid могут вызывать неограниченные HTTP-запросы к JWKS при сбоях загрузки; эффект зависит от поведения сервера. | Low | Требует подтверждения | FP-кандидат: дефект описывает PyJWKClient, который появился в PyJWT 2.0.0, тогда как обнаружена 1.7.1. Подтвердить состав установленного пакета перед исключением. Сохранено на изолированном учебном стенде по условию пункта 13; это не принятие риска для production. | Accepted |
| Gitleaks | Secret Detection | generic-api-key — README.md:388: Detected a Generic API Key, potentially exposing access to various services and sensitive operations. | Low | FP (учебный пример) | README содержит вымышленное значение для проверки блокировки коммита, а не ключ сервиса. Сопоставление шаблону корректно; относительно действующих секретов это FP. В .gitleaksignore добавлен только fingerprint этого коммита, файла, правила и строки. Повторный скан завершился с кодом 0 и пустым отчётом; исходное срабатывание сохранено. | Excluded |

## 15. Общая самопроверка

**Команды:**

```bash
sudo -v
bash cheat_check_yourself.sh
```

**Что я сделал:** Исправил исходный проверочный скрипт: Semgrep получает корень проекта, Checkov пишет JSON через stdout, Maven использует временный POM и отдельный каталог отчётов, CLI запускается последним. Ненулевой Maven-код допускается только при завершённом анализе, новом непустом отчёте и сообщении о пороге CVSS.

**Результат:**

Самопроверка завершилась успешно: passed=true, Semgrep 0, Checkov 0, SCA 76; подтверждение: [evidence/15-selfcheck/run-20261201-174738-wf8lmkme/verification.json](https://github.com/SkyFall-77/lab07/blob/develop/evidence/15-selfcheck/run-20261201-174738-wf8lmkme/verification.json). Последняя итоговая проверка после Secret Detection: [evidence/21-secrets/final-verification.json](https://github.com/SkyFall-77/lab07/blob/develop/evidence/21-secrets/final-verification.json).

## 16. Коммиты и удалённый репозиторий

**Команды:**

```bash
git status --short --branch
git push -u origin main
git push -u origin develop
```

**Что я сделал:** Сохранял изменения в develop и отправил обе ветки в SkyFall-77/lab07. Исходные отчёты включил в Git для воспроизводимости сравнения.

**Результат:**

Репозиторий: https://github.com/SkyFall-77/lab07/tree/develop. Коммиты по шагам видны в [истории develop](https://github.com/SkyFall-77/lab07/commits/develop/). Среди них 0b8f714 — самопроверка; c934a89 — baseline-отчёты; 23bbf3d — хук; d8b5b57 — результаты Secret Detection. Секреты из окружения в файлы отчёта не выгружались.

## 17. Gitleaks: история Git

**Команды:**

```bash
gitleaks version
gitleaks detect --source . --log-opts="--all" --redact=100 --report-format json --report-path gitleaks-report.json
```

**Что я сделал:** Установил Gitleaks 8.30.1 из официального архива с проверкой SHA-256 и просканировал все ветки.

**Результат:**

Проверено 12 коммитов и около 7,93 MB. Код 1 соответствует найденному совпадению generic-api-key в README.md:388, коммит 698bcf5238aa853181cac50f26c4f1a25dec1ffa. Контекст git show подтвердил, что это тестовый токен для демонстрации хука, а не действующий ключ сервиса. Исходный результат сохранён в [gitleaks-report.json](https://github.com/SkyFall-77/lab07/blob/develop/gitleaks-report.json). После точного fingerprint-исключения проверено 13 коммитов, получено 0 находок и код 0. [.gitleaksignore](https://github.com/SkyFall-77/lab07/blob/develop/.gitleaksignore); [evidence/17-gitleaks/report-after-fp.json](https://github.com/SkyFall-77/lab07/blob/develop/evidence/17-gitleaks/report-after-fp.json). Правило целиком не отключалось.

## 18. Ручной поиск hardcoded-секретов

**Команды:**

```bash
rg -n 'DB_PASSWORD|password:|jwt_secret:' evidence/18-manual/app-before.txt evidence/18-manual/config-before.txt
```

**Что я сделал:** Просмотрел исходные версии app.py/config.yaml из Git, поскольку активные файлы уже исправлены. Сопоставил найденные присваивания с отчётом Gitleaks.

**Результат:**

| Исходное место | Значение | Результат Gitleaks |
|---|---|---|
| app.py:13, DB_PASSWORD | SuperSecret123 | Не обнаружено |
| config.yaml:19, database.password | SuperSecret123 | Не обнаружено |
| config.yaml:26, default_admin_password | Admin123! | Не обнаружено |
| config.yaml:27, jwt_secret | very-weak-jwt-secret | Не обнаружено |

Всего 4 вхождения и 3 разных значения. Для generic-api-key порог энтропии 3,5: SuperSecret123 ≈3,18; very-weak-jwt-secret ≈3,38 и подходит под allowlist букв с разделителями; Admin123! имеет длину 9 при минимуме 10 в шаблоне. Если такие значения реально используются, доступ к исходникам раскрывает их, а слабый JWT-секрет может позволить подделку подписей. В исходной демонстрации фактическое использование не доказано: SQLite не использует эти DB-реквизиты, YAML не загружается. [evidence/18-manual/hardcoded-secrets.txt](https://github.com/SkyFall-77/lab07/blob/develop/evidence/18-manual/hardcoded-secrets.txt).

## 19. TruffleHog v3 и сравнение с Gitleaks

**Команды:**

```bash
sudo docker run --rm -v "$PWD:/pwd:ro" trufflesecurity/trufflehog:latest git file:///pwd --branch develop --no-verification --no-update --fail-on-scan-errors --json
```

**Что я сделал:** Запустил TruffleHog через Docker. Для воспроизводимости сохранил фактический image ID и версию; вывод JSONL и служебный лог разделены.

**Результат:**

TruffleHog 3.100.1: 1239 chunks, 7931618 bytes, 0 совпадений; скан завершён с кодом 0. Gitleaks на исходной истории нашёл больше — 1 против 0, однако его единственный результат оказался учебным примером. Оба инструмента пропустили простые присваивания приложения. Пустой JSONL здесь сопоставлен с логом завершённого непустого сканирования, а не принят за успех сам по себе. --no-verification отключает запросы к API: действительность ключей этим запуском не устанавливалась. [evidence/19-trufflehog/summary.json](https://github.com/SkyFall-77/lab07/blob/develop/evidence/19-trufflehog/summary.json); [evidence/19-trufflehog/scan.log](https://github.com/SkyFall-77/lab07/blob/develop/evidence/19-trufflehog/scan.log).

## 20. Pre-commit hook и блокировка коммита

**Команды:**

```bash
pre-commit install --install-hooks
python scripts/verify_lab07_precommit.py
```

**Что я сделал:** Установил pre-commit 4.7.0 через pipx. Закрепил Gitleaks v8.30.1, id gitleaks и language: system для уже установленного бинарника. Создал случайное нерабочее тестовое значение и выполнил настоящий git commit.

**Результат:**

```json
{
  "passed": true,
  "commit_exit_code": 1,
  "head_before": "23bbf3d641bb91aae0e1f2a70c6ec59a39d67a3a",
  "head_after": "23bbf3d641bb91aae0e1f2a70c6ec59a39d67a3a",
  "head_unchanged": true,
  "detector": "generic-api-key",
  "test_file_reported": true,
  "hook_failed": true,
  "test_file_removed": true,
  "generated_test_value_length": 64,
  "generated_test_value_entropy": 3.8988
}
```

В логе generic-api-key, test_secret.py:1 и Failed. Хук пропустил обычный коммит настройки и заблокировал тестовый. [.pre-commit-config.yaml](https://github.com/SkyFall-77/lab07/blob/develop/.pre-commit-config.yaml); [evidence/20-precommit/blocked-commit.log](https://github.com/SkyFall-77/lab07/blob/develop/evidence/20-precommit/blocked-commit.log).

## 21. Результаты Secret Detection, подходы и действия при утечке

### Найденные значения и сравнение

Я сравнил сканеры на исходной истории лабораторной и сверил результаты с ручным просмотром app.py/config.yaml.

| Инструмент/проверка | Результат |
|---|---|
| Gitleaks 8.30.1, исходная история | 1 совпадение generic-api-key, README.md:388; учебный пример, FP |
| Gitleaks после точного исключения | 0 совпадений; код завершения 0 |
| TruffleHog 3.100.1 | 0 совпадений; 1239 chunks, 7931618 bytes; verification отключена |
| Ручной поиск | 4 вхождения, 3 разных учебных значения |
| Pre-commit | Тестовый коммит заблокирован, HEAD не изменился, файл удалён |

Gitleaks нашёл больше совпадений (1 против 0), однако это учебная строка документации, а не подтверждённая утечка действующего ключа. По одному репозиторию нельзя делать вывод об общей полноте инструментов. Четыре присваивания приложения сканеры не отметили; это ограничение покрытия стандартных правил. Фактическое использование этих значений не доказано: исходное приложение использует SQLite и не загружает YAML.

| Исходное место | Имя |
|---|---|
| vulnerable-app/app.py:13 | DB_PASSWORD |
| vulnerable-app/config.yaml:19 | password |
| vulnerable-app/config.yaml:26 | default_admin_password |
| vulnerable-app/config.yaml:27 | jwt_secret |

Значения и исходные строки сохранены в evidence/18-manual. В исправленном приложении эти неиспользуемые присваивания удалены. Наше собственное правило Semgrep давало 1 срабатывание на исходном app.py и 0 на исправленном.

### Разница подходов

Gitleaks сопоставляет текст с регулярными выражениями и применяет дополнительные условия: длину, энтропию и allowlist. У generic-api-key версии 8.30.1 порог энтропии 3,5. У SuperSecret123 энтропия около 3,18; Admin123! имеет длину 9 при минимуме 10 в шаблоне; very-weak-jwt-secret имеет энтропию около 3,38 и подходит под allowlist буквенных строк с разделителями. Тестовое значение README проходило фильтры. Это не оценка стойкости пароля и не гарантия обнаружения всех секретов.

TruffleHog v3 использует детекторы форматов конкретных сервисов и умеет проверять найденные ключи запросами к API. В моём запуске --no-verification отключал такие запросы: отсутствие результатов относится к детектированию, а не к успешной проверке недействительности всех ключей. Для произвольных password/secret-присваиваний могут требоваться дополнительные правила. Нулевой результат обоих сканеров не заменяет ручной просмотр.

### Как работает pre-commit

Я закрепил Gitleaks v8.30.1 в .pre-commit-config.yaml и установил хук. При git commit он проверяет staged-изменения и возвращает ошибку, если находит совпадение. В проверке из пункта 20 обнаружено generic-api-key в test_secret.py:1, git commit вернул 1, HEAD до и после совпал, тестовый файл удалён из индекса и с диска. Доказательство: evidence/20-precommit/verification.json и blocked-commit.log. Локальный хук можно обойти, он не перепроверяет автоматически всю историю и не устанавливается сам у других участников; поэтому для команды нужна также проверка в CI/на сервере.

### Что я сделаю при утечке действующего секрета

1. Сначала отзову или сменю раскрытый ключ/пароль, обновлю использующие его приложения. Удаление строки из Git само по себе не прекращает доступ по ключу.
2. Определю область воздействия: сервис, права ключа, момент публикации, журналы использования и возможные действия посторонних.
3. Удалю секрет из текущих файлов и перенесу получение значения в переменную окружения или хранилище секретов.
4. При необходимости согласованно очищу историю через git-filter-repo и обработаю копии, форки, артефакты и кэши. Переписывание истории не гарантирует удаление чужих копий и не заменяет ротацию. В учебной работе история не переписывалась.
5. Повторно проверю результат и добавлю подходящие правила, pre-commit и CI-проверки, чтобы предотвратить повторение.

### Источники и подтверждения

- [Задание лабораторной](https://course.geminishkv.tech/labs/basic/lab07/)
- [Gitleaks v8.30.1: стандартные правила](https://raw.githubusercontent.com/gitleaks/gitleaks/v8.30.1/config/gitleaks.toml)
- [TruffleHog: детекторы и проверка ключей](https://github.com/trufflesecurity/trufflehog)
- [GitHub: удаление чувствительных данных](https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/removing-sensitive-data-from-a-repository)

Исходный gitleaks-report.json не изменялся. Повторный результат находится в evidence/17-gitleaks/report-after-fp.json; точное исключение — в .gitleaksignore. Низкая Severity для примера Gitleaks в сравнительной таблице — учебная экспертная оценка: сам JSON сканера её не задаёт.

## 22. Отчёт gist

**Команды:**

```bash
python3 scripts/build_lab07_final_report.py
python3 scripts/publish_lab07_report.py
```

**Что я сделал:** Собрал отчёт от первого лица по пунктам 1–23. Включил команды, объяснения, измеренные результаты, все исходные CVE и сравнительную таблицу. Старый lab07_report.md не перезаписывал.

**Результат:**

Я опубликовал отчёт: [https://gist.github.com/SkyFall-77/bf3600c2c9ae969fd5ef54e5f1157116](https://gist.github.com/SkyFall-77/bf3600c2c9ae969fd5ef54e5f1157116). Содержимое gist синхронизируется с файлом lab07_report_final.md.

## 23. Деактивация окружения и остановка стенда

**Команды:**

```bash
deactivate
bash scripts/cleanup_lab07.sh
python3 scripts/build_lab07_final_report.py
python3 scripts/publish_lab07_report.py --update-only
```

**Что я сделал:** Предусмотрел удаление только venv этой лабораторной, docker compose down и docker system prune -f из задания. Проверки SAST/SCA и их отчёты сохраняются до очистки; ключ NVD не выгружается в файлы.

**Результат:**

Очистка ещё не подтверждена и в этом отчёте не выдаётся за выполненную. После публикации gist необходимо деактивировать venv и запустить скрипт очистки. Он сохранит действительный результат в evidence/23-cleanup/verification.json; затем отчёт и тот же gist обновляются.

## Подтверждающие файлы и ограничения

Исходные и итоговые JSON находятся в evidence/, sast/ и sca/. При переносе файлов пути внутри сырых отчётов могут указывать на /home/kali/appsec/lab07 — это пути фактического запуска. Семантическое совпадение зависимости с CVE не равно доказанной эксплуатации; 11 SCA-записей сохранены для дополнительной проверки. Все четыре Excluded имеют обоснование; отсутствие находок относится к выбранным правилам и источникам данных.

[Semgrep](https://semgrep.dev/docs/) · [Checkov](https://www.checkov.io/) · [Dependency-Check](https://dependency-check.github.io/DependencyCheck/) · [Gitleaks](https://github.com/gitleaks/gitleaks) · [TruffleHog](https://github.com/trufflesecurity/trufflehog)
