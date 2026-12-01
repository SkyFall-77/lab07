# Пункт 20 — pre-commit hook с Gitleaks

Пункты 17–19 измерены до установки хука на истории до c934a89:

| Проверка | Результат |
|---|---|
| Gitleaks 8.30.1 | 12 коммитов, одно совпадение generic-api-key в README.md:388 |
| Ручной поиск в исходной версии | Четыре вхождения, три разных учебных значения |
| TruffleHog 3.100.1 | 1239 chunks, 7931618 bytes, 0 совпадений; verification отключена |

В README найден тестовый токен для демонстрации pre-commit, а не действующий ключ сервиса. В отношении реальных утечек это FP; шаблон Gitleaks при этом сработал корректно. Четыре учебных присваивания в исходных app.py/config.yaml сканерами не отмечены. По этому запуску нельзя ранжировать общую точность инструментов.

## Установка

```bash
cd ~/appsec/lab07
unzip -o ~/Downloads/lab07_step20.zip -d ~/appsec/lab07

command -v pre-commit >/dev/null 2>&1 || pipx install pre-commit
pre-commit --version
gitleaks version

pre-commit validate-config
pre-commit install --install-hooks

git add .pre-commit-config.yaml
git commit -m "Configure Gitleaks pre-commit hook"
```

В конфигурации сохранены официальный репозиторий, rev v8.30.1 и id gitleaks из задания. Дополнительно указано language: system: используется уже установленный Gitleaks 8.30.1. Установка pre-commit через pipx сохраняет работоспособность хука после удаления учебного venv в пункте 23. Готовый хук клонируется из закреплённого upstream-тега.

Перед запуском проверки индекс должен быть пуст. Скрипт откажется работать, если есть другие staged-файлы, существующий test_secret.py или прежний verification.json. Он не добавляет весь каталог в Git и не меняет чужие staged-изменения.

## Проверка блокировки

```bash
python scripts/verify_lab07_precommit.py
```

Создаётся test_secret.py с заведомо нерабочим случайным значением API_TOKEN. Значение генерируется при запуске, а не хранится в скрипте. Выполняется настоящий git commit. Успех фиксируется только если:

1. коммит возвращает ненулевой код;
2. в логе есть generic-api-key и test_secret.py, а хук обозначен как Failed;
3. HEAD до и после совпадает;
4. тестовый файл удалён из индекса и с диска.

Произвольная ошибка pre-commit или Git не выдаётся за обнаружение секрета. В evidence/20-precommit сохраняются blocked-commit.log и verification.json. До реального запуска на Kali успешный результат пункта 20 не заявляется.

После passed=true:

```bash
git add scripts/verify_lab07_precommit.py README_step20.md \
    evidence/20-precommit/blocked-commit.log \
    evidence/20-precommit/verification.json
git commit -m "Verify Gitleaks blocks a test secret commit"
git push origin develop
```

Сравнительная таблица пункта 14 пока содержит Gitleaks как Pending: подтверждённый разбор README и окончательный статус будут внесены при оформлении следующих пунктов. Исходный gitleaks-report.json с одним срабатыванием сохраняется как результат измерения.
