# 11. Обоснование false positive и критерий подтверждения исключения

Я выбрал результат Dependency-Check для CVE-2018-1000873. Дефект относится к модулю jackson-modules-java8 и его десериализаторам времени, а сканер приписал его jackson-annotations 2.4.0, jackson-core 2.4.6 и jackson-databind 2.4.6. Это ошибка идентификации компонента по CPE, а не исправленная уязвимость этих трёх артефактов.

Обоснование подтверждается исходными PURL и совпавшим CPE в dependency-check-report.json и разделом Java 8 в [описании выпуска Jackson 2.9.8](https://github.com/FasterXML/jackson/wiki/Jackson-Release-2.9.8).

Исключения задаются в sca/lab07-fp-suppression.xml отдельной парой packageUrl/cve для каждого артефакта и точной версии. Другие CVE этих же библиотек остаются в области анализа. [Документация Dependency-Check](https://dependency-check.github.io/DependencyCheck/general/suppression.html) предусматривает такие адресные исключения.

Исходный отчёт сохраняется в evidence/11-fp/dependency-check-before.json. Подтверждением выполнения является новый отчёт после повторного CLI-сканирования и evidence/11-fp/comparison.json с passed=true. Сравнение должно показать удаление только трёх обоснованных пар и сохранение остальных находок и состава компонентов. До фактического повторного запуска значения «79 → 76 пар, 77 → 76 уникальных CVE» являются ожидаемыми, а не измеренными результатами.
