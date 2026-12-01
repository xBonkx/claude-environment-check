# Проверки и первоисточники

Публичные репозитории GitHub, исходный код и документация сопровождающих проектов проверены 30.11.2026. Настольная версия Windows и локальная веб-страница используют общий сканер Go. Встроенный справочник можно фильтровать по названию проверки.

| Поисковые термины | Источник | Использование в программе |
| --- | --- | --- |
| blackbox_exporter httptrace TLS expiry | [HTTP-пробы Prometheus](https://github.com/prometheus/blackbox_exporter/blob/master/prober/http.go) | Фиксация DNS, подключения, TLS, времени до первого байта и даты истечения сертификата |
| probe-cli step by step network observations | [Дизайн наблюдений OONI](https://github.com/ooni/probe-cli/blob/master/docs/design/dd-003-step-by-step.md) | Независимое сохранение результатов каждого этапа с разделением маршрутов и семейств адресов |
| WinHTTP PAC WPAD proxy resolver | [Разрешение системного прокси Microsoft](https://github.com/microsoft/os-proxy-resolver) | Разделение статических настроек, автоматического обнаружения и выбора прокси для конкретной цели |
| go-get-proxied WinHTTP | [Обёртка WinHTTP от Rapid7](https://github.com/rapid7/go-get-proxied/blob/master/winhttp/winhttp.go) | Справочник по чтению настроек текущего пользователя Windows |
| anthropic-sdk-go error Retry-After | [Официальный SDK Anthropic для Go](https://github.com/anthropics/anthropic-sdk-go) | Распознавание структурированных ошибок и сохранение информации о повторе |
| HAR sanitizer credentials query | [Google HAR Sanitizer](https://github.com/google/har-sanitizer) | Проверка очистки учётных данных, параметров запросов и идентификаторов при экспорте |

[Официальная документация ошибок API](https://platform.claude.com/docs/en/api/errors) используется для пояснения ответов сервиса. [Официальная инструкция по предупреждениям и обжалованию](https://support.claude.com/en/articles/8241253-safeguards-warnings-and-appeals) используется для импортированных уведомлений о блокировке или приостановке. Регион, часовой пояс, состояние входа в аккаунт и сетевой ответ описываются отдельно.
