<!-- generated — do not edit here; source: frontend/app/docs/api-gateway/content.md -->

# Документация API Gateway

`api-gateway` — реверс-прокси и API-шлюз с JWT-аутентификацией по маршрутам, ролевым доступом, рейт-лимитингом, service discovery по labels контейнеров и публикацией событий. Исходный код — [sarnas-it/api-gateway](https://github.com/sarnas-it/api-gateway).

Документация состоит из четырёх частей. Начните с быстрого старта, если хотите поднять шлюз за пять минут; загляните в справочник, когда нужно понять конкретное поле; выберите сценарий, если решаете прикладную задачу; откройте дашборд, чтобы посмотреть на шлюз вживую.

- [Быстрый старт](/docs/api-gateway/quickstart) — минимальный конфиг, локальный запуск и Docker, проверка и первые шаги.
- [Конфигурация](/docs/api-gateway/configuration) — полный справочник по всем секциям и полям, которые читает код.
- [Сценарии](/docs/api-gateway/scenarios) — готовые рецепты: JWT и RBAC, аудит, CORS, ACME, discovery, взвешенная балансировка и другое.
- [Дашборд](/docs/api-gateway/dashboard) — отдельный read-only обзор: маршруты, таргеты, discovery, конфигурация и метрики.

## Что умеет шлюз

- Маршрутизация по префиксу пути и по `Host` (включая wildcard `*.example.com`).
- JWT-аутентификация и ролевой доступ на уровне отдельного маршрута.
- Рейт-лимитинг: per-route (token bucket на IP) и глобальный.
- Health checks таргетов и circuit breaker на ошибках транспорта.
- Взвешенная балансировка нескольких таргетов одного маршрута.
- CORS, Basic Auth, проброс claims в заголовки, HMAC-подпись запросов.
- Отпечаток TLS-клиента (JA4/JA3) в заголовках — модуль [fingerprint](fingerprint.md), TCP и HTTP/3; собирается в отдельном релизе `api-gateway-fp`.
- Раздача статики и SPA с fallback на `index.html`.
- Service discovery Docker/Podman по labels с аварийным фолбэком в файл состояния.
- Вебхуки и NATS: события `on_request`/`on_response`, батчинг, backpressure.
- Автоматический TLS (Let's Encrypt: HTTP-01/TLS-ALPN-01 и DNS-01 для wildcard), метрики и трейсинг (OpenTelemetry).

## Как читать справочник

Значения по умолчанию действуют, когда поле не задано в YAML. Поведение, которое легко понять неправильно (например, `max_request_body_size: 0` или семантика `weight`), отмечено в тексте и в сценариях. Все примеры конфигов можно копировать и запускать.
