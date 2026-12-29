# zero-cookie-analytics

Лёгкий self-hosted сервис веб-аналитики без cookies, без сторонних рекламных трекеров и без хранения сырых IP-адресов. Написан на стандартной библиотеке Python + SQLite (WAL) и `~1,5 КБ` чистого JS.

Спроектирован для сайтов и малого бизнеса в РФ, которым нужна понятная статистика без баннеров cookies и без трансграничной передачи данных по **152-ФЗ**.

## Ключевые особенности

- **0 сторонних зависимостей:** работает на чистом Python 3.10+ и SQLite (`WAL`-режим).
- **Без cookies и без сырых IP:** уникальный визит считается через суточный солёный SHA-256 хэш, который не позволяет восстановить IP-адрес.
- **Фильтр ботов и пассивных заходов:** отсекает headless/поисковых ботов по `User-Agent` и `navigator.webdriver`, а также помечает пассивные визиты без единого действия (`is_passive`).
- **Разбор ОС и встроенных браузеров:** определяет `Windows`, `macOS`, `iOS`, `Android`, `Linux`, а также встроенные WebView `Telegram`, `VK`, `WhatsApp`, `Яндекс`, `Chrome`, `Safari`, `Firefox`.
- **Безопасность (InfoSec):** rate-limiting по `X-Real-IP`, ограничение размера тела запроса (`HTTP 413`), готовый пример `Caddyfile.example` со строгим CSP.

## Быстрый запуск

```bash
export ANALYTICS_SALT="replace-with-random-secret"
python3 server.py
```

Подключите `tracker.js` на сайт:

```html
<script src="/tracker.js" defer></script>
```

Посмотрите сводную статистику:

```bash
curl http://127.0.0.1:8090/api/stats
```

## Автор

**Коньяков Матвей Андреевич** · [mkonyakov.ru](https://mkonyakov.ru/) · Telegram [@mkonyakov](https://t.me/mkonyakov) · Habr [@mkonyakov_habr](https://habr.com/ru/users/mkonyakov_habr/)

## Лицензия

MIT
