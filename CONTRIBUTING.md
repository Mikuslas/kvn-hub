**[English](#english)** | **[Русский](#русский)**

<a id="english"></a>

# Contributing

Thanks for your interest in KVN-HUB!

This is a **personal project** maintained in spare time. Pull requests and issues are reviewed as time permits and may be declined.

## Before you start

- For anything bigger than a typo, please **open an issue first** so we can discuss the approach.
- Keep PRs **small and focused**.
- Contributions for **new VPN types** are especially welcome. Look at the existing drivers in [`panel/drivers/`](panel/drivers/) and the base driver there; see also [docs/DRIVERS.md](docs/DRIVERS.md).

## What not to include

Please never include:

- personal data
- client or company names
- real hostnames or IP addresses
- credentials, VPN profiles, certificates, or secrets
- private binaries

Optionally, maintainers can keep a local `.private-terms` file (gitignored; one term per line) so tests check that those strings do not appear in the tree.

## Docs

If you change documentation, keep [`README.md`](README.md) and [`README.ru.md`](README.ru.md) in sync.

## License

By contributing, you agree that your work is licensed under this repository’s [MIT License](LICENSE).

---

<a id="русский"></a>

# Участие в разработке

Спасибо за интерес к KVN-HUB!

Это **личный проект**, который развивается в свободное время. Pull request’ы и issues рассматриваются по возможности и могут быть отклонены.

## Перед началом

- Если правка больше опечатки, пожалуйста, **сначала откройте issue**, чтобы обсудить подход.
- Держите PR **небольшими и сфокусированными**.
- Особенно приветствуются вклады с **новыми типами VPN**. Смотрите существующие драйверы в [`panel/drivers/`](panel/drivers/) и базовый драйвер там же; также см. [docs/DRIVERS.md](docs/DRIVERS.md).

## Что не включать

Пожалуйста, никогда не включайте:

- персональные данные
- названия клиентов или компаний
- реальные имена хостов или IP-адреса
- учётные данные, VPN-профили, сертификаты или секреты
- приватные бинарники

По желанию мейнтейнеры могут держать локальный файл `.private-terms` (в gitignore; по одному термину на строку), чтобы тесты проверяли отсутствие этих строк в дереве.

## Документация

Если меняете документацию, держите [`README.md`](README.md) и [`README.ru.md`](README.ru.md) синхронными.

## Лицензия

Участвуя в проекте, вы соглашаетесь, что ваш вклад лицензируется на условиях [лицензии MIT](LICENSE) этого репозитория.
