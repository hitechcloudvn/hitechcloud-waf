<p align="center"><img src="docs/presentation/images/banner-en.png" alt="HiTechCloud WAF: A web application firewall you can offer to customers, with resellers, plans and a full REST API"></p>

# HiTechCloud WAF

**English** · [Tiếng Việt](README.vi.md)

HiTechCloud WAF sits in front of websites and stops attacks before they reach the origin server. It is built as a service: the platform manages resellers, resellers manage customers, and customers protect their own sites. The detection engine, the gateway and the API are written in Rust. The web interface uses only the public REST API, so everything on screen can be automated.

**Showcase**: [features, flow, components](docs/presentation/SHOWCASE.md) · **Overview deck**: [PowerPoint](docs/presentation/hitechcloud-waf-en.pptx), [PDF](docs/presentation/hitechcloud-waf-en.pdf)

<p align="center"><img src="docs/presentation/images/features-en.png" alt="What it does: Attack detection; Traffic control; TLS and domains; Reports; Alerts; Resale"></p>

<p align="center">
<img src="docs/presentation/images/shot-overview.png" width="32%" alt="Overview of the last 24 hours, simulated traffic">
<img src="docs/presentation/images/shot-events.png" width="32%" alt="One blocked request and the rule behind it">
<img src="docs/presentation/images/shot-website.png" width="32%" alt="Sample websites: two blocking, one monitoring only">
</p>

## How it works

<p align="center"><img src="docs/presentation/images/flow-en.png" alt="Request hits the gateway → Lists and limits → Engine inspects → Decision → Event is recorded"></p>

## Overview

```
Visitor ──► waf-gateway ──► origin server
                │ ▲
         events │ │ configuration
                ▼ │
              waf-api ◄── web interface, apps, REST API
                │
            PostgreSQL
```

| Part | Role |
|---|---|
| `crates/waf-engine` | Attack detection: SQLi, XSS, command injection, path traversal, SSRF, XXE, SSTI, NoSQL, webshells, scanning |
| `crates/waf-gateway` | Reverse proxy on Pingora: TLS, HTTP/2, blocking, browser challenge, rate limits, bots, maintenance page |
| `crates/waf-api` | REST API, roles, ACME, alerts, reports; also serves the web interface |
| `web` | Admin interface (React) |
| `app` | Windows, macOS, Linux, Android and iOS apps (Tauri) and HarmonyOS app (ArkTS) |

The gateway keeps running on its saved configuration when it loses contact with `waf-api`.

## Install

You need Docker and a domain with HTTPS for the admin site.

```bash
cp .env.example .env
```

Fill in `.env`, then run:

```bash
docker compose up -d --build
```

Get the link that sets the password of the first admin account:

```bash
docker compose logs api | grep activate
```

Put an HTTPS reverse proxy in front of port 8080. Sign in, open the **Gateway** page, create a gateway and copy its token into `WAF_NODE_TOKEN`. Then:

```bash
docker compose --profile gateway up -d
```

To add a gateway on another machine, run `waf-gateway` with `WAF_CONTROL_URL` set to the HTTPS address of `waf-api` and a token of its own.

`WAF_SECRET_KEY` encrypts the TLS private keys and the two-factor secrets. Back it up separately from the database. If the key is lost, that data cannot be read again.

Environment variables are explained in `.env.example` and by `waf-api --help` and `waf-gateway --help`.

## REST API

Interactive documentation is at `/docs`. The OpenAPI 3.1 description is at `/api/openapi.json` and in [docs/openapi.json](docs/openapi.json). The web interface uses only this API, so every action on screen can be automated.

Create a key on the **Khoá API** (API keys) page and grant only the rights you need.

```bash
export WAF=https://waf.example.vn/api/v1 KEY=hwaf_...
```

Add a website:

```bash
curl -s "$WAF/sites" -H "Authorization: Bearer $KEY" -H 'Content-Type: application/json' \
  -d '{"name":"Shop","domains":["shop.example.vn"],"upstreams":[{"host":"203.0.113.10","port":443,"tls":true}]}'
```

Turn on the maintenance page. Fields you send inside `policy` take the new value and fields you leave out go back to their defaults, so read the current `policy` first and change that:

```bash
curl -s "$WAF/sites/$ID" -H "Authorization: Bearer $KEY" | jq '{policy: (.policy | .maintenance.enabled = true)}' \
  | curl -s -X PATCH "$WAF/sites/$ID" -H "Authorization: Bearer $KEY" -H 'Content-Type: application/json' -d @-
```

| Task | Path |
|---|---|
| Mark a false alarm | `POST /events/{id}/exception` |
| Profile of one IP | `GET /ips/{ip}` |
| Apply a ready-made rule set | `GET /rule-templates`, `POST /sites/{id}/templates/{key}` |
| Monthly usage | `GET /reports/usage?month=2026-12` |
| CSV export | `GET /events/export`, `GET /reports/usage/export` |
| Bad IP sources | `/threat-feeds` |
| Alert channels | `/webhooks` with `kind` set to `json`, `telegram`, `slack`, `discord` or `email` |

Errors follow RFC 9457 and the `code` field is stable for programs. Resources outside your scope return 404. A client that cannot send `PATCH` can use `POST` with `X-HTTP-Method-Override: PATCH`.

## Apps

Installers are in Releases. On first start, enter the address of the admin site. The native part of the app keeps the sign-in token, and JavaScript cannot read it.

Wide distribution needs the company's own certificates:

| Platform | Required | Without it |
|---|---|---|
| Windows | Code signing certificate | SmartScreen warns during installation |
| macOS | Apple Developer ID and notarisation | Gatekeeper blocks the app until the user allows it by hand |
| iOS | Apple Developer | Simulator build only |
| Android | Keystore, stored in the `ANDROID_*` secrets | Temporary signature: the old version must be removed before an upgrade, no Google Play |
| HarmonyOS | AppGallery account and DevEco Studio | The `.hap` file is unsigned and cannot be installed on a real device |

## Development

You need Rust, Node 22 and PostgreSQL 16.

```bash
DATABASE_URL=postgres://waf:waf@localhost/waf cargo test --workspace
```

```bash
cd web && npm ci && npm run build
```

```bash
DATABASE_URL=postgres://waf:waf@localhost/waf_e2e tests/e2e.py target/release
```

After changing the API, regenerate `docs/openapi.json` with `waf-api openapi` and run `npm run gen` in `web`. CI fails if you forget.

To release, raise `version` in `Cargo.toml`, `app/src-tauri/Cargo.toml` and `app/harmony/AppScope/app.json5`, add an entry to `CHANGELOG.md` and merge into the default branch. Then open **Actions**, choose **Phát hành** and press **Run workflow**: GitHub runs the tests, builds the installers and creates the tag and release. Pushing a `vX.Y.Z` tag with git does the same.

## Detection results

Measured on the [blazehttp](https://github.com/chaitin/blazehttp) samples. One half was used for tuning, the other half only for measuring:

| Measuring half | Result |
|---|---|
| Detected | 92.10% of 329 attack samples |
| False alarms | 0.19% of 16,509 valid samples |
| Accuracy | 99.66% |

Both halves come from the same source, so real results may be lower. For a new website, keep monitor mode on for a few days before you switch to blocking.

## Current limits

- Each gateway counts rate limits on its own. With several gateways the real total can exceed the limit.
- Response bodies and data inside WebSocket frames are not inspected.
- Going over the monthly request quota only raises an alert. Service continues.
- The apps show notifications only while they are running. For alerts at all times, use Telegram or email.
- CSV export in the interface works only in a browser.

Design basis and the projects that were studied: [docs/nghien-cuu.md](docs/nghien-cuu.md) (Vietnamese).

## Licence

Apache License 2.0 with the [Commons Clause](https://commonsclause.com/). Full text in [LICENSE](LICENSE).

- **Allowed**: reading, using, changing and sharing the source code, including protecting your own websites.
- **Not allowed**: selling this software, or charging for a product or service whose value comes mainly from it, such as WAF rental, hosting or paid support.

Because resale is restricted, this is source-available software, not open source as the OSI defines it. This summary does not replace the text in `LICENSE`. For commercial use, contact HiTechCloud for a separate licence.

## Project documents

[License](LICENSE) · [Security policy](SECURITY.md) · [Contributing](CONTRIBUTING.md) · [Code of conduct](CODE_OF_CONDUCT.md) · [Support](SUPPORT.md) · [Changelog](CHANGELOG.md)
