<p align="center"><img src="images/banner-en.png" alt="HiTechCloud WAF"></p>

# HiTechCloud WAF: showcase

**English** · [Tiếng Việt](SHOWCASE.vi.md) · [Back to README](../../README.md)

A web application firewall you can offer to customers, with resellers, plans and a full REST API.

Download: [PowerPoint](hitechcloud-waf-en.pptx) · [PDF](hitechcloud-waf-en.pdf)

## Why put a WAF in front

| Before | With this project |
| --- | --- |
| Sites run code nobody has time to patch | Known attack patterns are blocked at the gateway |
| Turning on blocking may break a real customer's order | Start in monitor mode, then mark false alarms as exceptions |
| Every customer needs separate access | Three levels: platform, reseller and customer, each with its own roles |

## What it does

<img src="images/features-en.png" alt="Attack detection; Traffic control; TLS and domains; Reports; Alerts; Resale">

## Screenshots

**Overview of the last 24 hours, simulated traffic**

<img src="../../docs/presentation/images/shot-overview.png" alt="Overview of the last 24 hours, simulated traffic">

**One blocked request and the rule behind it**

<img src="../../docs/presentation/images/shot-events.png" alt="One blocked request and the rule behind it">

**Sample websites: two blocking, one monitoring only**

<img src="../../docs/presentation/images/shot-website.png" alt="Sample websites: two blocking, one monitoring only">

## How one request is handled

<img src="images/flow-en.png" alt="Request hits the gateway → Lists and limits → Engine inspects → Decision → Event is recorded">

## Main components

| Part | What it does |
| --- | --- |
| crates/waf-engine | Attack detection library |
| crates/waf-gateway | Reverse proxy on Pingora: TLS, HTTP/2, blocking, challenge, rate limits |
| crates/waf-api | REST API, roles, ACME, alerts and reports; also serves the web interface |
| web | Admin interface in React |
| app | Windows, macOS, Linux, Android and iOS apps (Tauri), HarmonyOS app (ArkTS) |

## Install it with Docker

1. Prepare Docker and a domain with HTTPS for the admin site
2. Fill in .env and start the API, then open the activation link
3. Create a gateway, set its token and start it
4. Add a website in monitor mode and watch events for a few days

```bash
cp .env.example .env          # fill in the values
docker compose up -d --build

# one-time link to set the first admin password
docker compose logs api | grep activate

# create a gateway in the admin site, copy its token
# into WAF_NODE_TOKEN, then start the gateway
docker compose --profile gateway up -d
```

## Measured results and limits

- **Detection was measured on one source.** 92.10% of 329 attacks and 0.19% false alarms in 16,509 valid samples, on the half not used for tuning.
- **Each gateway counts alone.** With several gateways the real total can exceed a rate limit.
- **Responses are not inspected.** Response bodies and data inside WebSocket frames are not checked.
- **Source available, resale not allowed.** Apache 2.0 with Commons Clause. Selling it or a WAF service based on it needs a separate licence.

## Deck preview

[<img src="images/deck-en.png" alt="Deck preview">](hitechcloud-waf-en.pdf)
