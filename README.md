# Signal Bot

Python assistant connecting Signal (signal-cli-rest-api) to Ollama, with optional Nagios Core monitoring, Open-Meteo weather and SearXNG public web tools. Supports Bulgarian and English. Licensed under the GPLv3 license in this repository.

## Quick start

Requires Python 3.10+ on Linux, a Signal REST API account and an Ollama server.

```sh
git clone https://github.com/kandev/signal-bot.git
cd signal-bot
python3 -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt
cp -n config.py.example config.py
chmod 600 config.py
```

Edit your local `config.py`: set the Signal REST address/account, allowed users and groups, Ollama model and endpoint, and the absolute paths for system prompts, memory and audit log. Example paths target `/opt/signal-bot`; change them if running elsewhere. Configure `NAGIOS_SERVERS` with your own endpoints, or use the legacy single-server settings. Use HTTPS for authentication. Keep the actual configuration, credentials and chat memory out of Git. The repository never ships a live `config.py`. For a running installation, merge the new settings manually instead of replacing your config. Existing SSL-verify installations can retain the old config; web access defaults to off and the legacy Nagios endpoint is used when the server list is absent.

```sh
python -m unittest discover -s tests -v
python bot.py
```

Run the test suite locally on Linux before deploying changes. GitHub Actions tests are disabled. The tests use mocked upstream services; check real service connections separately.

- Direct messages require an allowlisted sender. Allowlisted groups trigger responses only on real Signal mentions; passive group messages are remembered per group.
- `status` / `статус` aggregates all configured Nagios servers without invoking Ollama. Supports Basic, Digest or no authentication per server; unreachable servers are shown separately. Counts are scoped to responding servers; incidents with the same hostname on different servers remain separate.
- Web tools are disabled by default; enable `WEB_ENABLED`, configure SearXNG JSON API and install dependencies. Use `/web <query>` for search or include a public URL for webpage extraction. See the Bulgarian guide for limitations and deployment security.
- Vulnerability checks are optional: enable `VULN_ENABLED`, set `VULN_PRODUCTS`, `VULN_KEYWORDS` and `VULN_ALERT_GROUPS`. `/vuln` checks CISA KEV and CERT-EU RSS for recent important advisories without Ollama. Scheduled alerts go only to selected allowlisted groups, with persistent per-group deduplication. See the Bulgarian guide for configuration and coverage limits.
- TLS verification is on by default for Ollama and Nagios. Use a private CA file when necessary. Disabling verification risks interception.

See [README.bg.md](README.bg.md) for deployment, reverse proxy, multi-Nagios configuration, SearXNG container creation and Nginx user authentication, web tools, upgrades and smoke tests. The SearXNG HTTPS proxy template is in `deploy/searxng-nginx.conf.example`; the bot uses the local search endpoint. Automated tests mock upstream services; production endpoints must be tested separately.
