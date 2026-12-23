# Signal Bot

Асистент за Signal с Ollama, Nagios, прогноза за времето, SearXNG и известия за уязвимости. Поддържа български и английски. Лиценз: GPLv3.

Изисквания: Linux, Python 3.10+, работещи Signal REST API и Ollama. Docker е нужен само за SearXNG.

Всички имена, домейни, IP адреси и идентификатори в примерите са примерни. Замени ги със своите. `127.0.0.1` означава локалната машина. Командите за пакети и услуги са за Debian/Ubuntu.

## Инсталиране

```bash
sudo git clone https://github.com/kandev/signal-bot.git /opt/signal-bot
cd /opt/signal-bot
sudo python3 -m venv .venv
sudo .venv/bin/python -m pip install -r requirements.txt
sudo cp -n config.py.example config.py
sudo chmod 600 config.py
```

В `config.py` настрой Signal, Ollama и абсолютните пътища за паметта и логовете. Примерните пътища са в `/opt/signal-bot`.

```python
SIGNAL_API_HOST = "127.0.0.1"
SIGNAL_API_PORT = 8081
SIGNAL_NUMBER = "+15550100000"
ALLOWED_USERS = ["+15550100001", "+15550100002"]
ALLOWED_GROUPS = ["group.EXAMPLE_A", "group.EXAMPLE_B"]
```

За групите използвай полето `id` от Signal REST API. Ботът отговаря в разрешени групи само при Signal mention; личните съобщения изискват разрешен подател.

Списък на групите; командата изисква `jq`:

```bash
curl -fsS 'http://127.0.0.1:8081/v1/groups/+15550100000' | jq '.[] | {name, id}'
```

## Стартиране като услуга

За нова инсталация създай служебен потребител и задай собствеността:

```bash
sudo useradd --system --home-dir /opt/signal-bot --shell /usr/sbin/nologin signal-bot
sudo chown -R signal-bot:signal-bot /opt/signal-bot
sudo nano /etc/systemd/system/signal-bot.service
```

Съдържание на услугата:

```ini
[Unit]
Description=Signal Bot
Wants=network-online.target
After=network-online.target

[Service]
User=signal-bot
Group=signal-bot
WorkingDirectory=/opt/signal-bot
ExecStart=/opt/signal-bot/.venv/bin/python -u /opt/signal-bot/bot.py
EnvironmentFile=-/etc/signal-bot/ollama.env
Restart=on-failure
RestartSec=5
UMask=0077

[Install]
WantedBy=multi-user.target
```

При съществуваща услуга запази нужните настройки и използвай Python от `.venv` в `ExecStart`.

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now signal-bot
sudo systemctl restart signal-bot
sudo systemctl status signal-bot --no-pager -l
sudo journalctl -u signal-bot -n 50 --no-pager
```

## Ollama и Nginx

На машината с Ollama задай `OLLAMA_HOST=127.0.0.1:11434` чрез systemd override. Шаблон: `deploy/ollama-local.conf.example`. След промяната:

```bash
sudo systemctl daemon-reload
sudo systemctl restart ollama
sudo apt install nginx apache2-utils
sudo htpasswd -cB /etc/nginx/ollama.htpasswd signal-bot
sudo chown root:www-data /etc/nginx/ollama.htpasswd
sudo chmod 640 /etc/nginx/ollama.htpasswd
sudo cp deploy/ollama-nginx.conf.example /etc/nginx/sites-available/ollama.conf
```

В Nginx шаблона замени `ollama.example.com`, сертификата, ключа и разрешения IP `192.0.2.10`. Изискват се едновременно разрешен IP и правилна парола. Достъпни са само POST `/api/chat` и GET `/api/tags`.

```bash
sudo ln -s /etc/nginx/sites-available/ollama.conf /etc/nginx/sites-enabled/ollama.conf
sudo nginx -t && sudo systemctl reload nginx
curl -u signal-bot https://ollama.example.com/api/tags
```

На машината с бота създай `/etc/signal-bot/ollama.env` по `deploy/ollama.env.example`, с права `0600`. Примерни настройки:

```ini
OLLAMA_PROTOCOL=https
OLLAMA_HOST=ollama.example.com
OLLAMA_PORT=443
OLLAMA_USERNAME=signal-bot
OLLAMA_PASSWORD="ЗАМЕНИ_С_ПАРОЛА"
OLLAMA_MODEL=qwen3.5:2b
OLLAMA_SSL_VERIFY=true
```

Избери наличен модел от `ollama list`. При вътрешен сертификат задай `OLLAMA_CA_FILE`. Basic Auth за Ollama изисква HTTPS. Директният порт `11434` трябва да остане локален.

### Диагностика на Ollama

След първата заявка следи лога с `tail -F /opt/signal-bot/memory/ollama.log`. По подразбиране файлът е в `MEMORY_DIR`. За друг път задай `OLLAMA_LOG_FILE` в `/etc/signal-bot/ollama.env` и рестартирай услугата.

Еднакво `id` свързва заявките за един отговор. `POST` показва модела и адреса, `HTTP` — статуса и времето, `EMPTY_RESPONSE` — празен отговор, `ERROR` — причината. Логът пази до три архива по 5 MiB. Съдържанието на разговорите и паролите се пропускат.

## Nagios

В `config.py` настрой списъка `NAGIOS_SERVERS`:

```python
NAGIOS_SERVERS = [
    {
        "name": "Monitoring-1",
        "host": "192.0.2.20",
        "protocol": "https",
        "port": 443,
        "cgi_path": "/cgi-bin/nagios4/statusjson.cgi",
        "auth": "none",
        "ssl_verify": True,
    },
]
```

За повече сървъри добави записи с уникално `name`. `host` е само IP/домейн; `port` е число. При `auth: none` премахни `username` и `password` или ги остави празни. При `basic`/`digest` задай и двете; използвай HTTPS.

`status` или `статус` показва името на всяка Nagios и Zabbix инстанция, броя и списъка на инцидентите. При грешка показва причината. Задай `NAGIOS_SERVERS = []`, ако използваш само Zabbix.

По подразбиране `статус` добавя резюме от Ollama с лимит 60 секунди (`OLLAMA_SUMMARY_TIMEOUT`). За отчет без резюме задай `OLLAMA_SUMMARY_ENABLED = False` в `config.py` и рестартирай услугата. За анализ при поискване изпрати `анализирай алармите`.

Nagios пропуска потвърдени проблеми, планиран престой и обекти с изключени проверки или известия. Филтърът за хост обхваща и услугите му. Zabbix пропуска потвърдени и потиснати аларми и хостове в профилактика.

## Zabbix

Добави по един запис за всеки сървър в локалния `config.py`:

```python
ZABBIX_SERVERS = [
    {
        "name": "Monitoring-1",
        "url": "https://zabbix.example.com/api_jsonrpc.php",
        "api_token": os.getenv("ZABBIX_1_TOKEN", ""),
    },
]
```

Създай API токен с права за `problem.get` и `trigger.get` и достъп за четене до нужните хостове. Задай токена в environment файла на услугата. При частна CA добави `ca_file` с пътя до сертификата.

За HTTP задай адрес като `http://zabbix.example.com/zabbix/api_jsonrpc.php`. Токенът се предава некриптирано. Настройките `ca_file` и `verify_tls` важат само за HTTPS. При HTTPS ботът проверява сертификата по подразбиране. За пропускане на проверката добави `"verify_tls": False` за съответния сървър.

Рестартирай бота и изпрати `/zabbix` или `забикс статус`. Отчетът показва по важност активните аларми от наблюдавани хостове с включени тригери и проверки.

## Интернет търсене със SearXNG

На машината с бота, с инсталиран Docker:

```bash
sudo mkdir -p /opt/searxng/config /opt/searxng/data
openssl rand -hex 32
sudo nano /opt/searxng/config/settings.yml
```

Постави следното; замени ключа с генерираната стойност и контакта със свой:

```yaml
use_default_settings:
  engines:
    remove: [ahmia, torch]
general:
  contact_url: "mailto:admin@example.com"
server:
  secret_key: "ЗАМЕНИ_СЪС_СЛУЧАЕН_КЛЮЧ"
  limiter: false
  public_instance: false
search:
  formats: [html, json]
```

Създай контейнера:

```bash
sudo docker run -d --name searxng --restart unless-stopped \
  -p 127.0.0.1:8888:8080 \
  -v /opt/searxng/config:/etc/searxng \
  -v /opt/searxng/data:/var/cache/searxng \
  searxng/searxng:latest
```

При вече създаден контейнер: `sudo docker start searxng`. След промяна на настройките: `sudo docker restart searxng`.

Проверка — очаква се JSON с `results`:

```bash
curl -fsS --get 'http://127.0.0.1:8888/search' \
  --data-urlencode 'q=Linux Debian' --data-urlencode 'format=json' | python3 -m json.tool
sudo docker logs --tail 50 searxng
```

В `config.py`:

```python
WEB_ENABLED = True
WEB_SEARCH_ENABLED = True
WEB_SEARCH_URL = "http://127.0.0.1:8888"
WEB_SEARCH_KEYWORDS = ["потърси", "провери онлайн", "намери в интернет"]
```

Рестартирай бота. Примери: `/web новини за Debian`, `потърси документация за OSPF`, `Обобщи https://docs.example.com/guide`.

Ключовите фрази се разпознават като цели думи, без значение от регистъра. `/web`, URL адресите и вградените web фрази остават активни. `WEB_SEARCH_URL` е без `/search`. Ако ботът е в контейнер, използвай адреса на SearXNG в общата Docker мрежа.

### Nginx с потребител и парола за SearXNG

Nginx и SearXNG са на една машина. DNS името `search.example.com` трябва да сочи към нея; нужен е валиден сертификат.

```bash
sudo apt install nginx apache2-utils
sudo htpasswd -cB /etc/nginx/searxng.htpasswd user1
sudo chown root:www-data /etc/nginx/searxng.htpasswd
sudo chmod 640 /etc/nginx/searxng.htpasswd
sudo cp deploy/searxng-nginx.conf.example /etc/nginx/sites-available/searxng.conf
sudo nano /etc/nginx/sites-available/searxng.conf
```

Замени примерния домейн, сертификата и ключа. После:

```bash
sudo ln -s /etc/nginx/sites-available/searxng.conf /etc/nginx/sites-enabled/searxng.conf
sudo nginx -t && sudo systemctl reload nginx
curl -u user1 --get 'https://search.example.com/search' \
  --data-urlencode 'q=Linux Debian' --data-urlencode 'format=json'
```

Без парола HTTPS адресът връща `401`; с правилна парола — резултати. `curl -u user1` пита за паролата.

Управление на потребители; `-c` се използва само за нов файл:

```bash
sudo htpasswd -B /etc/nginx/searxng.htpasswd user2  # добавяне/смяна на парола
sudo htpasswd -D /etc/nginx/searxng.htpasswd user2  # премахване
```

Ботът на същата машина използва локалния порт `8888`. Защитеният HTTPS адрес е за потребители; текущият бот не подава Basic Auth към SearXNG.

## Уязвимости

В `config.py`:

```python
VULN_ENABLED = True
VULN_PRODUCTS = ["RouterOS", "Grafana", "Nagios", "Debian"]
VULN_KEYWORDS = ["/vuln", "провери уязвимости", "нови уязвимости"]
VULN_ALERT_GROUPS = ["group.EXAMPLE_A"]
VULN_CHECK_INTERVAL = 3600
VULN_LOOKBACK_DAYS = 14
VULN_MIN_SEVERITY = "high"
VULN_MAX_ITEMS = 5
VULN_STATE_FILE = "/opt/signal-bot/vulnerability-state.sqlite3"
```

- Източници по подразбиране: CISA KEV JSON и CERT-EU RSS. `VULN_SOURCES` в шаблона задава `name`, `type` (`kev`/`rss`) и HTTPS `url`; `rss` поддържа и Atom.
- `/vuln` или зададена фраза извършва нова проверка за избраните продукти. Повторната справка може да покаже същите записи. Ollama не се използва.
- Първо се показват 🔴 активно използваните (CISA KEV), после 🔴 критичните и 🟠 високите. При еднаква важност най-новите са първи. `critical` включва само критичните и KEV. Описанието е до две изречения на езика на източника.
- RSS важността идва от изрично High/Critical ниво или CVSS ≥7 (≥9 при `critical`). Записи без известна важност, дата или линк се пропускат. Недостъпните източници се отбелязват.
- Периодичните известия са само за `VULN_ALERT_GROUPS`, включени и в `ALLOWED_GROUPS`. `[]` оставя само справките.
- Проверката се изпълнява при стартиране и през зададения интервал. Първият старт включва последните 14 дни; до 5 записа на проверка при тези настройки, останалите изчакват.
- Локалната база пази изпратените известия по групи. Повторение има при повишена важност; неуспешните доставки се опитват отново. При срив между доставка и запис е възможно повторение.
- Съвпадението по продукт не доказва засегната инсталирана версия. Обхватът зависи от източниците. `VULN_ENABLED = False` изключва модула.

## Обновяване и проверки

Спри услугата и архивирай инсталацията:

```bash
sudo systemctl stop signal-bot
sudo sh -c 'umask 077; cp -a /opt/signal-bot "/root/signal-bot-backup-$(date +%Y%m%d-%H%M%S)"'
cd /opt/signal-bot
sudo -u signal-bot git pull --ff-only
sudo -u signal-bot .venv/bin/python -m pip install -r requirements.txt
```

Запази `config.py`, environment файловете, `memory/`, `system_memory.txt`, логовете и базата за известията. Новите настройки се добавят ръчно от `config.py.example`. При собствен `system_prompt.txt` слей промените преди обновяване.

```bash
sudo -u signal-bot .venv/bin/python -m unittest discover -s tests -v
sudo systemctl restart signal-bot
sudo journalctl -u signal-bot -n 50 --no-pager
```

Тестовете са локални, под Linux, със симулирани услуги. GitHub Actions тестове няма. Провери отделно реалните връзки, `status`, `/web`, `/vuln`, разрешените потребители и груповите споменавания.

Конфигурацията, паролите и разговорите не се качват в Git. TLS проверката е включена по подразбиране; при частна CA използвай съответния CA файл. Web търсенето изпраща текущата заявка към търсачката, без историята на разговора.
