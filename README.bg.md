# Signal / Nagios / Weather / Ollama bot – защитена връзка

Signal асистент с локален или отдалечен Ollama, Nagios, Open-Meteo и незадължителни SearXNG web tools. Файловете с памет и настройките остават локални.

## 1. Новият Ollama сървър (ai-core)

Локалният Ollama API няма собствена автентикация. Използвай Nginx като HTTPS reverse proxy с HTTP Basic Authentication и IP allowlist. Не оставяй директния порт 11434 достъпен в LAN.

1. Инсталирай `nginx` и `apache2-utils`:
   ```bash
   apt install nginx apache2-utils
   ```
2. Провери съществуващите systemd настройки: `systemctl cat ollama`. Прегледай `deploy/ollama-local.conf.example` и слей настройките с наличния override, без да губиш GPU/други параметри. Крайният OLLAMA_HOST трябва да е `127.0.0.1:11434`.
   ```bash
   systemctl daemon-reload
   systemctl restart ollama
   ss -lntp | grep 11434
   ```
   Очаква се localhost, не 0.0.0.0 или [::]. Ограничи 11434 и чрез firewall. Провери, че няма други reverse proxies, които предоставят незащитен достъп.
3. Създай потребител. `-c` използвай САМО при първоначално създаване на файла:
   ```bash
   htpasswd -cB /etc/nginx/ollama.htpasswd signal-bot
   chown root:www-data /etc/nginx/ollama.htpasswd
   chmod 640 /etc/nginx/ollama.htpasswd
   ```
   Ако вече имаш файла, използвай `htpasswd -B /etc/nginx/ollama.htpasswd signal-bot` без `-c`.
4. Копирай `deploy/ollama-nginx.conf.example` към `/etc/nginx/sites-available/ollama.conf`. Редактирай DNS името, IP адреса на бота (примерният 192.0.2.10 е само placeholder), сертификата и ключа. Сертификатът трябва да е валиден за DNS името. Конфигурацията изисква **и** правилен IP, **и** парола (`satisfy all`). По подразбиране разрешава POST `/api/chat` и GET `/api/tags`; всички други endpoints връщат 404. При нужда други клиенти могат да получат отделни точни location блокове, например POST `/api/show`, но не отваряй административните endpoints.
   ```bash
   ln -s /etc/nginx/sites-available/ollama.conf /etc/nginx/sites-enabled/ollama.conf
   nginx -t && systemctl reload nginx
   ```
   Ако Nginx вече обслужва този домейн, интегрирай location блоковете в съществуващия vhost, вместо да създаваш дублиращ server block.
5. От позволения клиент (замени името на сървъра):
   ```bash
   curl -i https://ai-core.example.com/api/tags
   curl -u signal-bot https://ai-core.example.com/api/tags
   curl -u signal-bot -i https://ai-core.example.com/api/delete
   ```
   Очаквано: 401 без credentials, 200 с правилни credentials, 404 за `/api/delete`. При непозволен IP валидната парола също не трябва да предоставя достъп. Директният порт 11434 трябва да е недостъпен от LAN. При вътрешна CA използвай `curl --cacert /path/to/ca.pem`, не `-k`.

## 2. Обновяване на бота без загуба на памет

1. Клонирай в отделна staging директория. `config.py.example` е само шаблон. Създай локален `config.py` чрез `cp -n config.py.example config.py` за нова инсталация, или пренеси копие на текущия си config.py за проверка на обновяване. Не замествай съществуващата конфигурация. За новите настройки виж разделите Nagios и Web.
2. Ако си редактирал `system_prompt.txt`, слей новите инструкции от доставения файл в твоя prompt. Новият user message е JSON с полета `CONVERSATION MEMORY` и `CURRENT USER REQUEST`. Не пропускай правилата за историята, tool results и актуалните данни.
3. От staging директорията, използвайки Python средата на бота:
   ```bash
   python3 -m unittest discover -s tests -v
   python3 -m py_compile *.py
   ```
   При нужда инсталирай dependencies от `requirements.txt` в съществуващия venv или използвай пакетите на дистрибуцията. Версиите остават непиннати, както досега.
4. Спри услугата и архивирай текущото състояние (backup съдържа лични разговори, затова е в root директория):
   ```bash
   systemctl stop signal-bot
   umask 077
   cp -a /opt/signal-bot "/root/signal-bot-backup-$(date +%Y%m%d-%H%M%S)"
   ```
   От staging директорията копирай модулите, без локалния `config.py`. Копирай и вече прегледания system_prompt.txt:
   ```bash
   find . -maxdepth 1 -name "*.py" ! -name config.py -exec cp -a {} /opt/signal-bot/ \;
   cp -a requirements.txt system_prompt.txt config.py.example /opt/signal-bot/
   ```
   НЕ изтривай `memory/`, `unknown_messages.log` и `system_memory.txt`. Архивът умишлено не съдържа истинска памет, audit log или пароли. Празният `system_memory.txt.example` е само шаблон, не е за презаписване на истинския файл. System memory е опционална. Съществуващите memory имена се запазват.
5. Създай защитен файл за връзката на стария сървър:
   ```bash
   install -d -m 0700 /etc/signal-bot
   test -e /etc/signal-bot/ollama.env || install -m 0600 deploy/ollama.env.example /etc/signal-bot/ollama.env
   nano /etc/signal-bot/ollama.env
   ```
   Ако файлът вече съществува, редактирай го, не го презаписвай. Използвай реалните DNS име, парола и model tag от `ollama list` на ai-core. Примерът е за qwen3.5:2b; ако на GPU сървъра е инсталиран друг модел (напр. qwen3.8:27b), промени `OLLAMA_MODEL` в env файла. При вътрешна CA посочи `OLLAMA_CA_FILE`. Това е systemd EnvironmentFile, не shell скрипт. Избягвай да публикуваш `systemctl show ... -p Environment` или съдържанието на env файла. Root и процесът на бота имат достъп до credentials; това не е хранилище за тайни с изолация от администратора.
6. Добави `deploy/signal-bot-ollama.conf.example` като systemd drop-in за `signal-bot.service`, след проверка за съществуващи overrides:
   ```bash
   mkdir -p /etc/systemd/system/signal-bot.service.d
   cp deploy/signal-bot-ollama.conf.example /etc/systemd/system/signal-bot.service.d/ollama.conf
   systemctl daemon-reload
   systemctl start signal-bot
   journalctl -u signal-bot -f
   ```
   Провери файловите права на старите memory/audit файлове и техните директории. Новите се създават с ограничени права; старите права не се променят автоматично. Пази съществуващата собственост на файловете, така че потребителят на systemd услугата да може да ги чете/пише.

## 3. Настройки и ограничения

- `OLLAMA_PROTOCOL`, `OLLAMA_HOST`, `OLLAMA_PORT`, `OLLAMA_MODEL`, `OLLAMA_USERNAME`, `OLLAMA_PASSWORD`, `OLLAMA_CA_FILE`, `OLLAMA_SSL_VERIFY` могат да се задават чрез environment. Без тях старият локален HTTP режим остава наличен. Basic Auth е забранен през HTTP. TLS проверката на сертификат и hostname е включена по подразбиране (`OLLAMA_SSL_VERIFY=true`). Redirects и автоматични HTTP proxy environment настройки са изключени за Ollama.
- `OLLAMA_KEEPALIVE = -1` (число), `OLLAMA_TIMEOUT = 600.0`, `OLLAMA_THINK = False` остават в config.py, като може да промениш thinking режима самостоятелно.
- Потребителската памет е по чат; 100 реда по подразбиране, system memory е отделен файл, unknown audit log не се подава към модела. JSON разделя history/current request, но не е криптографска защита срещу prompt injection. Не поставяй пароли в system memory.
- `status` и `статус` продължават да заобикалят Ollama. Форматът на status остава английски. Serial processing, липса на group cache, непиннати dependencies и реалните Signal mention metadata са запазени по предишното решение. Не се отговаря само заради U+FFFC.
- Router е евристика: възможни са false positives/negatives и неявни follow-up заявки може да не изберат tool. Двусмислените mixed intents остават normal. Кодът ограничава достъпните tools и не приема tool-less отговор при избран weather/Nagios intent. LLM все пак може да интерпретира реалните данни погрешно.
- 7-дневната прогноза включва днешния ден. Ако location е двусмислена, geocoding избира първото съвпадение; посочвай град и държава. Default е Plovdiv, Bulgaria. Няма автоматично гадаене на местоположение при грешка.
- Nagios обединява резултатите от независими сървъри. CGI statuses използват Nagios Core 4 status masks (2 OK/UP, 4 WARNING/DOWN, 8 UNKNOWN/UNREACHABLE, 16 CRITICAL за services). Pending и непознати status се броят като unknown; не като OK. Продължаваме да теглим hosts и services, за да запазим корелацията на инцидентите.
- При грешка от upstream ботът връща съществуващия български error response. Ако Signal е недостъпен, няма как да го изпрати. Journal вече не записва пълния текст на разговорите или Ollama HTTP response body.
- Пълен production E2E тест изисква достъп до твоите Signal, Nagios, Ollama и Open-Meteo endpoints. Доставените тестове са с mocked HTTP/Signal и не извършват реални заявки.

## 4. Smoke test след инсталация

`should i drink coffee?` (normal; без tools), `what is the weather today?` (Plovdiv), `какво ще е времето утре в София?` (weather), `are there any problems?` (Nagios), `status` (без Ollama). Провери и allowlist, mention и паметта в два отделни чата. При 401 провери username/password; при 403 IP allowlist; при certificate error DNS име, CA и валидност на сертификата. Препоръчително е да запазиш TLS проверката включена; виж настройката по-долу, ако изрично искаш да я изключиш.

Официална документация:
- https://docs.ollama.com/api/authentication
- https://docs.ollama.com/capabilities/tool-calling
- https://nginx.org/en/docs/http/ngx_http_auth_basic_module.html
- https://nginx.org/en/docs/http/ngx_http_core_module.html#satisfy
- https://github.com/NagiosEnterprises/nagioscore/blob/master/include/statusdata.h
- https://open-meteo.com/en/docs/geocoding-api


## Незадължително: изключване на TLS проверката за Ollama

По подразбиране `OLLAMA_SSL_VERIFY=True` (в `config.py`). За изрично изключване добави в съществуващия `/etc/signal-bot/ollama.env`:

```ini
OLLAMA_SSL_VERIFY=false
```

Или промени стойността по подразбиране в `config.py` на `OLLAMA_SSL_VERIFY = _env_bool("OLLAMA_SSL_VERIFY", False)`. EnvironmentFile има предимство, ако параметърът е зададен там.

Рестартирай бота: `systemctl restart signal-bot`. Настройката важи за всички Ollama заявки, включително follow-up след tool calls. Не влияе на Weather, Signal или Nagios. При `false` параметърът `OLLAMA_CA_FILE` се игнорира. Basic Auth все още изисква HTTPS. Връзката е криптирана, но самоличността на сървъра не се проверява; възможна е MITM атака и кражба на credentials. По-сигурно е `OLLAMA_SSL_VERIFY=true` с правилния `OLLAMA_CA_FILE`. Невалидни булеви стойности прекратяват стартирането, вместо да изключват проверката по погрешка.


## 5. Няколко Nagios сървъра

Добави в **локалния** `config.py` списъка `NAGIOS_SERVERS` от `config.py.example`. Всеки запис има уникално `name`, `host` (IP или DNS), `protocol`, `port`, `cgi_path` (целият път до statusjson.cgi), `auth` (`none`, `basic` или `digest`), `username`, `password`, `ssl_verify`, незадължително `ca_file`. Можеш да зададеш паролите чрез `os.getenv(...)` и съответните променливи в съществуващия systemd EnvironmentFile. За `auth: none` остави username/password празни. HTTP е поддържан за стари инсталации, но Basic по HTTP изпраща паролата без криптиране; Digest не криптира данните. Използвай HTTPS с валиден сертификат, когато е възможно. Не включвай пароли в URL, Git или journal.

Старите `NAGIOS_HOST` и `NAGIOS_CGI_PATH` продължават да работят, ако `NAGIOS_SERVERS` липсва. Ако списъкът е зададен, той е единственият източник на сървъри. `NAGIOS_TIMEOUT` е общият срок за заявките към един сървър. Изтеглянето става паралелно между сървърите и между hostlist/servicelist. `status` и `статус` връщат един общ отчет без LLM, с резултати по сървър; неуспешните сървъри се отбелязват като UNAVAILABLE. Общите бройки са само за успешно прочетените сървъри и броят наблюдаваните записи, а не физически уникални устройства. Еднакви имена на хостове в различни Nagios инсталации остават отделни. Critical/Warning/Unknown са бройки на групирани инциденти; отделно се показва броят на всички проблемни услуги, включително тези под проблемни хостове. Ако дори един сървър е недостъпен, отчетът е непълен, а не "All OK". Nagios tool-ът също използва същите агрегирани данни.

## 6. Web / SearXNG (опционално)

SearXNG търси, а Ollama обобщава резултатите. Примерът е за бот директно на Linux и вече инсталиран Docker. Web достъпът е изключен по подразбиране.

1. Създай настройките на SearXNG:

   ```bash
   sudo mkdir -p /opt/searxng/config /opt/searxng/data
   openssl rand -hex 32
   sudo nano /opt/searxng/config/settings.yml
   ```

   Постави следното и замени ключа с генерираната стойност:

   ```yaml
   use_default_settings: true
   server:
     secret_key: "ЗАМЕНИ_СЪС_СЛУЧАЕН_КЛЮЧ"
     limiter: false
     public_instance: false
   search:
     formats:
       - html
       - json
   ```

2. При първа инсталация създай и стартирай SearXNG контейнера само на локалния адрес:

   ```bash
   sudo docker run -d \
     --name searxng \
     --restart unless-stopped \
     -p 127.0.0.1:8888:8080 \
     -v /opt/searxng/config:/etc/searxng \
     -v /opt/searxng/data:/var/cache/searxng \
     docker.io/searxng/searxng:latest
   ```

   Ако контейнерът вече съществува, използвай `sudo docker start searxng`. Настройките и данните остават в `/opt/searxng`; `--restart unless-stopped` осигурява автоматично стартиране с Docker. След ръчно спиране го пусни отново с `docker start`.

3. Провери JSON API; очаква се поле `results` с намерени страници:

   ```bash
   curl -fsS --get 'http://127.0.0.1:8888/search' \
     --data-urlencode 'q=Linux Debian' \
     --data-urlencode 'format=json' | python3 -m json.tool
   ```

   При грешка: `sudo docker logs --tail 100 searxng`. След промяна на `settings.yml`: `sudo docker restart searxng`.

4. В локалния `config.py` добави или замени:

   ```python
   WEB_ENABLED = True
   WEB_SEARCH_ENABLED = True
   WEB_SEARCH_KEYWORDS = ["потърси", "провери онлайн", "search for"]
   WEB_SEARCH_URL = "http://127.0.0.1:8888"
   WEB_TIMEOUT = 25.0
   WEB_MAX_RESULTS = 5
   ```

   URL е без `/search`. Ако използваш environment настройките от шаблона, задай `WEB_ENABLED=true`, `WEB_SEARCH_ENABLED=true` и `WEB_SEARCH_URL=http://127.0.0.1:8888` в environment файла вместо директните стойности.

5. В папката на бота, с активирана Python среда, изпълни `python -m pip install -r requirements.txt` и рестартирай услугата на бота.

6. От разрешен потребител в Signal изпрати `/web Какви са последните новини за Debian?`, `потърси Debian` или `Обобщи https://www.debian.org/`. В група използвай и реален Signal mention на бота.

`WEB_SEARCH_KEYWORDS` добавя твои думи/фрази към вградените web тригери. Съвпадат цели думи навсякъде в текущото съобщение, без значение от регистъра. `/web` и URL адресите продължават да работят; `[]` изключва само допълнителните фрази. Избирай конкретни фрази: съобщение с такава фраза отива към web преди Nagios/времето. Към търсачката се изпраща текущото съобщение, като началното `/web` се премахва. Рестартирай бота след промяна. При environment конфигурация от шаблона използвай `WEB_SEARCH_KEYWORDS="потърси,провери онлайн,search for"`.

Ако ботът също е в Docker, замени `127.0.0.1` с адреса на SearXNG в общата Docker мрежа. Само текущата заявка, без паметта, се изпраща към SearXNG; не включвай поверителни данни.

Официални инструкции: [Docker](https://docs.searxng.org/admin/installation-docker.html), [JSON формат](https://docs.searxng.org/admin/settings/settings_search.html).

Web tools са изключени по подразбиране. Публичните URLs се проверяват при всяко пренасочване и връзката използва проверен IP; вътрешни адреси и нестандартни портове се отказват. Все пак използвай egress firewall/network isolation: SSRF проверки и prompt инструкции не са абсолютна гаранция. Моделът не получава Nagios tools в web режим. Извличането е ограничено до HTML/текст, размер и брой tool calls; JS-only, CAPTCHA и компресирани отговори може да не работят. Общият web режим не чете RSS; модулът за уязвимости по-долу има отделен RSS/Atom четец. Няма реален end-to-end тест с производствените услуги.

### Достъп до SearXNG през Nginx с потребител и парола

Примерът е за Debian/Ubuntu, с Nginx и контейнера на един сървър. Насочи DNS име (например `search.example.com`) към него и подготви валиден TLS сертификат за името. Ботът на същия сървър продължава да използва `WEB_SEARCH_URL = "http://127.0.0.1:8888"`.

1. Инсталирай Nginx и създай първия потребител:

   ```bash
   sudo apt install nginx apache2-utils
   sudo htpasswd -cB /etc/nginx/searxng.htpasswd alice
   sudo chown root:www-data /etc/nginx/searxng.htpasswd
   sudo chmod 640 /etc/nginx/searxng.htpasswd
   ```

   `alice` е пример. Използвай `-c` само при създаване на нов файл. За още потребители или смяна на парола: `sudo htpasswd -B /etc/nginx/searxng.htpasswd bob`. За премахване: `sudo htpasswd -D /etc/nginx/searxng.htpasswd bob`.

2. От папката на проекта копирай готовата конфигурация:

   ```bash
   sudo cp deploy/searxng-nginx.conf.example /etc/nginx/sites-available/searxng.conf
   sudo nano /etc/nginx/sites-available/searxng.conf
   ```

   Замени `search.example.com` навсякъде и пътищата до сертификата и ключа. Шаблонът пренасочва HTTP към HTTPS, изисква Basic Authentication и препраща заявките към `127.0.0.1:8888`. При вече съществуващ файл слей настройките, вместо да го презаписваш. Конфигурацията за Ollama остава отделна: `deploy/ollama-nginx.conf.example`.

3. Активирай сайта (ако връзката вече съществува, пропусни `ln`):

   ```bash
   sudo ln -s /etc/nginx/sites-available/searxng.conf /etc/nginx/sites-enabled/searxng.conf
   sudo nginx -t && sudo systemctl reload nginx
   ```

4. Провери: без парола очакваш `401`, а с потребител — JSON резултати. `curl -u alice` ще поиска паролата интерактивно.

   ```bash
   curl -sS -o /dev/null -w '%{http_code}\n' https://search.example.com/
   curl -fsS -u alice --get 'https://search.example.com/search' \
     --data-urlencode 'q=Linux Debian' \
     --data-urlencode 'format=json' | python3 -m json.tool
   ```

   В браузър отвори `https://search.example.com/` и въведи създадените име и парола.

Порт `8888` остава само локален. Текущият бот не подава Basic Auth към SearXNG; защитеният HTTPS адрес е за потребителите, а ботът използва локалния адрес. За бот на друг сървър е нужна отделна настройка/поддръжка за отдалечен достъп.

Източници: [SearXNG Docker](https://docs.searxng.org/admin/installation-docker.html), [Nginx Basic Auth](https://nginx.org/en/docs/http/ngx_http_auth_basic_module.html), [Nginx proxy headers](https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_set_header).

## 7. Уязвимости: справки и известия

Обнови кода и изпълни `python -m pip install -r requirements.txt` в средата на бота. Добави в локалния `config.py`:

```python
VULN_ENABLED = True
VULN_PRODUCTS = ["MikroTik", "RouterOS", "Grafana", "Nagios", "Debian"]
VULN_KEYWORDS = ["/vuln", "провери уязвимости", "нови уязвимости"]
VULN_ALERT_GROUPS = ["group.ID_НА_ГРУПА"]  # трябва да е и в ALLOWED_GROUPS
VULN_CHECK_INTERVAL = 3600  # секунди
VULN_LOOKBACK_DAYS = 14
VULN_MIN_SEVERITY = "high"  # high или critical
VULN_MAX_ITEMS = 5
VULN_STATE_FILE = "/opt/signal-bot/vulnerability-state.sqlite3"
```

Рестартирай бота. В лично съобщение от разрешен потребител изпрати `/vuln` или `провери уязвимости`. В разрешена група добави реален Signal mention. Ключовите фрази са цели думи, без значение от регистъра; имат предимство пред web/Nagios/времето. Всяка справка обхожда източниците за всички избрани продукти. Не зависи от Ollama или `WEB_ENABLED`.

По подразбиране се използват [CISA KEV JSON](https://github.com/cisagov/kev-data) и [CERT-EU RSS](https://cert.europa.eu/publications/security-advisories-rss). За друг списък добави `VULN_SOURCES` от `config.py.example`: всеки запис има `name`, `type` (`kev` за CISA KEV JSON или `rss` за RSS/Atom) и HTTPS `url`. Произволни JSON API схеми не се поддържат. Адресите са само от конфигурацията, не от чата.

Известието съдържа само продукт, CVE/бюлетин, важност и линк. Подредбата е 🔴 активно използвани (CISA), 🟠 критични, 🟡 високи; при еднаква важност най-новите са първи. Включват се активно използваните записи от KEV и RSS бюлетини с изрично High/Critical ниво или CVSS ≥7 (≥9 при `critical`). Записи без известна важност, дата или линк се пропускат. При недостъпен източник справката се маркира като непълна.

Проверява при стартиране и през зададения интервал. Първият старт може да изпрати записи от последните 14 дни. Всяка група получава до `VULN_MAX_ITEMS` неизпратени записа на проверка; останалите изчакват следващата проверка. Успешните известия се пазят в локалната база; повторение има при повишена важност, включително ново потвърдено използване от CISA. Неуспешните доставки се опитват отново. Справките на лично не отменят бъдещите групови известия. Пази базата при обновяване; изтриването ѝ нулира историята. При срив между доставка и запис е възможно повторение.

`VULN_ALERT_GROUPS = []` оставя само справките, без групови известия. `VULN_ENABLED = False` изключва проверките. Имената на продуктите се търсят в текста; това не доказва, че конкретната инсталирана версия е засегната. Обхватът зависи от източниците и наличните записи във всеки feed.
