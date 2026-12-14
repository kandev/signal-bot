import asyncio
import ssl

import httpx

import config
from monitoring_errors import monitoring_error


ZABBIX_COMMANDS = ("zabbix", "/zabbix", "zabbix status", "забикс", "забикс статус")
SEVERITIES = ("Неопределена", "Информация", "Предупреждение", "Средна", "Висока", "Критична")


async def query_server(server):
    stage = "configuration"
    try:
        url = httpx.URL(server["url"])
        token = server["api_token"]
        if (url.scheme not in ("http", "https") or not url.host or url.userinfo or url.fragment
                or not url.path.endswith("/api_jsonrpc.php")):
            return None, "невалиден API адрес (нужен е HTTP(S) адрес до api_jsonrpc.php)"
        if not isinstance(token, str) or not token or any(c.isspace() for c in token):
            raise ValueError("Invalid Zabbix API token")
        timeout = getattr(config, "ZABBIX_TIMEOUT", 10)
        verify = False
        if url.scheme == "https":
            verify_tls = server.get("verify_tls", True)
            if not isinstance(verify_tls, bool):
                return None, "verify_tls трябва да е True или False"
            if verify_tls:
                verify = ssl.create_default_context(cafile=server.get("ca_file") or None)
        stage = "request"
        async with httpx.AsyncClient(timeout=timeout, verify=verify, trust_env=False,
                                     follow_redirects=False) as client:
            async def api(method, params):
                response = await asyncio.wait_for(client.post(
                    url, headers={"Authorization": f"Bearer {token}",
                              "Content-Type": "application/json-rpc"},
                    json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params},
                ), timeout=timeout)
                response.raise_for_status()
                return response.json()

            payload = await api("problem.get", {"recent": False, "output": ["name", "severity", "eventid"]})
            hosts = {}
            if isinstance(payload, dict) and isinstance(payload.get("result"), list) and payload["result"]:
                problems = sorted(payload["result"], key=lambda p: (int(p["severity"]), int(p["eventid"])), reverse=True)
                try:
                    events = await api("event.get", {"eventids": [p["eventid"] for p in problems[:5]],
                                       "output": ["eventid"], "selectHosts": ["host", "name"]})
                    for event in events.get("result", []):
                        names = [" ".join((h.get("name") or h.get("host") or "").split()) for h in event["hosts"]]
                        hosts[str(event["eventid"])] = ", ".join(sorted(set(filter(None, names))))
                except (httpx.HTTPError, asyncio.TimeoutError, ValueError, KeyError, TypeError, AttributeError):
                    pass  # Keep active problems visible if their host details are unavailable.
        if isinstance(payload, dict) and isinstance(payload.get("error"), dict):
            error = payload["error"]
            detail = f"{error.get('message', '')} {error.get('data', '')}".lower()
            if any(term in detail for term in ("not authorized", "not authorised", "not authenticated", "invalid token", "session terminated", "token expired")):
                return None, "неуспешна автентикация (API токен)"
            if any(term in detail for term in ("permission", "access denied", "not allowed")):
                return None, "отказан достъп до Zabbix API"
            return None, "Zabbix API отхвърли заявката"
        if not isinstance(payload, dict):
            raise ValueError("Invalid Zabbix response")
        problems = payload.get("result")
        if not isinstance(problems, list):
            raise ValueError("Invalid Zabbix result")
        alarms = []
        for problem in problems:
            severity = int(problem["severity"])
            name = problem["name"]
            if not 0 <= severity < len(SEVERITIES) or not isinstance(name, str):
                raise ValueError("Invalid Zabbix problem")
            host = hosts.get(str(problem["eventid"])) or "неизвестен хост"
            title = " ".join(name.split())[:120]
            alarms.append((severity, int(problem["eventid"]), f"{host} · {title}"))
        return sorted(alarms, reverse=True), None
    except (asyncio.TimeoutError, httpx.HTTPError, httpx.InvalidURL, ValueError, KeyError, TypeError, OSError, AttributeError) as exc:
        return None, monitoring_error(exc, stage)


async def zabbix_status():
    servers = getattr(config, "ZABBIX_SERVERS", [])
    if not servers:
        return "Няма настроени Zabbix сървъри."
    names = [server.get("name") if isinstance(server, dict) else None for server in servers]
    if (any(not isinstance(name, str) or not name.strip() or not name.isprintable()
            for name in names) or len(set(names)) != len(names)):
        return "ZABBIX_SERVERS изисква уникални имена."
    results = await asyncio.gather(*(query_server(server) for server in servers))
    available = sum(error is None for _, error in results)
    total = sum(len(alarms) for alarms, error in results if error is None)
    lines = [f"Zabbix · {available}/{len(names)} сървъра · {total} активни аларми"]
    if available < len(names):
        lines.append("Непълен отчет. Бройките са от отговорилите сървъри.")
    for name, (alarms, error) in zip(names, results):
        if error is not None:
            lines.append(f"{name} · недостъпен ({error})")
            continue
        lines.append(f"{name} · {len(alarms)} аларми")
        lines.extend(f"• {SEVERITIES[severity]} · {title}" for severity, _, title in alarms[:5])
        if len(alarms) > 5:
            lines.append(f"Още {len(alarms) - 5}.")
    return "\n".join(lines)
