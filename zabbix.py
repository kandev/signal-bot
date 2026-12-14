import asyncio
import ssl

import httpx

import config


ZABBIX_COMMANDS = ("zabbix", "/zabbix", "zabbix status", "забикс", "забикс статус")
SEVERITIES = ("Неопределена", "Информация", "Предупреждение", "Средна", "Висока", "Критична")


async def query_server(server):
    try:
        url = httpx.URL(server["url"])
        token = server["api_token"]
        if (url.scheme != "https" or not url.host or url.userinfo or url.fragment
                or not url.path.endswith("/api_jsonrpc.php")):
            raise ValueError("Invalid Zabbix API URL")
        if not isinstance(token, str) or not token or any(c.isspace() for c in token):
            raise ValueError("Invalid Zabbix API token")
        timeout = getattr(config, "ZABBIX_TIMEOUT", 10)
        verify = ssl.create_default_context(cafile=server.get("ca_file") or None)
        async with httpx.AsyncClient(timeout=timeout, verify=verify, trust_env=False,
                                     follow_redirects=False) as client:
            response = await asyncio.wait_for(client.post(
                url, headers={"Authorization": f"Bearer {token}",
                              "Content-Type": "application/json-rpc"},
                json={"jsonrpc": "2.0", "id": 1, "method": "problem.get",
                      "params": {"recent": False, "output": ["name", "severity", "eventid"]}},
            ), timeout=timeout)
            response.raise_for_status()
            payload = response.json()
        if not isinstance(payload, dict) or "error" in payload:
            return None, "API грешка"
        problems = payload.get("result")
        if not isinstance(problems, list):
            raise ValueError("Invalid Zabbix result")
        alarms = []
        for problem in problems:
            severity = int(problem["severity"])
            name = problem["name"]
            if not 0 <= severity < len(SEVERITIES) or not isinstance(name, str):
                raise ValueError("Invalid Zabbix problem")
            alarms.append((severity, int(problem["eventid"]), " ".join(name.split())[:120]))
        return sorted(alarms, reverse=True), None
    except httpx.HTTPStatusError as exc:
        return None, f"HTTP {exc.response.status_code}"
    except (asyncio.TimeoutError, httpx.HTTPError, httpx.InvalidURL, ValueError, KeyError, TypeError, OSError, AttributeError) as exc:
        return None, type(exc).__name__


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
