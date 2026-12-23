import asyncio
import ssl

import httpx

import config
from monitoring_errors import monitoring_error
from monitoring_format import SEVERITY_ICONS, host_lines, instance_header


ZABBIX_COMMANDS = ("zabbix", "/zabbix", "zabbix status", "забикс", "забикс статус")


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

            payload = await api("problem.get", {
                "recent": False, "source": 0, "object": 0,
                "acknowledged": False, "suppressed": False,
                "output": ["name", "severity", "eventid", "objectid", "acknowledged", "suppressed"],
            })
            problems = payload.get("result")
            if isinstance(problems, list):
                problems = [problem for problem in problems
                            if int(problem.get("acknowledged", 0)) == 0
                            and int(problem.get("suppressed", 0)) == 0]
            hosts = {}
            if isinstance(problems, list) and problems:
                payload = await api("trigger.get", {
                    "triggerids": sorted({str(p["objectid"]) for p in problems}),
                    "monitored": True,
                    "output": ["triggerid"],
                    "selectHosts": ["host", "name", "status", "maintenance_status"],
                })
                for trigger in payload.get("result", []):
                    active = [h for h in trigger["hosts"]
                              if int(h.get("status", 0)) == 0 and int(h.get("maintenance_status", 0)) == 0]
                    if trigger["hosts"] and not active:
                        continue
                    names = [" ".join((h.get("name") or h.get("host") or "").split()) for h in active]
                    hosts[str(trigger["triggerid"])] = sorted(set(filter(None, names)))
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
        if not isinstance(problems, list) or not isinstance(payload.get("result"), list):
            raise ValueError("Invalid Zabbix result")
        alarms = []
        for problem in problems:
            trigger_id = str(problem["objectid"])
            if trigger_id not in hosts:
                continue
            severity = int(problem["severity"])
            name = problem["name"]
            if not 0 <= severity < len(SEVERITY_ICONS) or not isinstance(name, str):
                raise ValueError("Invalid Zabbix problem")
            affected = hosts[trigger_id] or [f"неизвестен хост (тригер {trigger_id})"]
            title = " ".join(name.split())[:120]
            alarms.append((severity, int(problem["eventid"]), affected, title))
        return sorted(alarms, reverse=True), None
    except (asyncio.TimeoutError, httpx.HTTPError, httpx.InvalidURL, ValueError, KeyError, TypeError, OSError, AttributeError) as exc:
        return None, monitoring_error(exc, stage)


async def zabbix_results():
    servers = getattr(config, "ZABBIX_SERVERS", [])
    if not servers:
        return []
    names = [server.get("name") if isinstance(server, dict) else None for server in servers]
    if (any(not isinstance(name, str) or not name.strip() or not name.isprintable()
            for name in names) or len(set(names)) != len(names)):
        return [("Zabbix", (None, "ZABBIX_SERVERS изисква уникални имена."))]
    results = await asyncio.gather(*(query_server(server) for server in servers))
    return list(zip(names, results))


async def zabbix_status():
    return format_zabbix_report(await zabbix_results())


def format_zabbix_report(results):
    lines = []
    for name, (alarms, error) in results:
        if lines:
            lines.append("")
        if error is not None:
            lines.append(instance_header(name, error=f"недостъпен ({error})"))
            continue
        lines.append(instance_header(name, len(alarms)))
        lines.extend(host_lines((severity, host, title)
                                for severity, _, affected, title in alarms for host in affected))
    return "\n".join(lines)
