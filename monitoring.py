import asyncio

import config
from nagios import NAGIOS_RANKS, get_nagios_problems
from zabbix import zabbix_results


async def nagios_instances():
    if getattr(config, "NAGIOS_SERVERS", None) == []:
        return []
    report = await get_nagios_problems()
    instances = []
    for server in report["servers"]:
        name = server["server"]
        if not server["ok"]:
            instances.append({"name": name, "error": server["error"]})
            continue
        incidents = []
        for problem in report["incidents"]:
            if problem["server"] != name:
                continue
            checks = [problem, *problem.get("affected_services", [])]
            incidents.append({
                "hosts": [problem["host"]],
                "checks": [{"title": check.get("service", "Host"), "state": check["state"],
                            "severity": NAGIOS_RANKS[check["state"]], "detail": check.get("output")}
                           for check in checks],
            })
        instances.append({"name": name, "count": len(incidents), "incidents": incidents})
    return instances


async def zabbix_instances():
    instances = []
    for name, (alarms, error) in await zabbix_results():
        if error:
            instances.append({"name": name, "error": error})
            continue
        incidents = [{"hosts": hosts, "checks": [{"severity": rank, "title": title}]}
                     for rank, _, hosts, title in alarms]
        instances.append({"name": name, "count": len(incidents), "incidents": incidents})
    return instances


async def get_monitoring_problems():
    results = await asyncio.gather(nagios_instances(), zabbix_instances(), return_exceptions=True)
    systems = {}
    for system, result in zip(("Nagios", "Zabbix"), results):
        if isinstance(result, Exception):
            systems[system] = [{"error": "Проверката не успя."}]
        elif result:
            systems[system] = result
    return {"systems": systems}
