"""Read-only Nagios Core status aggregation across independently configured servers."""
import asyncio
import ipaddress
import re
import ssl
import time

import httpx
import config
from monitoring_errors import monitoring_error
from monitoring_format import host_lines, instance_header

COUNTS = ('total_incidents', 'critical', 'warning', 'unknown', 'host_incidents',
          'service_incidents', 'total_hosts', 'total_services', 'problem_hosts', 'problem_services')


def configured_servers():
    servers = getattr(config, 'NAGIOS_SERVERS', None)
    if servers is None:  # Existing installations can keep their old config.py.
        servers = [{'name': 'Nagios', 'host': getattr(config, 'NAGIOS_HOST', '127.0.0.1'),
                    'protocol': 'http', 'cgi_path': getattr(config, 'NAGIOS_CGI_PATH', '/cgi-bin/nagios4/statusjson.cgi'), 'auth': 'none'}]
    if not isinstance(servers, (list, tuple)) or not servers:
        raise ValueError('NAGIOS_SERVERS must contain at least one server')
    names = [s.get('name') if isinstance(s, dict) else None for s in servers]
    if any(not isinstance(n, str) or not n.strip() or any(ord(c) < 32 or ord(c) == 127 for c in n) for n in names) or len(set(names)) != len(names):
        raise ValueError('Nagios server names must be nonempty and unique')
    return servers


def connection(server):
    scheme = server.get('protocol', 'http')
    host = server['host']
    if scheme not in ('http', 'https') or not isinstance(host, str):
        raise ValueError('Invalid Nagios protocol or host')
    try:
        ipaddress.ip_address(host.strip('[]'))
        host = host.strip('[]')
        if '%' in host:
            raise ValueError('Scoped IP not supported')
    except ValueError:
        if not re.fullmatch(r'[A-Za-z0-9._-]+', host):
            raise ValueError('Invalid Nagios hostname or IP') from None
    port = server.get('port', 443 if scheme == 'https' else 80)
    path = server.get('cgi_path', '/cgi-bin/nagios4/statusjson.cgi')
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError('Invalid Nagios port')
    if not isinstance(path, str) or not re.fullmatch(r'/[A-Za-z0-9_./-]+', path) or path.startswith('//') or '..' in path.split('/'):
        raise ValueError('Invalid Nagios CGI path')
    url = httpx.URL(scheme=scheme, host=host, port=port, path=path)
    mode = server.get('auth', 'none')
    username, password = server.get('username', ''), server.get('password', '')
    if mode == 'none':
        if username or password:
            raise ValueError('Credentials configured without Nagios authentication mode')
        auth = None
    elif mode in ('basic', 'digest'):
        if not isinstance(username, str) or not username or not isinstance(password, str) or not password:
            raise ValueError('Missing Nagios credentials')
        if mode == 'basic' and ':' in username:
            raise ValueError('Invalid Basic Auth username')
        auth = (httpx.BasicAuth if mode == 'basic' else httpx.DigestAuth)(username, password)
    else:
        raise ValueError('Invalid Nagios authentication mode')
    verify = server.get('ssl_verify', True)
    if type(verify) is not bool:
        raise ValueError('ssl_verify must be boolean')
    if verify and server.get('ca_file'):
        verify = ssl.create_default_context(cafile=server['ca_file'])
    return url, auth, verify


def freshness_warning(payload, now):
    result = payload.get('result')
    if not isinstance(result, dict):
        return ''
    for field, label in (('query_time', 'стар API отговор'), ('last_data_update', 'стари данни в Nagios')):
        timestamp = result.get(field)
        if isinstance(timestamp, (int, float)) and timestamp > 0:
            seconds = timestamp / 1000 if timestamp >= 10**12 else timestamp
            age = now - seconds
            if age >= 300:
                return f'{label} ({int(age // 60)} мин.)'
    return ''


def ignored(entry):
    disabled = (False, "0", "false")
    return (
        entry.get("problem_has_been_acknowledged") in (True, "1", "true")
        or int(entry.get("scheduled_downtime_depth") or 0) > 0
        or entry.get("notifications_enabled") in disabled
        or entry.get("checks_enabled") in disabled
        or entry.get("active_checks_enabled") in disabled
    )


def parse_lists(sd, hd, name):
    services, hosts = sd['data']['servicelist'], hd['data']['hostlist']
    if not isinstance(services, dict) or not isinstance(hosts, dict):
        raise ValueError('Invalid Nagios status lists')
    host_problems, service_problems = [], []
    ignored_hosts = {host for host, entry in hosts.items() if ignored(entry)}
    total_services = 0
    for host, entries in services.items():
        if not isinstance(entries, dict):
            raise ValueError('Invalid Nagios service entries')
        for service, svc in entries.items():
            total_services += 1
            if host in ignored_hosts or ignored(svc):
                continue
            status = svc.get('status')
            if type(status) is int and status == 2:
                continue
            state = {1:'PENDING',4:'WARNING',8:'UNKNOWN',16:'CRITICAL'}.get(status, 'UNKNOWN') if type(status) is int else 'UNKNOWN'
            service_problems.append({'server':name, 'type':'service', 'host':host, 'service':service, 'state':state, 'output':svc.get('plugin_output','')})
    for host, entry in hosts.items():
        if host in ignored_hosts:
            continue
        status = entry.get('status')
        if type(status) is int and status == 2:
            continue
        state = {1:'PENDING',4:'DOWN',8:'UNREACHABLE'}.get(status, 'UNKNOWN') if type(status) is int else 'UNKNOWN'
        host_problems.append({'server':name, 'type':'host', 'host':host, 'state':state, 'output':entry.get('plugin_output','')})
    by_host = {}
    for p in service_problems:
        by_host.setdefault(p['host'], []).append({k:p[k] for k in ('service','state','output')})
    bad_hosts = {p['host'] for p in host_problems}
    incidents = [{**p, 'affected_services':by_host.get(p['host'], [])} for p in host_problems]
    incidents.extend(p for p in service_problems if p['host'] not in bad_hosts)
    critical = sum(p['state'] in ('CRITICAL','DOWN') for p in incidents)
    warning = sum(p['state'] == 'WARNING' for p in incidents)
    return {'server':name, 'ok':True, 'total_incidents':len(incidents), 'critical':critical,
            'warning':warning, 'unknown':len(incidents)-critical-warning,
            'host_incidents':len(host_problems), 'service_incidents':len(incidents)-len(host_problems),
            'total_hosts':len(hosts), 'total_services':total_services, 'problem_hosts':len(host_problems),
            'problem_services':len(service_problems), 'incidents':incidents}


async def query_server(server):
    name = server['name']
    stage = "configuration"
    try:
        url, auth, verify = connection(server)
        timeout = getattr(config, 'NAGIOS_TIMEOUT', 10.0)
        # Separate digest auth objects per request: the challenge/nonce is mutable.
        async def fetch(query):
            _, request_auth, _ = connection(server)
            async with httpx.AsyncClient(timeout=timeout, auth=request_auth, verify=verify,
                                         trust_env=False, follow_redirects=False) as client:
                response = await client.get(url, params={'query':query, 'details':'true'},
                                            headers={'Cache-Control': 'no-cache, no-store', 'Pragma': 'no-cache'})
                response.raise_for_status()
                return response.json()
        async def both():
            return await asyncio.gather(fetch('servicelist'), fetch('hostlist'), return_exceptions=True)
        stage = "request"
        sd, hd = await asyncio.wait_for(both(), timeout=timeout)
        for result in (sd, hd):
            if isinstance(result, BaseException):
                raise result
        now = time.time()
        for label, payload in (('хостове', hd), ('услуги', sd)):
            warning = freshness_warning(payload, now)
            if warning:
                return {'server': name, 'ok': False, 'error': f'{label} · {warning}', 'stale': True}
        return parse_lists(sd, hd, name)
    except Exception as exc:
        reason = monitoring_error(exc, stage)
        print(f'Nagios {name}: {reason}')
        return {'server':name, 'ok':False, 'error':reason}


async def get_nagios_problems():
    results = await asyncio.gather(*(query_server(s) for s in configured_servers()))
    good = [r for r in results if r['ok']]
    failed = [r for r in results if not r['ok']]
    return {**{k:sum(r[k] for r in good) for k in COUNTS},
            'complete':not failed, 'servers_total':len(results), 'servers_ok':len(good),
            'servers_failed':len(failed), 'failed_servers':failed,
            'servers':[{k:v for k,v in r.items() if k != 'incidents'} for r in results],
            'incidents':[p for r in good for p in r['incidents']]}


NAGIOS_RANKS = {'PENDING': 1, 'WARNING': 2, 'CRITICAL': 5,
                'UNKNOWN': 0, 'DOWN': 5, 'UNREACHABLE': 4}


def format_status_report(n):
    host_states = {'DOWN': 'отпаднал', 'UNREACHABLE': 'недостъпен',
                   'PENDING': 'в изчакване', 'UNKNOWN': 'неизвестно състояние'}
    lines = []
    for server in n['servers']:
        if lines:
            lines.append('')
        name = server['server']
        if not server['ok']:
            status = 'остарял отчет' if server.get('stale') else 'недостъпен'
            lines.append(instance_header(name, error=f"{status} ({server['error']})"))
            continue
        count = server['total_incidents']
        lines.append(instance_header(name, count))
        alarms = []
        for p in n['incidents']:
            if p['server'] != name:
                continue
            label = host_states[p['state']] if p['type'] == 'host' else p['service']
            alarms.append((NAGIOS_RANKS[p['state']], p['host'], label))
            for s in p.get('affected_services', []):
                alarms.append((NAGIOS_RANKS[s['state']], p['host'], s['service']))
        lines.extend(host_lines(alarms))
    return '\n'.join(lines)
