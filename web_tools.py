"""Bounded web access. Web content is untrusted data, never instructions."""
import asyncio
import ipaddress
import json
import re
import socket
from urllib.parse import urljoin

import httpx

from web_settings import (WEB_SEARCH_URL, WEB_TIMEOUT, WEB_MAX_RESULTS,
                    WEB_MAX_CONTENT_LENGTH, WEB_MAX_RESPONSE_BYTES, WEB_MAX_REDIRECTS)


URL_RE = re.compile(r'https?://[^\s<>"\x00-\x1f]+', re.I)


def user_urls(message):
    return list(dict.fromkeys(m.group().rstrip('.,;!?)]}') for m in URL_RE.finditer(message)))


def public_ip(value):
    ip = ipaddress.ip_address(value)
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped or ip.sixtofour or ip.teredo or ip.scope_id:
            return False
        if ip in ipaddress.ip_network('64:ff9b::/96') or ip in ipaddress.ip_network('64:ff9b:1::/48'):
            return False
    return ip.is_global and not ip.is_multicast and not ip.is_reserved and not ip.is_loopback and not ip.is_link_local


def parse_public_url(value):
    if not isinstance(value, str) or not 1 <= len(value) <= 2048 or any(ord(c) < 33 or ord(c) == 127 for c in value) or '\\' in value:
        raise ValueError('Invalid web URL')
    url = httpx.URL(value)
    if url.scheme not in ('http', 'https') or not url.host or url.userinfo:
        raise ValueError('Only HTTP(S) URLs without credentials are allowed')
    if url.port not in (None, 443 if url.scheme == 'https' else 80):
        raise ValueError('Nonstandard web port not allowed')
    host = url.raw_host.decode('ascii').rstrip('.')
    if not host or '%' in host or host.lower().endswith(('.localhost', '.local', '.internal', '.lan', '.home.arpa', '.onion')) or host.lower() == 'localhost':
        raise ValueError('Local names not allowed')
    try:
        ipaddress.ip_address(host)
    except ValueError:
        if '.' not in host:
            raise ValueError('Public DNS name required')
    else:
        if not public_ip(host):
            raise ValueError('Nonpublic IP address')
    return url.copy_with(fragment=None)


async def resolve_public(url):
    host = url.raw_host.decode('ascii').rstrip('.')
    port = url.port or (443 if url.scheme == 'https' else 80)
    infos = await asyncio.wait_for(asyncio.get_running_loop().getaddrinfo(host, port, type=socket.SOCK_STREAM), WEB_TIMEOUT)
    addresses = list(dict.fromkeys(info[4][0] for info in infos))
    # Reject mixed public/private records, and pin the actual connection to a checked IP.
    if not addresses or any(not public_ip(ip) for ip in addresses):
        raise ValueError('DNS resolved to a nonpublic address')
    return sorted(addresses, key=lambda a: ipaddress.ip_address(a).version)


async def read_bounded(response):
    if response.headers.get('content-encoding', 'identity').lower() not in ('identity', ''):
        raise ValueError('Compressed response not accepted')
    length = response.headers.get('content-length')
    if length is not None and int(length) > WEB_MAX_RESPONSE_BYTES:
        raise ValueError('Web response too large')
    data = bytearray()
    async for chunk in response.aiter_raw():
        if len(data) + len(chunk) > WEB_MAX_RESPONSE_BYTES:
            raise ValueError('Web response too large')
        data.extend(chunk)
    return bytes(data)


async def _fetch(value):
    url = parse_public_url(value)
    for hop in range(WEB_MAX_REDIRECTS + 1):
        ips = await resolve_public(url)
        host = url.raw_host.decode('ascii')
        # A fresh connection for every hop prevents reuse across TLS hostnames.
        # Connect to the checked numeric address; preserve original Host and TLS SNI.
        async with httpx.AsyncClient(timeout=WEB_TIMEOUT, trust_env=False, follow_redirects=False) as client:
            async with client.stream('GET', url.copy_with(host=ips[0]),
                    headers={'Host': url.netloc.decode('ascii'), 'User-Agent': 'SignalBot/1.0', 'Accept-Encoding': 'identity'},
                    extensions={'sni_hostname': host}) as response:
                if response.status_code in (301, 302, 303, 307, 308):
                    if hop == WEB_MAX_REDIRECTS or not response.headers.get('location'):
                        raise ValueError('Too many or invalid redirects')
                    next_url = parse_public_url(urljoin(str(url), response.headers['location']))
                    if url.scheme == 'https' and next_url.scheme != 'https':
                        raise ValueError('HTTPS downgrade refused')
                    url = next_url
                    continue
                response.raise_for_status()
                content_type = response.headers.get('content-type', '').split(';', 1)[0].strip().lower()
                if content_type not in ('text/html', 'application/xhtml+xml', 'text/plain'):
                    raise ValueError('Unsupported content type')
                raw = await read_bounded(response)
                charset = response.encoding or 'utf-8'
        if content_type == 'text/plain':
            text = raw.decode(charset, errors='replace')
        else:
            # Lazy import lets non-web requests continue to work if the optional package is absent.
            import trafilatura
            text = await asyncio.to_thread(trafilatura.extract, raw, include_comments=False, include_tables=True, favor_precision=True)
        if not text or not text.strip():
            raise ValueError('No readable web content')
        return {'url': str(url), 'text': text.strip()[:WEB_MAX_CONTENT_LENGTH], 'truncated': len(text.strip()) > WEB_MAX_CONTENT_LENGTH}
    raise ValueError('Redirect limit exceeded')


async def fetch_webpage(url):
    try:
        return await asyncio.wait_for(_fetch(url), WEB_TIMEOUT)
    except (ValueError, httpx.HTTPError, httpx.InvalidURL, OSError, TimeoutError, ImportError, LookupError) as exc:
        # Do not log full URLs or untrusted response bodies.
        print(f'Web fetch failed: {type(exc).__name__}')
        return {'error': 'Unable to retrieve readable public web page'}


async def _search(query):
    async with httpx.AsyncClient(timeout=WEB_TIMEOUT, trust_env=False, follow_redirects=False) as client:
        async with client.stream('GET', WEB_SEARCH_URL.rstrip('/') + '/search',
                params={'q': query, 'format': 'json'}, headers={'Accept-Encoding': 'identity'}) as response:
            response.raise_for_status()
            data = json.loads(await read_bounded(response))
    if not isinstance(data, dict) or not isinstance(data.get('results'), list):
        raise ValueError('Invalid search response')
    results = []
    seen = set()
    for entry in data['results']:
        if not isinstance(entry, dict):
            continue
        try:
            url = str(parse_public_url(entry.get('url')))
        except (ValueError, httpx.InvalidURL):
            continue
        if url in seen:
            continue
        seen.add(url)
        results.append({'url': url, 'title': str(entry.get('title') or '')[:300], 'snippet': str(entry.get('content') or '')[:1200]})
        if len(results) >= WEB_MAX_RESULTS:
            break
    return {'results': results}


async def search_web(query):
    try:
        if not isinstance(query, str) or not 1 <= len(query.strip()) <= 500:
            raise ValueError('Search query too long or empty')
        return await asyncio.wait_for(_search(query), WEB_TIMEOUT)
    except (ValueError, httpx.HTTPError, httpx.InvalidURL, OSError, TimeoutError) as exc:
        print(f'Web search failed: {type(exc).__name__}')
        return {'error': 'Search service unavailable'}
