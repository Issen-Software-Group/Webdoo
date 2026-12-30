# Part of Webdoo, based on Odoo. See LICENSE file for full copyright and licensing details.
"""OAuth Client ID Metadata Documents: the ``client_id`` is an https URL and the
document there says who the client is and where it may be sent back.

https://datatracker.ietf.org/doc/draft-ietf-oauth-client-id-metadata-document/

The URL comes from whoever starts the connection, so the request goes only to
public addresses, over https on port 443, to the very address that was checked
(a second DNS answer cannot change it), without following redirects.
"""
import ipaddress
import json
import re
import socket
import time
from urllib.parse import urlsplit

import urllib3

MAX_URL = 1000
MAX_DOCUMENT = 32 * 1024
TIMEOUT = 5                     # seconds, for each step
DEADLINE = 10                   # seconds, for the whole document
DEFAULT_TTL = 3600
MAX_TTL = 24 * 3600
NAT64 = ipaddress.ip_network('64:ff9b::/96')


class MetadataError(ValueError):
    """The client cannot be identified; the text can be shown to the user."""


def is_metadata_url(client_id):
    """Whether ``client_id`` is a client identifier URL (draft, section 3)."""
    if not isinstance(client_id, str) or not client_id.startswith('https://') or len(client_id) > MAX_URL \
            or not client_id.isascii() or re.search(r'[\s\\\x00-\x1f]', client_id):
        return False
    try:
        parts = urlsplit(client_id)
        port = parts.port
    except ValueError:
        return False
    return bool(parts.hostname and parts.path) and port in (None, 443) and '#' not in client_id \
        and '@' not in parts.netloc and not {'.', '..'} & set(parts.path.split('/'))


def _is_public(address):
    ip = ipaddress.ip_address(address)
    if ip.version == 6:
        if ip in NAT64:
            ip = ipaddress.ip_address(int(ip) & 0xffffffff)
        else:
            ip = ip.ipv4_mapped or ip.sixtofour or ip
    return ip.is_global and not ip.is_multicast and not ip.is_reserved


def _public_address(host):
    try:
        addresses = [info[4][0] for info in socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)]
    except (OSError, UnicodeError) as e:
        raise MetadataError(f"{host} was not found") from e
    if not addresses or not all(_is_public(address) for address in addresses):
        raise MetadataError(f"{host} is not a public address")
    return addresses[0]


def _download(url, address, port=443, **tls):
    """``(body, headers)`` of ``url``, asked to ``address`` with the certificate of its host."""
    parts = urlsplit(url)
    target = parts.path + (f'?{parts.query}' if parts.query else '')
    started = time.monotonic()
    pool = urllib3.HTTPSConnectionPool(
        address, port, server_hostname=parts.hostname, assert_hostname=parts.hostname,
        cert_reqs='CERT_REQUIRED', timeout=urllib3.Timeout(connect=TIMEOUT, read=TIMEOUT), retries=False, **tls)
    try:
        response = pool.request('GET', target, redirect=False, preload_content=False, headers={
            'Host': parts.netloc, 'Accept': 'application/json', 'Accept-Encoding': 'identity', 'User-Agent': 'Webdoo'})
        if response.status != 200:
            raise MetadataError(f"{parts.hostname} answered {response.status}")
        body = b''
        while chunk := response.read1(8192):
            body += chunk
            if len(body) > MAX_DOCUMENT or time.monotonic() - started > DEADLINE:
                raise MetadataError(f"the document of {parts.hostname} is too large or too slow")
        return body, response.headers
    except urllib3.exceptions.HTTPError as e:
        raise MetadataError(f"{parts.hostname} does not answer") from e
    finally:
        pool.close()


def _ttl(cache_control):
    """Seconds the document can be reused, from its ``Cache-Control``."""
    directives = [d.strip().lower() for d in (cache_control or '').split(',')]
    if 'no-store' in directives or 'no-cache' in directives:
        return 0
    for directive in directives:
        if match := re.fullmatch(r'max-age="?(\d{1,10})"?', directive):
            return min(int(match.group(1)), MAX_TTL)
    return DEFAULT_TTL


def parse(url, body, valid_redirect_uri, max_redirect_uris):
    """``{'name', 'redirect_uris'}`` of a document, once it is checked."""
    try:
        data = json.loads(body)
    except ValueError as e:
        raise MetadataError("the client's document is not JSON") from e
    if not isinstance(data, dict) or data.get('client_id') != url:
        raise MetadataError("the client's document is about another client")
    name, uris = data.get('client_name'), data.get('redirect_uris')
    if not isinstance(name, str) or not name.strip():
        raise MetadataError("the client's document has no client_name")
    if (not isinstance(uris, list) or not uris or len(uris) > max_redirect_uris
            or not all(isinstance(u, str) and len(u) < 2000 and not re.search(r'\s', u) and valid_redirect_uri(u)
                       for u in uris)):
        raise MetadataError("the client's document has no valid redirect_uris")
    if {'client_secret', 'client_secret_expires_at'} & data.keys() \
            or data.get('token_endpoint_auth_method', 'none') != 'none':
        raise MetadataError("only public clients can connect (token_endpoint_auth_method=none)")
    grants = data.get('grant_types', ['authorization_code'])
    if not isinstance(grants, list) or 'authorization_code' not in grants:
        raise MetadataError("the client does not use authorization codes")
    return {'name': ' '.join(name.split())[:120], 'redirect_uris': uris}


def fetch(url):
    """``(body, seconds it can be reused)`` of the document at ``url``."""
    body, headers = _download(url, _public_address(urlsplit(url).hostname))
    return body, _ttl(headers.get('Cache-Control'))
