"""The local proxy behind the website blocker. launchd starts it, see install.sh.

Every browser request comes through here. Hosts matching blocklist.txt get block.html,
everything else goes through untouched. Settings come from config.txt; outside UNLOCK_HOURS
the block page has no unlock button and earlier unlocks stop counting. Unlocks and title checks live in memory only,
so a restart blocks everything again.

Privacy: nothing about visited sites is written to disk, and the memory holds no site names.
Unlocks and title verdicts are keyed by a keyed hash of the host (the key is random per run),
they expire after minutes, and certificates for blocked sites are made per connection and dropped.

Read top to bottom: rules, one request, the blocking decision, the block page, the server.
The plumbing (HTTP, tunnelling, certificates) is at the end.

  python3 server.py PORT
  python3 server.py --check     only report bad rules in blocklist.txt and bad settings in config.txt
"""
import hashlib
import os
import re
import selectors
import socket
import socketserver
import secrets
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.request

DIR = os.path.dirname(os.path.abspath(__file__))
OPENSSL = '/usr/bin/openssl'
TITLE_TTL = 600   # how long a title verdict is remembered (in seconds)
USER_AGENT = 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 Safari/605.1.15'
CONNECTION_ESTABLISHED = b'HTTP/1.1 200 Connection established\r\n\r\n'


def read(name):
    with open(os.path.join(DIR, name), encoding='utf-8') as f:
        return f.read()


def warn(message):
    print(message, file=sys.stderr, flush=True)


# --- Rules from blocklist.txt

def load_rules():
    """Returns (domains, host regexes, title regexes, allowed domains). Warns about bad lines."""
    domains, host_res, title_res, allowed = [], [], [], []
    for line in read('blocklist.txt').splitlines():
        line = line.strip()
        if not line or line.startswith('#'):
            continue
        kind, _, value = line.partition(':')
        kind, value = kind.strip().lower(), value.strip()
        if kind == 'allow':
            if re.fullmatch(r'[a-z0-9.-]+', value, re.I):
                allowed.append(value.lower())
            else:
                warn(f'bad allow domain in blocklist.txt: {value}')
        elif kind in ('regex', 'title'):
            try:
                (host_res if kind == 'regex' else title_res).append(re.compile(value, re.I))
            except re.error:
                warn(f'bad regex in blocklist.txt: {value}')
        else:
            domains.append(line.lower())
    return domains, host_res, title_res, allowed


DOMAINS, HOST_RES, TITLE_RES, ALLOWED = load_rules()


# --- Settings from config.txt

def load_config():
    """Returns {setting: value}, with defaults for missing ones. Warns about unknown lines."""
    config = {'WAIT_SECONDS': '30', 'UNLOCK_MINUTES': '10', 'UNLOCK_HOURS': ''}
    for line in read('config.txt').splitlines():
        line = line.split('#', 1)[0].strip()
        if not line:
            continue
        name, sep, value = line.partition('=')
        name = name.strip().upper()
        if sep and name in config:
            config[name] = value.strip()
        else:
            warn(f'unknown setting in config.txt: {line}')
    return config


def parse_hours(text):
    """'13:00-22:00, 23:00-01:00' -> [(780, 1320), (1380, 60)] in minutes after midnight."""
    ranges = []
    for part in filter(None, (part.strip() for part in text.split(','))):
        match = re.fullmatch(r'(\d{1,2}):(\d{2})\s*-\s*(\d{1,2}):(\d{2})', part)
        hours = [int(n) for n in match.groups()] if match else []
        if not hours or hours[0] > 23 or hours[2] > 24 or hours[1] > 59 or hours[3] > 59:
            sys.exit(f'bad UNLOCK_HOURS range in config.txt: {part}')
        ranges.append((hours[0] * 60 + hours[1], hours[2] * 60 + hours[3]))
    return ranges


def number(name):
    value = CONFIG[name]
    if not value.isdigit():
        sys.exit(f'{name} in config.txt must be a whole number, not: {value}')
    return int(value)


CONFIG = load_config()
WAIT, MINUTES = number('WAIT_SECONDS'), number('UNLOCK_MINUTES')
UNLOCK_HOURS = parse_hours(CONFIG['UNLOCK_HOURS'])
if sys.argv[1:] == ['--check']:
    sys.exit(0)
PORT = int(sys.argv[1])


def locked_until():
    """Outside UNLOCK_HOURS: when the button works again ('13:00'). Inside them, or with none: None."""
    if not UNLOCK_HOURS:
        return None
    now = time.localtime()
    minute = now.tm_hour * 60 + now.tm_min
    for start, end in UNLOCK_HOURS:
        if start <= minute < end if start <= end else (minute >= start or minute < end):
            return None
    start = min(UNLOCK_HOURS, key=lambda hours: (hours[0] - minute) % 1440)[0]
    return f'{start // 60:02}:{start % 60:02}'

# --- State, in memory only, without site names (see fingerprint)
unlocked = {}   # fingerprint(key) -> expiry time
titles = {}     # fingerprint(host) -> (blocked?, expiry time)
FINGERPRINT_KEY = secrets.token_bytes(32)   # random per run, never leaves this process


def fingerprint(name):
    """A keyed hash of a host name: lets us recognise a host without keeping its name."""
    return hashlib.blake2b(name.encode(), key=FINGERPRINT_KEY, digest_size=16).digest()


# --- One browser request

def handle_request(client):
    client.settimeout(20)
    head, rest = read_head(client)
    request = re.match(r'(\S+) (\S+) (\S+)', head or '')
    if not request:
        return
    method, target, version = request.groups()
    if target.startswith('/proxy.pac'):
        return respond(client, '200 OK', 'application/x-ns-proxy-autoconfig', PAC)
    destination = parse_destination(method, target)
    if not destination:
        return respond(client, '400 Bad Request', 'text/plain', '')
    host, port, path = destination

    key = blocked_key(host, port)
    if key and method == 'CONNECT':
        show_block_page_over_https(client, host, key)
    elif key:
        show_block_page(client, key, path)
    elif method == 'CONNECT':   # HTTPS: the browser talks TLS with the site itself, we only tunnel
        pass_through(client, host, port, rest, reply=CONNECTION_ESTABLISHED)
    else:                       # plain HTTP: resend the request without the proxy-only headers
        pass_through(client, host, port, direct_request(head, f'{method} {path} {version}') + rest)


# --- Is this host blocked?

def blocked_key(host, port):
    """Returns the key to block (and unlock) this host under, or None to let it through."""
    if re.fullmatch(r'[\d.]+', host) or ':' in host or host == 'localhost' or is_unlocked(host):
        return None
    if any(under(host, domain) for domain in ALLOWED):
        return None
    for domain in DOMAINS:
        if under(host, domain):
            return domain
    key = host[4:] if host.startswith('www.') else host
    if any(regex.search(host) for regex in HOST_RES) or blocked_by_title(host, port):
        return key
    return None


def under(host, domain):
    """True if host is the domain or one of its subdomains."""
    return host == domain or host.endswith('.' + domain)


def is_unlocked(host):
    """True if host or a domain above it is unlocked: www.youtube.com, youtube.com, com.
    Outside UNLOCK_HOURS nothing is unlocked, not even what was unlocked just before."""
    if locked_until():
        return False
    parts = host.split('.')
    parents = ('.'.join(parts[i:]) for i in range(len(parts)))
    return any(unlocked.get(fingerprint(name), 0) > time.time() for name in parents)


def blocked_by_title(host, port):
    if not TITLE_RES or port not in (80, 443):
        return False
    cached = titles.get(fingerprint(host))
    if cached and cached[1] > time.time():
        return cached[0]
    title = fetch_title(f'{"https" if port == 443 else "http"}://{host}/')
    blocked = any(regex.search(title) for regex in TITLE_RES)
    titles[fingerprint(host)] = (blocked, time.time() + TITLE_TTL)
    return blocked


# --- The block page

def show_block_page(sock, key, path):
    until = locked_until()
    if path.startswith('/__unlock') and not until:
        unlocked[fingerprint(key)] = time.time() + MINUTES * 60
    html = read('block.html')
    for placeholder, value in {'__SITE__': key, '__WAIT__': str(WAIT), '__MINUTES__': str(MINUTES),
                               '__UNLOCKED__': 'true' if is_unlocked(key) else 'false',
                               '__LOCKED_UNTIL__': until or ''}.items():
        html = html.replace(placeholder, value)
    respond(sock, '200 OK', 'text/html; charset=utf-8', html)


def show_block_page_over_https(client, host, key):
    """Pretends to be the site, with a certificate from our local CA, to answer with the block page."""
    context = tls_server_context(host)
    client.sendall(CONNECTION_ESTABLISHED)
    client = context.wrap_socket(client, server_side=True)
    head, _ = read_head(client)
    request = re.match(r'\S+ (\S+)', head or '')
    if request:
        show_block_page(client, key, request.group(1))


# Tells the browser what goes through us. Local addresses and allowed domains go direct.
PAC = f'''function FindProxyForURL(url, host) {{
  if (isPlainHostName(host){''.join(f' || host == "{d}" || dnsDomainIs(host, ".{d}")' for d in ALLOWED)} ||
      dnsDomainIs(host, ".local") || host == "localhost" ||
      /^(127\\.|10\\.|192\\.168\\.|172\\.(1[6-9]|2[0-9]|3[01])\\.|\\[?::1)/.test(host)) return "DIRECT";
  return "PROXY 127.0.0.1:{PORT}; DIRECT";
}}
'''


# --- The server: one thread per connection

class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            handle_request(self.request)
        except OSError:
            pass   # the browser or the site hung up, timed out, or TLS failed: nothing to do


class Server(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 256
    last_cleanup = 0

    def handle_error(self, request, client_address):
        # Only the kind of error: its message or traceback could name the site (e.g. openssl's /CN=host).
        warn(f'request failed: {type(sys.exc_info()[1]).__name__}')

    def service_actions(self):   # runs between requests: forget expired entries once a minute
        now = time.time()
        if now - self.last_cleanup < 60:
            return
        self.last_cleanup = now
        for key, expiry in list(unlocked.items()):
            if expiry <= now:
                unlocked.pop(key, None)
        for host, (_, expiry) in list(titles.items()):
            if expiry <= now:
                titles.pop(host, None)


# --- Plumbing: nothing below knows about rules or state

def parse_destination(method, target):
    """Returns (host, port, path) of a proxy request, or None if it isn't one."""
    if method == 'CONNECT':   # "host:443" or "[::1]:443"; the empty group stands in for the path
        match = re.fullmatch(r'\[?([^\]]+?)\]?:(\d+)()', target)
    else:                     # "http://host:8080/path"
        match = re.match(r'http://([^/:]+)(?::(\d+))?(/\S*)?', target, re.I)
    if not match or not re.fullmatch(r'[a-z0-9.:-]+', match.group(1), re.I):
        return None
    host, port, path = match.groups()
    return host.lower(), int(port or 80), path or '/'


def read_head(sock):
    """Returns (head, bytes already read after it), or (None, b'') if the other side gave up."""
    buf = b''
    while b'\r\n\r\n' not in buf:
        chunk = sock.recv(16384)
        if not chunk or len(buf) > 65536:
            return None, b''
        buf += chunk
    head, rest = buf.split(b'\r\n\r\n', 1)
    return head.decode('latin-1'), rest


def respond(sock, status, content_type, body):
    body = body.encode('utf-8')
    sock.sendall(f'HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nCache-Control: no-store\r\n'
                 f'Content-Length: {len(body)}\r\nConnection: close\r\n\r\n'.encode() + body)


def direct_request(head, request_line):
    """Turns a request sent to a proxy into one for the site itself."""
    lines = [line for line in head.split('\r\n')[1:]
             if not re.match(r'(proxy-connection|connection|keep-alive):', line, re.I)]
    return '\r\n'.join([request_line, *lines, 'Connection: close', '', '']).encode('latin-1')


def pass_through(client, host, port, first_bytes, reply=b''):
    """Connects to the real site, then copies bytes both ways until either side hangs up."""
    try:
        upstream = socket.create_connection((host, port), timeout=10)
    except OSError:
        return respond(client, '502 Bad Gateway', 'text/plain', '')
    with upstream:
        client.sendall(reply)
        upstream.sendall(first_bytes)
        client.settimeout(None)
        upstream.settimeout(None)
        with selectors.DefaultSelector() as selector:
            selector.register(client, selectors.EVENT_READ, upstream)
            selector.register(upstream, selectors.EVENT_READ, client)
            while True:
                for source, _ in selector.select():
                    data = source.fileobj.recv(65536)
                    if not data:
                        return
                    source.data.sendall(data)


class FewRedirects(urllib.request.HTTPRedirectHandler):
    max_redirections = 3


# No system proxy (that would be us) and no certificate checks: we only want the <title>.
title_fetcher = urllib.request.build_opener(
    urllib.request.ProxyHandler({}),
    urllib.request.HTTPSHandler(context=ssl._create_unverified_context()),
    FewRedirects)


def fetch_title(url):
    """Returns the page's <title>, or '' if the page has none or can't be reached."""
    page = b''
    try:
        request = urllib.request.Request(url, headers={'User-Agent': USER_AGENT})
        with title_fetcher.open(request, timeout=3) as response:
            while b'</title' not in page.lower() and len(page) < 200_000:
                chunk = response.read1(16384)
                if not chunk:
                    break
                page += chunk
    except Exception:
        pass
    match = re.search(rb'<title[^>]*>(.*?)</title', page, re.I | re.S)
    return match.group(1).decode('utf-8', 'replace') if match else ''


def tls_server_context(host):
    """Returns an SSL context with a fresh certificate for host, signed by our local CA.
    Python can't make certificates, so macOS's openssl does it. An EC key takes milliseconds,
    so nothing is cached: no list of blocked sites builds up in memory."""
    with tempfile.TemporaryDirectory() as tmp:   # private (0700), gone a few milliseconds later
        key, ext, cert = (os.path.join(tmp, name) for name in ('leaf.key', 'ext.cnf', 'leaf.pem'))
        with open(ext, 'w') as f:
            f.write(f'subjectAltName=DNS:{host}\nextendedKeyUsage=serverAuth\n'
                    'keyUsage=critical,digitalSignature\nbasicConstraints=CA:FALSE\n')
        subprocess.run([OPENSSL, 'ecparam', '-name', 'prime256v1', '-genkey', '-noout', '-out', key],
                       capture_output=True, check=True)
        csr = subprocess.run([OPENSSL, 'req', '-new', '-key', key, '-subj', f'/CN={host}'],
                             capture_output=True, check=True).stdout
        subprocess.run([OPENSSL, 'x509', '-req', '-days', '30', '-extfile', ext, '-out', cert,
                        '-CA', os.path.join(DIR, 'ca.pem'), '-CAkey', os.path.join(DIR, 'ca.key'),
                        '-set_serial', str(secrets.randbelow(2 ** 31))],
                       input=csr, capture_output=True, check=True)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key)
    return context


with Server(('127.0.0.1', PORT), Handler) as server:
    server.serve_forever()
