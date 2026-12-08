#!/usr/bin/env python3
"""Fetch public proxy share links, test them through Xray, and write CSV results."""
from __future__ import annotations
import base64, csv, ipaddress, json, os, re, shutil, socket, subprocess, tempfile, time
from pathlib import Path
from urllib.parse import urlparse, parse_qs, unquote
import requests

ROOT = Path(__file__).resolve().parent
SOURCES_FILE = Path(os.getenv("SOURCES_FILE", ROOT / "sources.txt"))
OUT = Path(os.getenv("OUTPUT_CSV", ROOT / "results.csv"))
XRAY = os.getenv("XRAY_BIN", "xray")
TIMEOUT = float(os.getenv("REQUEST_TIMEOUT", "10"))
REPEATS = max(1, min(int(os.getenv("REPEATS", "3")), 8))
MAX_FILES = 60
MAX_BYTES = 1_000_000
UA = "v2ray-scanner/1.0"

HTTP = requests.Session()
HTTP.headers.update({"User-Agent": UA})


def b64decode_text(s: str) -> str:
    s = s.strip().replace('-', '+').replace('_', '/')
    s += '=' * (-len(s) % 4)
    return base64.b64decode(s).decode('utf-8', errors='ignore')


def fetch_text(url: str) -> str:
    r = HTTP.get(url, timeout=TIMEOUT, allow_redirects=True)
    r.raise_for_status()
    if len(r.content) > MAX_BYTES:
        raise ValueError("source exceeds 1 MB")
    return r.text


def github_repo_files(url: str) -> list[str]:
    p = urlparse(url)
    bits = [x for x in p.path.strip('/').split('/') if x]
    if len(bits) < 2:
        raise ValueError("GitHub URL must include owner/repository")
    owner, repo = bits[0], bits[1].removesuffix('.git')
    api = f"https://api.github.com/repos/{owner}/{repo}"
    meta = HTTP.get(api, timeout=TIMEOUT, headers={"Accept": "application/vnd.github+json"})
    meta.raise_for_status()
    branch = meta.json().get("default_branch", "main")
    tree = HTTP.get(f"{api}/git/trees/{branch}?recursive=1", timeout=TIMEOUT)
    tree.raise_for_status()
    found = []
    for item in tree.json().get("tree", []):
        path = item.get("path", "")
        if item.get("type") != "blob" or not path.lower().endswith((".txt", ".yaml", ".yml", ".json", ".conf", ".log", ".md")):
            continue
        if item.get("size", MAX_BYTES + 1) > MAX_BYTES:
            continue
        found.append(f"https://raw.githubusercontent.com/{owner}/{repo}/{branch}/{path}")
        if len(found) >= MAX_FILES:
            break
    return found


def source_contents() -> list[str]:
    if not SOURCES_FILE.exists():
        raise FileNotFoundError(f"Missing {SOURCES_FILE}")
    texts = []
    for raw in SOURCES_FILE.read_text(encoding="utf-8").splitlines():
        url = raw.strip()
        if not url or url.startswith('#'):
            continue
        try:
            if 'github.com/' in url and 'raw.githubusercontent.com/' not in url and '/blob/' not in url:
                urls = github_repo_files(url)
            elif 'github.com/' in url and '/blob/' in url:
                urls = [url.replace('github.com/', 'raw.githubusercontent.com/').replace('/blob/', '/')]
            else:
                urls = [url]
            for u in urls:
                try:
                    texts.append(fetch_text(u))
                except Exception as e:
                    print(f"[source warning] {u}: {e}")
        except Exception as e:
            print(f"[source warning] {url}: {e}")
    return texts


def extract_links(texts: list[str]) -> list[str]:
    links = []
    for text in texts:
        candidates = re.findall(r'(?:vmess|vless|trojan|ss|socks5?|http)://[^\s<>"\']+', text, re.I)
        for item in candidates:
            links.append(item.rstrip('),;]'))
        # Many subscription endpoints return a single base64-encoded list.
        if not candidates:
            compact = ''.join(text.split())
            if len(compact) > 24 and re.fullmatch(r'[A-Za-z0-9_+/=-]+', compact):
                try:
                    decoded = b64decode_text(compact)
                    links.extend(re.findall(r'(?:vmess|vless|trojan|ss|socks5?|http)://[^\s<>"\']+', decoded, re.I))
                except Exception:
                    pass
    return list(dict.fromkeys(x.strip() for x in links if x.strip()))


def parse_vmess(link: str) -> dict:
    raw = link[len('vmess://'):].split('#', 1)[0]
    data = json.loads(b64decode_text(raw))
    host = data.get('add') or data.get('host')
    port = int(data.get('port', 0))
    uid = data.get('id')
    if not host or not port or not uid:
        raise ValueError('incomplete VMess URI')
    net = (data.get('net') or 'tcp').lower()
    tls = (data.get('tls') or '').lower() == 'tls'
    outbound = {"protocol": "vmess", "settings": {"vnext": [{"address": host, "port": port, "users": [{"id": uid, "alterId": int(data.get('aid', 0)), "security": data.get('scy') or 'auto'}]}]}}
    stream = {"network": net, "security": "tls" if tls else "none"}
    if tls:
        stream['tlsSettings'] = {"serverName": data.get('sni') or data.get('host') or host, "allowInsecure": False}
    if net == 'ws':
        stream['wsSettings'] = {"path": data.get('path') or '/', "headers": ({"Host": data.get('host')} if data.get('host') else {})}
    elif net == 'grpc':
        stream['grpcSettings'] = {"serviceName": data.get('path') or data.get('serviceName') or ''}
    elif net == 'httpupgrade':
        stream['httpupgradeSettings'] = {"path": data.get('path') or '/', "host": data.get('host') or host}
    outbound['streamSettings'] = stream
    return {"host": host, "port": port, "protocol": "vmess", "outbound": outbound}


def parse_uri(link: str) -> dict:
    scheme = link.split('://', 1)[0].lower()
    if scheme == 'vmess':
        return parse_vmess(link)
    if scheme == 'ss':
        body = link[5:].split('#', 1)[0]
        if '@' not in body:
            body = b64decode_text(body)
        parsed = urlparse('ss://' + body)
        if '@' not in parsed.netloc:
            raise ValueError('unsupported Shadowsocks URI')
        auth, hostport = parsed.netloc.rsplit('@', 1)
        if ':' not in auth:
            auth = b64decode_text(auth)
        method, password = auth.split(':', 1)
        host, port = hostport.rsplit(':', 1)
        outbound = {"protocol": "shadowsocks", "settings": {"servers": [{"address": host, "port": int(port), "method": method, "password": unquote(password)}]}}
        return {"host": host, "port": int(port), "protocol": "shadowsocks", "outbound": outbound}
    p = urlparse(link)
    host, port = p.hostname, p.port
    if not host or not port:
        raise ValueError('missing host or port')
    q = parse_qs(p.query)
    if scheme == 'vless':
        uid = unquote(p.username or '')
        if not uid:
            raise ValueError('missing VLESS UUID')
        sec = (q.get('security', ['none'])[0] or 'none').lower()
        net = (q.get('type', ['tcp'])[0] or 'tcp').lower()
        stream = {"network": net, "security": "tls" if sec in ('tls', 'reality') else 'none'}
        if sec == 'tls':
            stream['tlsSettings'] = {"serverName": q.get('sni', [host])[0], "allowInsecure": False, "alpn": q.get('alpn', [''])[0].split(',') if q.get('alpn') else []}
        elif sec == 'reality':
            stream['security'] = 'reality'
            stream['realitySettings'] = {"serverName": q.get('sni', [host])[0], "fingerprint": q.get('fp', ['chrome'])[0], "publicKey": q.get('pbk', [''])[0], "shortId": q.get('sid', [''])[0], "spiderX": q.get('spx', ['/'])[0]}
        if net == 'ws':
            stream['wsSettings'] = {"path": q.get('path', ['/'])[0], "headers": ({"Host": q.get('host', [''])[0]} if q.get('host') else {})}
        elif net == 'grpc':
            stream['grpcSettings'] = {"serviceName": q.get('serviceName', [''])[0]}
        elif net == 'httpupgrade':
            stream['httpupgradeSettings'] = {"path": q.get('path', ['/'])[0], "host": q.get('host', [host])[0]}
        outbound = {"protocol": "vless", "settings": {"vnext": [{"address": host, "port": port, "users": [{"id": uid, "encryption": q.get('encryption', ['none'])[0], "flow": q.get('flow', [''])[0]}]}]}, "streamSettings": stream}
        if not q.get('flow', [''])[0]:
            outbound['settings']['vnext'][0]['users'][0].pop('flow', None)
    elif scheme == 'trojan':
        password = unquote(p.username or '')
        stream = {"network": q.get('type', ['tcp'])[0], "security": "tls", "tlsSettings": {"serverName": q.get('sni', [host])[0], "allowInsecure": False}}
        if stream['network'] == 'ws':
            stream['wsSettings'] = {"path": q.get('path', ['/'])[0], "headers": ({"Host": q.get('host', [''])[0]} if q.get('host') else {})}
        outbound = {"protocol": "trojan", "settings": {"servers": [{"address": host, "port": port, "password": password}]}, "streamSettings": stream}
    elif scheme in ('socks', 'socks5', 'http'):
        obj = {"address": host, "port": port}
        if p.username:
            obj.update({"users": [{"user": unquote(p.username), "pass": unquote(p.password or '')}]})
        outbound = {"protocol": "socks" if scheme.startswith('socks') else 'http', "settings": {"servers": [obj]}}
    else:
        raise ValueError(f'unsupported scheme: {scheme}')
    return {"host": host, "port": port, "protocol": scheme, "outbound": outbound}


def resolve_ip(host: str) -> str:
    try:
        return socket.gethostbyname(host)
    except Exception:
        return ''


def geo(ip: str) -> tuple[str, str, str]:
    try:
        obj = HTTP.get(f"http://ip-api.com/json/{ip}?fields=status,country,city,isp,query", timeout=TIMEOUT).json()
        if obj.get('status') == 'success':
            return obj.get('country', ''), obj.get('city', ''), obj.get('isp', '')
    except Exception:
        pass
    return '', '', ''


def test_one(item: dict) -> dict:
    host, port = item['host'], item['port']
    tcp_ms = ''
    try:
        start = time.perf_counter()
        with socket.create_connection((host, port), timeout=TIMEOUT):
            tcp_ms = round((time.perf_counter() - start) * 1000, 2)
    except Exception:
        pass
    local_port = 20000 + (os.getpid() % 20000)
    with tempfile.TemporaryDirectory(prefix='xray-test-') as td:
        cfg = {"log": {"loglevel": "error"}, "inbounds": [{"listen": "127.0.0.1", "port": local_port, "protocol": "socks", "settings": {"auth": "noauth", "udp": False}}], "outbounds": [dict(item['outbound'], tag="proxy")]}
        cfg_path = Path(td) / 'config.json'
        cfg_path.write_text(json.dumps(cfg), encoding='utf-8')
        proc = subprocess.Popen([XRAY, 'run', '-c', str(cfg_path)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            ready = False
            for _ in range(30):
                if proc.poll() is not None:
                    raise RuntimeError('Xray exited; configuration may be unsupported')
                try:
                    with socket.create_connection(('127.0.0.1', local_port), timeout=0.2):
                        ready = True; break
                except OSError:
                    time.sleep(0.15)
            if not ready:
                raise RuntimeError('local proxy did not start')
            session = requests.Session()
            session.proxies = {"http": f"socks5h://127.0.0.1:{local_port}", "https": f"socks5h://127.0.0.1:{local_port}"}
            session.headers.update({"User-Agent": UA})
            ip = ''
            ip_start = time.perf_counter()
            r = session.get('https://api.ipify.org?format=json', timeout=TIMEOUT)
            r.raise_for_status(); ip = r.json().get('ip', '')
            ip_ms = round((time.perf_counter() - ip_start) * 1000, 2)
            samples = []
            for _ in range(REPEATS):
                t = time.perf_counter()
                rr = session.get('https://www.gstatic.com/generate_204', timeout=TIMEOUT)
                rr.raise_for_status()
                samples.append(round((time.perf_counter() - t) * 1000, 2))
            country, city, isp = geo(ip) if ip else ('', '', '')
            return {"status": "OK", "exit_ip": ip, "country": country, "city": city, "isp": isp,
                    "tcp_connect_ms": tcp_ms, "proxy_ip_lookup_ms": ip_ms,
                    "http_avg_ms": round(sum(samples)/len(samples), 2),
                    "http_min_ms": min(samples), "http_max_ms": max(samples),
                    "successful_tests": len(samples), "error": ''}
        finally:
            proc.terminate()
            try: proc.wait(timeout=2)
            except subprocess.TimeoutExpired: proc.kill()


def main() -> None:
    texts = source_contents()
    links = extract_links(texts)
    print(f"Found {len(links)} unique share links")
    rows = []
    for n, link in enumerate(links, 1):
        row = {"source_index": n, "protocol": '', "server": '', "port": '', "server_ip": '',
               "status": "ERROR", "exit_ip": '', "country": '', "city": '', "isp": '',
               "tcp_connect_ms": '', "proxy_ip_lookup_ms": '', "http_avg_ms": '',
               "http_min_ms": '', "http_max_ms": '', "successful_tests": 0, "error": ''}
        try:
            item = parse_uri(link)
            row.update({"protocol": item['protocol'], "server": item['host'], "port": item['port'], "server_ip": resolve_ip(item['host'])})
            row.update(test_one(item))
            print(f"[{n}/{len(links)}] {item['protocol']} {item['host']}:{item['port']} -> {row['http_avg_ms']} ms")
        except Exception as e:
            row['error'] = str(e)[:240]
            print(f"[{n}/{len(links)}] failed: {row['error']}")
        rows.append(row)
    fields = list(rows[0].keys()) if rows else ["source_index", "protocol", "server", "port", "server_ip", "status", "exit_ip", "country", "city", "isp", "tcp_connect_ms", "proxy_ip_lookup_ms", "http_avg_ms", "http_min_ms", "http_max_ms", "successful_tests", "error"]
    rows.sort(key=lambda x: (x['status'] != 'OK', float(x['http_avg_ms']) if x['http_avg_ms'] != '' else 10**12))
    with OUT.open('w', newline='', encoding='utf-8-sig') as f:
        writer = csv.DictWriter(f, fieldnames=fields); writer.writeheader(); writer.writerows(rows)
    print(f"Wrote {len(rows)} rows to {OUT}")

if __name__ == '__main__':
    main()
