#!/usr/bin/env python3
"""Concurrent V2Ray/Xray share-link checker with incremental CSV checkpoints."""
from __future__ import annotations

import base64
import csv
import hashlib
import ipaddress
import json
import os
import re
import shutil
import socket
import subprocess
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlparse

import requests

ROOT = Path(__file__).resolve().parent
SOURCES_FILE = Path(os.getenv("SOURCES_FILE", str(ROOT / "sources.txt")))
OUT = Path(os.getenv("OUTPUT_CSV", str(ROOT / "results.csv")))
XRAY = os.getenv("XRAY_BIN", "xray")
TIMEOUT = max(2.0, min(float(os.getenv("REQUEST_TIMEOUT", "5")), 30.0))
REPEATS = max(1, min(int(os.getenv("REPEATS", "2")), 5))
WORKERS = max(1, min(int(os.getenv("WORKERS", "10")), 20))
MAX_FILES = 80
MAX_BYTES = 1_000_000
UA = "v2ray-scanner/2.0"

FIELDS = [
    "source_index", "config_id", "protocol", "server", "port", "server_ip",
    "status", "exit_ip", "country", "city", "isp", "tcp_connect_ms", "tcp_error",
    "proxy_ip_lookup_ms", "http_avg_ms", "http_min_ms", "http_max_ms",
    "successful_tests", "total_tests", "error",
]
_tls = threading.local()
_geo_cache: dict[str, tuple[str, str, str]] = {}
_geo_lock = threading.Lock()
_write_lock = threading.Lock()


def session() -> requests.Session:
    if not hasattr(_tls, "session"):
        _tls.session = requests.Session()
        _tls.session.headers.update({"User-Agent": UA})
    return _tls.session


def b64decode_text(value: str) -> str:
    value = value.strip().replace("-", "+").replace("_", "/")
    value += "=" * (-len(value) % 4)
    return base64.b64decode(value).decode("utf-8", errors="ignore")


def fetch_text(url: str) -> str:
    response = session().get(url, timeout=TIMEOUT, allow_redirects=True)
    response.raise_for_status()
    if len(response.content) > MAX_BYTES:
        raise ValueError("source exceeds 1 MB")
    return response.text


def github_repo_files(url: str) -> list[str]:
    parsed = urlparse(url)
    bits = [part for part in parsed.path.strip("/").split("/") if part]
    if len(bits) < 2:
        raise ValueError("GitHub URL must include owner/repository")
    owner, repo = bits[0], bits[1].removesuffix(".git")
    api = f"https://api.github.com/repos/{owner}/{repo}"
    meta = session().get(api, timeout=TIMEOUT, headers={"Accept": "application/vnd.github+json"})
    meta.raise_for_status()
    branch = meta.json().get("default_branch", "main")
    tree = session().get(f"{api}/git/trees/{branch}?recursive=1", timeout=TIMEOUT)
    tree.raise_for_status()
    if tree.json().get("truncated"):
        print(f"[source warning] repository tree is truncated: {owner}/{repo}")
    result = []
    allowed = (".txt", ".yaml", ".yml", ".json", ".conf", ".log", ".md", ".sub")
    for item in tree.json().get("tree", []):
        path = item.get("path", "")
        if item.get("type") != "blob" or not path.lower().endswith(allowed):
            continue
        if item.get("size", MAX_BYTES + 1) > MAX_BYTES:
            continue
        result.append(f"https://raw.githubusercontent.com/{owner}/{repo}/{branch}/{path}")
        if len(result) >= MAX_FILES:
            break
    return result


def source_urls(url: str) -> list[str]:
    if "github.com/" in url and "raw.githubusercontent.com/" not in url and "/blob/" not in url:
        return github_repo_files(url)
    if "github.com/" in url and "/blob/" in url:
        return [url.replace("github.com/", "raw.githubusercontent.com/").replace("/blob/", "/")]
    return [url]


def source_contents() -> list[str]:
    if not SOURCES_FILE.exists():
        raise FileNotFoundError(f"Missing sources file: {SOURCES_FILE}")
    texts: list[str] = []
    for line in SOURCES_FILE.read_text(encoding="utf-8").splitlines():
        url = line.strip()
        if not url or url.startswith("#"):
            continue
        try:
            for source_url in source_urls(url):
                try:
                    texts.append(fetch_text(source_url))
                    print(f"[source] fetched {source_url}")
                except Exception as exc:
                    print(f"[source warning] {source_url}: {type(exc).__name__}: {exc}")
        except Exception as exc:
            print(f"[source warning] {url}: {type(exc).__name__}: {exc}")
    return texts


LINK_RE = re.compile(r"(?:vmess|vless|trojan|ss|socks5?|http)://[^\s<>\"']+", re.I)


def extract_links(texts: list[str]) -> list[str]:
    links: list[str] = []
    for text in texts:
        links.extend(match.rstrip("),;]}") for match in LINK_RE.findall(text))
        # Subscription bodies are often base64 without a URL prefix.
        compact = "".join(text.split())
        if compact and not LINK_RE.search(text) and len(compact) > 24 and re.fullmatch(r"[A-Za-z0-9_+/=-]+", compact):
            try:
                decoded = b64decode_text(compact)
                links.extend(match.rstrip("),;]}") for match in LINK_RE.findall(decoded))
            except Exception:
                pass
    return list(dict.fromkeys(link.strip() for link in links if link.strip()))


def parse_vmess(link: str) -> dict:
    raw = link[len("vmess://"):].split("#", 1)[0]
    data = json.loads(b64decode_text(raw))
    host = data.get("add") or data.get("host")
    port = int(data.get("port", 0))
    uid = data.get("id")
    if not host or not port or not uid:
        raise ValueError("incomplete VMess URI")
    net = (data.get("net") or "tcp").lower()
    tls = (data.get("tls") or "").lower() == "tls"
    outbound = {"protocol": "vmess", "settings": {"vnext": [{"address": host, "port": port, "users": [{"id": uid, "alterId": int(data.get("aid", 0)), "security": data.get("scy") or "auto"}]}]}}
    stream = {"network": net, "security": "tls" if tls else "none"}
    if tls:
        stream["tlsSettings"] = {"serverName": data.get("sni") or data.get("host") or host, "allowInsecure": False}
    if net == "ws":
        stream["wsSettings"] = {"path": data.get("path") or "/", "headers": ({"Host": data.get("host")} if data.get("host") else {})}
    elif net == "grpc":
        stream["grpcSettings"] = {"serviceName": data.get("path") or data.get("serviceName") or ""}
    elif net == "httpupgrade":
        stream["httpupgradeSettings"] = {"path": data.get("path") or "/", "host": data.get("host") or host}
    outbound["streamSettings"] = stream
    return {"host": host, "port": port, "protocol": "vmess", "outbound": outbound}


def parse_uri(link: str) -> dict:
    scheme = link.split("://", 1)[0].lower()
    if scheme == "vmess":
        return parse_vmess(link)
    if scheme == "ss":
        body = link[5:].split("#", 1)[0]
        if "@" not in body:
            body = b64decode_text(body)
        parsed = urlparse("ss://" + body)
        if "@" not in parsed.netloc:
            raise ValueError("unsupported Shadowsocks URI")
        auth, hostport = parsed.netloc.rsplit("@", 1)
        if ":" not in auth:
            auth = b64decode_text(auth)
        method, password = auth.split(":", 1)
        host, port_text = hostport.rsplit(":", 1)
        port = int(port_text)
        outbound = {"protocol": "shadowsocks", "settings": {"servers": [{"address": host, "port": port, "method": method, "password": unquote(password)}]}}
        return {"host": host, "port": port, "protocol": "shadowsocks", "outbound": outbound}
    parsed = urlparse(link)
    host, port = parsed.hostname, parsed.port
    if not host or not port:
        raise ValueError("missing host or port")
    query = parse_qs(parsed.query)
    if scheme == "vless":
        uid = unquote(parsed.username or "")
        if not uid:
            raise ValueError("missing VLESS UUID")
        security = (query.get("security", ["none"])[0] or "none").lower()
        network = (query.get("type", ["tcp"])[0] or "tcp").lower()
        stream = {"network": network, "security": "tls" if security in ("tls", "reality") else "none"}
        if security == "tls":
            stream["tlsSettings"] = {"serverName": query.get("sni", [host])[0], "allowInsecure": False}
            if query.get("alpn"):
                stream["tlsSettings"]["alpn"] = query["alpn"][0].split(",")
        elif security == "reality":
            stream["security"] = "reality"
            reality = {"serverName": query.get("sni", [host])[0], "fingerprint": query.get("fp", ["chrome"])[0], "publicKey": query.get("pbk", [""])[0], "shortId": query.get("sid", [""])[0], "spiderX": query.get("spx", ["/"])[0]}
            stream["realitySettings"] = reality
        if network == "ws":
            stream["wsSettings"] = {"path": query.get("path", ["/"])[0], "headers": ({"Host": query.get("host", [""])[0]} if query.get("host") else {})}
        elif network == "grpc":
            stream["grpcSettings"] = {"serviceName": query.get("serviceName", [""])[0]}
        elif network == "httpupgrade":
            stream["httpupgradeSettings"] = {"path": query.get("path", ["/"])[0], "host": query.get("host", [host])[0]}
        users = {"id": uid, "encryption": query.get("encryption", ["none"])[0]}
        if query.get("flow", [""])[0]:
            users["flow"] = query["flow"][0]
        outbound = {"protocol": "vless", "settings": {"vnext": [{"address": host, "port": port, "users": [users]}]}, "streamSettings": stream}
    elif scheme == "trojan":
        password = unquote(parsed.username or "")
        if not password:
            raise ValueError("missing Trojan password")
        network = query.get("type", ["tcp"])[0]
        stream = {"network": network, "security": "tls", "tlsSettings": {"serverName": query.get("sni", [host])[0], "allowInsecure": False}}
        if network == "ws":
            stream["wsSettings"] = {"path": query.get("path", ["/"])[0], "headers": ({"Host": query.get("host", [""])[0]} if query.get("host") else {})}
        outbound = {"protocol": "trojan", "settings": {"servers": [{"address": host, "port": port, "password": password}]}, "streamSettings": stream}
    elif scheme in ("socks", "socks5", "http"):
        server = {"address": host, "port": port}
        if parsed.username:
            server["users"] = [{"user": unquote(parsed.username), "pass": unquote(parsed.password or "")}]
        outbound = {"protocol": "socks" if scheme.startswith("socks") else "http", "settings": {"servers": [server]}}
    else:
        raise ValueError(f"unsupported scheme: {scheme}")
    return {"host": host, "port": port, "protocol": scheme, "outbound": outbound}


def resolve_ip(host: str) -> str:
    try:
        return socket.gethostbyname(host)
    except Exception:
        return ""


def geo_lookup(ip: str) -> tuple[str, str, str]:
    if not ip:
        return "", "", ""
    with _geo_lock:
        if ip in _geo_cache:
            return _geo_cache[ip]
    try:
        response = session().get(f"http://ip-api.com/json/{ip}?fields=status,country,city,isp", timeout=min(TIMEOUT, 4))
        data = response.json()
        result = (data.get("country", ""), data.get("city", ""), data.get("isp", "")) if data.get("status") == "success" else ("", "", "")
    except Exception:
        result = ("", "", "")
    with _geo_lock:
        _geo_cache[ip] = result
    return result


def free_local_port() -> int:
    # Each worker gets its own loopback port. Closing immediately before Xray binds
    # leaves a very small race window, but prevents the previous fixed-port collision.
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])



def get_exit_ip(proxy_session):
    errors = []

    urls = (
        "https://api.ipify.org?format=json",
        "https://api64.ipify.org?format=json",
        "https://ifconfig.me/ip",
    )

    for url in urls:
        started = time.perf_counter()

        try:
            response = proxy_session.get(url, timeout=5)
            response.raise_for_status()

            try:
                ip = response.json().get("ip", "")
            except ValueError:
                ip = response.text.strip()

            ipaddress.ip_address(ip)

            elapsed = round((time.perf_counter() - started) * 1000, 2)
            return ip, elapsed, ""

        except Exception as exc:
            errors.append(
                f"{urlparse(url).hostname}: {type(exc).__name__}"
            )

    # IP lookup failure must not invalidate proxy connectivity.
    return "", 0.0, " | ".join(errors)



def test_one(index: int, link: str) -> dict:
    digest = hashlib.sha256(link.encode("utf-8")).hexdigest()[:12]
    row = {field: "" for field in FIELDS}
    row.update({"source_index": index, "config_id": digest, "status": "ERROR", "successful_tests": 0, "total_tests": REPEATS})
    proc = None
    try:
        item = parse_uri(link)
        host, port = item["host"], item["port"]
        row.update({"protocol": item["protocol"], "server": host, "port": port, "server_ip": resolve_ip(host)})
        try:
            started = time.perf_counter()
            with socket.create_connection((host, port), timeout=TIMEOUT):
                row["tcp_connect_ms"] = round((time.perf_counter() - started) * 1000, 2)
        except Exception as exc:
            row["tcp_error"] = type(exc).__name__

        local_port = free_local_port()
        with tempfile.TemporaryDirectory(prefix="xray-test-") as temp_dir:
            temp = Path(temp_dir)
            config_path = temp / "config.json"
            log_path = temp / "xray-stderr.log"
            config = {
                "log": {"loglevel": "warning"},
                "inbounds": [{"listen": "127.0.0.1", "port": local_port, "protocol": "socks", "settings": {"auth": "noauth", "udp": False}}],
                "outbounds": [dict(item["outbound"], tag="proxy")],
            }
            config_path.write_text(json.dumps(config), encoding="utf-8")
            with log_path.open("w", encoding="utf-8") as log_file:
                proc = subprocess.Popen(
                    [XRAY, "run", "-c", str(config_path)],
                    stdout=log_file,
                    stderr=log_file
                )
                ready = False
                for _ in range(40):
                    if proc.poll() is not None:
                        log_file.flush()
                        detail = log_path.read_text(encoding="utf-8", errors="replace")[-700:].strip()
                        raise RuntimeError("Xray startup failed" + (f": {detail}" if detail else f" (exit {proc.returncode})"))
                    try:
                        with socket.create_connection(("127.0.0.1", local_port), timeout=0.2):
                            ready = True
                            break
                    except OSError:
                        time.sleep(0.1)
                if not ready:
                    detail = log_path.read_text(encoding="utf-8", errors="replace")[-500:].strip()
                    raise RuntimeError("Xray local SOCKS inbound did not become ready" + (f": {detail}" if detail else ""))

                proxy_session = requests.Session()
                proxy_session.trust_env = False
                proxy_session.proxies = {"http": f"socks5h://127.0.0.1:{local_port}", "https": f"socks5h://127.0.0.1:{local_port}"}
                proxy_session.headers.update({"User-Agent": UA})
                exit_ip, ip_ms, ip_error = get_exit_ip(proxy_session)
                
                row["exit_ip"] = exit_ip
                row["proxy_ip_lookup_ms"] = ip_ms
                
                if probe_errors:
                    msg = "HTTP probes: " + ", ".join(probe_errors[:3])
                    row["error"] = "; ".join(filter(None, [row["error"], msg]))
                samples = []
                probe_errors = []
                for _ in range(REPEATS):
                    started = time.perf_counter()
                    try:
                        response = proxy_session.get("https://www.gstatic.com/generate_204", timeout=TIMEOUT)
                        if response.status_code not in (200, 204):
                            raise RuntimeError(f"HTTP {response.status_code}")
                        samples.append(round((time.perf_counter() - started) * 1000, 2))
                    except Exception as exc:
                        probe_errors.append(type(exc).__name__)
                row["successful_tests"] = len(samples)
                if samples:
                    row["http_avg_ms"] = round(sum(samples) / len(samples), 2)
                    row["http_min_ms"] = min(samples)
                    row["http_max_ms"] = max(samples)
                row["status"] = "OK" if len(samples) == REPEATS else ("PARTIAL" if samples else "ERROR")
                if probe_errors:
                    row["error"] = "HTTP probes: " + ", ".join(probe_errors[:3])
                country, city, isp = geo_lookup(exit_ip)
                row.update({"country": country, "city": city, "isp": isp})
        return row
    except Exception as exc:
        row["error"] = f"{type(exc).__name__}: {exc}"[:700]
        return row
    finally:
        if proc is not None and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=2)


def save_csv(rows: list[dict]) -> None:
    # Atomic replacement means a workflow cancellation still leaves the latest complete checkpoint.
    OUT.parent.mkdir(parents=True, exist_ok=True)
    temp_path = OUT.with_suffix(OUT.suffix + ".tmp")
    ordered = sorted(rows, key=lambda row: ({"OK": 0, "PARTIAL": 1, "ERROR": 2}.get(row["status"], 3), float(row["http_avg_ms"]) if row["http_avg_ms"] != "" else 10**12))
    with temp_path.open("w", newline="", encoding="utf-8-sig") as handle:
        writer = csv.DictWriter(handle, fieldnames=FIELDS, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(ordered)
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(temp_path, OUT)


def main() -> None:
    if not shutil.which(XRAY) and not Path(XRAY).exists():
        raise RuntimeError(f"Xray executable not found: {XRAY}")
    texts = source_contents()
    links = extract_links(texts)
    total = len(links)
    print(f"Found {total} unique share links")
    if not links:
        save_csv([])
        print("No supported share links found. Check source URLs and subscription encoding.")
        return

    rows: list[dict] = []
    completed = 0
    save_csv(rows)
    with ThreadPoolExecutor(max_workers=WORKERS, thread_name_prefix="proxy-test") as pool:
        futures = {pool.submit(test_one, index, link): index for index, link in enumerate(links, 1)}
        for future in as_completed(futures):
            try:
                row = future.result()
            except Exception as exc:  # defensive: one worker must not abort the whole scan
                row = {field: "" for field in FIELDS}
                row.update({"source_index": futures[future], "status": "ERROR", "error": f"worker failure: {type(exc).__name__}: {exc}"[:700]})
            rows.append(row)
            completed += 1
            with _write_lock:
                save_csv(rows)
            print(f"[{completed}/{total}] {row['status']} {row['protocol']} {row['server']}:{row['port']} | HTTP avg={row['http_avg_ms']} ms | {row['error']}", flush=True)
    print(f"Finished: {len(rows)} rows written to {OUT}")
    print("Status counts: " + ", ".join(f"{status}={sum(1 for row in rows if row['status'] == status)}" for status in ("OK", "PARTIAL", "ERROR")))


if __name__ == "__main__":
    main()
