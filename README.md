# V2Ray Scanner (GitHub Actions)

Scans share links from GitHub repositories/raw files/subscription URLs using Xray-core on a GitHub-hosted Ubuntu runner. Results are written to `results.csv` and uploaded as a workflow artifact.

## Setup

1. Create a **public** GitHub repository (standard GitHub-hosted runner usage is free for public repositories).
2. Upload this project, preserving `.github/workflows/scanner.yml`.
3. Edit `sources.txt`: put one URL per line. Supported source forms:
   - GitHub repository URL, e.g. `https://github.com/owner/repo`
   - GitHub blob URL
   - `raw.githubusercontent.com` URL
   - A direct subscription/text URL
4. Open **Actions → Scan proxy configurations → Run workflow**.
5. When complete, open the run and download the `v2ray-scan-results` artifact.

The workflow also runs every six hours and after changes to scanner/source files. Remove the `schedule` block if you only want manual runs.

## CSV columns

- `server_ip`: DNS-resolved address of the configured endpoint from the runner.
- `exit_ip`, `country`, `city`, `isp`: observed egress identity through the proxy (GeoIP is approximate).
- `tcp_connect_ms`: TCP connection time to the configured endpoint, not ICMP ping.
- `proxy_ip_lookup_ms`: time to retrieve the egress IP through the proxy.
- `http_avg_ms`, `http_min_ms`, `http_max_ms`: response time for HTTPS requests through the proxy to `www.gstatic.com/generate_204`.
- `successful_tests`: successful HTTP probes out of the configured repeats.

## Configuration

Environment variables: `REPEATS` (default 3, max 8), `REQUEST_TIMEOUT` (default 10 seconds), `SOURCES_FILE`, `OUTPUT_CSV`, and `XRAY_BIN`.

## Supported share-link formats in this initial version

VMess, VLESS (TCP/WS/gRPC/HTTPUpgrade; TLS and Reality), Trojan (TCP/WS + TLS), Shadowsocks SIP002/legacy, SOCKS and HTTP proxy URLs. Some less common transport/security options and provider-specific subscription formats may need additional parsers. A URI being recognized does not guarantee its server is reachable or its parameters are valid.

## Security and accuracy notes

- Public proxy configurations are untrusted. Do not send personal credentials or sensitive traffic through them.
- This tool tests endpoints from GitHub's runner network. Results can differ by runner region, destination, time, and provider routing; they are not a universal measure of user experience.
- GeoIP is approximate and the IP lookup provider has its own limits.
- The script downloads only text-like files up to 1 MB, with a maximum of 60 files per GitHub repository source.
- Do not put private subscription URLs or secrets in a public repository. For private sources, use GitHub Actions secrets and modify the workflow/source loader accordingly.
