# F0.3 Outbound HTTPS/TLS + SSE Streaming & Proxy Verification (`--net-fast`)

Automated, self-contained verification suite for Chrix `--net-fast` (`gvisor-tap-vsock` over SHM dual-ring + P5.1 event-driven RX doorbell) covering:

1. **Real DNS resolution & TLS certificate verification** (`curl` + Python `ssl`/`urllib`):
   - Protected internal zone (`host.chrix.internal -> 192.168.127.254`, `nonexistent.chrix.internal -> NXDOMAIN`);
   - Real upstream DNS resolution (`example.com`, `cloudflare.com`) and optional live external HTTPS check with system CA bundle (`/etc/ssl/certs/ca-certificates.crt`, skipped when `--offline` is passed);
   - Controlled local HTTPS server with current-time OpenSSL X.509 certificates (no epoch-1970 clock workaround):
     - Valid CA + matching SAN accepted by both `curl` and Python;
     - Untrusted CA rejected before HTTP GET (`requests == 0`);
     - Valid CA with mismatched hostname/SAN rejected before HTTP GET (`requests == 0`).
2. **Controlled HTTPS + SSE streaming long connections** (`curl -N` + Python `ssl`, RFC-9112 `Transfer-Encoding: chunked`):
   - Continuous frame-by-frame SSE delivery (40 events @ 50 ms), large multi-MTU/multi-TLS-record events (`16 KiB` × 10 @ 30 ms), and 4 concurrent simultaneous HTTPS SSE streams (`4 × 20 @ 50 ms`): verifies exact sequence, zero drops, no buffering/coalescing stalls, and tight relative delivery jitter;
   - Silent idle keep-alive (`>30 s`, default `35 s` zero-byte silence): verifies connection survives intact and wakes promptly on the first post-idle event;
   - Server-initiated disconnect (`EOF` mid-stream and hard TCP `RST` via `SO_LINGER`) + automatic client reconnect with `Last-Event-ID` resume;
   - Explicit `HTTP_PROXY` / `HTTPS_PROXY` forwarding (plain HTTP via both `http_proxy`/`curl` and `HTTP_PROXY`/Python, HTTPS SSE over `CONNECT` with end-to-end TLS & SNI check, `NO_PROXY` bypass, and fail-closed `403` refusal on disallowed target);
   - Large response body RX throughput (`32 MiB`, 1-flow & 4-flow HTTPS + plain HTTP + `curl`, SHA-256 verified) with optional same-methodology WSL2 baseline comparison (`--compare-wsl`).
3. **Live `revoke network` interruption**:
   - Opens an active continuous HTTPS SSE stream in the guest, invokes `chrix revoke <env> network` mid-stream, and verifies:
     - `chrix revoke` completes within budget;
     - Host SSE server observes immediate upstream TCP disconnect;
     - Guest SSE stream receives zero post-revoke events and exits with read error/timeout;
     - Post-revoke new connections (TCP/HTTPS/DNS) fail while the guest stays alive and stops cleanly (`brokerExit == 0`, `denied > 0`).
4. **Optional `--net-wintun` comparison** (only when running elevated with `--admin-opt-in --net-wintun`; auto-skipped with explicit status when non-elevated).

## Isolation & Safety

- Always creates a fresh isolated `CHRIX_HOME` under `--work-dir` (or temporary directory) with `CHRIX_NO_WARM_POOL=1`; never touches `R:\chrix-home\chrix` or any running Chrix instance.
- Uses throwaway per-run CA/server keys passed only to guest `/tmp/f03-ca.pem`; never modifies Windows or Linux system trust stores or proxy settings.
- Local proxy strictly allowlists only this test run's loopback origin ports and never forwards arbitrary targets.
- No external API keys are hardcoded or required.

## Usage

```powershell
python -B -u tests/net-https-sse/run.py `
  --runtime .work/f03-net-sse/rt `
  --assets .work/p12-bench/systemd-bundle/assets/amd64/manifest.json `
  --work-dir .work/f03-net-sse/run-1 `
  --compare-wsl `
  --out .work/f03-net-sse/report.json
```
