"""NetScope — Windows Live Network & Process Telemetry Dashboard."""

from __future__ import annotations

import argparse
import collections
import csv
import ctypes
import io
import json
import mimetypes
import os
import sys
import threading
import time
import traceback
import urllib.parse
import webbrowser
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from geo_dns import GeoDnsService
from win_telemetry import WindowsTelemetryCollector, icmp_ping, is_public_ip

def application_dir() -> str:
    """Return the writable folder beside the source or executable."""
    if getattr(sys, "frozen", False):
        return os.path.dirname(sys.executable)
    return os.path.dirname(os.path.abspath(__file__))


BASE_DIR = application_dir()
RESOURCE_DIR = getattr(sys, "_MEIPASS", BASE_DIR)
STATIC_DIR = os.path.join(RESOURCE_DIR, "static")
CACHE_PATH = os.path.join(BASE_DIR, "geo_dns_cache.json")

# Common well-known ports for quick human-readable labels
WELL_KNOWN_PORTS = {
    21: "FTP",
    22: "SSH",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    123: "NTP",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    465: "SMTPS",
    587: "SMTP",
    993: "IMAPS",
    995: "POP3S",
    1433: "MSSQL",
    1935: "RTMP",
    3074: "Xbox Live",
    3306: "MySQL",
    3389: "RDP",
    3478: "STUN/VoIP",
    5060: "SIP",
    5222: "XMPP",
    5228: "Google Push",
    5353: "mDNS",
    5432: "Postgres",
    6379: "Redis",
    6667: "IRC",
    8080: "HTTP-Alt",
    8443: "HTTPS-Alt",
    27015: "Steam/Source",
    27016: "Steam/Source",
    27017: "Steam/Source",
    27036: "Steam",
}


def conn_key(c: dict[str, Any]) -> str:
    return f"{c['proto']}|{c['pid']}|{c['local_ip']}:{c['local_port']}|{c['remote_ip']}:{c['remote_port']}"


def safe_print(message: str, *, error: bool = False) -> None:
    stream = sys.stderr if error else sys.stdout
    if stream is None:
        return
    try:
        print(message, file=stream, flush=True)
    except (OSError, ValueError):
        pass


class TelemetryState:
    """Maintains live snapshots, connection diffs, history, and ICMP ping cache."""

    def __init__(self, interval: float = 1.0) -> None:
        self.interval = min(60.0, max(0.5, interval))
        self.collector = WindowsTelemetryCollector()
        self.geo = GeoDnsService(CACHE_PATH)
        self._lock = threading.Lock()
        self._stop = threading.Event()

        self._first_seen: dict[str, float] = {}
        self._prev_keys: set[str] = set()
        self._events: collections.deque[dict[str, Any]] = collections.deque(maxlen=400)
        self._history: collections.deque[dict[str, Any]] = collections.deque(maxlen=120)
        self._ping_cache: dict[str, dict[str, Any]] = {}
        self._ping_history: dict[str, list[dict[str, Any]]] = {}
        self._snapshot: dict[str, Any] = {
            "timestamp": time.time(),
            "system": {"cpu_pct": 0.0, "mem": {"percent": 0.0, "used_gb": 0.0, "total_gb": 0.0}, "rx_bps": 0.0, "tx_bps": 0.0, "interfaces": []},
            "self_location": self.geo.get_self_location(),
            "summary": {"total_conns": 0, "established": 0, "listening": 0, "udp_open": 0, "unique_remote_ips": 0, "countries": 0, "processes": 0},
            "connections": [],
            "processes": [],
            "countries": [],
            "history": [],
            "events": [],
        }

        self._thread = threading.Thread(target=self._loop, daemon=True, name="telemetry-loop")
        self._thread.start()

    def _loop(self) -> None:
        # Initial brief pause so delta counters produce real values quickly
        time.sleep(0.25)
        while not self._stop.is_set():
            t0 = time.monotonic()
            try:
                self._tick()
            except Exception as exc:
                safe_print(f"[telemetry] tick error: {exc}", error=True)
            elapsed = time.monotonic() - t0
            wait = max(0.1, self.interval - elapsed)
            self._stop.wait(wait)

    def _tick(self) -> None:
        raw = self.collector.collect()
        ts = raw["timestamp"]
        procs = raw["processes"]
        raw_conns = raw["connections"]

        enriched_conns: list[dict[str, Any]] = []
        current_keys: set[str] = set()
        remote_public_ips: set[str] = set()
        country_counts: dict[str, dict[str, Any]] = {}
        proc_agg: dict[int, dict[str, Any]] = {}

        established = 0
        listening = 0
        udp_open = 0

        for c in raw_conns:
            key = conn_key(c)
            current_keys.add(key)
            first = self._first_seen.setdefault(key, ts)
            age_s = max(0, int(ts - first))

            pid = c["pid"]
            pinfo = procs.get(pid, {"pid": pid, "name": f"PID {pid}", "path": "", "cpu_pct": 0.0, "mem_mb": 0.0})
            rip = c["remote_ip"]
            rport = c["remote_port"]
            pub = is_public_ip(rip)

            if c["proto"] == "TCP":
                if c["state"] == "ESTABLISHED":
                    established += 1
                elif c["state"] == "LISTEN":
                    listening += 1
            else:
                udp_open += 1

            geo = self.geo.get_geo(rip) if (rip and rip not in ("*", "0.0.0.0", "::")) else {
                "status": "local",
                "country": "Any / Listening",
                "countryCode": "",
                "regionName": "",
                "city": "",
                "lat": None,
                "lon": None,
                "isp": "",
                "org": "",
                "as": "",
                "hosting": False,
                "proxy": False,
            }
            hostname = self.geo.get_dns(rip) if pub else ""

            if pub:
                remote_public_ips.add(rip)
                cc = geo.get("countryCode") or ""
                cname = geo.get("country") or "Unknown"
                if cc and geo.get("status") == "ok":
                    entry = country_counts.setdefault(cc, {"code": cc, "country": cname, "count": 0, "ips": set()})
                    entry["count"] += 1
                    entry["ips"].add(rip)

            with self._lock:
                ping_info = self._ping_cache.get(rip)

            service = WELL_KNOWN_PORTS.get(rport) or (WELL_KNOWN_PORTS.get(c["local_port"]) if c["state"] == "LISTEN" else "")

            item = {
                "id": key,
                "proto": c["proto"],
                "family": c["family"],
                "pid": pid,
                "process": pinfo["name"],
                "path": pinfo["path"],
                "cpu_pct": pinfo["cpu_pct"],
                "mem_mb": pinfo["mem_mb"],
                "local_ip": c["local_ip"],
                "local_port": c["local_port"],
                "remote_ip": rip,
                "remote_port": rport,
                "state": c["state"],
                "is_public": pub,
                "service": service,
                "hostname": hostname,
                "country": geo.get("country", ""),
                "country_code": geo.get("countryCode", ""),
                "region": geo.get("regionName", ""),
                "city": geo.get("city", ""),
                "lat": geo.get("lat"),
                "lon": geo.get("lon"),
                "isp": geo.get("isp", ""),
                "org": geo.get("org", ""),
                "asn": geo.get("as", ""),
                "hosting": geo.get("hosting", False),
                "proxy": geo.get("proxy", False),
                "geo_status": geo.get("status", ""),
                "rtt_ms": ping_info.get("rtt_ms") if ping_info else None,
                "ping_ok": ping_info.get("ok") if ping_info else None,
                "age_s": age_s,
            }
            enriched_conns.append(item)

            # Aggregate by process
            pa = proc_agg.get(pid)
            if pa is None:
                pa = {
                    "pid": pid,
                    "name": pinfo["name"],
                    "path": pinfo["path"],
                    "cpu_pct": pinfo["cpu_pct"],
                    "mem_mb": pinfo["mem_mb"],
                    "total_conns": 0,
                    "established": 0,
                    "listening": 0,
                    "udp": 0,
                    "public_ips": set(),
                    "countries": set(),
                    "isps": set(),
                }
                proc_agg[pid] = pa
            pa["total_conns"] += 1
            if c["proto"] == "TCP" and c["state"] == "ESTABLISHED":
                pa["established"] += 1
            elif c["proto"] == "TCP" and c["state"] == "LISTEN":
                pa["listening"] += 1
            elif c["proto"] == "UDP":
                pa["udp"] += 1
            if pub:
                pa["public_ips"].add(rip)
                if geo.get("countryCode") and geo.get("status") == "ok":
                    pa["countries"].add(geo["countryCode"])
                if geo.get("isp"):
                    pa["isps"].add(geo["isp"])

        # Track connection lifecycle events (skip initial burst)
        if self._prev_keys:
            opened = current_keys - self._prev_keys
            closed = self._prev_keys - current_keys
            by_key = {c["id"]: c for c in enriched_conns}
            for k in list(opened)[:30]:
                c = by_key.get(k)
                if not c or not c["is_public"]:
                    continue
                self._events.appendleft({
                    "ts": ts,
                    "type": "OPEN",
                    "process": c["process"],
                    "pid": c["pid"],
                    "proto": c["proto"],
                    "remote": f"{c['remote_ip']}:{c['remote_port']}",
                    "location": ", ".join(x for x in [c["city"], c["country_code"] or c["country"]] if x),
                    "isp": c["isp"],
                })
            for k in list(closed)[:20]:
                parts = k.split("|")
                if len(parts) == 4:
                    proto, pid_s, _loc, rem = parts
                    rip = rem.rsplit(":", 1)[0]
                    if is_public_ip(rip):
                        pinfo = procs.get(int(pid_s), {"name": f"PID {pid_s}"})
                        self._events.appendleft({
                            "ts": ts,
                            "type": "CLOSE",
                            "process": pinfo["name"],
                            "pid": int(pid_s),
                            "proto": proto,
                            "remote": rem,
                            "location": "",
                            "isp": "",
                        })
        self._prev_keys = current_keys

        # Prune closed keys from first_seen
        for k in list(self._first_seen.keys()):
            if k not in current_keys:
                del self._first_seen[k]

        # Finalize process summary list
        proc_list = []
        for pa in proc_agg.values():
            proc_list.append({
                "pid": pa["pid"],
                "name": pa["name"],
                "path": pa["path"],
                "cpu_pct": pa["cpu_pct"],
                "mem_mb": pa["mem_mb"],
                "total_conns": pa["total_conns"],
                "established": pa["established"],
                "listening": pa["listening"],
                "udp": pa["udp"],
                "unique_public_ips": len(pa["public_ips"]),
                "countries": sorted(pa["countries"]),
                "top_isp": sorted(pa["isps"])[0] if pa["isps"] else "",
            })
        proc_list.sort(key=lambda x: (x["unique_public_ips"], x["established"], x["total_conns"]), reverse=True)

        # Finalize countries list
        countries_list = [
            {"code": v["code"], "country": v["country"], "count": v["count"], "unique_ips": len(v["ips"])}
            for v in country_counts.values()
        ]
        countries_list.sort(key=lambda x: (x["unique_ips"], x["count"]), reverse=True)

        sys_info = raw["system"]
        self._history.append({
            "ts": ts,
            "rx_bps": sys_info["rx_bps"],
            "tx_bps": sys_info["tx_bps"],
            "cpu_pct": sys_info["cpu_pct"],
            "mem_pct": sys_info["mem"]["percent"],
            "established": established,
            "public_ips": len(remote_public_ips),
        })

        with self._lock:
            self._snapshot = {
                "timestamp": ts,
                "system": sys_info,
                "self_location": self.geo.get_self_location(),
                "summary": {
                    "total_conns": len(enriched_conns),
                    "established": established,
                    "listening": listening,
                    "udp_open": udp_open,
                    "tcp_states": dict(collections.Counter(c["state"] for c in enriched_conns if c["proto"] == "TCP")),
                    "ipv4_connections": sum(1 for c in enriched_conns if c["family"] == "IPv4"),
                    "ipv6_connections": sum(1 for c in enriched_conns if c["family"] == "IPv6"),
                    "private_remote_ips": len({c["remote_ip"] for c in enriched_conns if not c["is_public"] and c["remote_ip"] not in ("*", "0.0.0.0", "::")}),
                    "unique_remote_ips": len(remote_public_ips),
                    "countries": len(countries_list),
                    "processes": len(proc_list),
                },
                "connections": enriched_conns,
                "processes": proc_list,
                "countries": countries_list,
                "history": list(self._history),
                "events": list(self._events)[:120],
            }

    def get_snapshot(self) -> dict[str, Any]:
        with self._lock:
            return self._snapshot

    def ping_ip(self, ip: str) -> dict[str, Any]:
        res = icmp_ping(ip, timeout_ms=1200)
        res["ts"] = time.time()
        with self._lock:
            self._ping_cache[ip] = res
            hist = self._ping_history.setdefault(ip, [])
            hist.append({"ts": res["ts"], "rtt_ms": res["rtt_ms"], "ok": res["ok"]})
            if len(hist) > 25:
                del hist[:-25]
            return {**res, "history": list(hist)}

    def stop(self) -> None:
        self._stop.set()
        self.geo.stop()


def make_handler(state: TelemetryState):
    class NetScopeHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            # Silence noisy polling logs
            return

        def _send_static(self, data: bytes, ctype: str, safe: str) -> None:
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-cache")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Security-Policy", "default-src 'self'; connect-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self'; img-src 'self' data:")
            self.end_headers()
            self.wfile.write(data)

        def _send_json(self, payload: Any, status: int = 200) -> None:
            raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path
            qs = urllib.parse.parse_qs(parsed.query)

            if path == "/api/snapshot":
                self._send_json(state.get_snapshot())
                return

            if path == "/api/ping":
                ip = (qs.get("ip") or [""])[0].strip()
                if not ip:
                    self._send_json({"ok": False, "error": "Missing ip parameter"}, status=400)
                    return
                try:
                    import ipaddress
                    ip = str(ipaddress.ip_address(ip))
                except ValueError:
                    self._send_json({"ok": False, "error": "Enter a valid IPv4 or IPv6 address"}, status=400)
                    return
                res = state.ping_ip(ip)
                self._send_json(res)
                return

            if path == "/api/export":
                fmt = (qs.get("format") or ["json"])[0].lower()
                snap = state.get_snapshot()
                conns = snap.get("connections", [])
                if fmt == "csv":
                    buf = io.StringIO()
                    fields = [
                        "process", "pid", "proto", "state", "local_ip", "local_port",
                        "remote_ip", "remote_port", "service", "hostname", "city",
                        "region", "country", "country_code", "isp", "org", "asn",
                        "rtt_ms", "age_s", "path",
                    ]
                    writer = csv.DictWriter(buf, fieldnames=fields, extrasaction="ignore")
                    writer.writeheader()
                    writer.writerows(conns)
                    raw = buf.getvalue().encode("utf-8")
                    self.send_response(HTTPStatus.OK)
                    self.send_header("Content-Type", "text/csv; charset=utf-8")
                    self.send_header("Content-Disposition", 'attachment; filename="netscope-connections.csv"')
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)
                else:
                    raw = json.dumps(conns, indent=2).encode("utf-8")
                    self.send_response(HTTPStatus.OK)
                    self.send_header("Content-Type", "application/json; charset=utf-8")
                    self.send_header("Content-Disposition", 'attachment; filename="netscope-connections.json"')
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)
                return

            # Static files
            rel = "index.html" if path in ("/", "") else path.lstrip("/")
            safe = os.path.realpath(os.path.join(STATIC_DIR, rel))
            if os.path.commonpath((STATIC_DIR, safe)) != os.path.realpath(STATIC_DIR) or not os.path.isfile(safe):
                self.send_error(HTTPStatus.NOT_FOUND, "Not Found")
                return

            ctype, _ = mimetypes.guess_type(safe)
            with open(safe, "rb") as f:
                data = f.read()
            self._send_static(data, ctype or "application/octet-stream", safe)

    return NetScopeHandler


def main() -> None:
    parser = argparse.ArgumentParser(description="NetScope — Windows Network & Telemetry Dashboard")
    parser.add_argument("--host", default="127.0.0.1", help="Host to bind (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8765, help="Port to bind (default: 8765)")
    parser.add_argument("--interval", type=float, default=1.0, help="Poll interval seconds (default: 1.0)")
    parser.add_argument("--no-browser", action="store_true", help="Do not auto-open browser")
    args = parser.parse_args()

    if not 0.1 <= args.interval <= 60:
        parser.error("--interval must be between 0.1 and 60 seconds")

    state = TelemetryState(interval=args.interval)
    try:
        class NetScopeHTTPServer(ThreadingHTTPServer):
            daemon_threads = True
            request_queue_size = 32

        server = NetScopeHTTPServer((args.host, args.port), make_handler(state))
    except OSError as exc:
        state.stop()
        parser.error(f"could not start server on {args.host}:{args.port}: {exc}")
    shown_host = "127.0.0.1" if args.host in ("0.0.0.0", "::") else args.host
    url = f"http://{shown_host}:{server.server_port}"
    safe_print(f"NetScope telemetry running at {url}  (Ctrl+C to stop)")

    if not args.no_browser:
        threading.Timer(0.6, lambda: webbrowser.open(url)).start()

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        safe_print("\nShutting down NetScope...")
    finally:
        server.server_close()
        state.stop()


if __name__ == "__main__":
    try:
        main()
    except BaseException as exc:
        details = traceback.format_exc()
        try:
            with open(os.path.join(BASE_DIR, "netscope-error.log"), "w", encoding="utf-8") as log:
                log.write(details)
        except OSError:
            pass
        safe_print(details, error=True)
        message = f"NetScope could not start:\n{exc}\n\nDetails: {os.path.join(BASE_DIR, 'netscope-error.log')}"
        if os.name == "nt":
            ctypes.windll.user32.MessageBoxW(None, message, "NetScope startup error", 0x10)
        else:
            print(details, file=sys.stderr)
        raise
