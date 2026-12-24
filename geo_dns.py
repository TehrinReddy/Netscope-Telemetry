"""Async GeoIP & Reverse DNS enrichment with persistent JSON caching."""

from __future__ import annotations

import concurrent.futures
import json
import os
import queue
import socket
import threading
import time
import urllib.error
import urllib.request
from typing import Any

from win_telemetry import classify_ip, is_public_ip

GEO_BATCH_URL = "http://ip-api.com/batch?fields=status,message,query,country,countryCode,regionName,city,lat,lon,isp,org,as,hosting,proxy"
SELF_GEO_URL = "http://ip-api.com/json/?fields=status,query,country,countryCode,regionName,city,lat,lon,isp,org,as"


class GeoDnsService:
    """Thread-safe GeoIP (batched ip-api.com) + Reverse DNS cache & background worker."""

    def __init__(self, cache_path: str) -> None:
        self._cache_path = cache_path
        self._lock = threading.Lock()
        self._geo_cache: dict[str, dict[str, Any]] = {}
        self._dns_cache: dict[str, str] = {}
        self._geo_pending: set[str] = set()
        self._dns_pending: set[str] = set()
        self._geo_queue: queue.Queue[str] = queue.Queue()
        self._dns_queue: queue.Queue[str] = queue.Queue()
        self._self_location: dict[str, Any] = {
            "query": "",
            "country": "Local",
            "countryCode": "",
            "city": "",
            "lat": 37.0,
            "lon": -95.0,
            "isp": "",
        }
        self._stop = threading.Event()
        self._dirty = False
        self._load_cache()

        self._geo_thread = threading.Thread(target=self._geo_worker, daemon=True, name="geo-worker")
        self._dns_thread = threading.Thread(target=self._dns_dispatcher, daemon=True, name="dns-worker")
        self._self_thread = threading.Thread(target=self._fetch_self_location, daemon=True, name="self-geo")
        self._dns_pool = concurrent.futures.ThreadPoolExecutor(max_workers=6, thread_name_prefix="rdns")

        self._geo_thread.start()
        self._dns_thread.start()
        self._self_thread.start()

    def _load_cache(self) -> None:
        if not os.path.exists(self._cache_path):
            return
        try:
            with open(self._cache_path, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict):
                self._geo_cache = data.get("geo", {})
                self._dns_cache = data.get("dns", {})
        except Exception:
            pass

    def _save_cache(self) -> None:
        with self._lock:
            if not self._dirty:
                return
            payload = {"geo": self._geo_cache, "dns": self._dns_cache}
            self._dirty = False
        try:
            tmp = self._cache_path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(payload, f, separators=(",", ":"))
            os.replace(tmp, self._cache_path)
        except Exception:
            pass

    def _fetch_self_location(self) -> None:
        try:
            req = urllib.request.Request(SELF_GEO_URL, headers={"User-Agent": "NetScope/1.0"})
            with urllib.request.urlopen(req, timeout=6) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                if data.get("status") == "success":
                    with self._lock:
                        self._self_location = data
        except Exception:
            pass

    def get_self_location(self) -> dict[str, Any]:
        with self._lock:
            return dict(self._self_location)

    def get_geo(self, ip: str) -> dict[str, Any]:
        ip_class = classify_ip(ip)
        if not is_public_ip(ip):
            return {
                "status": "local",
                "country": ip_class,
                "countryCode": "LAN" if ip_class == "Private LAN" else "LOC",
                "regionName": "",
                "city": "",
                "lat": None,
                "lon": None,
                "isp": ip_class,
                "org": "",
                "as": "",
                "hosting": False,
                "proxy": False,
            }

        with self._lock:
            cached = self._geo_cache.get(ip)
            if cached is not None:
                return cached
            if ip not in self._geo_pending:
                self._geo_pending.add(ip)
                self._geo_queue.put(ip)
        return {
            "status": "pending",
            "country": "Resolving...",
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

    def get_dns(self, ip: str) -> str:
        if not is_public_ip(ip):
            return ""
        with self._lock:
            cached = self._dns_cache.get(ip)
            if cached is not None:
                return cached
            if ip not in self._dns_pending:
                self._dns_pending.add(ip)
                self._dns_queue.put(ip)
        return ""

    def _geo_worker(self) -> None:
        last_save = time.monotonic()
        while not self._stop.is_set():
            batch: list[str] = []
            try:
                first = self._geo_queue.get(timeout=0.5)
                batch.append(first)
            except queue.Empty:
                if time.monotonic() - last_save > 10:
                    self._save_cache()
                    last_save = time.monotonic()
                continue

            # Collect up to 90 IPs quickly for batching
            deadline = time.monotonic() + 0.35
            while len(batch) < 90 and time.monotonic() < deadline:
                try:
                    batch.append(self._geo_queue.get(timeout=0.05))
                except queue.Empty:
                    break

            batch = list(dict.fromkeys(batch))
            try:
                body = json.dumps([{"query": ip} for ip in batch]).encode("utf-8")
                req = urllib.request.Request(
                    GEO_BATCH_URL,
                    data=body,
                    headers={"Content-Type": "application/json", "User-Agent": "NetScope/1.0"},
                    method="POST",
                )
                with urllib.request.urlopen(req, timeout=8) as resp:
                    results = json.loads(resp.read().decode("utf-8"))
                with self._lock:
                    for item in results:
                        q = item.get("query")
                        if not q:
                            continue
                        if item.get("status") == "success":
                            self._geo_cache[q] = {
                                "status": "ok",
                                "country": item.get("country", ""),
                                "countryCode": item.get("countryCode", ""),
                                "regionName": item.get("regionName", ""),
                                "city": item.get("city", ""),
                                "lat": item.get("lat"),
                                "lon": item.get("lon"),
                                "isp": item.get("isp", ""),
                                "org": item.get("org", ""),
                                "as": item.get("as", ""),
                                "hosting": bool(item.get("hosting", False)),
                                "proxy": bool(item.get("proxy", False)),
                            }
                        else:
                            self._geo_cache[q] = {
                                "status": "fail",
                                "country": "Unknown",
                                "countryCode": "",
                                "regionName": "",
                                "city": "",
                                "lat": None,
                                "lon": None,
                                "isp": item.get("message", "Lookup failed"),
                                "org": "",
                                "as": "",
                                "hosting": False,
                                "proxy": False,
                            }
                        self._geo_pending.discard(q)
                    self._dirty = True
                # Respect ip-api.com batch rate limit (15 req / min)
                time.sleep(1.5)
            except Exception:
                # Clear pending so failed IPs can be retried on a future refresh
                with self._lock:
                    for ip in batch:
                        self._geo_pending.discard(ip)
                time.sleep(3.0)

            if time.monotonic() - last_save > 8:
                self._save_cache()
                last_save = time.monotonic()

    def _dns_dispatcher(self) -> None:
        while not self._stop.is_set():
            try:
                ip = self._dns_queue.get(timeout=0.5)
            except queue.Empty:
                continue
            self._dns_pool.submit(self._resolve_one_dns, ip)

    def _resolve_one_dns(self, ip: str) -> None:
        host = ""
        try:
            host = socket.gethostbyaddr(ip)[0]
        except Exception:
            host = ""
        with self._lock:
            self._dns_cache[ip] = host
            self._dns_pending.discard(ip)
            self._dirty = True

    def stop(self) -> None:
        self._stop.set()
        self._save_cache()
        self._dns_pool.shutdown(wait=False)
