"""Native Windows network & process telemetry collector using ctypes (zero external deps).

Collects:
- Active TCP IPv4/IPv6 connections with owning PID & state
- Active UDP IPv4/IPv6 endpoints with owning PID
- Per-process name, full executable path, CPU%, and working set memory
- System CPU% and memory usage
- Network interface upload/download bytes/sec
- Native ICMP ping (RTT in ms) via IcmpSendEcho
"""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wt
import ipaddress
import os
import socket
import struct
import threading
import time
from typing import Any

if os.name != "nt":
    raise RuntimeError("NetScope's native telemetry collector requires Windows.")

# Windows API constants
AF_INET = 2
AF_INET6 = 23

TCP_TABLE_OWNER_PID_ALL = 5
UDP_TABLE_OWNER_PID = 1

PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
ERROR_INSUFFICIENT_BUFFER = 122

TCP_STATES = {
    1: "CLOSED",
    2: "LISTEN",
    3: "SYN_SENT",
    4: "SYN_RCVD",
    5: "ESTABLISHED",
    6: "FIN_WAIT1",
    7: "FIN_WAIT2",
    8: "CLOSE_WAIT",
    9: "CLOSING",
    10: "LAST_ACK",
    11: "TIME_WAIT",
    12: "DELETE_TCB",
}

# Load DLLs
_iphlpapi = ctypes.WinDLL("iphlpapi", use_last_error=True)
_kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
_psapi = ctypes.WinDLL("psapi", use_last_error=True)


# --- Structures ---

class MIB_TCPROW_OWNER_PID(ctypes.Structure):
    _fields_ = [
        ("dwState", wt.DWORD),
        ("dwLocalAddr", wt.DWORD),
        ("dwLocalPort", wt.DWORD),
        ("dwRemoteAddr", wt.DWORD),
        ("dwRemotePort", wt.DWORD),
        ("dwOwningPid", wt.DWORD),
    ]


class MIB_TCP6ROW_OWNER_PID(ctypes.Structure):
    _fields_ = [
        ("ucLocalAddr", ctypes.c_ubyte * 16),
        ("dwLocalScopeId", wt.DWORD),
        ("dwLocalPort", wt.DWORD),
        ("ucRemoteAddr", ctypes.c_ubyte * 16),
        ("dwRemoteScopeId", wt.DWORD),
        ("dwRemotePort", wt.DWORD),
        ("dwState", wt.DWORD),
        ("dwOwningPid", wt.DWORD),
    ]


class MIB_UDPROW_OWNER_PID(ctypes.Structure):
    _fields_ = [
        ("dwLocalAddr", wt.DWORD),
        ("dwLocalPort", wt.DWORD),
        ("dwOwningPid", wt.DWORD),
    ]


class MIB_UDP6ROW_OWNER_PID(ctypes.Structure):
    _fields_ = [
        ("ucLocalAddr", ctypes.c_ubyte * 16),
        ("dwLocalScopeId", wt.DWORD),
        ("dwLocalPort", wt.DWORD),
        ("dwOwningPid", wt.DWORD),
    ]


class MIB_IFROW(ctypes.Structure):
    _fields_ = [
        ("wszName", wt.WCHAR * 256),
        ("dwIndex", wt.DWORD),
        ("dwType", wt.DWORD),
        ("dwMtu", wt.DWORD),
        ("dwSpeed", wt.DWORD),
        ("dwPhysAddrLen", wt.DWORD),
        ("bPhysAddr", ctypes.c_ubyte * 8),
        ("dwAdminStatus", wt.DWORD),
        ("dwOperStatus", wt.DWORD),
        ("dwLastChange", wt.DWORD),
        ("dwInOctets", wt.DWORD),
        ("dwInUcastPkts", wt.DWORD),
        ("dwInNUcastPkts", wt.DWORD),
        ("dwInDiscards", wt.DWORD),
        ("dwInErrors", wt.DWORD),
        ("dwInUnknownProtos", wt.DWORD),
        ("dwOutOctets", wt.DWORD),
        ("dwOutUcastPkts", wt.DWORD),
        ("dwOutNUcastPkts", wt.DWORD),
        ("dwOutDiscards", wt.DWORD),
        ("dwOutErrors", wt.DWORD),
        ("dwOutQLen", wt.DWORD),
        ("dwDescrLen", wt.DWORD),
        ("bDescr", ctypes.c_ubyte * 256),
    ]


class MIB_IF_ROW2(ctypes.Structure):
    """64-bit interface counters returned by GetIfTable2 (Windows Vista+)."""
    _fields_ = [
        ("InterfaceLuid", ctypes.c_uint64),
        ("InterfaceIndex", wt.ULONG),
        ("InterfaceGuid", ctypes.c_ubyte * 16),
        ("Alias", wt.WCHAR * 257),
        ("Description", wt.WCHAR * 257),
        ("PhysicalAddressLength", wt.ULONG),
        ("PhysicalAddress", ctypes.c_ubyte * 32),
        ("PermanentPhysicalAddress", ctypes.c_ubyte * 32),
        ("Mtu", wt.ULONG),
        ("Type", wt.ULONG),
        ("TunnelType", wt.ULONG),
        ("MediaType", wt.ULONG),
        ("PhysicalMediumType", wt.ULONG),
        ("AccessType", wt.ULONG),
        ("DirectionType", wt.ULONG),
        ("InterfaceAndOperStatusFlags", ctypes.c_ubyte),
        ("OperStatus", wt.ULONG),
        ("AdminStatus", wt.ULONG),
        ("MediaConnectState", wt.ULONG),
        ("NetworkGuid", ctypes.c_ubyte * 16),
        ("ConnectionType", wt.ULONG),
        ("TransmitLinkSpeed", ctypes.c_uint64),
        ("ReceiveLinkSpeed", ctypes.c_uint64),
        ("InOctets", ctypes.c_uint64),
        ("InUcastPkts", ctypes.c_uint64),
        ("InNUcastPkts", ctypes.c_uint64),
        ("InDiscards", ctypes.c_uint64),
        ("InErrors", ctypes.c_uint64),
        ("InUnknownProtos", ctypes.c_uint64),
        ("InUcastOctets", ctypes.c_uint64),
        ("InMulticastOctets", ctypes.c_uint64),
        ("InBroadcastOctets", ctypes.c_uint64),
        ("OutOctets", ctypes.c_uint64),
        ("OutUcastPkts", ctypes.c_uint64),
        ("OutNUcastPkts", ctypes.c_uint64),
        ("OutDiscards", ctypes.c_uint64),
        ("OutErrors", ctypes.c_uint64),
        ("OutUcastOctets", ctypes.c_uint64),
        ("OutMulticastOctets", ctypes.c_uint64),
        ("OutBroadcastOctets", ctypes.c_uint64),
        ("OutQLen", ctypes.c_uint64),
    ]


class FILETIME(ctypes.Structure):
    _fields_ = [
        ("dwLowDateTime", wt.DWORD),
        ("dwHighDateTime", wt.DWORD),
    ]


class MEMORYSTATUSEX(ctypes.Structure):
    _fields_ = [
        ("dwLength", wt.DWORD),
        ("dwMemoryLoad", wt.DWORD),
        ("ullTotalPhys", ctypes.c_uint64),
        ("ullAvailPhys", ctypes.c_uint64),
        ("ullTotalPageFile", ctypes.c_uint64),
        ("ullAvailPageFile", ctypes.c_uint64),
        ("ullTotalVirtual", ctypes.c_uint64),
        ("ullAvailVirtual", ctypes.c_uint64),
        ("ullAvailExtendedVirtual", ctypes.c_uint64),
    ]


class PROCESS_MEMORY_COUNTERS(ctypes.Structure):
    _fields_ = [
        ("cb", wt.DWORD),
        ("PageFaultCount", wt.DWORD),
        ("PeakWorkingSetSize", ctypes.c_size_t),
        ("WorkingSetSize", ctypes.c_size_t),
        ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
        ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
        ("PagefileUsage", ctypes.c_size_t),
        ("PeakPagefileUsage", ctypes.c_size_t),
    ]


class IP_OPTION_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("Ttl", ctypes.c_ubyte),
        ("Tos", ctypes.c_ubyte),
        ("Flags", ctypes.c_ubyte),
        ("OptionsSize", ctypes.c_ubyte),
        ("OptionsData", ctypes.c_void_p),
    ]


class ICMP_ECHO_REPLY(ctypes.Structure):
    _fields_ = [
        ("Address", wt.DWORD),
        ("Status", wt.DWORD),
        ("RoundTripTime", wt.DWORD),
        ("DataSize", wt.WORD),
        ("Reserved", wt.WORD),
        ("Data", ctypes.c_void_p),
        ("Options", IP_OPTION_INFORMATION),
    ]


# Function prototypes
_iphlpapi.GetExtendedTcpTable.argtypes = [
    ctypes.c_void_p,
    ctypes.POINTER(wt.DWORD),
    wt.BOOL,
    wt.ULONG,
    ctypes.c_int,
    wt.ULONG,
]
_iphlpapi.GetExtendedTcpTable.restype = wt.DWORD

_iphlpapi.GetExtendedUdpTable.argtypes = [
    ctypes.c_void_p,
    ctypes.POINTER(wt.DWORD),
    wt.BOOL,
    wt.ULONG,
    ctypes.c_int,
    wt.ULONG,
]
_iphlpapi.GetExtendedUdpTable.restype = wt.DWORD

_iphlpapi.GetIfTable.argtypes = [ctypes.c_void_p, ctypes.POINTER(wt.ULONG), wt.BOOL]
_iphlpapi.GetIfTable.restype = wt.DWORD
_iphlpapi.GetIfTable2.argtypes = [ctypes.POINTER(ctypes.c_void_p)]
_iphlpapi.GetIfTable2.restype = wt.DWORD
_iphlpapi.FreeMibTable.argtypes = [ctypes.c_void_p]
_iphlpapi.FreeMibTable.restype = None

_iphlpapi.IcmpCreateFile.restype = wt.HANDLE
_iphlpapi.IcmpCloseHandle.argtypes = [wt.HANDLE]
_iphlpapi.IcmpCloseHandle.restype = wt.BOOL
_iphlpapi.IcmpSendEcho.argtypes = [
    wt.HANDLE,
    wt.DWORD,
    ctypes.c_void_p,
    wt.WORD,
    ctypes.POINTER(IP_OPTION_INFORMATION),
    ctypes.c_void_p,
    wt.DWORD,
    wt.DWORD,
]
_iphlpapi.IcmpSendEcho.restype = wt.DWORD

_kernel32.OpenProcess.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]
_kernel32.OpenProcess.restype = wt.HANDLE
_kernel32.CloseHandle.argtypes = [wt.HANDLE]
_kernel32.CloseHandle.restype = wt.BOOL
_kernel32.QueryFullProcessImageNameW.argtypes = [
    wt.HANDLE,
    wt.DWORD,
    wt.LPWSTR,
    ctypes.POINTER(wt.DWORD),
]
_kernel32.QueryFullProcessImageNameW.restype = wt.BOOL
_kernel32.GetProcessTimes.argtypes = [
    wt.HANDLE,
    ctypes.POINTER(FILETIME),
    ctypes.POINTER(FILETIME),
    ctypes.POINTER(FILETIME),
    ctypes.POINTER(FILETIME),
]
_kernel32.GetProcessTimes.restype = wt.BOOL
_kernel32.GetSystemTimes.argtypes = [
    ctypes.POINTER(FILETIME),
    ctypes.POINTER(FILETIME),
    ctypes.POINTER(FILETIME),
]
_kernel32.GetSystemTimes.restype = wt.BOOL
_kernel32.GlobalMemoryStatusEx.argtypes = [ctypes.POINTER(MEMORYSTATUSEX)]
_kernel32.GlobalMemoryStatusEx.restype = wt.BOOL

_psapi.GetProcessMemoryInfo.argtypes = [
    wt.HANDLE,
    ctypes.POINTER(PROCESS_MEMORY_COUNTERS),
    wt.DWORD,
]
_psapi.GetProcessMemoryInfo.restype = wt.BOOL


# --- Helpers ---

def _ft_to_int(ft: FILETIME) -> int:
    return (ft.dwHighDateTime << 32) | ft.dwLowDateTime


def _port_from_net(dw_port: int) -> int:
    return socket.ntohs(dw_port & 0xFFFF)


def _ipv4_str(dw_addr: int) -> str:
    return socket.inet_ntop(socket.AF_INET, struct.pack("<I", dw_addr))


def _ipv6_str(raw_bytes: Any) -> str:
    b = bytes(raw_bytes)
    s = socket.inet_ntop(socket.AF_INET6, b)
    # Normalize IPv4-mapped IPv6 addresses like ::ffff:1.2.3.4 to 1.2.3.4
    if s.startswith("::ffff:") and "." in s:
        return s[7:]
    return s


def is_public_ip(ip_str: str) -> bool:
    if not ip_str or ip_str in ("0.0.0.0", "::", "*", ""):
        return False
    try:
        ip = ipaddress.ip_address(ip_str)
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved or ip.is_unspecified:
            return False
        # CGNAT 100.64.0.0/10
        if ip.version == 4 and ip in ipaddress.ip_network("100.64.0.0/10"):
            return False
        return True
    except ValueError:
        return False


def classify_ip(ip_str: str) -> str:
    if not ip_str or ip_str in ("0.0.0.0", "::", "*"):
        return "Any / Unspecified"
    try:
        ip = ipaddress.ip_address(ip_str)
        if ip.is_loopback:
            return "Loopback"
        if ip.is_link_local:
            return "Link-Local"
        if ip.is_multicast:
            return "Multicast"
        if ip.version == 4 and ip in ipaddress.ip_network("100.64.0.0/10"):
            return "Carrier-Grade NAT"
        if ip.is_private:
            return "Private LAN"
        if ip.is_reserved:
            return "Reserved"
        return "Public"
    except ValueError:
        return "Unknown"


def icmp_ping(ip_str: str, timeout_ms: int = 1200) -> dict[str, Any]:
    """Send a single IPv4 ICMP Echo Request via Windows IcmpSendEcho."""
    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return {"ok": False, "ip": ip_str, "rtt_ms": None, "error": "Invalid IP"}

    if ip_obj.version != 4:
        return {"ok": False, "ip": ip_str, "rtt_ms": None, "error": "IPv6 ICMP not supported"}

    dest_addr = struct.unpack("<I", socket.inet_pton(socket.AF_INET, ip_str))[0]
    handle = _iphlpapi.IcmpCreateFile()
    if not handle or handle == ctypes.c_void_p(-1).value:
        return {"ok": False, "ip": ip_str, "rtt_ms": None, "error": "IcmpCreateFile failed"}

    try:
        payload = b"netscope-ping-probe-0123456789ab"
        reply_size = ctypes.sizeof(ICMP_ECHO_REPLY) + len(payload) + 16
        reply_buf = ctypes.create_string_buffer(reply_size)
        ret = _iphlpapi.IcmpSendEcho(
            handle,
            dest_addr,
            payload,
            len(payload),
            None,
            reply_buf,
            reply_size,
            timeout_ms,
        )
        if ret == 0:
            return {"ok": False, "ip": ip_str, "rtt_ms": None, "error": "Request timed out"}
        reply = ICMP_ECHO_REPLY.from_buffer(reply_buf)
        if reply.Status != 0:
            return {"ok": False, "ip": ip_str, "rtt_ms": None, "error": f"ICMP status {reply.Status}"}
        return {"ok": True, "ip": ip_str, "rtt_ms": int(reply.RoundTripTime), "ttl": int(reply.Options.Ttl)}
    finally:
        _iphlpapi.IcmpCloseHandle(handle)


# --- Collector ---

class WindowsTelemetryCollector:
    """Stateful collector computing delta rates for throughput and CPU%."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._num_cpus = os.cpu_count() or 1
        self._proc_cache: dict[int, tuple[str, str, float]] = {}  # pid -> (name, path, last_seen)
        self._proc_cpu_prev: dict[int, tuple[int, float]] = {}  # pid -> (proc_time, wall_time)
        self._sys_cpu_prev: tuple[int, int, int] | None = None
        self._if_prev: tuple[int, int, float] | None = None  # (rx_bytes, tx_bytes, wall_time)
        self._iface_prev: dict[int, tuple[int, int, float]] = {}
        self._last_rx_bps = 0.0
        self._last_tx_bps = 0.0
        self._total_rx_bytes = 0
        self._total_tx_bytes = 0
        # Prime baseline counters
        self._read_sys_cpu()
        self._read_interfaces()

    def _read_sys_cpu(self) -> float:
        idle = FILETIME()
        kernel = FILETIME()
        user = FILETIME()
        if not _kernel32.GetSystemTimes(ctypes.byref(idle), ctypes.byref(kernel), ctypes.byref(user)):
            return 0.0
        i_val = _ft_to_int(idle)
        k_val = _ft_to_int(kernel)
        u_val = _ft_to_int(user)
        if self._sys_cpu_prev is None:
            self._sys_cpu_prev = (i_val, k_val, u_val)
            return 0.0
        pi, pk, pu = self._sys_cpu_prev
        self._sys_cpu_prev = (i_val, k_val, u_val)
        d_idle = i_val - pi
        d_total = (k_val - pk) + (u_val - pu)
        if d_total <= 0:
            return 0.0
        busy = max(0.0, d_total - d_idle)
        return round(min(100.0, (busy / d_total) * 100.0), 1)

    def _read_sys_mem(self) -> dict[str, Any]:
        mem = MEMORYSTATUSEX()
        mem.dwLength = ctypes.sizeof(MEMORYSTATUSEX)
        if not _kernel32.GlobalMemoryStatusEx(ctypes.byref(mem)):
            return {"percent": 0.0, "used_gb": 0.0, "total_gb": 0.0}
        total = mem.ullTotalPhys
        avail = mem.ullAvailPhys
        used = total - avail
        return {
            "percent": float(mem.dwMemoryLoad),
            "used_gb": round(used / (1024 ** 3), 2),
            "total_gb": round(total / (1024 ** 3), 2),
        }

    def _read_interfaces(self) -> tuple[float, float, list[dict[str, Any]]]:
        table = ctypes.c_void_p()
        if _iphlpapi.GetIfTable2(ctypes.byref(table)) != 0 or not table:
            return self._last_rx_bps, self._last_tx_bps, []
        try:
            count = ctypes.c_ulong.from_address(table.value).value
            row_size = ctypes.sizeof(MIB_IF_ROW2)
            header_size = ctypes.sizeof(ctypes.c_ulong)
            alignment = ctypes.alignment(MIB_IF_ROW2)
            base_offset = (header_size + alignment - 1) // alignment * alignment
            now = time.monotonic()
            total_rx = total_tx = 0
            ifaces: list[dict[str, Any]] = []
            current_ids: set[int] = set()
            for i in range(count):
                row = MIB_IF_ROW2.from_address(table.value + base_offset + i * row_size)
                index = int(row.InterfaceIndex)
                current_ids.add(index)
                rx, tx = int(row.InOctets), int(row.OutOctets)
                prev = self._iface_prev.get(index)
                rx_bps = tx_bps = 0.0
                if prev:
                    p_rx, p_tx, p_t = prev
                    dt = now - p_t
                    if dt > 0.05 and rx >= p_rx and tx >= p_tx:
                        rx_bps, tx_bps = round((rx - p_rx) / dt, 1), round((tx - p_tx) / dt, 1)
                self._iface_prev[index] = (rx, tx, now)
                is_up = int(row.OperStatus) == 1  # IfOperStatusUp
                if is_up and int(row.Type) != 24:
                    total_rx += rx
                    total_tx += tx
                    ifaces.append({
                        "index": index,
                        "name": str(row.Alias).strip() or str(row.Description).strip() or f"Interface {index}",
                        "description": str(row.Description).strip(),
                        "type": int(row.Type),
                        "status": "up" if is_up else "down",
                        "mtu": int(row.Mtu),
                        "speed_mbps": round(max(int(row.TransmitLinkSpeed), int(row.ReceiveLinkSpeed)) / 1_000_000, 1),
                        "rx_bytes": rx,
                        "tx_bytes": tx,
                        "rx_bps": rx_bps,
                        "tx_bps": tx_bps,
                        "rx_packets": int(row.InUcastPkts + row.InNUcastPkts),
                        "tx_packets": int(row.OutUcastPkts + row.OutNUcastPkts),
                        "rx_unicast_packets": int(row.InUcastPkts),
                        "rx_nonunicast_packets": int(row.InNUcastPkts),
                        "tx_unicast_packets": int(row.OutUcastPkts),
                        "tx_nonunicast_packets": int(row.OutNUcastPkts),
                        "rx_errors": int(row.InErrors),
                        "tx_errors": int(row.OutErrors),
                        "rx_discards": int(row.InDiscards),
                        "tx_discards": int(row.OutDiscards),
                        "rx_unknown_protocols": int(row.InUnknownProtos),
                        "rx_unicast_bytes": int(row.InUcastOctets),
                        "rx_multicast_bytes": int(row.InMulticastOctets),
                        "rx_broadcast_bytes": int(row.InBroadcastOctets),
                        "tx_unicast_bytes": int(row.OutUcastOctets),
                        "tx_multicast_bytes": int(row.OutMulticastOctets),
                        "tx_broadcast_bytes": int(row.OutBroadcastOctets),
                    })
            for index in list(self._iface_prev):
                if index not in current_ids:
                    del self._iface_prev[index]
        finally:
            _iphlpapi.FreeMibTable(table)

        now = time.monotonic()
        if self._if_prev is not None:
            prev_rx, prev_tx, prev_t = self._if_prev
            dt = now - prev_t
            if dt > 0.05:
                d_rx = max(0, total_rx - prev_rx)
                d_tx = max(0, total_tx - prev_tx)
                # Guard against counters resetting or interface changes causing bogus spikes
                if d_rx < 2_000_000_000 * dt and d_tx < 2_000_000_000 * dt:
                    self._last_rx_bps = round(d_rx / dt, 1)
                    self._last_tx_bps = round(d_tx / dt, 1)
                    self._total_rx_bytes += d_rx
                    self._total_tx_bytes += d_tx
        self._if_prev = (total_rx, total_tx, now)
        return self._last_rx_bps, self._last_tx_bps, ifaces

    def _get_process_info(self, pid: int, now: float) -> dict[str, Any]:
        if pid == 0:
            return {"pid": 0, "name": "System Idle", "path": "", "cpu_pct": 0.0, "mem_mb": 0.0}
        if pid == 4:
            return {"pid": 4, "name": "System", "path": "", "cpu_pct": 0.0, "mem_mb": 0.0}

        name = f"PID {pid}"
        path = ""
        cached = self._proc_cache.get(pid)
        if cached and (now - cached[2]) < 15.0:
            name, path, _ = cached

        cpu_pct = 0.0
        mem_mb = 0.0

        h_proc = _kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
        if h_proc:
            try:
                if not cached or (now - cached[2]) >= 15.0:
                    buf_len = wt.DWORD(1024)
                    buf = ctypes.create_unicode_buffer(1024)
                    if _kernel32.QueryFullProcessImageNameW(h_proc, 0, buf, ctypes.byref(buf_len)):
                        path = buf.value
                        name = os.path.basename(path)
                    self._proc_cache[pid] = (name, path, now)

                pmc = PROCESS_MEMORY_COUNTERS()
                pmc.cb = ctypes.sizeof(PROCESS_MEMORY_COUNTERS)
                if _psapi.GetProcessMemoryInfo(h_proc, ctypes.byref(pmc), pmc.cb):
                    mem_mb = round(pmc.WorkingSetSize / (1024 * 1024), 1)

                ct = FILETIME()
                et = FILETIME()
                kt = FILETIME()
                ut = FILETIME()
                if _kernel32.GetProcessTimes(h_proc, ctypes.byref(ct), ctypes.byref(et), ctypes.byref(kt), ctypes.byref(ut)):
                    proc_time = _ft_to_int(kt) + _ft_to_int(ut)  # 100ns units
                    prev = self._proc_cpu_prev.get(pid)
                    if prev is not None:
                        p_time, p_wall = prev
                        dt_wall = now - p_wall
                        if dt_wall > 0.1 and proc_time >= p_time:
                            dt_proc_sec = (proc_time - p_time) / 10_000_000.0
                            cpu_pct = round(min(100.0, (dt_proc_sec / (dt_wall * self._num_cpus)) * 100.0), 1)
                    self._proc_cpu_prev[pid] = (proc_time, now)
            finally:
                _kernel32.CloseHandle(h_proc)

        return {"pid": pid, "name": name, "path": path, "cpu_pct": cpu_pct, "mem_mb": mem_mb}

    def _get_tcp4(self) -> list[dict[str, Any]]:
        size = wt.DWORD(0)
        _iphlpapi.GetExtendedTcpTable(None, ctypes.byref(size), False, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0)
        if size.value == 0:
            return []
        buf = ctypes.create_string_buffer(size.value)
        ret = _iphlpapi.GetExtendedTcpTable(buf, ctypes.byref(size), False, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0)
        if ret != 0:
            return []
        num = wt.DWORD.from_buffer(buf, 0).value
        row_size = ctypes.sizeof(MIB_TCPROW_OWNER_PID)
        rows = []
        for i in range(num):
            row = MIB_TCPROW_OWNER_PID.from_buffer(buf, 4 + i * row_size)
            rows.append({
                "proto": "TCP",
                "family": "IPv4",
                "local_ip": _ipv4_str(row.dwLocalAddr),
                "local_port": _port_from_net(row.dwLocalPort),
                "remote_ip": _ipv4_str(row.dwRemoteAddr),
                "remote_port": _port_from_net(row.dwRemotePort),
                "state": TCP_STATES.get(row.dwState, str(row.dwState)),
                "pid": int(row.dwOwningPid),
            })
        return rows

    def _get_tcp6(self) -> list[dict[str, Any]]:
        size = wt.DWORD(0)
        _iphlpapi.GetExtendedTcpTable(None, ctypes.byref(size), False, AF_INET6, TCP_TABLE_OWNER_PID_ALL, 0)
        if size.value == 0:
            return []
        buf = ctypes.create_string_buffer(size.value)
        ret = _iphlpapi.GetExtendedTcpTable(buf, ctypes.byref(size), False, AF_INET6, TCP_TABLE_OWNER_PID_ALL, 0)
        if ret != 0:
            return []
        num = wt.DWORD.from_buffer(buf, 0).value
        row_size = ctypes.sizeof(MIB_TCP6ROW_OWNER_PID)
        rows = []
        for i in range(num):
            row = MIB_TCP6ROW_OWNER_PID.from_buffer(buf, 4 + i * row_size)
            rip = _ipv6_str(row.ucRemoteAddr)
            lip = _ipv6_str(row.ucLocalAddr)
            rows.append({
                "proto": "TCP",
                "family": "IPv4" if ("." in rip or "." in lip) else "IPv6",
                "local_ip": lip,
                "local_port": _port_from_net(row.dwLocalPort),
                "remote_ip": rip,
                "remote_port": _port_from_net(row.dwRemotePort),
                "state": TCP_STATES.get(row.dwState, str(row.dwState)),
                "pid": int(row.dwOwningPid),
            })
        return rows

    def _get_udp4(self) -> list[dict[str, Any]]:
        size = wt.DWORD(0)
        _iphlpapi.GetExtendedUdpTable(None, ctypes.byref(size), False, AF_INET, UDP_TABLE_OWNER_PID, 0)
        if size.value == 0:
            return []
        buf = ctypes.create_string_buffer(size.value)
        ret = _iphlpapi.GetExtendedUdpTable(buf, ctypes.byref(size), False, AF_INET, UDP_TABLE_OWNER_PID, 0)
        if ret != 0:
            return []
        num = wt.DWORD.from_buffer(buf, 0).value
        row_size = ctypes.sizeof(MIB_UDPROW_OWNER_PID)
        rows = []
        for i in range(num):
            row = MIB_UDPROW_OWNER_PID.from_buffer(buf, 4 + i * row_size)
            rows.append({
                "proto": "UDP",
                "family": "IPv4",
                "local_ip": _ipv4_str(row.dwLocalAddr),
                "local_port": _port_from_net(row.dwLocalPort),
                "remote_ip": "*",
                "remote_port": 0,
                "state": "OPEN",
                "pid": int(row.dwOwningPid),
            })
        return rows

    def _get_udp6(self) -> list[dict[str, Any]]:
        size = wt.DWORD(0)
        _iphlpapi.GetExtendedUdpTable(None, ctypes.byref(size), False, AF_INET6, UDP_TABLE_OWNER_PID, 0)
        if size.value == 0:
            return []
        buf = ctypes.create_string_buffer(size.value)
        ret = _iphlpapi.GetExtendedUdpTable(buf, ctypes.byref(size), False, AF_INET6, UDP_TABLE_OWNER_PID, 0)
        if ret != 0:
            return []
        num = wt.DWORD.from_buffer(buf, 0).value
        row_size = ctypes.sizeof(MIB_UDP6ROW_OWNER_PID)
        rows = []
        for i in range(num):
            row = MIB_UDP6ROW_OWNER_PID.from_buffer(buf, 4 + i * row_size)
            lip = _ipv6_str(row.ucLocalAddr)
            rows.append({
                "proto": "UDP",
                "family": "IPv4" if "." in lip else "IPv6",
                "local_ip": lip,
                "local_port": _port_from_net(row.dwLocalPort),
                "remote_ip": "*",
                "remote_port": 0,
                "state": "OPEN",
                "pid": int(row.dwOwningPid),
            })
        return rows

    def collect(self) -> dict[str, Any]:
        with self._lock:
            now = time.monotonic()
            wall = time.time()

            raw_conns = self._get_tcp4() + self._get_tcp6() + self._get_udp4() + self._get_udp6()
            pids = {c["pid"] for c in raw_conns}

            # Bound process metadata and CPU state to PIDs that are still present.
            self._proc_cpu_prev = {pid: value for pid, value in self._proc_cpu_prev.items() if pid in pids}
            self._proc_cache = {
                pid: value
                for pid, value in self._proc_cache.items()
                if pid in pids and now - value[2] < 15.0
            }

            proc_map: dict[int, dict[str, Any]] = {}
            for pid in pids:
                proc_map[pid] = self._get_process_info(pid, now)

            rx_bps, tx_bps, ifaces = self._read_interfaces()
            sys_cpu = self._read_sys_cpu()
            sys_mem = self._read_sys_mem()

            return {
                "timestamp": wall,
                "system": {
                    "cpu_pct": sys_cpu,
                    "mem": sys_mem,
                    "rx_bps": rx_bps,
                    "tx_bps": tx_bps,
                    "total_rx_bytes": self._total_rx_bytes,
                    "total_tx_bytes": self._total_tx_bytes,
                    "interfaces": ifaces,
                },
                "processes": proc_map,
                "connections": raw_conns,
            }
