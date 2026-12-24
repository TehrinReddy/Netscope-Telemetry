# NetScope

NetScope is a Windows live network and system telemetry dashboard. It shows TCP connections and listening ports with their owning process, UDP endpoints, public remote IPs, DNS names, location and network-provider lookups, ICMP latency, process CPU and memory, system CPU and RAM, and per-adapter throughput. Adapter telemetry includes 64-bit cumulative bytes, packet counts, unicast/non-unicast counts, errors, discards, MTU, link speed, and unicast/multicast/broadcast byte counters. The ping monitor samples every two seconds and reports recent packet loss, average RTT, and jitter. Export the current connection snapshot as CSV or JSON.

## Run from source

On Windows with Python 3 installed, double-click `Start-NetScope.bat`, or run:

```powershell
py -3 app.py
```

NetScope opens its local dashboard at `http://127.0.0.1:8765`. Stop it with Ctrl+C in the console.

## Build a portable Windows app

On a Windows PC with Python 3 and internet access, double-click `Build-Portable.bat`. It installs PyInstaller and creates `dist\NetScope\NetScope.exe`. Copy the whole `dist\NetScope` folder to another Windows PC; Python is not required there. The dashboard assets are bundled into the app.

## What the connection data means

Windows exposes UDP sockets as local endpoints and does not provide their current remote destination in the endpoint table. NetScope can show which process owns a UDP socket, but cannot reliably name the peer from that source. TCP connection peers are shown with their process and state. Adapter packet counters come from Windows IP Helper and are cumulative adapter-level statistics; they are not packet contents or per-connection packet counts. Per-process/per-flow byte accounting, payload inspection, packet headers, retransmissions, TCP sequence analysis, and packet capture require a capture driver such as Npcap and appropriate permissions. NetScope does not install a driver or capture packet contents.

NetScope binds its dashboard to `127.0.0.1` by default. Connection inventory and system metrics are collected locally. Public IP location and reverse DNS enrichment use external lookup services; private addresses are not sent for geolocation. These lookups may be unavailable offline and location is approximate.

Some process paths and metrics can be unavailable for protected or elevated processes. Running NetScope as administrator can expose more process details, but is optional.
