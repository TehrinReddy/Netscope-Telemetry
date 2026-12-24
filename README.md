# NetScope

NetScope is a native Windows network and process telemetry dashboard. It inventories active TCP and UDP sockets, attributes connections to owning processes, and reports system CPU, RAM, network throughput, and adapter packet counters in a local browser UI.

## Features

- Live TCP connections and listening ports
- UDP endpoint ownership
- Process name, executable path, CPU, and working-set memory
- Public-IP location, ISP, organization, ASN, reverse DNS, and approximate map placement
- IPv4 ICMP ping with RTT history, packet loss, average RTT, and jitter
- System CPU/RAM and per-adapter throughput
- Cumulative adapter packet, error, discard, and byte counters
- Connection filtering, process focus, event history, and sortable tables
- CSV and JSON export
- Persistent GeoIP/reverse-DNS cache

## Run from source

Requirements:

- Windows
- Python 3

Double-click `Start-NetScope.bat`, or run:

```powershell
py -3 app.py
```

The dashboard opens at `http://127.0.0.1:8765`. Press `Ctrl+C` in the console to stop it.

Useful command-line options:

```powershell
py -3 app.py --port 8765 --interval 1.0
py -3 app.py --host 127.0.0.1 --port 8765 --no-browser
py -3 app.py --help
```

The poll interval is clamped to `0.5`-`60` seconds. Binding to a non-loopback host exposes the dashboard on the network, so use this only on a trusted network.

## Build a portable Windows app

On a Windows PC with Python 3 and internet access, double-click `Build-Portable.bat`.

The build script:

1. Installs or upgrades PyInstaller.
2. Stops a running `NetScope.exe` process before replacing the output folder.
3. Builds an optimized, onedir, windowed PyInstaller executable.
4. Bundles the dashboard assets.
5. Creates `dist\NetScope\NetScope.exe`.

Copy the entire `dist\NetScope` folder to another Windows PC. Python is not required on the destination PC.
Close the portable app before rebuilding; the build script now detects and closes the matching executable automatically.

## Dashboard usage

- Use **Internet IPs** to switch between public and all remote destinations.
- Filter by protocol or TCP state.
- Search process names, PIDs, IPs, hostnames, countries, ISPs, ports, or executable paths.
- Select a process chip or process row to focus connection results.
- Open a connection row for location, ISP, ASN, copy-IP, and ping controls.
- Click **Pause** to freeze browser refreshes; click **Resume** to continue.
- Use the CSV or JSON buttons to export the current connection inventory.

## Data and privacy

NetScope binds to `127.0.0.1` by default. Connection inventory and system metrics are collected locally.

Public-IP location and reverse-DNS enrichment use external lookup services. Private addresses are not sent for geolocation. Lookup availability and location accuracy depend on the external services and the local network. GeoIP and DNS results are cached in `geo_dns_cache.json` beside the source or executable.

Windows exposes UDP endpoints but may not expose a reliable remote destination in the UDP endpoint table. NetScope labels these entries as `OPEN` and does not infer a peer.

Adapter packet counters are cumulative Windows IP Helper counters, not packet contents or per-connection byte counts. NetScope does not install a capture driver or capture packet payloads. Per-process/per-flow byte accounting and packet-header/retransmission analysis require a separate capture driver and appropriate permissions.

Protected or elevated processes may not expose executable paths or complete metrics. Administrator access can reveal more details but is optional.

## Troubleshooting

- If port `8765` is already in use, start with `--port 8766`.
- If Windows blocks process details, try launching the app as administrator.
- If GeoIP or DNS lookups do not appear, verify internet access and proxy/firewall policy.
- Portable builds are in `dist\NetScope`; move the whole folder, not only `NetScope.exe`.
- Startup failures are written to `netscope-error.log` beside the source or executable.
