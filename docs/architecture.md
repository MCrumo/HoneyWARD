# Architecture and operation

How a HoneyWARD site is built and run. The diagrams in this folder (`site-overview.png`, `site-architecture.png`) are rendered from the `.d2` sources with `d2 --layout elk <file>.d2 <file>.png`.

![Site overview](site-overview.png)

## 1. What a site is

A **site** is one fake hospital unit exposed on a single public IP address. It is described in a YAML file and turned into a running set of containers by the generator `mhgen.py`. The example site (`examples/example-clinic.yaml`) models an intensive care unit:

- **One Digi Connect EZ 4 WS**, a medical grade serial device server, running its **real firmware** in QEMU. Its four serial ports carry clinical devices.
- **Four simulated clinical devices**, one per serial port, each speaking its real protocol:

  | Port | Device | Protocol | What a visitor gets |
  |---|---|---|---|
  | 1 (TCP 4001) | Blood gas analyser (ABL800 class) | ASTM E1381/E1394 | results with the patient record, one patient every 15–45 min |
  | 2 (TCP 4002) | Pulse oximeter (Masimo Radical-7) | ASCII line every second | vital signs only, no patient data |
  | 3 (TCP 4003) | Bedside monitor (Nihon Kohden class) | HL7 v2 ORU^R01 over MLLP, every 60 s | one patient and vitals |
  | 4 (TCP 4004) | Philips IntelliVue MP50 | IntelliVue Data Export (binary, 115200 baud) | nothing unless the client speaks the protocol |

- **A real PACS** (Orthanc) holding studies of the same patients plus an archive. Exposed with the usual real-world weaknesses: default credentials `orthanc/orthanc`, any AE allowed to query, retrieve and store, and (with `pacs.vulnerable: true`) the file-write route of CVE-2023-33466 enabled, as the Debian/Ubuntu package ships it. Set `vulnerable: false` for the patched behaviour.
- **A real integration engine** collecting the HL7 messages of port 3: Mirth Connect 4.4.0 by default (`integration.software: mirth-4.4.0`, the last release vulnerable to CVE-2023-43208, an unauthenticated RCE in CISA KEV, run deliberately so exploitation attempts can be observed), or the patched Open Integration Engine 4.7.0 (`oie-4.7.0`).
- **Synthetic patients** shared by every service. Each patient identifier is a honeytoken: it exists only in this site, so seeing it elsewhere shows it was taken from here. Names follow the site's country (`country: ES` or `NL`), from the data files in `data/locales/`.

The deliberately vulnerable services are contained (see below) and hardened (`no-new-privileges`, memory and pid limits; Mirth also drops all capabilities), and reset to a clean snapshot every night, so an infection does not accumulate and the captured artefacts are kept for analysis.

## 2. How it is built: one container per component

A site is a **docker compose project** (`mh-<site>`). The host needs only Docker with the compose plugin and Python 3 with PyYAML; everything else runs in containers.

| Container (compose service) | Image | Role |
|---|---|---|
| `digi-icu` | `mh-digi` (QEMU + Digi scripts) | the emulated Digi; kernel and firmware squashfs mounted read-only |
| `digi-icu-port1` … `port4` | `mh-sims` | one clinical-device simulator per serial port |
| `digi-icu-port1/2/4-consumer` | `mh-sims` | simulated legitimate consumers (a LIS, integration engines) holding the ports |
| `pacs` + `pacs-load` | `orthancteam/orthanc`, `mh-sims` | the PACS and a one-shot loader of the synthetic studies |
| `oie` + `oie-load` | `mh-oie`/`connect`, `mh-sims` | the integration engine and a one-shot channel loader |
| `firewall` | `mh-fw` | egress firewall of the site (counters, kill switch) |
| `tunnel` | `mh-fw` | the WireGuard interface to the VPS (only in `wireguard` mode) |
| `observer` | `mh-observer` | pcap ring + Zeek on the site's traffic |
| `collector` | `mh-collector` | normalises everything into `observer/events.db` (SQLite) |
| `grafana` | `mh-grafana` | dashboards, on a management address only |

**How the pieces connect.** QEMU exposes each Digi serial port as a Unix socket; the simulator of that port connects to it, so for the firmware it is a serial cable with a device at the other end. Inside its container the Digi has a real network interface (tap) on a hospital-like LAN; incoming connections are forwarded to it with destination NAT only, so the firmware sees each visitor's real address, and everything the Digi tries to send out by itself is dropped.

**Segmented networks.** Each exposed service (Digi, PACS, engine) has its own `*-edge` network, the only ones with published ports and a route out. Internal flows use internal networks with no route out (the serial network joining the Digi, its consumers and the engine; the PACS and engine admin networks). The serial simulators have no network at all. Egress leaves only through the firewall.

**Egress firewall and kill switch.** The `firewall` service writes the host rules for the edge bridges before the exposed services start, then watches counters. The `egress:` block of the site file sets which services may go out, which protocols, and the limits (connections and DNS per hour, bandwidth, daily volume). Private, loopback, link-local, CGN and multicast ranges are always dropped. A kill switch cuts egress when a limit is crossed, until the firewall is restarted.

## 3. One description, deterministic generation

The whole site comes from one YAML file. A **seed** fixes every generated value (Digi serial and MAC, label password, device serial numbers, addresses, passwords and patients), so the same description always produces the same site and a different seed produces a new one. Everything resolved is written to `site.lock.json`. Because the site is described in one place it is easy to vary; the example comes in a Spanish and a Dutch version from almost the same file.

```
./run-site.sh examples/example-clinic.yaml
```

does everything (generate, build if needed, start, wait, print status). By hand:

```
python3 mhgen.py generate examples/example-clinic.yaml -o ~/honeyward/sites
cd ~/honeyward/sites/example-clinic
./build.sh      # images and disk images
./up.sh         # docker compose up -d
./status.sh     # Digi up? ports ready? PACS and engine state
./down.sh       # stop everything
```

A generated site holds the `docker-compose.yml`, `site.lock.json`, the synthetic patients, the per-service configuration (Digi `accns.json` and disk images, Orthanc config and studies, engine properties and channel) and the wrapper scripts (`build`, `up`, `down`, `status`, and `snapshot`/`reset` when the nightly reset is enabled).

## 4. Observation

All of the site's traffic is captured on one interface (the tunnel in `wireguard` mode, or a mirror of the edge bridges in `local` mode): a size-capped pcap ring and Zeek logs in `observer/`, sized and retained by the `observer:` block. The `collector` service turns the capture, the service logs (Orthanc's DICOM requests, the engine's audit events, the Digi's remote syslog) and the firewall's counters into `observer/events.db`, one row per event with an **interaction level L0–L5** (from a bare scan to code execution after login or any egress), credentials seen, honeytokens hit, and offline GeoIP/AS and known-scanner tags. `grafana` shows four dashboards on a management address only (loopback by default), behind a login.

## 5. Deployment behind a VPS

In `local` mode the ports are published on `host.bind` (development and tests). In `wireguard` mode the site sits behind a small VPS forwarder: a `tunnel` service brings up a WireGuard interface to the VPS, the exposed services listen only on the tunnel address, and `tunnel/forward.json` gives the VPS the public-port → host-port map. The VPS forwards each public port to the honeypot over the tunnel (destination NAT only, so the services see the attacker's real address) and masquerades the honeypot's egress. Capture happens on the honeypot, which sees all traffic. `tests/fake-vps.sh` reproduces the whole tunnel setup on a single machine for testing.

Grafana and the host's own SSH are reached out of band, over a separate management VPN, never on the public interface.
