<h1 align="center">HoneyWARD</h1>

<p align="center">
  <b>A generator for credible, whole-site medical honeypots.</b><br>
  Real device-server firmware, real clinical software and simulated bedside devices, wired together into one coherent hospital unit from a single description.
</p>

<p align="center">
  <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/License-MIT-blue.svg"></a>
  <img alt="Python 3" src="https://img.shields.io/badge/python-3.9%2B-blue.svg">
  <img alt="Docker" src="https://img.shields.io/badge/runtime-Docker%20Compose-2496ED.svg">
</p>

---

Most medical honeypots imitate a single service (a lone DICOM or HL7 listener) and are quickly fingerprinted. **HoneyWARD** takes a different approach: it generates a *whole* fake hospital unit where the services fit together, a patient seen on the bedside monitor has a record on the integration engine and an imaging study on the PACS, as in a real ward. Wherever possible it runs the **real software**, so answers match a real device; only the closed bedside equipment is simulated at the protocol level.

From one YAML description, `mhgen.py` produces a self-contained Docker Compose project with deterministic identities, synthetic patients, honeytokens, an egress firewall, full traffic capture and dashboards.

<p align="center">
  <img src="docs/site-overview.png" alt="Site overview" width="760">
</p>

## Features

- **Whole-site coherence.** Shared synthetic patients across the serial devices, the integration engine and the PACS. Every patient identifier, accession number and study UID is a honeytoken.
- **Real where it counts.** The Digi Connect EZ 4 WS serial device server runs its **real firmware** in QEMU; the PACS is a real Orthanc; the integration engine is a real Mirth Connect / Open Integration Engine.
- **Simulated bedside devices.** Protocol-level simulators for a blood gas analyser (ASTM), a pulse oximeter, an HL7 bedside monitor and a Philips IntelliVue monitor, behind the serial server.
- **Deterministic generation.** A seed fixes every identity, address, password and patient, so a site is reproducible and easy to vary (e.g. a Spanish or a Dutch hospital from almost the same file).
- **Containment built in.** Segmented networks, an egress firewall with a kill switch, hardened containers and an optional nightly reset to a clean snapshot that keeps the attacker's artefacts for analysis.
- **Full observation.** A pcap ring plus Zeek, normalised into a SQLite event log with interaction levels L0–L5, honeytoken hits and offline GeoIP, shown in Grafana on a management-only address.
- **Deploys behind a VPS.** A WireGuard tunnel to a small forwarder exposes the site on a public IP while capture and management stay on the host.

## ⚠️ Important: this runs vulnerable software on purpose

HoneyWARD can expose software with **known, exploitable vulnerabilities** (for example Mirth Connect 4.4.0, CVE-2023-43208, and an Orthanc configured for CVE-2023-33466) so that real exploitation attempts can be observed. This is deliberate.

- Deploy it **only on infrastructure you own or are explicitly authorised to use**, and only where you understand the risk.
- Keep it **isolated and contained** (the egress firewall and segmentation are there for this; do not disable them on an exposed deployment).
- It serves **only synthetic data**, never real patients. Keep it that way.
- You are responsible for how and where you run it.

## Requirements

- A Linux host with **Docker** (with the Compose plugin) and **Python 3** with **PyYAML**. Everything else runs in containers.
- The **Digi Connect EZ 4 WS firmware**, which is **not redistributed here**: download it from the vendor, extract its root filesystem, and build a kernel from it with `digi-scripts/build-kernel.sh`. Point the `paths:` block of your site file at the squashfs and the kernel.
- For a public deployment, a small VPS to act as the WireGuard forwarder (see `docs/architecture.md`).

## Quick start

```bash
git clone https://github.com/MCrumo/HoneyWARD.git
cd HoneyWARD

# edit examples/example-clinic.yaml -> set paths.squashfs and paths.kernel to your firmware
./run-site.sh examples/example-clinic.yaml
```

`run-site.sh` generates the site, builds the images and disk images (first run only), starts everything, waits until the Digi has booted and prints the status and access details. Then:

```bash
cd ~/honeyward/sites/example-clinic
./status.sh     # Digi up? serial ports ready? PACS and engine state
./down.sh       # stop everything
```

The step-by-step flow and how to try the site as a visitor are in [`docs/architecture.md`](docs/architecture.md).

## Configuration

A site is one YAML file. The example is commented throughout; the main blocks are:

| Block | What it sets |
|---|---|
| `site`, `seed`, `country` | identity of the site and the deterministic seed (ES or NL conventions) |
| `patients` | ward census and PACS archive size |
| `pacs` | Orthanc: ports, credentials, viewer, and whether the CVE-2023-33466 route is enabled |
| `integration` | the engine (`mirth-4.4.0` or `oie-4.7.0`) and its admin port |
| `digis` | the Digi units and what each serial port carries |
| `reset` | optional nightly reset to a clean snapshot, with forensics kept on the host |
| `egress` | controlled egress policy and kill switch |
| `observer`, `grafana` | capture sizing/retention and the dashboard |
| `exposure` | `local` (development) or `wireguard` (behind the VPS forwarder) |

## How it works

`mhgen.py` reads the description and writes a `docker-compose.yml`, the per-service configuration, the synthetic patients and honeytokens, and wrapper scripts (`build`, `up`, `down`, `status`, and `snapshot`/`reset`). The serial ports are Unix sockets the simulators connect to; the Digi runs in QEMU with a tap interface; incoming connections reach the firmware with its visitors' real source addresses, while the firmware's own outbound traffic is dropped.

<p align="center">
  <img src="docs/site-architecture.png" alt="Detailed site architecture" width="920">
</p>

See [`docs/architecture.md`](docs/architecture.md) for the full picture.

## Repository layout

```
mhgen.py              the generator
run-site.sh           generate + build + up + status in one command
oie_admin.py, oie_channel.py, pacs_load.py, dicom_studies.py, grafana_dashboards.py
data/                 locales (patient naming) and scanner tags
docker/               one build context per container image
digi-scripts/         kernel build and disk-image scripts for the Digi
simulators/           the clinical-device simulators
examples/             example site descriptions (ES and NL)
templates/            engine channel and Orthanc hook templates
tests/fake-vps.sh     reproduce the WireGuard tunnel on one machine
docs/                 architecture and diagrams
```

## Tests and stored events

`python3 tests/test_collector.py` tests the rules that give each event its level (no containers needed). When a rule changes, `docker/collector/mh_reclassify.py` applies it to the events already stored (usage in the file).

## Weekly check

`ops/weekly-check.sh` reviews a deployed site without changing anything on it: containers, capture, nightly reset, disk and the activity of the last 8 days. From the laptop: `ssh <host> 'bash -s' < ops/weekly-check.sh`.

`ops/backup.sh <host> <local folder>` copies the observation data to another computer. They hold visitors' IP addresses: keep them out of repositories and cloud storage.

## License

Released under the [MIT License](LICENSE).

> HoneyWARD is a research and defensive-security tool. It is provided as is, with no warranty. Use it responsibly and legally.
