# WireGuard / AmneziaWG exporter

Fork of [shipilovds/amneziawg-exporter](https://github.com/shipilovds/amneziawg-exporter),
GPL-3.0 (see [LICENSE](LICENSE)). Reads the state of an existing WireGuard or
AmneziaWG server; it never
configures peers, changes keys, or restarts the VPN.

## Code structure

Requires Python 3.10 or newer. The CLI remains
`python3 src/exporter.py --envfile /path/to/exporter.env`.
The implementation lives in the adjacent `src/awg_exporter/` package:

- `config.py`: frozen, validated `Config`; environment and envfile parsing.
- `models.py`: immutable `Peer` / `Snapshot` and controlled diagnostic codes.
- `source.py`: AWG execution, explicit all/selected-interface dump parsing and names.
- `metrics.py`: Prometheus rendering of one immutable snapshot per scrape.
- `app.py`: collection lifecycle, independent name resolution and output modes.

The collector does not launch commands while serving HTTP. The application
collects first, then atomically publishes a complete snapshot. Source parsing
has no metric side effects. Expected failures are represented by bounded codes;
unexpected programming errors terminate the process and report their type and
code locations without printing raw exception text, source lines or local data.

## Host installation

Use the `vpn_exporter` role in the infrastructure repository. It copies
this working tree's source package and license into a release directory named
by their combined SHA256, then points systemd to that complete release.
It installs distribution Python packages and runs a oneshot every 15 seconds.
Node-exporter serves the generated textfile on its existing metrics port.

For manual execution, install `python3-decouple` and `python3-prometheus-client`
using the distribution package manager. Example environment file:

```dotenv
AWG_EXPORTER_OPS_MODE=oneshot
AWG_EXPORTER_BINARY=/usr/bin/awg
AWG_EXPORTER_INTERFACE=awg0
AWG_EXPORTER_CONFIG_FILE=/etc/amnezia/amneziawg/awg0.conf
AWG_EXPORTER_METRICS_FILE=/var/lib/node_exporter/textfile_collector/amneziawg.prom
AWG_EXPORTER_COMMAND_TIMEOUT=10
```

Create the textfile directory before execution. The process needs permission
to query AWG's control socket and read the root-owned server config.
Keep `src/exporter.py` and the whole `src/awg_exporter/` package together when
installing manually; copying only the entry point is insufficient.

## Configuration

| Variable | Default | Meaning |
| --- | --- | --- |
| `AWG_EXPORTER_OPS_MODE` | `http` | `http`, `metricsfile`, or `oneshot` |
| `AWG_EXPORTER_BINARY` | `awg` | Trusted executable path, without command arguments |
| `AWG_EXPORTER_METRICS_PREFIX` | `awg` | `awg` or `wireguard`; independent of the executable path |
| `AWG_EXPORTER_INTERFACE` | `all` | Exact interface name, or `all` |
| `AWG_EXPORTER_CONFIG_FILE` | empty | Resolve names from friendly_name comments and peer PublicKey fields |
| `AWG_EXPORTER_COMMAND_TIMEOUT` | `10` | Command timeout in seconds |
| `AWG_EXPORTER_SCRAPE_INTERVAL` | `30` | Polling interval in continuous modes |
| `AWG_EXPORTER_HTTP_PORT` | `9351` | HTTP port |
| `AWG_EXPORTER_LISTEN_ADDR` | `127.0.0.1` | HTTP bind IP address |
| `AWG_EXPORTER_METRICS_FILE` | `/tmp/prometheus/awg.prom` | Atomic textfile destination; parent must exist |
| `AWG_EXPORTER_CLIENTS_TABLE_ENABLED` | `false` | Enable legacy Amnezia JSON name table |
| `AWG_EXPORTER_CLIENTS_TABLE_FILE` | `./clientsTable1` | Legacy JSON table path |

The command is always constructed as `[binary, show, interface, dump]`, without
a shell. The configured executable itself must be trusted. The legacy
`AWG_EXPORTER_AWG_SHOW_EXEC` setting accepts exactly `<binary> show <target> dump`
and logs a deprecation warning. Conflicting explicit binary/interface settings
are rejected. Docker exec wrappers and arbitrary command strings are unsupported.

A server config takes precedence over a legacy name table. Names reload after
every successful data collection; unknown keys use `unidentified`. Inline config
comments and friendly_name comments before/after PublicKey are supported.
The names source represents one server configuration or public-key name table.

For ordinary WireGuard, set the binary, interface, config and namespace explicitly:

```dotenv
AWG_EXPORTER_OPS_MODE=oneshot
AWG_EXPORTER_BINARY=/usr/bin/wg
AWG_EXPORTER_INTERFACE=wg-server
AWG_EXPORTER_CONFIG_FILE=/etc/wireguard/wg-server.conf
AWG_EXPORTER_METRICS_PREFIX=wireguard
AWG_EXPORTER_METRICS_FILE=/var/lib/node_exporter/textfile_collector/wireguard.prom
```

The historical `AWG_EXPORTER_*` configuration names apply to both protocols.
Names are read from `# friendly_name = ...` inside `[Peer]`; a duplicate comment
before the section is not required. The ordinary WireGuard dump and extended
AmneziaWG dump use the same peer parser.

## Metrics and identity

Counter and handshake labels are **`interface`, `peer` (public key)**.
Names and VPN addresses belong to **`awg_peer_info`**. Renaming a client changes
metadata, without creating a new counter or handshake series. The old named
gauge aliases remain for compatibility and should not be used for new queries.

| Metric | Meaning |
| --- | --- |
| `awg_received_bytes_total` | Counter: server RX = client upload |
| `awg_sent_bytes_total` | Counter: server TX = client download |
| `awg_latest_handshake_seconds` | Last successful handshake, Unix seconds; 0 means never |
| `awg_peer_info` | Value 1; identity plus `client_name` and `allowed_ips` labels |
| `awg_status` | Last AWG data collection succeeded (1/0), independently of names |
| `awg_names_status` | Names source parsed successfully, or disabled (1/0); not a completeness guarantee |
| `awg_last_success_timestamp_seconds` | Unix time of last successful AWG data collection |
| `awg_collection_error` | Current data failure, bounded `reason` label; `none=0` on success |
| `awg_names_error` | Current name-source failure, bounded `reason` label; `none=0` on success |
| `awg_received_bytes`, `awg_sent_bytes` | Legacy named gauge aliases |

With `AWG_EXPORTER_METRICS_PREFIX=wireguard`, the same counters, handshakes,
metadata and health metrics use `wireguard_` instead of `awg_`. Legacy gauge
aliases are emitted only in the default `awg` namespace. Timestamp restoration
also reads only the configured namespace. Use a separate output file and one
writer for each protocol. This is not a drop-in replacement for MindFlavor's
label schema: the new counters use `peer`, metadata uses `client_name`, and
queries must be migrated explicitly.

All/interface layouts are explicit: selected-interface output starts with one
header, followed by eight-field peer rows. All-interface output has an interface
prefix and one header for each interface block. AWG header extensions are ignored
after validating the shared header structure. A malformed peer invalidates the
whole snapshot; partially parsed counter sets are never published.

Private keys, PSKs and remote endpoints are not retained in `Peer` objects.
Raw dump/config data does pass through process memory while parsing, but is
never exported or logged. Diagnostic examples include `command_not_found`,
`command_permission`, `command_timeout`, `command_failed exit_code=1`,
`dump_format line=2`, `names_unreadable`, and `names_format`.

If AWG fails, peer samples clear and status becomes 0. A failed oneshot writes
the failure snapshot and exits 1. If only names fail, counters continue by public
identity, names status becomes 0, and the oneshot exits 0 with a warning.
No stale names are reused. At startup, oneshot/metricsfile modes restore only the
last successful collection timestamp from their existing metrics file. This
preserves the time through repeated failed oneshots, process restarts and source
release changes, without restoring old peers or a stale success status. No extra
state file is needed; use one writer per metrics path. Missing history starts at
0. Invalid/unreadable history logs a bounded warning and does not prevent a fresh
collection. HTTP mode keeps the timestamp in memory for its process lifetime.
A stopped timer leaves an old file: monitor timestamp freshness too.
Unexpected programming errors are not converted to normal collection failures.

Use `rate()` and `increase()` on the counters **before** joining names from
`awg_peer_info` by interface/public key. Restarts can reset counters; collection
gaps and restarts between samples can lose traffic. Usage is an estimate, not
billing. A profile shared by several devices remains one public-key identity.

## Dashboard

[AmneziaWG-dashboard.json](dashboard/AmneziaWG-dashboard.json) adapts the upstream
dashboard. It uses a stable public key as the Client selector value and displays
the friendly name. Rate/increase are computed on stable series before metadata
joins. Peers missing current metadata remain in period totals; chart labels fall
back to a public-key prefix. The selector lists current peers; All includes
historical peers still present in the counter retention window.

Names health and bounded error categories have separate panels. Online is a
configurable handshake-age estimate (default window 180s), not proof of end-to-end
internet access; adjust it to the actual rekey settings. Snapshot freshness has a
90-second limit. Default datasource UID is `victoriametrics`; select another
Prometheus datasource when importing elsewhere.

In this infrastructure, the deployed dashboard is maintained separately in
`corbon95/Grafana_dashboards` (`tools/Grafana_dashboards/amneziawg-peers-traffic.json`).
It uses the repository's Grafana v2 resource format and fixed `victoriametrics`
datasource. Grafana syncs that repository after the operator pushes it; Ansible
does not provision the dashboard. This fork's classic JSON remains a standalone
import example with the same PromQL queries.

The changed label contract requires this dashboard version. Existing installations
will retain the older named counter series until retention expires; migrate old
queries deliberately rather than summing both schemas together.

## Local tests

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements-dev.txt
.venv/bin/python -m unittest discover -s tests -v
```

Tests use synthetic keys and a fake AWG executable, with no server connection.
Host systemd, real socket permissions and live Grafana rendering still require
staged deployment validation.
