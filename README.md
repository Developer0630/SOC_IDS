# Sentinel NOC

Sentinel NOC is a JavaFX desktop IDS prototype with passive live network monitoring, offline PCAP import, and
heuristic detection.

## Requirements

- JDK 17
- Maven 3.8+
- Windows, Linux, or macOS with a JavaFX-supported desktop

Pcap4J 1.8.2 decodes packet metadata and provides live interface capture. Offline PCAP import does not require
Npcap/libpcap; live capture requires Npcap on Windows (or libpcap on supported Unix-like systems) and permission
to capture on the selected interface. MySQL Connector/J 9.2.0 stores import history, alerts, and detection-rule settings through the MySQL wire
protocol. MariaDB 10.4.32/XAMPP is the selected target and has been verified by the repository's server-backed
integration tests. This verification does not include production rollout or manual GUI validation.

## Run

Install MariaDB 10.4.32 (XAMPP), then initialize the database and application account using
[database/mysql/init.sql](database/mysql/init.sql). Replace its password placeholder locally before running it
with a MariaDB administrator account. Do not configure Sentinel NOC with the MariaDB `root` account.

Set the connection configuration in the environment before launching. The password is required and is never
stored in the repository:

```powershell
$env:SENTINEL_DB_URL = "jdbc:mysql://localhost:3306/sentinel_noc?connectTimeout=5000&socketTimeout=10000&tcpKeepAlive=true&serverTimezone=UTC"
$env:SENTINEL_DB_USER = "sentinel_app"
$env:SENTINEL_DB_PASSWORD = "<your-local-application-password>"
mvn javafx:run
```

`SENTINEL_DB_URL` and `SENTINEL_DB_USER` have local defaults; `SENTINEL_DB_PASSWORD` must be set. If MariaDB,
credentials, schema privileges, or schema migration are unavailable, the dashboard reports the storage failure
and disables import. There is no SQLite or in-memory fallback in the application.

```powershell
mvn clean test
```

MariaDB integration tests require a dedicated database whose name ends with `_test` and verify the server reports
MariaDB 10.4.32 before schema initialization. Set
`SENTINEL_MYSQL_TEST_URL`, `SENTINEL_MYSQL_TEST_USER`, and `SENTINEL_MYSQL_TEST_PASSWORD` to enable them.
Without a matching test URL, those tests are reported as skipped, not passed. A matching URL with missing
credentials or a server other than MariaDB 10.4.32 fails setup explicitly. The tests remove only rows and migration
markers created by their own random test identifiers and restore the rule configurations and pre-existing `RUNNING` session states
present before each test;
they do not truncate tables or remove pre-existing test database data. Use a disposable test database regardless.

## Import a capture

1. Select **Select File** and choose a readable `.pcap` file.
2. Confirm the selected file and resource limits in the import panel.
3. Keep or adjust the detection-rule thresholds and enabled checkboxes.
4. Choose **Start Import**. Parsing and detection run on a background worker; **Cancel** stops the current import.
5. Review the parsed metadata under **Traffic Sample** and the evidence for findings under **Recent Alerts** (double-click an alert).

Offline input supports classic PCAP v2.4, Ethernet link type 1, with IPv4/IPv6 packet decoding. IPv4/IPv6 TCP,
UDP, ICMP and ICMPv6 metadata are recognized; DNS query names are shown when Pcap4J can decode the question.
Non-IP Ethernet frames are counted as unsupported, malformed frames are counted separately. PCAPNG and
non-Ethernet PCAP input are not supported.

## Live network monitoring

1. Install Npcap for Windows (or the platform's libpcap-compatible capture library) and grant the application
   permission to capture on the intended adapter.
2. Select **Refresh interfaces**, choose one interface, and select **Start monitoring**. Live capture is
   non-promiscuous and runs on a dedicated worker; **Stop** closes the capture handle and persists the session.
3. Review recent metadata under **Traffic Sample**, observed IP/MAC endpoints under **Observed Endpoints**, and
   heuristic findings under **Recent Alerts**.

Capture sees only packets delivered by the selected adapter and operating system; switched networks, Wi-Fi client
isolation, VPNs, and adapter offload can limit visibility. IP/MAC are observations, not authenticated device
identity. Captured bytes are parsed transiently and full packet payloads are not retained. The capture has not been
validated against a real Npcap adapter in this environment, so native driver and privilege behavior remain
unverified. If an interface disappears or capture permissions are insufficient, the session reports a failure.

## Network topology

Open **Network Topology** from the existing sidebar and choose either **Live capture sample** or **Latest PCAP
import**. The graph is built from the selected source's actual parsed `NetworkPacket` records and related alerts.
Each directional flow is grouped by source/destination IP, ports, and protocol; reverse traffic and different
protocol/port tuples remain separate. Use the date, IP, protocol, and alert filters, select a node/edge for details,
and use drag or the zoom controls to navigate.

Topology is intentionally limited to the current application's in-memory samples: at most 500 recent packets per
source (and at most 60 displayed IP nodes / 120 displayed flows). PCAP import and live capture are never combined
in one graph. The current schema persists import summaries and alerts, not packet/flow records, so topology samples
are unavailable after restart and no historical packet topology is claimed. Hostnames are not resolved. MACs are
shown only when actually parsed from Ethernet frames; multiple observed MACs remain listed for an IP. Alert-to-flow
association is shown only when direction and time identify a unique sampled flow, because persisted alerts do not
include ports. Incident linkage is not present in packet observations. Nodes/edges indicate observed IP traffic,
not physical devices or links.

The graph groups IPv4 private/public and IPv6/special addresses without inferring subnets or device types. A
deterministic, bounded force-directed layout positions endpoints within each group using observed flow relationships.
Groups can be collapsed, endpoints dragged, and the graph panned or zoomed; **Fit to screen** and **Reset layout**
restore navigation or the calculated positions. Search and filters refresh after a short debounce, while layout
calculation runs on the operational worker thread.

The topology opens in a native JavaFX 3D view. It provides selectable endpoint/flow nodes, camera rotation,
scroll zoom, right/middle-button pan, reset/fit controls, and logical zones labeled External Network,
Gateway / Boundary, Internal Network, and Protected Assets. Zone labels are presentation-only; the application
does not infer routers, firewalls, packet paths, or protected assets. The 2D view remains available through the
view switch and uses the same snapshot and filters.

Alert selection correlates in the snapshot at IP direction and observed-time level. Because an intrusion alert does
not include protocol or ports, every matching flow between the alert source/destination IPs and within its flow
time range is highlighted. Reverse traffic and flows outside that range remain distinct and are not synthesized.

Live monitoring reuses the configured port-scan, bare-SYN-rate, and ICMP-rate heuristics and their event-time
suppression behavior. It does not infer failed connections, identify users, run a device baseline, or confirm an
incident. Alerts have no confidence field; authenticated analysts/admins can record an investigation status and
note, which is workflow tracking and not independent confirmation of malicious activity.
Generated live alerts are held in memory and committed with the session when capture stops, with the existing
2,000-alert per-session persistence cap. A process crash before stopping leaves the session interrupted and loses
its not-yet-committed live alerts.

Detection thresholds and the shared observation window (1–3,600 seconds) can be configured in the import panel. Defaults use a 10-second event-time window:

| Rule | Default threshold | Meaning |
|---|---:|---|
| Port scan heuristic | 15 | Distinct observed TCP destination ports per source; does not establish connection success |
| TCP SYN rate heuristic | 100 | Bare SYN packets per source; not proof of a SYN flood |
| ICMP traffic threshold | 100 | ICMP/ICMPv6 packets per source; ICMP is not inherently malicious |

Alerts are suppressed per rule and source for 10 seconds of **PCAP event time**, not wall-clock processing time. Out-of-order packets within the retained window are aggregated using their capture timestamps. Packets arriving later than the current source watermark minus the retention window are excluded from rule statistics and counted as late drops. Rule settings are restored at startup; use **Save Rules** to persist edited settings, and each import also saves its active settings before processing.

Rule metrics trigger when they are greater than or equal to their configured threshold. Evidence includes the rule ID/name, source, observed metric, threshold, and observation-window duration; the alert timestamp is the triggering packet's PCAP timestamp. Findings are heuristics, not confirmation that a host or packet is malicious.

## Resource and storage limits

- Maximum file size: 512 MiB.
- Maximum packet records per import: 1,000,000.
- Maximum captured bytes per packet: 16 MiB.
- At most 500 recent packets are displayed per import.
- Traffic aggregation tracks at most 10,000 sources, 4,096 timestamp buckets per source, and 100,000 buckets total.
- At most 2,000 generated alerts are retained per import or live session. Import summaries and live status report additional findings omitted by that limit.
- Aggregation capacity evictions and late packet exclusions are counted and shown in the import summary; capacity eviction can reduce detection visibility.
- The dashboard loads at most 500 recent alerts and 100 recent import sessions at a time; the database does not automatically delete older records.

## MySQL storage and SQLite migration

MySQL stores the `import_sessions`, `intrusion_alerts`, and `detection_rule_configs` tables. Schema versions are
tracked in `schema_migrations`; the application creates and migrates these tables without resetting existing data.
Database creation and runtime schema migration require the application account to have privileges only on
`sentinel_noc`.

Phase 5 data remains in its SQLite file and is not imported automatically. Back up the SQLite database and stop the
application before migrating. With MySQL configured, run the migration explicitly:

```powershell
mvn "-Dexec.mainClass=com.soc.persistence.SqliteToMySqlMigration" `
    "-Dexec.args=C:\path\to\sentinel_noc.db" exec:java
```

The migration opens SQLite read-only, preserves session/alert IDs, evidence, event timestamps, statuses, and rule
settings, checks source/target row counts, and records completion in MySQL to make repeat runs safe. See
[PHASE_6_MYSQL_MIGRATION.md](PHASE_6_MYSQL_MIGRATION.md) for backup, migration, and recovery procedures.

Schema version 2 adds MySQL-backed accounts, IP watchlist entries, alert investigation state, and system logs.
The application applies the versioned schema automatically at startup. For a fresh database, the ordered SQL
migrations are available under [database/mysql/migrations](database/mysql/migrations): apply V1, V2, then V3 using
the configured non-root application account. V2 and V3 must not be applied before V1.
Schema version 3 adds the source-IP index used by reporting queries; startup checks existing indexes before creating
it, so this migration preserves existing alert rows. The
[V3 migration SQL](database/mysql/migrations/V3__alert_source_ip_index.sql) is for a database that has successfully
applied versions 1 and 2.
Schema version 4 adds incident management tables for incidents, investigation notes, and incident history.
The startup migration creates these tables only if absent and preserves existing IDS and account data. For a fresh
database, apply V1 through V4 in order; [V4 migration SQL](database/mysql/migrations/V4__incident_management.sql)
adds the incident foreign keys and indexes after the core alert and account tables exist.

New users register with the `ANALYST` role; registrations cannot grant administrator access. Before the first
application launch, set `SENTINEL_ADMIN_USERNAME`, `SENTINEL_ADMIN_EMAIL`, and `SENTINEL_ADMIN_PASSWORD` in the
same private environment that launches Sentinel NOC. After MySQL initializes, the application attempts bootstrap
automatically. You can also run the standalone command:

```powershell
mvn "-Dexec.mainClass=com.soc.auth.AdminBootstrap" exec:java
```

Bootstrap skips creation if any ADMIN account already exists, and uses a MySQL named lock to prevent concurrent
first-admin creation. It logs configuration presence and outcomes without printing environment values. Remove the
bootstrap environment variables after successful initialization. Passwords are BCrypt-hashed;
account management, investigation, watchlist, analytics, and
system-log queries are role-checked in the service layer. Sidebar reports use persisted parsed-packet totals and
alerts, keeping live sessions separate from offline imports. Protocol distribution is not reported because
packet-level metadata is not retained in MySQL.

An authenticated ADMIN can provision ADMIN, ANALYST, and VIEWER accounts from Account Management. Public
registration remains ANALYST-only; account rosters expose account details but never password hashes.

Import parsing and detection still run in the background. Successful session and alert writes commit together;
failed or cancelled imports retain their terminal history status without partial alerts.

Input packet payloads are parsed only as protocol metadata. The application does not execute payloads, change firewall configuration, or transmit capture data to external services.

See [docs/PCAP_PIPELINE.md](docs/PCAP_PIPELINE.md) for pipeline behavior and limitations, and
[PHASE_5_PERSISTENCE.md](PHASE_5_PERSISTENCE.md) for the historical SQLite implementation.
