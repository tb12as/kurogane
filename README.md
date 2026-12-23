# Kurogane

Kurogane (黒鉄, "black iron") is one static Go binary that monitors a Linux server, manages SSH access, audits and hardens the server, and sends
alerts to Slack or Discord. Built for small teams running 1 to 50 servers. The command is `kurogane`;
packages and the install script also add the short alias `krgn`, used in the examples below. Spec: `docs/PRD.md`.

![Kurogane overview of one server in the dark theme: active alerts, hardening grade and live CPU, memory, disk, load, network and TCP figures, with 7-day usage averages](docs/screenshots/overview.png)

## Install

```sh
curl -fsSL https://github.com/tb12as/kurogane/releases/latest/download/install.sh | sudo sh
# or: sudo apt install ./kurogane_<ver>_amd64.deb   /   sudo dnf install ./kurogane-<ver>.x86_64.rpm
sudo krgn init                # writes /etc/kurogane/config.yaml, creates the admin user (TOTP), starts the unit
```

The web UI and API listen on `127.0.0.1:9443`. Reach them through an SSH tunnel:

```sh
ssh -L 9443:127.0.0.1:9443 web-01   # then open http://127.0.0.1:9443
```

Remote access without a tunnel needs `tls.cert`, `tls.key` and `tls.allow_remote: true` (TLS 1.3 only).

Every option of `/etc/kurogane/config.yaml`, with its default, is documented in
[docs/configuration.md](docs/configuration.md).

Supported: Ubuntu 22.04/24.04, Debian 12, RHEL/Rocky/AlmaLinux 9 (amd64, arm64; systemd required). Best effort:
Amazon Linux 2023, Fedora.

## Screenshots

From a demo server, in the dark theme. Click an image for the full size.

<table>
  <tr>
    <td width="50%"><a href="docs/screenshots/metrics.png"><img src="docs/screenshots/metrics.png" alt="Metric charts for CPU, load, memory, disk and TCP, with the network chart widened to full width"></a><br>Metric charts. Any chart can be widened to the full width.</td>
    <td width="50%"><a href="docs/screenshots/alert-rule-builder.png"><img src="docs/screenshots/alert-rule-builder.png" alt="Alert rule dialog: disk space used on mount /data above 85 % for 5 minutes, with the current value and a plain-language preview"></a><br>Alert rules are built from menus, with the current value and a preview.</td>
  </tr>
  <tr>
    <td width="50%"><a href="docs/screenshots/hardening.png"><img src="docs/screenshots/hardening.png" alt="Hardening page with the grade, passed and failed counts and the list of checks"></a><br>Hardening: a graded scan. Many checks have a fix you preview before applying it.</td>
    <td width="50%"><a href="docs/screenshots/sites.png"><img src="docs/screenshots/sites.png" alt="Sites page listing nginx sites with ports, upstreams, certificate days left and enable switches"></a><br>nginx and Apache sites, switched on or off with a config test and automatic rollback.</td>
  </tr>
  <tr>
    <td width="50%"><a href="docs/screenshots/redis-certs.png"><img src="docs/screenshots/redis-certs.png" alt="Two Redis instance cards with memory, operations and hit ratio, above the TLS certificates table"></a><br>Redis instances and TLS certificate expiry.</td>
    <td width="50%"><a href="docs/screenshots/ssh-keys.png"><img src="docs/screenshots/ssh-keys.png" alt="SSH keys inventory with users, owner labels, key types, fingerprints and expiry"></a><br>SSH keys across users, with owner labels and expiry.</td>
  </tr>
</table>

## CLI

```sh
krgn status                               # metrics, hardening score, active alerts
krgn doctor [--json]                      # check API access, monitoring and backups
krgn top                                  # live terminal dashboard
krgn metrics get cpu,mem --since 6h --json

krgn ssh keys list [--user deploy]
krgn ssh keys add --user deploy --file id_ed25519.pub --label "budi laptop" --expires 2027-01-31
krgn ssh keys add --user deploy --github budi-dev
krgn ssh keys revoke <fingerprint> [--all-servers]
krgn ssh config show                      # current vs recommended
krgn ssh config set PasswordAuthentication no --rollback 120s
krgn ssh confirm                          # from a NEW ssh session, before the timer ends
krgn ssh sessions [--kill <pid>]

krgn harden scan [--json|--md]
krgn harden fix <check-id>|--all [--severity high] [--dry-run]
krgn harden revert <fix-id>
krgn harden ignore <check-id> --reason "..."

krgn alert rules list|add|edit|delete
krgn alert rules edit --id high_cpu --runbook https://docs.example.org/ops/cpu
krgn alert channels add slack --webhook <url> --name ops
krgn alert test ops
krgn alert silence --rule high_cpu --for 2h

krgn users add alice --role operator           # prints the TOTP enrollment URL
krgn tokens create ci --scopes read
krgn audit --since 24h
krgn certs list [--warn-days 14]          # TLS certificates; exits 1 if one is expiring, stale or unreadable
krgn certs rescan                         # scan now, e.g. right after a renewal
krgn sites list                           # nginx/Apache sites, enabled and disabled, with the config test state
krgn sites disable shop.example.org --dry-run
krgn sites enable shop.example.org [--yes]
krgn sites test | reload nginx | changes
krgn redis status                         # per Redis instance: up, memory, ops/s, hit ratio, clients, last save
sudo krgn uninstall [--purge] [--yes]           # --purge also deletes data, config and the system user
```

Settings → Appearance sets the layout density (Default, Comfortable or Compact) and the theme for this browser. On a
server's page, each chart can be widened to the full width. Alert rules are built from dropdowns (metric, filter,
comparison, threshold), and Alerts → Rules → Metrics reference explains every metric.

Press **Ctrl+K** or **Cmd+K** to search pages, actions and fleet servers. Use the arrow keys and Enter to
select a result. On a phone, open the menu and choose **Search**.

The **Usage averages** card on Overview and each server page covers 7, 14, or 30 UTC calendar days including today.
On Fleet overview, select a server in the card to view its averages.
It shows CPU and memory utilization, plus memory use and hit ratio for each Redis instance. Each recorded
minute has equal weight. The hit ratio averages interval percentages and excludes intervals without lookups.
The minute count under each value shows how much history contributed to it.

Settings → Storage shows the disk usage of `data_dir` and of each agent store bucket, and deletes metric history
older than a chosen cutoff. The store file is compacted afterwards, so the freed space returns to the filesystem.
Settings → About offers the same uninstall as the CLI; it runs as a transient systemd unit three seconds after the
request. Uninstall leaves the sshd drop-in and applied hardening fixes in place.

The CLI is a thin client over the REST API (`/api/v1`, spec at `/api/v1/openapi.yaml`). As root on the agent host it
uses the local admin token in `/var/lib/kurogane/cli.token`; elsewhere pass `--api` and `--token`.

## Health checks

Run `krgn doctor` with a read token. On an agent, it checks API access, the age of the latest snapshot,
collector failures and Docker access if configured. On a central server, it counts disconnected agents.
Both modes check the [backup directory](docs/configuration.md#serverbackup). The command exits nonzero
if a check fails. A standalone agent can have no backups without failing the check.

On **Overview**, select **Check backups** to see the last completed backup and its status. If you enable
[Docker monitoring](docs/configuration.md#collectordocker_socket), **Check containers** lists running
and stopped containers. Neither control polls in the background.

## Investigating incidents

- **Overview** shows collection errors and lag from the last snapshot. On a central server, **Compare
  configurations** compares the reported operating system, kernel, agent, tags, web server configuration
  status and hardening grade against a selected server. Choose **Save browser baseline** to track changes
  over time. Reopen the comparison after refreshing Overview to see changed fields and new or missing servers.
- In **Metric history**, select **Compare yesterday** or **Compare last week**. Dashed lines show the same
  interval 24 hours or seven days earlier. The seven-day chart offers only the weekly comparison. Select
  **No comparison** to resume live updates. The chart can only compare samples that the server still retains.
- Expand **Gaps in CPU history** to see intervals longer than two minutes without CPU samples on the
  one-hour and six-hour charts. The threshold rises to ten minutes on the daily chart and one hour on the
  weekly chart. Missing samples alone cannot confirm an outage.
- **Hardening → Score history** shows the latest 60 scans. Select **Compare with previous** to see which
  checks changed from pass to fail or from fail to pass. The comparison skips checks without both results.
- **Alerts → Events** shows noise counts and percentages by rule. Administrators can mark or undo feedback
  and open the corresponding rule. For a single stored metric on an agent, the rule builder can estimate
  incidents from seven days of one-minute averages. It treats series separately and resets on missing minutes.
  This estimate does not replay raw spikes, silences, notification routing or escalation.
- Open an event to inspect the hour around its start, or select **Incident timeline** on a server chart.
  The timeline combines alerts that started in the interval, their state changes and audit records. It loads
  at most 200 entries per source, marks the last 20 matching times on charts and exports a Markdown report.
  The report includes operator names and audit targets. Review it before sharing.
- **Capacity and website uptime** requests seven days of hourly history on demand. It projects disk, RAM
  and capped Redis memory utilization only with at least 120 recent observations and a linear fit of R² ≥ 0.7.
  The projection assumes the observed growth continues. Website percentages average recorded hourly values,
  not missing periods. The central server samples at hourly intervals and may miss short outages.

Agents keep website checks private unless you [publish a service name](docs/configuration.md#collectorwebsites).
Website probes and [weekly reports](docs/configuration.md#event-history-and-summaries) default to off.

## SSH changes roll back unless you confirm them

`ssh config set` validates the candidate with `sshd -t`, backs up the current config, applies it as a
`sshd_config.d/99-kurogane.conf` drop-in (or in place), reloads sshd and starts a rollback timer (default 120 s).
Open a new SSH session and run `krgn ssh confirm`. Without confirmation the backup is restored, sshd is
reloaded and an alert is sent. Disabling password or root login is refused when it would leave no working login.

## Hardening

About 53 checks (SSH, accounts, firewall, updates, sysctl, file permissions, services, logging, intrusion
protection, filesystem, time, malware basics, TLS certificates, web servers, Redis), mapped to CIS IDs where one exists. Score =
100 × weighted passed / weighted applicable (Critical 10, High 5, Medium 3, Low 1); grades A ≥ 90, B ≥ 75,
C ≥ 60, D < 60. Every fix shows a dry-run diff, takes a backup, re-runs the check, and can be reverted. Scans run
daily (`harden.schedule`) and a passing check that starts failing raises a drift alert. Reports: JSON, Markdown,
PDF. Custom checks: YAML packs listed in `harden.packs` (Go plugins are not possible in a static `CGO_ENABLED=0`
binary).

## Alerts

Built-in rules for CPU, RAM, OOM kills, disk (including projected-full), I/O wait, traffic anomalies, SYN flood /
DDoS, SSH brute force and logins, SSH config changes and rollbacks, service down, hardening drift, agent offline,
central server unreachable, failed nightly backups and pending security updates. Thresholds are editable per server;
traffic baselines (EWMA + hour-of-week) are learned from 7 days of history. One message per incident plus a resolve
message, silences, and an on-disk queue that survives network outages. Channels: Slack, Discord, Telegram, email,
PagerDuty, generic webhook. Webhook URLs are encrypted at rest with `/etc/kurogane/secret.key` and never logged.

Host-level detection cannot stop volumetric DDoS: that needs upstream mitigation (provider or CDN). Optional
auto-ban (`alerts.auto_ban`) is off by default.

### Alert messages

Messages contain a state and severity header, the server and rule title, a description with optional diagnostic
fields, and a time and rule footer. For example, `mem_available_low` on a host using WIB, with no dashboard URL:

```text
🔴 CRITICAL · web-01 · RAM almost full
Available memory 4.0% (163.8 MB of 4.0 GB) for 5 min, swap 0.0% used
Top processes: java 2.0 GB, mysqld 1.0 GB, node 300.0 MB
Firing since 23:41 WIB · Rule: mem_available_low
```

Reminders append a suffix to the header. A resolved message has a new header and footer and no description or fields:

```text
🔴 CRITICAL · web-01 · RAM almost full (still firing)

✅ RESOLVED · web-01 · RAM almost full
Resolved 23:51 WIB · Firing since 23:41 WIB · Rule: mem_available_low
```

Times use the sending host's local timezone; timestamps from another day also include the month and day. Slack uses
an attachment colored by severity with action buttons; Discord uses a colored embed with links. Critical is red,
warning amber, info blue, and resolved green. Telegram sends text with a bold header, italic footer, and links;
Kurogane shortens a description that would exceed the Telegram message limit.
Email uses the header as its subject and the full plain-text message as its body. PagerDuty sends Events API v2
trigger or resolve events, deduplicated by alert ID. Webhooks send JSON containing the `notify.Alert` fields
(`id`, `rule`, `server`, `severity`, `state`, `title`, `text`, `fields`, `started_at`, `resolved_at`, `dashboard_url`,
`silence_url`, `runbook`, with optional values omitted) and a formatted `message`.

In **Alerts → Rules**, add an HTTPS runbook URL to link a rule and its notifications to response instructions.
Use `--runbook ""` with `krgn alert rules edit` to remove it. The central server uses its own rule with the
same ID when it routes an agent alert.

Kurogane adds dashboard and one-hour silence links only when `dashboard_url` is set. Resolved messages omit the
silence action. For ongoing alerts, reminders default to every 30 min (`alerts.repeat_interval`);
acknowledgement stops reminders, but severity escalation still sends a message. Kurogane defaults to 20 messages
per minute per channel and collapses overflow into a count summary when capacity returns.

### Alert rules

The table lists message titles and defaults. The For column shows how long a condition must remain true before
an alert fires; `-` means no waiting period beyond the condition itself.
Change supported thresholds with `alerts.thresholds` or in the UI; see [configuration](docs/configuration.md#alerts).

| Rule ID | Message title | What triggers it | For | Default severity |
|---------|---------------|------------------|-----|------------------|
| `high_cpu` | High CPU | CPU usage > 90%. | 5 min | warning |
| `mem_available_low` | RAM almost full | Available RAM < 10% or swap usage > 50%. | 5 min | warning |
| `oom_kill` | OOM kill | OOM kill count increases by > 0. | - | critical |
| `disk_full` | Disk almost full | A mount uses > 85% of its capacity. | - | warning |
| `disk_full_projected` | Disk projected full | A mount is projected to fill in < 24 h from its last 6 h of usage. | - | warning |
| `high_iowait` | High I/O wait | CPU I/O wait > 30%. | 5 min | warning |
| `high_traffic` | High traffic | Receive or transmit rate > 3 times its baseline. | 3 min | warning |
| `ddos` | Possible SYN flood | > 500 TCP connections in SYN_RECV. | - | critical |
| `conn_surge` | Possible DDoS: connection surge | New connection rate > 10 times its baseline, or a learned traffic anomaly. | - | critical |
| `conn_flood` | Connection flood from one client | One IP holds > 200 inbound ESTABLISHED or SYN_RECV connections. | - | warning |
| `http_ip_path_burst` | One client hammering a URL | One client IP requests the same method and path > 30 times in the sliding last minute. Requires `collector.nginx_log`. | - | warning |
| `http_path_burst` | URL request burst | One method and path receives > 300 requests from all clients in the sliding last minute. Requires `collector.nginx_log`. | - | warning |
| `website_down` | Website unavailable | A configured HTTP check reports failure. | 1 min | critical |
| `service_down` | Service down | A monitored service has active status < 1. | - | critical |
| `updates_pending` | Reboot required / security updates pending | > 0 pending security updates or a required reboot. | - | info |
| `cert_expiring` | TLS certificate expiring | Certificate validity remaining < 14 days. | - | warning |
| `cert_stale_served` | Renewed TLS certificate not served | Stale-served flag > 0: the server still serves an old certificate after renewal on disk. | 1 h | warning |
| `redis_down` | Redis down | Redis up status < 1. | 1 min | critical |
| `redis_persistence_failing` | Redis cannot save to disk | Redis RDB or AOF success status < 1. | - | critical |
| `redis_memory_high` | Redis memory almost full | Redis memory usage > 90% of maxmemory. | 5 min | warning |
| `redis_evicting` | Redis is evicting keys | Redis eviction rate > 0 keys/s. | 5 min | warning |
| `redis_clients_high` | Redis connections almost full | Redis client connections > 80% of the limit, or rejected connection rate > 0/s. | - | warning |
| `redis_replication_broken` | Redis replica disconnected | Redis replica link status < 1. | 2 min | critical |
| `redis_slow` | Redis slow to answer | Redis ping latency > 50 ms. | 5 min | warning |
| `ssh_bruteforce` | SSH brute force | > 20 failed SSH logins from one IP within 5 min, with > 1 h since its last alert. | - | warning |
| `ssh_login` | New SSH login | A successful SSH login, subject to optional new-IP-per-user and root-only filters. | - | info |
| `ssh_config_changed` | SSH config changed | Kurogane applies and reloads an SSH configuration change and persists it pending confirmation. | - | info |
| `ssh_rolled_back` | SSH config rolled back | An SSH change misses its confirmation deadline, including during agent downtime. | - | critical |
| `hardening_drift` | `Hardening drift: <check ID>` | A previously passing hardening check fails in a subsequent scan. | - | warning |
| `agent_offline` | `Agent offline: no heartbeat from <server> for <duration>` | An online agent has no heartbeat for `server.offline_after` (default 2 min). | - | critical |
| `backup_failed` | `Nightly backup failed: <error>` | The scheduled backup on the central server ends with an error. | - | critical |
| `central_unreachable` | Central server unreachable | An agent has no working connection to its central server. The agent sends this alert through its own channels. | 5 min | warning |
| `web_config_invalid` | `nginx configuration test fails` or `apache configuration test fails` | Two consecutive configuration tests fail for a web server. | - | warning |
| `site_change_rolled_back` | `Enable of <site> rolled back`, `Disable of <site> rolled back`, or `Site change of <site> rolled back` | A site toggle causes reload failure, an inactive service, or loss of a previously answering site; or an interrupted change is undone on restart. | - | critical |

RAM escalates to critical below 5% available, disk above 95% used, and certificate expiry below 3 days remaining.
`oom_kill` and the one-shot events `ssh_bruteforce`, `ssh_login`, `ssh_config_changed`, `ssh_rolled_back`, and
`site_change_rolled_back` send firing messages only, without resolve messages. `updates_pending`, `cert_expiring`,
`cert_stale_served` and `central_unreachable` override the reminder interval to 24 h. The central server repeats
`backup_failed` after each failed night and resolves it after the next successful one. `ddos`, `conn_surge`, and
`conn_flood` start auto-ban when `alerts.auto_ban.enabled` is on, subject to its safety filters and limits.

## TLS certificates

The agent finds certificates on its own: Let's Encrypt lineages (`/etc/letsencrypt/renewal/*.conf`, falling back to
`live/`), every nginx `ssl_certificate` and Apache `SSLCertificateFile` (includes followed), and any PEM files listed in
`collector.certs.paths`. It rescans hourly and records `cert.days_left` per certificate. Local TLS handshakes on
`collector.certs.probe_ports` (default 443) show which certificate each name is really served with. They catch a
certificate renewed on disk but never reloaded, and certificates served without a file the agent could find (Caddy,
HAProxy).

- `cert_expiring` warns under 14 days (per-server threshold), turns critical under 3, and reminds daily.
- `cert_stale_served` fires when a renewed certificate is still not served after an hour.
- `TLS-CERT-VALID` (High) fails on certificates within 7 days of expiry, RSA keys under 2048 bits, SHA-1 signatures,
  stale served certificates and nginx `server_name`s the certificate does not cover.

The server page lists the certificates with a Rescan button; on the central server the dashboard shows each server's
next expiry. Only `CERTIFICATE` PEM blocks are parsed and files named like private keys are never read. Turn the
feature off with `collector.certs.enabled: false`.

## Redis

With `collector.redis.enabled: auto` (the default) the agent monitors every Redis it finds:
`/etc/redis/redis.conf`, `/etc/redis.conf` and Debian `redis-<name>.conf` instances whose unit is enabled or whose
port answers. Hosts without Redis are left alone. It connects over loopback with the `requirepass` from the config,
or with the credentials you list under `collector.redis.instances`. The password is only held in memory. A dedicated
read-only user is the cleanest setup:

```
ACL SETUSER kurogane on >PASSWORD -@all +ping +info +slowlog|get
```

The client only ever sends `AUTH`, `PING`, `INFO` and `SLOWLOG GET`. It never reads keys. Each instance reports up,
PING time, memory against `maxmemory`, fragmentation, clients against `maxclients`, ops/s, hit ratio, evictions,
expirations, rejected connections, network traffic, keys per database, persistence (last save, AOF) and replication.
The slow log keeps command names only, because arguments can hold keys, values or passwords.

A Redis that needs a password Kurogane does not have is shown as *needs credentials*, with the fix. It is not
monitored and never alerts. A rejected password or an unreachable instance does alert.

- Alerts: `redis_down`, `redis_persistence_failing` (critical), `redis_memory_high` (> 90 % of maxmemory),
  `redis_evicting`, `redis_clients_high`, `redis_replication_broken` (critical) and `redis_slow` (PING > 50 ms).
- Hardening: `REDIS-NOT-EXPOSED` (Critical: reachable from the network without a password), `REDIS-AUTH`,
  `REDIS-PROTECTED-MODE` and `REDIS-DANGEROUS-COMMANDS`.

The server page shows one card per instance and memory, ops/s, hit ratio and client charts. The central dashboard
shows how many instances are up on each server. Redis forks such as Valkey are not detected.

## Web sites (nginx and Apache)

The agent reads the nginx and Apache configuration (Debian `apache2` and RHEL `httpd` layouts, includes followed) and
lists every server block and virtual host, enabled or disabled, with its names, ports, root or upstream and
certificate. Every 15 minutes, and after each change, it runs `nginx -t` / `apachectl configtest`. Two failing tests
in a row raise `web_config_invalid`: the running server is fine, but the next reload or reboot would take every
site down. The web server units are added to the service watch automatically.

Enabling or disabling a site never edits a file. Kurogane only links or unlinks it in `sites-enabled` (Debian) or
renames `X.conf` to `X.conf.disabled` in `conf.d`, through three narrow typed operations of the privileged parent.
Each toggle:

1. shows a dry run: the file move, every site in that file, and warnings (default site, a port left with no site,
   an expiring certificate, a duplicate name, a site that proxies to Kurogane itself);
2. is refused while the configuration already fails its test;
3. runs the config test after the move, reloads, checks the unit is active and re-probes every other site that
   answered before;
4. is undone automatically (and the server reloaded again) if any step fails, raising `site_change_rolled_back`.

Sites defined in the main config file, regular files in `sites-enabled`, and files that also hold shared settings
(an `upstream` block, `Listen`) are shown but not toggled. The `WEB-*` hardening checks cover the config test,
`server_tokens` / `ServerTokens`, TLS protocols and directory listings. Toggling and reading raw site files need the
`web:write` scope (admin and operator roles). Turn the feature off with `web.enabled: false`.

On the central server the Sites page answers "which server hosts this name?" across the fleet, and a toggle there is
queued as a typed `SetSite` op that the agent runs with the same checks.

## Fleet (central server)

```sh
sudo krgn server init                      # CA, VictoriaMetrics (pinned, SHA256-verified), systemd units
sudo systemctl enable --now kurogane-server
krgn server token create --name web-02           # one-time enrollment token, expires in 1 h
```

On each agent set `central.addr` and `central.enrollment_token`. Agents enroll once, then stream over gRPC with
mutual TLS; they keep working fully offline. The central server stores fleet metrics in VictoriaMetrics
(`127.0.0.1:8428`, 90-day retention) and metadata in SQLite, routes alerts, detects offline agents, and pushes or
revokes SSH keys by person or group across all servers. It can only send typed operations, never shell commands.

On **Fleet overview**, select the star next to a server to pin it above the other rows. Filter by name or tag,
or choose **Favorites only**. Enter a filter name and select **Save filter**. The browser stores favorites,
filters and configuration baselines separately for each account. Other devices do not share them.

Administrators can select up to 100 servers and choose **Edit tags**. Adding or removing tags gives the
central server control of the entire tag list, including tags used for alert routing and fleet operations.
**Resume agent updates on reconnect** keeps the current tags until the agent reports a nonempty list.
These actions leave the agent configuration file unchanged.

Deleting a person, or removing a key from a person, queues the removal of the key on every server. A key that
another person also owns stays in place. A server that is already enrolled can only be replaced with a token created
for its name (`krgn server token create --name <server>`).

If a server is offline, its operations wait on the central server. After 7 days, the central server marks a waiting
key push, site change or scan as failed, so a server that returns later does not apply an outdated change. Queue the
operation again if you still need it. Key removals never expire.

If an agent cannot reach the central server for 5 minutes, it raises `central_unreachable`. Configure at least one
alert channel on the agent to receive it, because the central server cannot send alerts while it is down. Every agent
sends its own message, so a large fleet that shares one channel receives one message per server. To avoid that, keep
the rule on a few agents and add `central_unreachable` to `alerts.disable_builtin` on the others.

`krgn backup` (nightly on the central server) writes SQLite `VACUUM INTO`, the central CA and a VictoriaMetrics
snapshot; `krgn restore` reverses it. The backup contains the private key of the CA, so restrict access to it. The
backup does not contain `secret_key`: store a copy of that file in a separate place. Without it, TOTP secrets and
channel URLs cannot be decrypted after a restore.

## Security model

- Binds to `127.0.0.1` by default; TLS 1.3 for remote access; mTLS between agent and central server.
- Admin login: Argon2id, mandatory TOTP, lockout after 5 failures. Optional OIDC SSO. API tokens are scoped
  (`read`, `ssh:write`, `harden:write`, `web:write`, `admin`); RBAC roles admin, operator, viewer.
- Privilege separation: when a `kurogane` system user exists, a root parent only executes an allowlist of typed
  operations for an unprivileged worker that runs the API, collectors and rules. There is no shell anywhere.
- Every mutating action goes to an append-only audit log (who, what, before/after, source IP), kept for 1 year.

## Development

Requirements: Go 1.26 or later (release builds use the latest 1.27.x patch release), Node 24 and pnpm for the web UI.
The built UI in `web/.output/public` is committed, so `go build ./cmd/kurogane` alone produces a complete binary.

```sh
make build        # web UI (pnpm) + binary in bin/
make build-go     # binary only, using the committed UI build
make test cover lint vuln gosec
make proto        # regenerate gRPC code (buf, no protoc needed)
make openapi      # merge internal/api/openapi/*.yaml into internal/api/openapi.yaml
make dist packages
```

Tests never touch the host: parsers run against fixtures (`KRGN_ROOT`), and privileged operations go through a fake
executor. Distro integration tests (real sshd lockout rollback, every hardening fix and revert) run in disposable
containers in CI (`-tags integration`). `go run ./tools/totpcode <secret>` prints a TOTP code for manual UI testing.
`node tools/screenshots/capture.mjs` retakes the README screenshots from a running demo agent; its header lists the
environment variables it needs.

## License

Kurogane is licensed under the [MIT License](LICENSE).
