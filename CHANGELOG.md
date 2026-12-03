# Changelog

All notable changes to Echidra are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added
- `echidra status` shows when the last email or Slack alert failed, and what
  to do about it.

### Changed
- SSH sessions now have limits: one hour and 1,000 commands by default
  (`ECHIDRA_MAX_SESSION_SECONDS`, `ECHIDRA_MAX_SESSION_COMMANDS`). Sessions
  that reach a limit, or send a single line over 64 KB, close cleanly with
  the end reason `limit` instead of an error and traceback.

### Security
- Dashboard responses now include standard security headers
  (Content-Security-Policy, X-Frame-Options, X-Content-Type-Options,
  Referrer-Policy, Permissions-Policy): other sites can't embed the
  dashboard, and pages load scripts only from Echidra and the two CDNs that
  host its map and Excel export libraries.

## [1.1.2] - 2026-12-01

### Fixed
- Personas Analytics loads quickly for personas with many sessions; it used
  to time out on large databases.
- Personas Analytics and the persona list show what went wrong and what to
  do next, instead of a status code like "analytics 503".
- Error messages across the dashboard and alert tests now say what to do
  next, including unexpected errors, which used to show "Internal server
  error".

## [1.1.1] - 2026-11-27

### Added
- `echidra --version` prints the installed version.

### Changed
- Large counts on Issue Detail and in the Intelligence table's Sessions
  column now use thousands separators (1,254).
- Counts on the Personas Analytics tab and the Analytics page (cards, ranked
  lists and the classified-sessions line) now use thousands separators too.
- Release packages are built with exact, hash-checked versions of the build
  tools.
- The dashboard header has a clearer bottom edge, so pages scrolling under it
  stay easy to tell apart.
- The package declares its licence in the current standard format
  (AGPL-3.0-only).

### Fixed
- The Alert History cards (Last 24h, Delivered, Failed) now count every
  alert, not just the newest 200, and use thousands separators.
- The alert history stops waiting after 10 seconds and says to reload the
  page.
- Persona fields that hold technical text no longer get spell-check
  underlines.
- The Alerts page no longer jumps to the top or back to page 1 when the
  alert history refreshes.
- Session Inspector shows a loader while commands load, and a note if none
  were captured or loading fails, instead of text inside the command
  timeline. It stops waiting after 10 seconds and says to reopen the
  session.

## [1.1.0] - 2026-11-17

### Added
- Echidra can be installed from PyPI (`pipx install echidra-oss`). An
  installed copy keeps its settings, logs and SSH host keys in `~/.echidra`,
  so upgrades leave them in place and `echidra` works from any folder; set
  `ECHIDRA_HOME` to use another folder. `echidra init` fills `.env` from the
  full settings template. A git clone keeps everything in the clone, as
  before.

### Changed
- When the mail server can't be reached, the message says some hosting
  providers block outgoing mail, and to use Slack or a mail service on
  port 2525.
- In a finding's details on the Intelligence page, the example evidence is
  headed "What was seen" instead of "Matched Commands".
- A finding's details on the Intelligence page open with its name,
  severity, status, session count and ATT&CK techniques at the top.
  The session count says which time range it covers, and the status can be
  changed right there, the same as in the table.
- A finding's details list the source addresses behind it, so you can see
  what to block without opening its sessions. Evidence is marked
  "(all time)", and the evidence, fix and impact text is easier to read.
- In a finding's details, "What was seen" is a short plain list (up to
  three items), and large evidence counts have thousands separators.
  First and last seen times are in your local time, in the same format as
  the Sessions page.
- Clearer impact text for repeated reconnects from one address.
- On the Alerts page, the minimum risk level and excluded IPs have their
  own "Which alerts are sent" section above Email and Slack, since they
  apply to both.
- On the Personas page, "Alerts for this decoy" starts folded closed. It
  opens by itself when the decoy has its own alert setting.

### Fixed
- On the Personas page, each decoy's settings reopen where you left them
  (or at the top), rather than where another decoy was scrolled to.
- The Session Inspector no longer shows an empty "Intelligence Findings"
  heading for sessions that aren't part of a finding.
- `echidra import` now updates Intelligence before it exits, so imported
  sessions show up as findings straight away.

## [1.0.0] - 2026-11-08

### Added
- `echidra blocklist`: export attacker IPs seen in a time window, as plain
  text or CSV, filtered by minimum risk and session count, for use in a
  firewall, fail2ban, or Cloudflare. Private addresses and `--exclude`
  ranges are left out.
- `echidra reset-password <email>`: set a new dashboard password from the
  server, logging out existing sessions and clearing any login lockout.
- "Export Blocklist (TXT)" on the Analytics page, and
  `GET /analytics/blocklist`: the same list for the applied date range.
- Classifier rules for what an SSH session does after logging in:
  downloading and running a program (intent "Payload Delivery") and adding
  a login key to `authorized_keys` (intent "Persistence"). Both are rated
  high and come with a recommended fix. Two more cover reading a system
  program to learn the CPU type and confirming a guessed password with a
  test command (T1110.001, Password Guessing), both rated medium.
- HTTP rules that name the attack, each with a recommended fix: commands
  injected into a web request to download and run a program (router,
  camera and GeoServer exploits), path traversal, open-proxy tests, checks
  for Hikvision cameras, GeoServer and AI tool or model servers (MCP,
  OpenAI-style APIs), and WinRM and Windows sign-in probes. More secret
  and configuration files count as sensitive (`.aws/credentials`,
  `config.json`, `terraform.tfstate` and others).
- SSH session records include the client's version line and how far the
  connection got (`end_stage`: before the version line, not SSH, key
  exchange failed, before login, login without a password, after the
  password, or shell), with the reason in `end_error` when one was given,
  including the host key types a client asked for when none matched.
- The SSH decoy has an RSA, an ECDSA and an Ed25519 host key, like a
  default OpenSSH server, each generated on first start. For OpenSSH
  personas, the key exchange, cipher, MAC, compression and host key lists
  follow the defaults of the OpenSSH version the persona announces. An
  existing Ed25519 key is kept.
- The FTP decoy recognizes other protocols sent to its port. TLS and
  remote-desktop openings are logged as readable markers, and a classifier
  rule labels web, SSH, TLS and remote-desktop openings as a scan for
  services on unexpected ports (T1046, Network Service Discovery), with a
  recommended fix.
- The fake shell answers `echo`, including `-n`, `-e` and its escapes;
  runs several commands on one line (`;`, `&&`, `||`) and pipelines, with
  `grep`, `head`, `tail`, `wc`, `base64` and `sh -c`; accepts programs by
  full path (`/bin/echo`); and prints a program file header that matches
  the persona's CPU. The router persona answers with BusyBox applets and
  BusyBox's own messages. Non-interactive `ssh host cmd` output no longer
  ends with a prompt. Output can be sent to files with `>`, `>>` and `2>`;
  `touch`, `mkdir`, `cp`, `rm` and `chmod` work, with GNU or BusyBox
  messages; and a file made runnable can be run as `./file`. What a
  session writes is kept in that session only, never on the host.
- Sessions captured while the database is unreachable are kept in
  `logs/pending-sessions.jsonl` and stored automatically within a minute of
  the database coming back, followed by one summary alert per decoy instead
  of one late alert per session. `echidra status` shows how many are
  waiting.
- `echidra import <session log>`: store the sessions in a session log that
  aren't in the database yet (eg. captured before a database was set up),
  skipping any already stored. No alerts are sent.
- GitHub Actions: tests on Python 3.11–3.13, CodeQL, and OpenSSF Scorecard; Dependabot for pip,
  Docker, and Actions.

### Changed
- Intelligence issues update incrementally. Each sync merges only the
  classifier runs stored since the previous sync, so its cost stays the
  same however much data is stored. Counts stay exact, and the honeypot
  and API processes never sync at the same time. The first sync after
  upgrading rebuilds every issue once, and `sync-issues --full` rebuilds
  them on demand.
- Alerts are grouped: a session alerts once for each risk level it reaches,
  and repeat alerts for the same source address and technique within an
  hour are held, then sent as one follow-up with the count. A higher risk
  level, or a critical session, always alerts at once. Set
  `ECHIDRA_ALERT_REPEAT_MINUTES` to change the window (`0` sends every
  alert).
- A session's ATT&CK techniques are listed most serious first, so alerts
  lead with the fix for the most serious thing the session did. When a
  high-rated rule matches, it also sets the session's intent, and
  commodity bots that log in over SSH get their own finding.
- An HTTP `Authorization` header counts as a credential submission only
  when it is Basic and carries a username and password. A GET request
  whose query string carries a username and a password counts too, and
  the Realtek router login field `psd` is read as a password.
- The Telnet Mirai rule matches only device-specific factory passwords and
  is tagged T1078.001 (Default Accounts), with its own recommended fix.
  Generic pairs such as `admin:admin` are labelled as brute-force.
- `echidra start` and `deploy/systemd/echidra-api.service` now bind the
  dashboard to `127.0.0.1` by default, matching Docker Compose. Use
  `--api-host` to override.
- Alert emails and Slack messages lead with the recommended fix (the same
  one the Intelligence page shows), put the actor, source IP, decoy and
  ATT&CK techniques in the subject, use readable values, and link straight
  to the session in the dashboard (set `ECHIDRA_DASHBOARD_URL` if you don't
  open it at `http://127.0.0.1:8000`).
- Dashboard: tables, the Overview map and event list, and Analytics show a
  loading spinner until their data arrives; messages appear as in-page
  notices instead of browser popups, and save and test results on the
  Alerts page appear there too, with a lasting "App password saved"
  indicator under the password field; the sign-in and persona forms show
  their own validation messages; brighter form labels, hints and
  placeholders; smoother scrolling in the persona editor; creating and
  editing a persona use the same form style, with required fields marked;
  more space between form fields; hovered table rows stand apart from the
  header row; dark scrollbars and autofill styling; better default fonts
  on Linux; empty pages explain what happens next.
- Logging in now returns you to the dashboard page you were sent to the
  login page from (eg. an alert's session link) instead of the Overview.
- Clearer sign-in, sign-up, alert test, error and notice messages that say
  what happened and what to do next.
- Python 3.12 and 3.13 support (`PyYAML` 6.0.2).
- Smaller Docker build context: local data and development files are
  excluded.
- Docker Compose caps each container's log output at 3 files of 10 MB, so
  it can't grow until the disk is full.
- When sessions can't be written to the session log (eg. a full disk), the
  honeypot logs the first error in full, then a count at most every 30
  seconds, and points to "Disk space" in `docs/DEPLOYMENT.md`.
- The honeypot brings the database tables up to date each time it starts,
  so upgrading needs no separate `init-db` step; `docs/DEPLOYMENT.md` has
  an "Upgrading" section for each way of running Echidra.
- `SECURITY.md` rewritten to describe Echidra's security model.
- `echidra start` prints a short summary: decoy ports, dashboard URL, an
  SSH-tunnel hint, and how to stop.
- Dependencies updated: FastAPI 0.143.0, Pydantic 2.14.1, psycopg 3.3.6.
- Dashboard charts (Attacks by Hour and Risk Trend on Analytics, Sessions
  and Peak Attack Hours on Persona analytics) are bar charts with a value
  scale and grid lines, a count on each bar, and a tooltip anywhere over a
  column. Every day, week or hour in the range is shown, including those
  with no sessions. Risk Trend and Persona Sessions show a column per day,
  week or month to suit the range, and the subtitle says which. Hours use
  the 12-hour clock, and dates spell out the month ("20 Oct 2026").
- Sessions, Analytics and Personas each keep their own date range as you
  move between pages in a browser tab, and Persona analytics reopens the
  persona and tab you last viewed.
- `echidra stop` prints a single line while stopping, and process IDs only
  when one doesn't stop. When there's nothing to stop, it says so and how
  to start Echidra.
- `/health` also reports the database: `{"status": "ok", "database": "ok"}`,
  or `"unreachable"` or `"not_configured"`. It answers within about two
  seconds even when the database host doesn't respond, and stays a 200 so
  Docker keeps the dashboard running through a database outage.

### Fixed
- SSH host key files are created owner-readable only from the start.
- An SSH client that closes the connection before logging in is recorded
  as a disconnect, not an error; a login timeout is recorded as a timeout.
- Alerts sent while an SSH session is still open are recorded in the alert
  history, and with "both" routing each channel is sent and recorded on its
  own.
- Docker Compose passes `ECHIDRA_DASHBOARD_URL` to the honeypot and
  dashboard, so alert links use it.
- Small fixes to the sign-in page, form layout, startup notices and
  package metadata.
- Alerts are set up in one place. The Alerts page has an Email section
  (**Send alerts to** and the mail server) and a Slack section (a webhook),
  each with its test button, used by every decoy; a decoy's own email or
  webhook on the Personas page, now two optional fields, overrides them.
  Send Test Email goes to that address, so a successful test shows alerts
  will arrive. The page explains in three lines how alerts work and shows
  where they go, or that none will be sent yet, and Alert History can be
  filtered by channel.
- Alerts page: labels say the username is only for servers that need a
  login; a saved password shows as a short "✓ Password saved", with a
  Remove button that asks before clearing it; saving a new one says so.
- Confirmation dialogs no longer leave a button highlighted after a mouse
  click; keyboard users still see where focus is.
- Send Test Email on the Alerts page saves the form and then sends, so it
  always tests what's on screen. Both test buttons say they're sending
  straight away.
- Saving a preset persona in the dashboard keeps the preset's files, login
  identity, SUID binaries and decoy credentials, with the saved decoy files
  added on top, so its home directory never turns up empty. A new custom
  persona starts with a few lived-in files (`.bashrc`, `.profile`,
  `/etc/hostname`, `/etc/hosts`, and an `/etc/passwd` listing its users).
- Dashboard notices stack instead of replacing each other, stay 5 seconds
  (errors 9), wait while you hover over them, and can be closed. Saving,
  creating or deleting a persona and opening or closing a finding now say
  so, and a lost connection says "Can't reach Echidra" instead of the
  browser's own error. No message shows a bare status code: the dashboard
  gives the server's own explanation, or a plain sentence saying what to
  do, and a rejected Slack webhook says to check or recreate it.
- When a dashboard sign-in ends, the next action on any page goes straight
  to the sign-in page, and signing in returns you to that page.
- A failed email or Slack send says what went wrong and what to do (server
  not found, no answer, wrong password, TLS and so on), in the dashboard and
  the alert history, with the technical detail in the log.
- A session is still stored in the database when writing it to
  `logs/sessions.jsonl` fails (eg. a full disk), so the database keeps
  receiving sessions when it's on another disk or still has room.
- When the database's disk is full, the dashboard says so ("The database's
  disk is full. Free some space on the database server, then try again.")
  instead of asking you to check that PostgreSQL is running, and the
  honeypot keeps the sessions to store once there's room.
- When the database is up but takes too long to answer, the dashboard and
  `echidra import` say so ("The database took too long to answer. Try
  again in a moment.") instead of asking you to check that PostgreSQL is
  running. A session the database is too slow to store is tried once more
  without holding up the sessions captured after it.
- Stopping the honeypot keeps sessions still waiting to be stored, and
  stores them within a minute of the next start, so a stop or restart under
  load doesn't drop them. Their summary alert reads "N sessions stored
  late".
- `echidra init` generates `ECHIDRA_ALERT_SECRET`, which encrypts the SMTP
  password (unless `ECHIDRA_SECRET_KEY` is already set). When neither is
  set, saving an SMTP password says which setting to add instead of
  showing a server error.
- A package install includes the dashboard's JavaScript, so its dropdowns
  look the same as in a source checkout.
- `echidra start` reports busy ports up front, and `echidra start`/`stop`
  point to `systemctl` when Echidra is running as a systemd service.
- Classification reads the rules file once and again only when it changes,
  instead of for every session, so `echidra classify` on a large log is much
  faster. An edit to the rules still applies from the next session; an edit
  that doesn't load is logged and the previous rules are kept.
- `echidra status` shows the free disk space where logs are kept and warns
  below 1 GB; `docs/DEPLOYMENT.md` has a "Disk space" section, including
  log rotation.
- `echidra status` checks the decoy ports without connecting to them, so it
  no longer adds empty sessions from 127.0.0.1 to the dashboard. A port held
  by something other than Echidra is named with how to find what holds it,
  and `echidra start` says which setting moves a decoy to a free port.
- The decoys keep answering at full speed when the database is slow or
  unreachable: the persona is loaded before the listeners start and
  reloaded in the background. If the database can't be reached, the decoys
  keep the persona already in use instead of switching to the built-in
  preset.
- Queries with an open-ended time range work: `echidra blocklist` and API
  calls that leave out `from_ts` or `to_ts` no longer fail with
  "database unreachable".
- Closing the date range panel without Apply (clicking outside, Escape)
  puts the dates back to the applied range on Sessions, Analytics and
  Personas, so reopening it matches the range button. Picking an hour no
  longer closes the panel before Apply.
- Persona analytics opens on a persona (the one in the URL, the last one
  viewed, or the first) instead of an empty page, and keeps the choice in
  the URL
  (`?persona=`) and the open tab (`#analytics`), so a reload returns to
  it. With no personas, the date range is disabled. Empty charts and lists
  on Analytics and Personas show a large N/A.
- Ranked-list bars on Analytics and Personas, and each risk level in the
  Risk Trend columns, always show a small mark for a non-zero count,
  however small its share. Risk Trend bands are separated by a thin line.
- The date range button shows the picked hours (eg. "12 Oct, 9 AM – 19
  Oct, 5 PM") when the range isn't whole days, and the exact range on
  hover.
- Chart tooltips appear as soon as you hover, beside the pointer; Risk
  Trend tooltips list each risk level with its color, and the total.
- While the database can't be reached, signed-in dashboard pages say
  "Can't reach the database. Check that PostgreSQL is running, then
  reload this page." instead of returning to the login page, and API
  calls, signing in included, answer 503 with the same advice instead of
  "Internal server error".
- Analytics shows "No sessions in this date range." when the range is
  empty, and "Couldn't load analytics" when loading fails, instead of
  empty charts in both cases.

## [0.2.0] - 2026-10-06

### Added
- Classification coverage on the Analytics page and in
  `GET /analytics/summary` (`classified_sessions`, `unclassified_sessions`):
  how many sessions in the selected range got an actor label, shown as a
  note under the intent tiles and included in the CSV/XLSX export.
- `healthcheck` on the `api` service in `docker-compose.yml`, polling
  `/health`, so `docker compose ps` reports when the dashboard is actually
  ready.
- Real-socket tests for the global connection limit in `ProtocolServer`.

### Fixed
- Slack webhook URLs are validated by exact hostname when a persona is
  saved, the same check used when an alert is sent. URLs with credentials
  or a non-default port are rejected.
- The Analytics date range now survives a page reload. The applied range is
  kept in the URL (`?from=&from_hour=&to=&to_hour=`), so it can also be
  bookmarked or shared.
- Shell emulation fidelity improvements.
- CLI and dashboard polish.

### Changed
- Replaced the last Pydantic v1 method calls (`.copy()` in
  `classifier/pipeline.py`, plus `parse_obj`/`dict`/`json`/`construct`
  across the test suite) with their v2 equivalents, ahead of their removal
  in Pydantic v3.
- A closed finding reopens when new sessions are linked to it.

### Docs
- `docs/DEPLOYMENT.md` explains the brief startup window after
  `docker compose up -d` and how to check readiness.

## [0.1.0]

First public release: SSH, HTTP, FTP and Telnet deception listeners,
persona-driven fake systems, rule-based classification mapped to MITRE
ATT&CK, PostgreSQL storage, the web console (Overview, Intelligence,
Sessions, Analytics, Personas, Alerts), email and Slack alerting, the
`echidra` CLI, Docker Compose and systemd deployment, and reproducible
load-test benchmarks.
