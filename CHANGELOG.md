# Changelog

## [Unreleased]

### Changed
- **Both PM2 apps (`dockhand-mcp`, `dockhand-mcp-fleet`) run from a release venv outside the
  checkout**: `/opt/venvs/dockhand-mcp/current`, which points at `releases/<commit>`, a venv
  built from that commit's `uv.lock`.
- `filelock` 4.7.0 (dev dependency) for the CI dependency audit.

## [0.9.0] — 2026-11-15

### Changed
- **`list_containers` is compact by default** (vikunja#1244). It returned every Dockhand
  row whole, labels and command line included: 112 containers came to about 200k
  characters, past the tool-result limit. The default row is now name, state, image, compose
  stack (from the `com.docker.compose.project` label) and a non-zero `restartCount`.
  `detail=true` returns the full rows, and `names=[...]` returns full rows for just those
  containers, with unknown names under `not_found`, as `list_stacks` does. A caller that read
  `id`, `status` or `labels` from the default output must now pass `detail=true`; that is
  why this is a minor release. Rows that are not JSON objects (a Dockhand response-shape
  change) are counted in `summary.malformed`, with a `warning` and a log line, instead of
  being dropped silently.

### Security
- `cryptography` floor raised to 50.0.0 (vikunja#1256). The lock already held 50.0.2.
- New floors for two transitive advisories: `dnspython>=2.9.2` (CVE-2026-128089) and
  `opentelemetry-api>=1.45.2` (CVE-2026-126360). The lock moves dnspython 2.9.0 → 2.9.2 and
  opentelemetry-api and -sdk 1.45.1 → 1.45.2 (semantic-conventions 0.66b1 → 0.66b2 with them).
- CI installs uv with the SHA-pinned `astral-sh/setup-uv` at an exact version, replacing
  `pip install uv==0.11.18`, which was pinned by version only (vikunja#1246, DH-10). Removes
  that `SECURITY[deferred]` marker.

### Added
- `ecosystem.config.js` defines a second PM2 app, `dockhand-mcp-fleet` (127.0.0.1:8510), pinned to
  Dockhand env 2 with `DOCKHAND_ALLOWED_ENVS` and served with its own bearer
  (`DOCKHAND_MCP_FLEET_BEARER`). The main app's environment is unchanged. Start one app at a time
  with `--only`.

## [0.8.0] — 2026-10-25

Hardening against Dockhand 1.0.55. **Four behaviour changes break existing callers.** Read
them before deploying. **Deploying needs a reinstall (`pip install -e .`), not a restart.**
The package moved to `src/`, and an editable install records paths.

### Changed (behaviour)
- **`stack_action` requires `acknowledge_env_log=true` on every action.** Without it, the
  call is refused before any request is made. Dockhand prints the stack's whole `.env` to its
  log on start, stop, restart and deploy (measured on 1.0.55), so the flag makes that choice
  explicit and visible in the HITL prompt. The refusal names `docker compose` as the
  alternative.
- **`stack_action(deploy)` defaults to `pull=False`** (was `True`). That is a plain
  `compose up -d`, which recreates only the services that changed.
- **`list_stacks` is compact by default.** For 34 stacks it returned 179,542 characters, which
  is more than a tool result can hold. Measured live, 35 stacks now come to 17,288. Pass
  `detail=true` or `names=[...]` for full rows.
- **`check_updates` returns only rows needing attention by default.** These are rows with an
  update, an error, or a pin that is not `current`. `attention_summary` counts the whole set.
  Pass `include_all=true` for every row. Measured live: 22,247 characters for 114 containers,
  40 of them needing attention, where the full set was about 55k.

### Added
- **`update_container` accepts a name** or a short id. It is resolved to the full id before
  the POST, so a name no longer fails after its HITL approval has been spent.
- **Env-dump masking (audit F-02)** in `get_container_logs`, which previously returned the dump
  raw. It applies to every container. It is a block mask over the
  `Raw content:` … `Total lines:` frame, so multi-line values are covered. It fails closed when
  `tail` cuts either end and when the frame changes. It also masks the `[Git] Skipped lines`
  summary, which repeats comment lines and continuations in clear text and was found by this
  release's canary run, plus a line mask for anything else shaped like an env line.
  `masked_lines` reports what was removed.
- **Compose value redaction** in `get_stack_compose` (`redacted_values`), including each
  line of a `KEY: |` block scalar. The same pass covers `validate_stack` findings, which can
  quote compose lines.
- **A standalone opaque-token line is masked** in every log the server returns. A
  `since`/`until` window can cut off both block markers and leave a PEM body in view.
- **URL credentials are stripped wherever the password contains `/`, `@`, `?` or `#`.**
  Userinfo now ends at the last `@` in a URL token. Before, `postgres://u:p/ss@db` passed
  through and `u:p@ss@db` leaked the password's tail. The same scrub runs on the string
  fields of `list_schedules`, `get_schedule_executions` and `list_stack_deploys`.
- `stack_action`'s own result (`output`, `error`) gets the same env-dump mask as the log
  tools (`masked_lines` when anything was removed). This is the one tool whose call triggers
  the dump.
- `get_version_notes` labels its response `content_trust: untrusted`. The note bodies are
  third-party text.
- **`DOCKHAND_ALLOWED_ENVS`**, which pins an instance to a set of environments (#1027). It is a
  dockhand-mcp-side pin, because one API token reaches every environment.
- **12 read tools:** `get_stack_stats`, `get_disk_usage`, `get_vulnerability_summary`,
  `list_stack_deploys`, `get_stack_deploy_log`, `validate_stack`, `get_version_notes`,
  `list_schedules`, `get_schedule_executions`, `get_activity_stats`, `get_scheduled_actions`
  and `get_auto_update_policy`. `validate_stack` needs no acknowledgement: measured on 1.0.55,
  it prints no env content.
- `get_activity` filters (container, actions, dates, environment).
- `scan_image` takes `environment_id`.
- `get_pending_updates` gives each row `checked_age_hours` and `stale`, which marks rows over
  7 days old.

### Fixed
- **Transport and non-JSON errors escaped every tool** (#1239). A timeout, a refused
  connection or an HTML 200 raised out of the tool, and nothing logged it. All of them now
  return `{"error": ...}` with status 0.
- **An integer `environment_id` was rejected at the MCP layer.** It is now typed `str | int`
  on every tool. `True` is refused rather than read as env 1.
- **The restart-polling contradiction** (#1239). The docstring was right and the tests were
  wrong: restart answers directly on 1.0.55, and the fixtures now match. So do start and stop,
  measured live, although the spec documents a `jobId` for them. A `jobId` is still polled if
  one appears.

### Repo standard
- `src/` layout and `uv.lock`. CI installs with `uv sync --frozen` and audits the lock with
  separate runtime and dev gates. Dependabot moved from `pip` to `uv`.
- Added a coverage floor of 90 in pyproject (94% measured), the full ruff rule set, gitleaks
  (pinned binary; tree on every PR, full history weekly), CodeQL (python + actions), OSSF
  Scorecard and CODEOWNERS.
- `release.yml` is read-only at the top level.
- The Dependabot github-actions config gets an explicit limit and a codeql-action group.
- New tests:
  - a protocol layer through `fastmcp.Client`: the schemas, integer env, and 401 on a wrong
    bearer;
  - every tool against three transport failures;
  - zero-request assertions for the guard, the pin and bad input;
  - a pinned set of mutating tools.
  The suite went from 216 tests to 491.

## [0.7.0] — 2026-10-07

FastMCP 4. No application code changed, and the tool surface is identical. **Deploying it
needs a reinstall (`pip install -e .`), not a restart.** A restart keeps FastMCP 3.4.8 in
the venv.

### Changed
- **CI actions:** actions/checkout 4.3.1 → 7.0.1 (#8), actions/setup-python 5.6.0 → 7.0.0
  (#9). Action majors stay un-ignored in Dependabot on purpose (see `dependabot.yml`).
- **FastMCP 3 → 4** (`fastmcp>=4.0.11,<5`, previously `>=3.3,<4`). This brings MCP SDK
  1.30 → 2.3. It supersedes Dependabot #10, which widened only the ceiling (`>=3.3,<5`). That
  would have let CI and a fresh install land on different majors, the vikunja#611 gap this
  bound exists to close. No application code changed. Measured on 4.0.11 against 3.4.8:
  - the suite is identical, 216 passed on both;
  - all 18 tools have identical `description`, `inputSchema`, `outputSchema` and
    `annotations`, diffed from `list_tools()`, so scoped-mcp's frozen tool list is unaffected;
  - argument validation is identical, and an unknown keyword is rejected on both;
  - over HTTP with `StaticTokenVerifier`, a missing token gets 401, the right token lists
    18 tools, and a wrong token is rejected.
- **Dropped the `mcp>=1.28.1` advisory floor** from the vikunja#228 block. FastMCP 4 requires
  `mcp>=2.0.0`, which is above it. That's the block's own removal rule.

## [0.6.1] — 2026-10-06

Security release. No application code changed. **Deploying it needs a reinstall
(`pip install -e .`), not a restart.** The floors below only bind a fresh resolve.

### Security
- **Advisory floors for anyio (>=4.14.2), PyJWT (>=2.15.0) and urllib3 (>=2.8.0)** in the
  existing vikunja#228 block. All three are transitive, and the deployed venv carried
  anyio 4.13.0, PyJWT 2.13.0 and urllib3 2.7.0 (vikunja#1012). CI's `pip-audit --strict .`
  re-resolves fresh, so it stayed green while the venv had 18 CVEs: these floors make any
  resolve, including the redeploy, land at or above the fixes.

## [0.6.0] — 2026-09-30

A digest-pinned container no longer reads as "no update" without anyone
having checked. Dockhand resolves `repo@sha256:X` to `X`, so every pin reports
`hasUpdate: false` — including one whose tag has since moved.

### Added

- **`pin_assessment` on every digest-pinned row** of `check_updates` and
  `get_pending_updates`, read from the report a separate scheduled digest-pin
  checker writes to disk: `{status, detail, report_generated, report_state}`.
  The report's status passes through verbatim; the only status added here is
  `not_assessed`. No registry access and no second copy of the checker's logic.
- **`digest_pins` summary** on both responses:
  `{report_state, report_generated, report_age_hours, report_reason, pinned,
  by_status}`, with each pinned row in exactly one bucket.
- `DIGEST_PIN_REPORT` and `DIGEST_PIN_MAX_AGE_H` (default 30 h). The path is
  env-only, never a tool argument.

### Behaviour

- **Fails closed.** A missing, stale, unreadable or non-schema-1 report makes
  every pinned row `not_assessed`, and the tool still returns Dockhand's data.
  So does a container absent from the report, one running a different image
  from the one the report assessed, or an image-ref fallback that maps to
  conflicting statuses.
- Dockhand's own fields (`hasUpdate`, `hasImageUpdate`, `updatesFound`) are
  untouched; floating-tag rows get no overlay.
- Both docstrings now say that `hasUpdate: false` on a pin means "cannot tell".
- A report schema bump (v2) turns all pins `not_assessed` until this reader
  is updated.

### Security (found in review before release)

- **Four ways a bad report could fail the whole tool call**, each fixed with a
  red-then-green regression test:
  - an unhashable `status` (JSON list or object) reached through the image-ref
    fallback (CodeRabbit);
  - deeply nested JSON, which raises `RecursionError`, not `ValueError`, well
    under the size cap;
  - a NUL in the report path (security audit; not reachable via the env var
    itself, fixed defensively);
  - and, as a boundary guarantee rather than another special case, a logged
    catch-all in `read_report()` so that anything unforeseen fails closed.
- Reports over 4 MiB are not parsed. The `schema_mismatch` reason echoes at
  most 40 characters of the file's value.
- `DIGEST_PIN_MAX_AGE_H=inf` silently disabled staleness. Non-finite values now
  fall back to 30 h.

### Tests

- Fixtures are frozen real data: Dockhand 1.0.46 `check_updates` /
  `get_pending_updates` rows and schema-v1 report rows, one per observed status.
- A sabotage run (reader returning an empty `ok` report on every error path)
  turned all 16 fail-closed tests red.

## [0.5.0] — 2026-09-07

Closes the open-ticket set against this repo. The headline is that
`update_container` had **never once succeeded** in production, and the test
covering it asserted the exact request body that made it fail.

### Fixed

- **`update_container` now works. It never had.** The tool posted
  `{"repullImage": true, "startAfterUpdate": true}` to
  `POST /api/containers/{id}/update`, whose handler destructures the body as
  `{startAfterUpdate, repullImage, ...options}` and then calls
  `pullImage(options.image)`. With no `image` in the body that argument was
  `undefined`, and Dockhand threw
  `Cannot read properties of undefined (reading 'includes')`. Four calls in the
  entire log history, four identical 500s, zero successes, from v0.1.0 until now.
  vikunja#702's `env_file` hypothesis is disproved — the failure is not
  container-specific and has nothing to do with mounts.

  Now posts to `POST /api/containers/batch-update`, which requires only
  `{containerIds}` and performs the inspect-pull-recreate cycle server-side with
  full Config/HostConfig passthrough. Two behaviours were measured against a live
  v1.0.46 host rather than assumed: a successful update returns the **new**
  container's id (the container is destroyed and recreated), while a skip or
  failure returns the requested id; and the Docker-API recreate does **not**
  orphan a compose-managed container — its compose labels and config-hash survive
  byte-identical and a subsequent `compose up -d --dry-run` reports no change.
  (vikunja#702)
- **A skipped update is no longer reported as a completed one.** A container
  labelled `dockhand.update=false` comes back from Dockhand as `success: true`
  carrying an `error` string. That is now re-shaped to
  `{success, skipped: true, reason}`, with `error` dropped — callers read a bare
  `error` key as a tool failure, and a skip reported as a plain success is how an
  agent concludes it deployed something it did not.
- **`get_pending_updates` reported zero regardless of the truth.** It unwrapped
  `data["updates"]`; the route returns `{environmentId, pendingUpdates}`. Against
  a host with 27 pending updates it returned 0 — a zero indistinguishable from a
  genuine "nothing pending". Found by running the new tool against the real host;
  the covering test had mocked a bare `[]` and passed identically either way.
- **Three docstrings described behaviour these tools do not have.**
  `check_updates` and `update_container` both claimed to return a job ID to poll
  with `get_activity`. Derived from the v1.0.46 OpenAPI spec, `jobId` appears on
  exactly six routes and neither is among them; every real `check_updates` call
  in this service's logs recorded an empty job id. `stack_action`'s docstring
  claimed all four of its actions run asynchronously — only `start` and `stop` do.
  The comment at `update_container`'s old call site was worse than the docstring:
  it stated the broken body as the handler's requirement, teaching the wrong
  contract to everyone who read it.

### Added

- **Nine read-only tools**, taking the surface from 9 to 18: `inspect_container`,
  `get_container_logs`, `get_container_stats`, `get_stack_compose`, `list_images`,
  `list_volumes`, `list_networks`, `get_pending_updates`, `get_host_info`. All
  built against `openapi-v1.0.46.json`. (vikunja#724)
- **Secret redaction in `inspect_container`, as the only control rather than a
  second one — matching on key names, then on value shape.**

  The first implementation matched key names only, and the security audit
  defeated it against live deployed containers: `POSTGRES_PWD`
  (temporal-admin-tools) and `DFLY_requirepass` (langfuse-dragonfly) both
  returned real passwords in the clear, because `"PWD"` is not `"PASSWD"` and
  `"requirepass"` contains neither `"password"` nor `"passwd"`. The first is the
  sharpest case: that container sets `SQL_PASSWORD` to the *same* value, so one
  copy came back redacted and an identical copy did not. Scanning all 123
  containers rather than fixing only the two named found four more —
  `RABBITMQ_DEFAULT_PASS`, `NEO4J_AUTH`, `REDIS_AUTH`, `CREDS_IV`.

  So redaction is layered rather than being another round of names: a
  credential-shaped key redacts unless its value is structurally incapable of
  being a secret; **any** long opaque value redacts whatever its key is called;
  and credentials inside URL values and URL query strings are stripped. Measured
  against all 1679 live environment variables: 443 redacted, 1236 still readable.
 The design assumed `GET /api/containers/{id}` masks a compose
  project's secrets while `/inspect` does not, and treated in-server redaction as
  belt-and-braces. Measured against the live host, the masking does not fire at
  all: **322 of 322** secret-shaped environment variables across 123 containers
  came back unmasked, and the string `***` appeared nowhere in any response.
  Dockhand masks variables it knows as a project's registered secrets, and forge's
  stacks supply environment from `env_file` paths Dockhand cannot read — the same
  root cause as vikunja#542/#410, filed as vikunja#725.

  So this server redacts on its own: secret-shaped keys wholesale, plus a separate
  pass for credentials embedded in URL values, since a bland `*_URL` key defeats
  any name-based test. Covers `Config.Env` and `Config.Labels`; does not reach
  `Cmd`, `Entrypoint` or `Args`, which the docstring and README both say.
  `/api/containers/{id}/inspect` and the stack `env` routes are never wrapped, and
  the route surface is now a closed set enforced by tests rather than by review.
- **`pull`, `build` and `force_recreate` on `stack_action(deploy)`.** deploy
  hardcoded `pull: true`, which becomes `compose up -d --pull always` and
  re-resolves every image — the likely cause of the unexpected recreates in
  vikunja#671. `pull=False` gives a plain `docker compose up -d`. Defaults are
  unchanged. Passing any of the three to `start`/`stop`/`restart` is an error
  rather than a silent no-op, since those routes send no body at all.
  Per-service scoping remains impossible: the REST route has no service
  parameter, so that half of #671 is upstream-only.

### Security

- **21 dependency advisories cleared to 0** across cryptography, joserfc, mcp,
  pydantic-settings, python-multipart and starlette — all transitive via fastmcp,
  now floored explicitly so a resolve cannot land a vulnerable version.
  `pip` itself (7 advisories) was upgraded in the venv and deliberately not added
  to `pyproject.toml`; it is venv tooling, not a shipped dependency. (vikunja#228)
- `fastmcp` moves from `>=2.11` to `>=3.3,<4`. The ceiling is the point:
  production runs 3.x and the old floor let CI resolve a major that is never
  deployed. A fresh resolve — what CI does — lands 3.4.7 rather than the 3.3.1
  already installed, so the server was confirmed to start and pass on 3.4.7
  rather than inferred from a clean `pip` exit. (vikunja#611)

### Repo

- Adds `LICENSE` (MIT). The repo was public with no license, making the published
  code all-rights-reserved. Adds the two Baseline README badges. (vikunja#723)
- CI gains `permissions: contents: read`, SHA-pinned actions, a
  `ruff format --check` gate and a `pip-audit --strict` gate. The tree-wide
  reformat landed as its own commit so the format gate arrives green, and the
  audit gate landed with the floors above so it does too.
- Adds `.github/dependabot.yml` for pip and github-actions — the durable fix for
  the dependency ticket recurring. (vikunja#317)

## [0.4.0] — 2026-08-29

Observability and error-handling hardening. Everything below was a *runtime* defect that
CI and a code read both passed — the repo was clean at `9231f01` while the deployed service
had been failing silently for 35 days.

### Fixed

- **A configured-but-failing telemetry backend is now visible, and is not retried per call.**
  `_get_influx()` and `_get_nats()` caught `Exception` and `pass`ed, leaving the client global
  at `None`. Two consequences: no log line ever (35 days of logs contained zero lines
  mentioning influx), and *every* `emit_metric()` call re-entered the connect path — for NATS
  each attempt spawned another `allow_reconnect=True` background loop that was never closed,
  which is how one stale env var produced **2,867** `Authorization Violation` lines. Both now
  log one warning and set a negative-cache sentinel. A backend whose env var is simply *unset*
  stays silent, as before — that is the intended disabled path. The warning carries the
  exception class only, never the URL or token; a NATS URL embeds its own credentials.
  (vikunja#574 P1, #575)
- **NATS is now connected with fail-fast options, and nats-py's default error callback is
  replaced.** The sentinel above fixes the per-call re-entry, but that was only half the
  flood — measured against a refused port, a *single* default `nats.connect()` blocks the
  calling tool for ~120 s and reports ~60 times before it ever raises, because
  `_select_next_server()` loops on `max_reconnect_attempts=60` / `reconnect_time_wait=2` and
  invokes `error_cb` on every attempt. nats-py's default callback logs
  `nats: encountered error` at **ERROR** on the `nats.aio.client` logger, so demoting that
  logger to WARNING (below) does not silence it either. Now: `allow_reconnect=False`,
  `max_reconnect_attempts=1`, `reconnect_time_wait=0`, `connect_timeout=2`, an overall
  `asyncio.wait_for` deadline, and a warn-once `error_cb` of our own. Measured after the fix:
  ten `emit_metric()` calls against two dead backends complete in **0.1 s** and produce
  **three** log lines, against ~120 s and an unbounded flood before.
  Note `max_reconnect_attempts=0` is a trap, not "no retries" — the discard check is
  `> 0`, so 0 retries forever.
- **A broken InfluxDB URL is now visible at all.** `InfluxDBClient3` constructs lazily and
  does not contact the host, so `_get_influx()` succeeds against an unreachable URL and its
  init sentinel never fires — verified against `http://127.0.0.1:9/nope`. The warn-once on
  the *write* path is therefore what actually surfaces a broken InfluxDB; without it this
  half of the ticket would still be entirely silent.
- **Missing `DOCKHAND_ENDPOINT`/`DOCKHAND_API_TOKEN` no longer escapes as an unhandled
  exception.** `DockhandClient.__init__` raised `RuntimeError`, which is not in the
  `(DockhandError, DockhandConfigError)` tuple the tools catch — and `client = get_client()`
  sat on the line *before* `try:` in all nine tools, so it was outside the block as well. The
  error escaped the tool and was never logged, because `_tool_error()` is what logs and it
  never ran. Now raises `DockhandConfigError` (matching `resolve_env()`, which was
  deliberately given that type for this reason) and the call moved inside the `try` in all
  nine tools. (vikunja#576, and the real mechanism behind #126)
- **`stack_action` and `update_container` reported `duration_s` three orders of magnitude
  too low.** The timer closed after the initial POST, while `_finalize_job()` then polled the
  async job for up to 120 s. SigNoz spans measured 121–135 s for calls whose metric field
  said ~0.1 s — the span and the metric disagreed about the same call. The timer now closes
  after `_finalize_job()`; the initial-POST latency is retained under the new
  `post_duration_s` field rather than being dropped. (vikunja#574 P5)

### Changed

- **Third-party loggers are pinned to `WARNING`.** `configure_logging()` set the root logger
  to `LOG_LEVEL` and never demoted libraries, so `httpx`, `httpcore`, `mcp` and `nats` all
  logged at INFO into the file (measured: 76 `ListToolsRequest`, 58 `CallToolRequest`, 11
  httpx request lines, plus the NATS flood). The app's own logger still honours `LOG_LEVEL`.
  Same fix as scoped-mcp (#554) and task-dispatcher (#552). (vikunja#574 P3)
- **One log sink, not two.** A stderr `StreamHandler` and a `FileHandler` were both attached,
  so under PM2 every line was written to `error_file` *and* to `LOG_FILE` — two near-identical
  files, neither rotating. The file handler now wins when `LOG_FILE` is writable; stderr
  remains the fallback when it is not, which is what keeps CI and restricted-perms runners
  alive. (vikunja#574 P4)
- **`get_health` and `get_activity` now emit metrics** like the other seven tools. Metric
  coverage was 7 of 9 with no stated reason. (vikunja#574 P6)
- **A write/publish failure inside `emit_metric()` warns once per process** instead of being
  swallowed. Unlike an init failure it does not disable the backend — a rejected write is
  often a transient collector restart — but it is no longer silent. This goes beyond the
  literal text of the build plan's phase 1, which scoped the fix to `_get_influx()`/
  `_get_nats()`; see the InfluxDB note above for why that scope was not sufficient.
- `ecosystem.config.js` and `README.md` corrected: both described the stderr+file
  double-write as intended, and the ecosystem comment claimed rotation "with the
  pm2-logrotate module" which was never installed. Rotation is now real, via
  `/etc/logrotate.d/forge-logs` (daily, rotate 14, copytruncate), installed 2026-08-29.

### Security

- **`nats_shutdown_failed` no longer logs a rendered traceback.** Post-audit remediation
  (2026-08-29, LOW-1): the site carried `exc_info=True`, which is a looser disclosure surface
  than the five new warnings this release added, in the one file it hardened against exactly
  that. NATS is the credential-bearing backend — a NATS URL is `nats://user:password@host` —
  so it now follows the same class-only discipline.
  The two OTel sites (`otel_init_failed`, `otel_shutdown_failed`) keep `exc_info` **by
  decision, now documented in-code**: `OTEL_EXPORTER_OTLP_ENDPOINT` carries no credential, and
  their `try` block spans five imports plus an exporter build, so the traceback answers a
  question `error_class` alone cannot. A test pins that exemption set at exactly two sites,
  both `otel_*`, so neither a new `exc_info` on a credential-bearing site nor a silent removal
  of the exemption can land unnoticed.
- Filed the long-missing `accepted-risks.md` row for dockhand-mcp's OE-02 disposition
  (accepted 2026-07-25, recommended by that audit, never written; re-flagged 2026-08-29), and
  a row accepting the venv's 23 pre-existing transitive CVEs.

### Removed

- `dockhand_mcp/models.py`. 41 statements, 0% coverage, imported nowhere — the tools return
  raw dicts and the Pydantic aliases were never applied. Wiring it into the tool return types
  is a larger change and belongs in its own build.

### Testing

- Coverage **60% → 87%**, and `--cov-fail-under=85` now gates CI. The floor was measured in a
  venv installed with `.[dev]` only — what CI actually installs — because the optional
  influx/nats/otel extras are absent there.
- New `tests/test_observability.py` (the telemetry layer was at 38%) and
  `tests/test_tool_errors_and_metrics.py`. The optional backends are faked via `sys.modules`
  rather than imported, so the tests run identically in CI where those extras are absent.
- The failure-path tests assert both that a warning fired *and* that its payload contains no
  credential — "no secret in the log" passes trivially against a path that logs nothing.

### Previously unreleased

Three commits landed after the 0.3.0 entry and were never tagged or logged:

- `a1254e1` — stop wiring `NATS_URL` until a dockhand NATS user is provisioned (PR #4).
  **The commit alone did not resolve the NATS flood.** The removal never reached the running
  process: PM2 had the variable baked into `dump.pm2`, and `pm2 restart --update-env` can add
  or overwrite a variable but cannot delete one. It took a `pm2 delete` + `pm2 start` +
  `pm2 save` (done 2026-08-29) to clear it. A future reader looking at `a1254e1` and the log
  dates will otherwise conclude the fix simply didn't work.
- `dd0c99e` — add the Release workflow (tag push → GitHub Release) (PR #5).
- `9231f01` — fix the `LOG_FILE` default and heading style in the README.

## [0.3.0] — 2026-07-25

### Added

- **HTTP transport for a long-lived PM2 service.** `MCP_TRANSPORT=http` runs the server as a
  persistent HTTP service on `127.0.0.1:8505/mcp` (configurable via
  `DOCKHAND_MCP_HTTP_HOST`/`_PORT`/`_PATH`), fronted by scoped-mcp via `url:`. `stdio` remains the
  default for local dev. This is the change that makes telemetry observable — a per-turn stdio
  subprocess tore down the OTel `BatchSpanProcessor` and NATS connection before they could flush.
- **Bearer auth on the HTTP endpoint.** In `http` mode a `DOCKHAND_MCP_BEARER` token
  (`StaticTokenVerifier`) is required; unauthenticated requests are rejected (401). Startup
  fails closed if the transport is `http` and the token is missing, shorter than 16 chars, or the
  bind host is non-loopback.
- **Per-tool OTel spans.** A FastMCP middleware wraps every tool call in a
  `dockhand.tool.<name>` span (no-op unless `OTEL_EXPORTER_OTLP_ENDPOINT` is set). Previously
  `get_tracer()` built the exporter but nothing ever emitted a span, so SigNoz stayed empty.
- **Graceful telemetry shutdown.** A server lifespan flushes the tracer provider, drains the NATS
  connection, and closes the httpx client on stop.

### Changed

- **`ecosystem.config.js` rewritten to the working HTTP form.** Runs the venv interpreter with
  `MCP_TRANSPORT=http`, binds `127.0.0.1:8505`, sets `LOG_FILE`/rotation-friendly PM2 log paths,
  and documents the secrets/telemetry endpoints supplied via `--env-file ~/.secrets/forge.env`.
  The previous file launched the stdio server under PM2 with no client on stdin — it would
  restart-loop.

## [0.2.0] — 2026-07-25

### Fixed

- **Environment parameter — list/action tools were non-functional.** Every Dockhand
  endpoint resolves the environment from the `?env=<int>` query param and silently
  returns an empty array (HTTP 200, no error) when it is absent. The server sent
  `?environmentId=` (ignored) and only when a caller passed one — which agents never
  did — so `list_stacks`/`list_containers` always returned empty and action jobs failed
  with "No environment specified". All list and action tools now resolve the environment
  (`argument → DOCKHAND_DEFAULT_ENV → DockhandConfigError`) and send `?env=`.
  (Fixes the root cause behind four "stacks not registered" reports.)
- **`stack_action(deploy)` returned HTTP 500.** The deploy handler calls
  `request.json()` and threw `Unexpected end of JSON input` on the empty body the MCP
  sent. `deploy` now sends `{"pull": true, "build": false, "forceRecreate": false}`.
- **`update_container` sent env in the wrong place.** It posted
  `{"environmentId": …}` in the body; the handler reads `?env=` from the query and
  expects a `{repullImage, startAfterUpdate}` body. Corrected both.
- **Silent empty results masked the config error.** When no environment resolves, list
  tools now return a clear `DockhandConfigError` message instead of `{total: 0}`.
- **File logging could crash startup.** `configure_logging()` now falls back to
  stderr-only if the log directory is unwritable (e.g. CI runners, restricted perms)
  instead of raising at import.

### Changed

- Stack actions and `update_container` are asynchronous in Dockhand (they return a
  `jobId`). These tools now **poll `GET /api/jobs/{jobId}` to completion** and return the
  terminal result — `{jobId, success, output}` or `{jobId, success: false, error}` —
  instead of an opaque job handle, so a failure is reported as a failure.
- `container_action`, `stack_action`, `check_updates`, and `update_container` gained an
  optional `environment_id` argument (defaults to `DOCKHAND_DEFAULT_ENV`).

### Added

- GitHub Actions CI (`.github/workflows/ci.yml`): ruff lint + pytest + coverage on
  Python 3.11–3.13.
- Ruff configuration (`[tool.ruff]`) pinning pyflakes + isort + essential pycodestyle.
- Tool-level tests (`tests/test_tools.py`) that exercise the `@mcp.tool` functions against
  a mocked Dockhand — asserting the `?env=` contract, the deploy body, and job polling —
  plus `resolve_env` and `poll_job` unit tests. These cover the gap that let the
  env-param bug ship green (the old suite mocked only the HTTP client).

### Security

- Resolves the prior query-param-injection finding (env sent via f-string): env is now
  `int()`-cast in `resolve_env()` and passed via httpx's typed `params={"env": …}`.
- `poll_job()` validates the Dockhand-sourced `jobId` against `^[A-Za-z0-9][A-Za-z0-9_.-]*$`
  before interpolating it into the `/api/jobs/{id}` path (defense-in-depth; audit IV-15).
- Error passthrough to the calling agent (OE-02) reviewed and accepted for this loopback-only
  service with trusted agent callers — see `accepted-risks.md` in the build report.

### Notes

- Runtime on forge stays broken until `DOCKHAND_DEFAULT_ENV="1"` is added to the
  dockhand-mcp env block in the sysadmin manifests (separate follow-on).
- The plan anticipated Server-Sent-Event responses for stack actions; the live Dockhand
  (v1.0.27) instead returns `{jobId}` JSON and exposes results via `GET /api/jobs/{id}`.
  Implemented to the verified live contract (job polling), not SSE.

## [0.1.1] — 2026-05-27

### Fixed

- **Observability: stderr routing** — `configure_logging()` was using
  `structlog.PrintLoggerFactory()` which routes to `sys.stdout`. Switched to
  `structlog.stdlib.LoggerFactory()` with an explicit `sys.stderr` stream handler.
- **Observability: default log path** — `LOG_FILE` was opt-in (defaulted to `""`).
  Now baked in: `/opt/appdata/dockhand-mcp/logs/dockhand-mcp.log`.
- **Observability: bare LOG_FILE guard** — added `if log_dir:` guard before
  `os.makedirs` to prevent `FileNotFoundError` on bare filenames.

### Added

- OTEL tracing support (opt-in via `OTEL_EXPORTER_OTLP_ENDPOINT`) with silent failure
  when `opentelemetry` packages are absent.
- `[otel]` optional dep group: `opentelemetry-sdk>=1.20`,
  `opentelemetry-exporter-otlp-proto-grpc>=1.20`.

## [0.1.0] — 2026-05-25

### Added

- Initial release of `dockhand-mcp` — FastMCP Python MCP server wrapping the Dockhand REST API
- 9 tools covering the full Dockhand management surface:
  - `get_health` — Dockhand health status and timestamp
  - `list_containers` — All containers with name, image, status, environment
  - `list_stacks` — All Compose stacks with name, status, container count
  - `container_action` — start / stop / restart / pause / unpause / remove a container
  - `stack_action` — start / stop / restart / deploy a stack
  - `check_updates` — Queue async image update check for all containers
  - `update_container` — Pull latest image and recreate a specific container
  - `scan_image` — Trivy/Grype CVE scan by image name
  - `get_activity` — Recent Dockhand operations log with pagination
- Bearer token auth via `DOCKHAND_API_TOKEN` (injected via PM2 `--env-file`, never hardcoded)
- `DockhandError` (HTTP error) and `DockhandConfigError` (missing env var) exception hierarchy
- `httpx.AsyncClient` with `trust_env=False` — prevents ALL_PROXY/SOCKS interference
- Structured JSON logging via structlog; optional InfluxDB and NATS telemetry
- PM2 ecosystem config (`ecosystem.config.js`) for forge deployment
- Input validation: `container_id` and `stack_name` validated against safe ID pattern before URL construction
- Query parameters encoded via httpx `params=` dict (not f-string interpolation)
- 10 unit tests covering auth injection, error handling, action routing, and request body content
