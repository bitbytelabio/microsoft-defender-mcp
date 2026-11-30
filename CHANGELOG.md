# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [3.1.0] - 2026-11-30

### Added

- `defender_response` action `run_library_script`: uploads a script to the Live Response library and runs it with `RunScript` in one call (`script_args` become the `Args` parameter). If the upload succeeds but the run fails, the error says the file is already in the library and how to rerun it.
- `--no-confirm-actions` / `DEFENDER_NO_CONFIRM_ACTIONS`: comma-separated `tool.action` entries (e.g. `defender_response.live_response_run`) that skip human confirmation; the audit log records them as `exempted`.
- Prompt `live_response_script_skill`: playbook to write, upload, run and read the output of a Live Response script.

### Changed

- A 403 from `live_response_get_result` explains that results need the application permission `Machine.ReadWrite.All`; the docs distinguish it from the delegated `Machine.LiveResponse` scope.

## [3.0.1] - 2026-11-30

### Fixed

- Clients on protocols before 2026-07-28 can connect again: a legacy `initialize` opens a session instead of being rejected with `-32022`. Destructive actions in such sessions are confirmed through a server-to-client `elicitation/create` form request; 2026-07-28 requests keep using MRTR `input_required`.

## [3.0.0] - 2026-11-29

### Breaking Changes

- The server speaks MCP 2026-07-28 only: stateless, no `initialize`. Clients discover it with `server/discover` and send the protocol version, client info and client capabilities in every request's `_meta`. A legacy `initialize` is rejected with JSON-RPC error `-32022` (unsupported protocol version).
- Human confirmation of destructive actions uses multi-round-trip requests: the first `tools/call` returns `resultType: "input_required"` with a form elicitation, and the client retries the call with `inputResponses` and the returned `requestState`. The state is sealed with a per-process key, bound to the tool, action, full arguments, targets, justification and identity of that attempt, confirms one call only, and expires after 300 s; a changed argument, a replayed, expired or foreign state, or a restart in between gives `not_confirmed`.
- The hunting skill moved from the resource `skill://ms-defender/kql-hunting` to the skill `defender-hunting` at `skill://defender-hunting/SKILL.md`.

### Added

- The Skills extension (`io.modelcontextprotocol/skills`): `skills/list` and `skills/get` serve `defender-hunting` with a SHA-256 manifest of its seven files, which are readable through `resources/read`.
- `references/techniques.md` in the skill: first seen against a baseline, beaconing, process ancestry, lateral movement, credential access, mail to endpoint and alert roll-ups, each with a checked query.
- Cache hints (`ttlMs` one hour, public scope) on skill listings, resource listings and resource reads.
- Prebuilt binaries for macOS (arm64, Intel) and Linux (x86_64, arm64) on every GitHub release, and a Homebrew formula: `brew install bitbytelabio/tap/microsoft-defender-mcp`.

### Changed

- `rmcp` 3.12.0.
- The HTTP transport is stateless and answers with plain JSON instead of SSE streams; there are no sessions.
- The host and incident timeline queries filter every `union` leg on time and device before the union; playbooks use `take_any()` instead of the deprecated `any()`.
- The five prompts render the files of the `defender-hunting` skill; `kql_hunting_skill` returns the skill's KQL reference.

### Removed

- The `publish.yml` workflow; the release workflow publishes to crates.io.
- The separate prompt text of `kql_hunting_skill`.

## [2.0.0] - 2026-11-07

### Breaking Changes

- `defender_hunting` `run` checks the query with `kql-parser` before it reaches Graph and refuses outside data, other clusters, outbound plugins, `set`, unscoped `search`/`find`, wildcard tables, management commands, queries that do not parse or do not end with a tabular expression, and queries that read no table, with structured problems. It appends `| take <maxRows + 1>` (`maxRows` defaults to 1,000, at most 99,999) and answers with columns once, rows as arrays, `rowCount` and `truncated` instead of Graph's `schema`/`results` objects. On HTTP 400 the error carries Graph's own message (`upstreamMessage`).

### Added

- `defender_hunting` actions `validate`, `schema` and `tables`. `validate` parses a query and applies the query policy without calling Defender; `schema` returns a table's columns (cached for an hour); `tables` lists the known Advanced Hunting tables with kind, time column and entity columns.
- The KQL hunting skill as an MCP resource, `skill://ms-defender/kql-hunting` (markdown). The server now advertises the `resources` capability, and its instructions are short and point to the skill.
- The `kql-parser` crate (`crates/kql-parser`, Apache-2.0): a KQL parser from a pest grammar derived from Microsoft's Kusto.Language, a query analysis and a read-only safety policy. The repository is now a Cargo workspace.
- Investigation skills as MCP prompts: `kql_hunting_skill`, `ioc_sweep_skill`, `incident_investigation_skill`, `compromised_user_skill` and `persistence_hunt_skill`. They return read-only playbooks with KQL for the existing tools; `ioc_sweep_skill` refangs and classifies indicators into a ready-to-run sweep query. The server now advertises the `prompts` capability.
- `--allowed-hosts` (`DEFENDER_ALLOWED_HOSTS`): `Host` header values the HTTP transport accepts. The default stays loopback only. Needed to serve behind a Kubernetes Service or a gateway that calls the server by its service name.

### Changed

- `rustls` 0.23.46, which closes the four open Dependabot alerts. Also `rmcp` 3.8.0, `schemars` 1.2.3, `serde_json` 1.0.154, `sha2` 0.11.1, `tokio-util` 0.7.20, and `Swatinem/rust-cache` 2.9.3.

### Fixed

- The HTTP transport also shuts down on SIGTERM, not only on Ctrl+C, so container orchestrators stop it promptly.

## [1.0.0] - 2026-10-08

### Breaking Changes

- **Granular mode removed**: The legacy 88-tool granular catalog has been removed. The server now exclusively exposes domain-oriented action tools (up to 10 tools depending on category enablement; 6 tools under `--read-only`).
- **`--tool-mode` and `DEFENDER_TOOL_MODE` removed**: The CLI option `--tool-mode` and environment variable `DEFENDER_TOOL_MODE` have been removed. If provided (even if empty), server startup exits non-zero with an explicit migration error message.
- **`defender_response` hidden by default**: Mutating response actions (`collect_investigation_package`, `stop_and_quarantine_file`, `live_response_run`, `upload_library_file`, `library_file_delete`) are now hidden from `tools/list` unless explicitly enabled via `--enable-live-response` (`DEFENDER_ENABLE_LIVE_RESPONSE=true`) and `--read-only` is not set.
- **Every `defender_response` call is confirmed and audited**: destructive actions now ask the human user to confirm through MCP form elicitation. Clients without elicitation support get `confirmation_unavailable` unless the server runs with `--disable-human-confirmation`. Each attempt is written to the audit log first; if the log cannot be written, the call is rejected with `audit_unavailable`.
- **`upload_library_file` justification**: `description` is the audited justification for this action and must contain at least 10 characters after trimming.

### Added

- **Consolidated Domain-Tool Catalog**:
  - `defender_hunting` (read-only): Advanced Hunting KQL query execution (`run`).
  - `defender_ti` (read-only): Threat intelligence lookups (39 TI actions) and new `custom_indicator_list` action.
  - `defender_incidents_alerts` (read-only): XDR and Endpoint alerts and incidents investigation (10 actions).
  - `defender_machines` (read-only): Endpoint device inventory and indicator correlation, plus new read pivots: `find_by_ip`, `machine_alerts`, `machine_vulnerabilities`, `machine_missing_kbs`.
  - `defender_vulnerabilities` (read-only): Threat & Vulnerability Management (TVM) software, vulnerabilities, recommendations, remediation tasks, and exposure scores (20 actions).
  - `defender_forensics` (read-only): Forensic artifact inspection and local staging, plus new actions: `investigation_list`, `investigation_get`, `library_file_list`.
  - `defender_response` (mutating, destructive): Live Response session execution, library file management (`upload_library_file`, new `library_file_delete`), investigation package collection, and file quarantine. Gated by `--enable-live-response`.
  - `defender_device_response` (new, mutating, destructive): Device containment and management actions: `isolate`, `unisolate`, `restrict_app_execution`, `unrestrict_app_execution`, `run_av_scan`, `start_investigation`, `cancel_machine_action`, `tag_add`, `tag_remove`, `set_device_value`, and `offboard`. Gated by `--enable-device-response`; `offboard` additionally requires `--enable-offboarding`.
  - `defender_indicators` (new, mutating, destructive): Custom indicator lifecycle management: `submit` (create/update), `delete`, and `batch_delete`. Gated by `--enable-indicators`.
  - `defender_triage` (new, mutating, non-destructive): Alert and incident triage write-back: `endpoint_alert_update`, `endpoint_alert_batch_update`, `endpoint_alert_comment`, `xdr_alert_update`, `xdr_alert_comment`, `xdr_incident_update`, `xdr_incident_comment`. Gated by `--enable-triage`.
- **Delegated User Sign-In (`--auth-mode user`)**:
  - Interactive browser sign-in with PKCE and device code flow fallback (`--sign-in-flow <auto|browser|device-code>`).
  - Multi-audience token acquisition for Microsoft Graph and Defender for Endpoint APIs using individual user authority and device group scoping.
  - In-memory credential caching and single-flight silent background token renewal without persistent token storage.
- **Human Confirmation via MCP Elicitation**:
  - Interactive confirmation prompt (`Form` elicitation mode) required before running destructive actions on `defender_response`, `defender_device_response`, and `defender_indicators`.
  - `--disable-human-confirmation` (`DEFENDER_DISABLE_HUMAN_CONFIRMATION=true`) flag to bypass prompts for trusted automated pipelines (records `turned_off` in audit log).
  - `defender_triage` is non-destructive and requires no confirmation prompt.
- **Mutation Audit Log (`--audit-log`)**:
  - Append-only JSON Lines audit file created with mode `0600` (parent directory `0700`).
  - Fails closed: intent records must be committed to disk before any mutating request is dispatched upstream.
  - Records timestamp, attempt ID, tool, action, targets, parameters, justification, acting identity, confirmation outcome, and operation result without ever logging credential secrets or tokens.
- **Category Enablement Flags**:
  - `--enable-device-response` (`DEFENDER_ENABLE_DEVICE_RESPONSE`)
  - `--enable-offboarding` (`DEFENDER_ENABLE_OFFBOARDING`, requires `--enable-device-response`)
  - `--enable-indicators` (`DEFENDER_ENABLE_INDICATORS`)
  - `--enable-triage` (`DEFENDER_ENABLE_TRIAGE`)
  - `--disable-human-confirmation` (`DEFENDER_DISABLE_HUMAN_CONFIRMATION`)
  - `--audit-log` (`DEFENDER_AUDIT_LOG`)
  - `--auth-mode` (`DEFENDER_AUTH_MODE`)
  - `--sign-in-flow` (`DEFENDER_SIGN_IN_FLOW`)

### Granular Tool Migration Table

| Removed granular tool | Domain tool | `action` |
|-----------------------|-------------|----------|
| `defender_advanced_hunting_run` | `defender_hunting` | `run` |
| `defender_ti_intel_profiles_list` | `defender_ti` | `intel_profiles_list` |
| `defender_ti_intel_profile_get` | `defender_ti` | `intel_profile_get` |
| `defender_ti_intel_profile_indicators_list` | `defender_ti` | `intel_profile_indicators_list` |
| `defender_ti_intel_profile_indicator_get` | `defender_ti` | `intel_profile_indicator_get` |
| `defender_ti_intel_profile_indicators_global_list` | `defender_ti` | `intel_profile_indicators_global_list` |
| `defender_ti_articles_list` | `defender_ti` | `articles_list` |
| `defender_ti_article_get` | `defender_ti` | `article_get` |
| `defender_ti_article_indicators_list` | `defender_ti` | `article_indicators_list` |
| `defender_ti_article_indicator_get` | `defender_ti` | `article_indicator_get` |
| `defender_ti_article_indicators_global_list` | `defender_ti` | `article_indicators_global_list` |
| `defender_ti_host_get` | `defender_ti` | `host_get` |
| `defender_ti_host_reputation_get` | `defender_ti` | `host_reputation_get` |
| `defender_ti_host_components_list` | `defender_ti` | `host_components_list` |
| `defender_ti_host_component_get` | `defender_ti` | `host_component_get` |
| `defender_ti_host_cookies_list` | `defender_ti` | `host_cookies_list` |
| `defender_ti_host_cookie_get` | `defender_ti` | `host_cookie_get` |
| `defender_ti_host_ports_list` | `defender_ti` | `host_ports_list` |
| `defender_ti_host_port_get` | `defender_ti` | `host_port_get` |
| `defender_ti_host_trackers_list` | `defender_ti` | `host_trackers_list` |
| `defender_ti_host_tracker_get` | `defender_ti` | `host_tracker_get` |
| `defender_ti_host_subdomains_list` | `defender_ti` | `host_subdomains_list` |
| `defender_ti_host_ssl_certs_list` | `defender_ti` | `host_ssl_certs_list` |
| `defender_ti_host_whois_get` | `defender_ti` | `host_whois_get` |
| `defender_ti_host_whois_history_list` | `defender_ti` | `host_whois_history_list` |
| `defender_ti_host_pairs_list` | `defender_ti` | `host_pairs_list` |
| `defender_ti_host_pair_get` | `defender_ti` | `host_pair_get` |
| `defender_ti_host_child_pairs_list` | `defender_ti` | `host_child_pairs_list` |
| `defender_ti_host_parent_pairs_list` | `defender_ti` | `host_parent_pairs_list` |
| `defender_ti_host_passive_dns_list` | `defender_ti` | `host_passive_dns_list` |
| `defender_ti_host_passive_dns_reverse_list` | `defender_ti` | `host_passive_dns_reverse_list` |
| `defender_ti_ssl_certs_list` | `defender_ti` | `ssl_certs_list` |
| `defender_ti_ssl_cert_get` | `defender_ti` | `ssl_cert_get` |
| `defender_ti_ssl_cert_related_hosts_list` | `defender_ti` | `ssl_cert_related_hosts_list` |
| `defender_ti_whois_records_list` | `defender_ti` | `whois_records_list` |
| `defender_ti_whois_record_get` | `defender_ti` | `whois_record_get` |
| `defender_ti_passive_dns_get` | `defender_ti` | `passive_dns_get` |
| `defender_ti_vulnerability_get` | `defender_ti` | `vulnerability_get` |
| `defender_ti_vulnerability_components_list` | `defender_ti` | `vulnerability_components_list` |
| `defender_ti_vulnerability_component_get` | `defender_ti` | `vulnerability_component_get` |
| `defender_endpoint_machine_list` | `defender_machines` | `machine_list` |
| `defender_endpoint_machine_get` | `defender_machines` | `machine_get` |
| `defender_endpoint_machine_logged_on_users` | `defender_machines` | `logged_on_users` |
| `defender_endpoint_machine_find_by_tag` | `defender_machines` | `find_by_tag` |
| `defender_endpoint_machine_list_software` | `defender_machines` | `installed_software` |
| `defender_endpoint_machine_security_recommendations` | `defender_machines` | `security_recommendations` |
| `defender_endpoint_software_list` | `defender_vulnerabilities` | `software_list` |
| `defender_endpoint_software_get` | `defender_vulnerabilities` | `software_get` |
| `defender_endpoint_software_machines` | `defender_vulnerabilities` | `software_machines` |
| `defender_endpoint_software_vulnerabilities` | `defender_vulnerabilities` | `software_vulnerabilities` |
| `defender_endpoint_software_missing_kbs` | `defender_vulnerabilities` | `software_missing_kbs` |
| `defender_endpoint_software_distribution` | `defender_vulnerabilities` | `software_distribution` |
| `defender_endpoint_vulnerability_list` | `defender_vulnerabilities` | `vulnerability_list` |
| `defender_endpoint_vulnerability_get_by_cve` | `defender_vulnerabilities` | `vulnerability_get_by_cve` |
| `defender_endpoint_vulnerability_get_machines` | `defender_vulnerabilities` | `vulnerability_get_machines` |
| `defender_endpoint_vulnerability_get_by_machine_software` | `defender_vulnerabilities` | `vulnerability_get_by_machine_software` |
| `defender_endpoint_recommendation_list` | `defender_vulnerabilities` | `recommendation_list` |
| `defender_endpoint_recommendation_get` | `defender_vulnerabilities` | `recommendation_get` |
| `defender_endpoint_recommendation_machines` | `defender_vulnerabilities` | `recommendation_machines` |
| `defender_endpoint_recommendation_vulnerabilities` | `defender_vulnerabilities` | `recommendation_vulnerabilities` |
| `defender_endpoint_recommendation_by_software` | `defender_vulnerabilities` | `recommendation_by_software` |
| `defender_endpoint_remediation_list` | `defender_vulnerabilities` | `remediation_list` |
| `defender_endpoint_remediation_get` | `defender_vulnerabilities` | `remediation_get` |
| `defender_endpoint_remediation_exposed_devices` | `defender_vulnerabilities` | `remediation_exposed_devices` |
| `defender_endpoint_exposure_score` | `defender_vulnerabilities` | `exposure_score` |
| `defender_endpoint_exposure_score_by_machine_groups` | `defender_vulnerabilities` | `exposure_score_by_machine_groups` |
| `defender_endpoint_ip_statistics` | `defender_machines` | `ip_statistics` |
| `defender_endpoint_ip_related_alerts` | `defender_incidents_alerts` | `ip_related_alerts` |
| `defender_endpoint_domain_statistics` | `defender_machines` | `domain_statistics` |
| `defender_endpoint_domain_related_machines` | `defender_machines` | `domain_related_machines` |
| `defender_endpoint_domain_related_alerts` | `defender_incidents_alerts` | `domain_related_alerts` |
| `defender_endpoint_file_get` | `defender_machines` | `file_get` |
| `defender_endpoint_file_statistics` | `defender_machines` | `file_statistics` |
| `defender_endpoint_file_related_machines` | `defender_machines` | `file_related_machines` |
| `defender_endpoint_file_related_alerts` | `defender_incidents_alerts` | `file_related_alerts` |
| `defender_endpoint_user_related_alerts` | `defender_incidents_alerts` | `user_related_alerts` |
| `defender_endpoint_user_related_machines` | `defender_machines` | `user_related_machines` |
| `defender_endpoint_alert_list` | `defender_incidents_alerts` | `endpoint_alert_list` |
| `defender_endpoint_alert_get` | `defender_incidents_alerts` | `endpoint_alert_get` |
| `defender_endpoint_machine_action_list` | `defender_forensics` | `machine_action_list` |
| `defender_endpoint_machine_action_get_status` | `defender_forensics` | `machine_action_get_status` |
| `defender_xdr_alert_list` | `defender_incidents_alerts` | `xdr_alert_list` |
| `defender_xdr_alert_get` | `defender_incidents_alerts` | `xdr_alert_get` |
| `defender_xdr_incident_list` | `defender_incidents_alerts` | `xdr_incident_list` |
| `defender_xdr_incident_get` | `defender_incidents_alerts` | `xdr_incident_get` |
| `defender_library_file_upload` | `defender_response` | `upload_library_file` |
| `defender_endpoint_live_response_run` | `defender_response` | `live_response_run` |
| `defender_endpoint_live_response_get_result` | `defender_forensics` | `live_response_get_result` |
