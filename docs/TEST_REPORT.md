# NetSentinel Pro — Test Report

Generated: 2026-11-22T16:32:18Z (UTC). Every number below comes from an actual test run; inputs are stored in `docs/test-results/`.

## Backend — automated tests (development Python)

Command: `cd backend && python -m pytest`

| Total | Passed | Failed | Skipped | Duration |
|---|---|---|---|---|
| 67 | 67 | 0 | 0 | 32.5 s |

<details><summary>Individual test cases</summary>

| Test module | Test case | Result |
|---|---|---|
| `tests.test_api` | `test_health_and_envelope` | passed |
| `tests.test_api` | `test_unknown_route_returns_structured_404` | passed |
| `tests.test_api` | `test_overview_is_empty_before_any_activity` | passed |
| `tests.test_api` | `test_settings_validation_update_and_reset` | passed |
| `tests.test_api` | `test_live_monitoring_requires_authorisation_and_handles_missing_privileges` | passed |
| `tests.test_api` | `test_invalid_simulation_requests` | passed |
| `tests.test_api` | `test_port_scan_scenario_end_to_end` | passed |
| `tests.test_api` | `test_simulation_conflicts_and_stop` | passed |
| `tests.test_api` | `test_threat_management_workflow_filters_and_csv` | passed |
| `tests.test_api` | `test_devices_events_and_analytics` | passed |
| `tests.test_api` | `test_reports_pdf_and_no_data_case` | passed |
| `tests.test_api` | `test_daily_report_uses_the_operators_local_day` | passed |
| `tests.test_api` | `test_legacy_inject_endpoint_from_localhost` | passed |
| `tests.test_api` | `test_database_reset_requires_typed_confirmation` | passed |
| `tests.test_api` | `test_simulation_reset_only_removes_simulation_data` | passed |
| `tests.test_capture_parser` | `test_tcp_syn_metadata` | passed |
| `tests.test_capture_parser` | `test_payload_is_never_kept` | passed |
| `tests.test_capture_parser` | `test_dns_query_and_nxdomain_response` | passed |
| `tests.test_capture_parser` | `test_icmp_and_icmpv6_echo` | passed |
| `tests.test_capture_parser` | `test_non_ip_frames_are_counted_as_other` | passed |
| `tests.test_capture_parser` | `test_only_safe_filter_presets_exist` | passed |
| `tests.test_capture_parser` | `test_capability_detection_reports_a_reason_when_unavailable` | passed |
| `tests.test_capture_parser` | `test_interface_listing_never_raises` | passed |
| `tests.test_capture_parser` | `test_loopback_duplicates_are_dropped_but_real_repeats_are_kept` | passed |
| `tests.test_database` | `test_schema_initialisation_is_idempotent_and_versioned` | passed |
| `tests.test_detector` | `test_port_scan_fires_exactly_at_threshold_with_evidence` | passed |
| `tests.test_detector` | `test_port_scan_escalates_only_when_intensity_doubles` | passed |
| `tests.test_detector` | `test_port_scan_window_expiry_prevents_false_positive` | passed |
| `tests.test_detector` | `test_server_responses_to_many_ephemeral_ports_are_not_a_scan` | passed |
| `tests.test_detector` | `test_host_sweep_detects_one_port_across_many_hosts` | passed |
| `tests.test_detector` | `test_auth_failures_trigger_brute_force` | passed |
| `tests.test_detector` | `test_repeated_connections_to_login_service_but_not_to_https` | passed |
| `tests.test_detector` | `test_outbound_volume_and_large_flow` | passed |
| `tests.test_detector` | `test_internal_transfers_are_not_exfiltration_indicators` | passed |
| `tests.test_detector` | `test_legacy_transfer_event_large_transfer` | passed |
| `tests.test_detector` | `test_repeated_unusual_destination_only_for_uncommon_ports` | passed |
| `tests.test_detector` | `test_syn_flood_with_incomplete_handshakes` | passed |
| `tests.test_detector` | `test_many_completed_handshakes_are_not_a_flood` | passed |
| `tests.test_detector` | `test_icmp_burst_and_sweep_attribute_requests_not_replies` | passed |
| `tests.test_detector` | `test_dns_long_query_and_unique_subdomains` | passed |
| `tests.test_detector` | `test_dns_query_rate_and_nxdomain` | passed |
| `tests.test_detector` | `test_normal_dns_does_not_alert` | passed |
| `tests.test_detector` | `test_disabled_rule_and_custom_threshold` | passed |
| `tests.test_detector` | `test_original_threat_detector_interface_is_preserved` | passed |
| `tests.test_detector` | `test_topology_only_creates_devices_that_send_traffic` | passed |
| `tests.test_realtime_and_persistence` | `test_websocket_snapshot_sequence_and_live_alerts` | passed |
| `tests.test_realtime_and_persistence` | `test_websocket_rejects_foreign_origins` | passed |
| `tests.test_realtime_and_persistence` | `test_malformed_websocket_messages_are_ignored` | passed |
| `tests.test_realtime_and_persistence` | `test_threat_history_persists_after_restart` | passed |
| `tests.test_scoring` | `test_severity_bands` | passed |
| `tests.test_scoring` | `test_risk_score_is_transparent_sum_of_factors` | passed |
| `tests.test_scoring` | `test_intensity_is_capped_and_score_bounded` | passed |
| `tests.test_scoring` | `test_ip_classifier_directions` | passed |
| `tests.test_scoring` | `test_parent_domain_and_dates` | passed |
| `tests.test_scoring` | `test_csv_formula_injection_is_neutralised` | passed |
| `tests.test_scoring` | `test_pdf_text_escapes_markup_and_unsupported_glyphs` | passed |
| `tests.test_simulator` | `test_normal_background_traffic_raises_no_alerts` | passed |
| `tests.test_simulator` | `test_each_scenario_triggers_its_expected_detections[port_scan]` | passed |
| `tests.test_simulator` | `test_each_scenario_triggers_its_expected_detections[brute_force]` | passed |
| `tests.test_simulator` | `test_each_scenario_triggers_its_expected_detections[suspicious_outbound]` | passed |
| `tests.test_simulator` | `test_each_scenario_triggers_its_expected_detections[syn_flood]` | passed |
| `tests.test_simulator` | `test_each_scenario_triggers_its_expected_detections[dns_anomaly]` | passed |
| `tests.test_simulator` | `test_each_scenario_triggers_its_expected_detections[icmp_anomaly]` | passed |
| `tests.test_simulator` | `test_each_scenario_triggers_its_expected_detections[mixed]` | passed |
| `tests.test_simulator` | `test_scenarios_are_reproducible_with_the_same_seed` | passed |
| `tests.test_simulator` | `test_simulation_uses_only_reserved_or_lab_addresses` | passed |
| `tests.test_simulator` | `test_legacy_event_conversion_keeps_original_semantics` | passed |

</details>

## Backend — automated tests under Python 3.12

Command: `docker run python:3.12-slim … python -m pytest`

| Total | Passed | Failed | Skipped | Duration |
|---|---|---|---|---|
| 67 | 67 | 0 | 0 | 33.27 s |

<details><summary>Individual test cases</summary>

| Test module | Test case | Result |
|---|---|---|
| `tests.test_api` | `test_health_and_envelope` | passed |
| `tests.test_api` | `test_unknown_route_returns_structured_404` | passed |
| `tests.test_api` | `test_overview_is_empty_before_any_activity` | passed |
| `tests.test_api` | `test_settings_validation_update_and_reset` | passed |
| `tests.test_api` | `test_live_monitoring_requires_authorisation_and_handles_missing_privileges` | passed |
| `tests.test_api` | `test_invalid_simulation_requests` | passed |
| `tests.test_api` | `test_port_scan_scenario_end_to_end` | passed |
| `tests.test_api` | `test_simulation_conflicts_and_stop` | passed |
| `tests.test_api` | `test_threat_management_workflow_filters_and_csv` | passed |
| `tests.test_api` | `test_devices_events_and_analytics` | passed |
| `tests.test_api` | `test_reports_pdf_and_no_data_case` | passed |
| `tests.test_api` | `test_daily_report_uses_the_operators_local_day` | passed |
| `tests.test_api` | `test_legacy_inject_endpoint_from_localhost` | passed |
| `tests.test_api` | `test_database_reset_requires_typed_confirmation` | passed |
| `tests.test_api` | `test_simulation_reset_only_removes_simulation_data` | passed |
| `tests.test_capture_parser` | `test_tcp_syn_metadata` | passed |
| `tests.test_capture_parser` | `test_payload_is_never_kept` | passed |
| `tests.test_capture_parser` | `test_dns_query_and_nxdomain_response` | passed |
| `tests.test_capture_parser` | `test_icmp_and_icmpv6_echo` | passed |
| `tests.test_capture_parser` | `test_non_ip_frames_are_counted_as_other` | passed |
| `tests.test_capture_parser` | `test_only_safe_filter_presets_exist` | passed |
| `tests.test_capture_parser` | `test_capability_detection_reports_a_reason_when_unavailable` | passed |
| `tests.test_capture_parser` | `test_interface_listing_never_raises` | passed |
| `tests.test_capture_parser` | `test_loopback_duplicates_are_dropped_but_real_repeats_are_kept` | passed |
| `tests.test_database` | `test_schema_initialisation_is_idempotent_and_versioned` | passed |
| `tests.test_detector` | `test_port_scan_fires_exactly_at_threshold_with_evidence` | passed |
| `tests.test_detector` | `test_port_scan_escalates_only_when_intensity_doubles` | passed |
| `tests.test_detector` | `test_port_scan_window_expiry_prevents_false_positive` | passed |
| `tests.test_detector` | `test_server_responses_to_many_ephemeral_ports_are_not_a_scan` | passed |
| `tests.test_detector` | `test_host_sweep_detects_one_port_across_many_hosts` | passed |
| `tests.test_detector` | `test_auth_failures_trigger_brute_force` | passed |
| `tests.test_detector` | `test_repeated_connections_to_login_service_but_not_to_https` | passed |
| `tests.test_detector` | `test_outbound_volume_and_large_flow` | passed |
| `tests.test_detector` | `test_internal_transfers_are_not_exfiltration_indicators` | passed |
| `tests.test_detector` | `test_legacy_transfer_event_large_transfer` | passed |
| `tests.test_detector` | `test_repeated_unusual_destination_only_for_uncommon_ports` | passed |
| `tests.test_detector` | `test_syn_flood_with_incomplete_handshakes` | passed |
| `tests.test_detector` | `test_many_completed_handshakes_are_not_a_flood` | passed |
| `tests.test_detector` | `test_icmp_burst_and_sweep_attribute_requests_not_replies` | passed |
| `tests.test_detector` | `test_dns_long_query_and_unique_subdomains` | passed |
| `tests.test_detector` | `test_dns_query_rate_and_nxdomain` | passed |
| `tests.test_detector` | `test_normal_dns_does_not_alert` | passed |
| `tests.test_detector` | `test_disabled_rule_and_custom_threshold` | passed |
| `tests.test_detector` | `test_original_threat_detector_interface_is_preserved` | passed |
| `tests.test_detector` | `test_topology_only_creates_devices_that_send_traffic` | passed |
| `tests.test_realtime_and_persistence` | `test_websocket_snapshot_sequence_and_live_alerts` | passed |
| `tests.test_realtime_and_persistence` | `test_websocket_rejects_foreign_origins` | passed |
| `tests.test_realtime_and_persistence` | `test_malformed_websocket_messages_are_ignored` | passed |
| `tests.test_realtime_and_persistence` | `test_threat_history_persists_after_restart` | passed |
| `tests.test_scoring` | `test_severity_bands` | passed |
| `tests.test_scoring` | `test_risk_score_is_transparent_sum_of_factors` | passed |
| `tests.test_scoring` | `test_intensity_is_capped_and_score_bounded` | passed |
| `tests.test_scoring` | `test_ip_classifier_directions` | passed |
| `tests.test_scoring` | `test_parent_domain_and_dates` | passed |
| `tests.test_scoring` | `test_csv_formula_injection_is_neutralised` | passed |
| `tests.test_scoring` | `test_pdf_text_escapes_markup_and_unsupported_glyphs` | passed |
| `tests.test_simulator` | `test_normal_background_traffic_raises_no_alerts` | passed |
| `tests.test_simulator` | `test_each_scenario_triggers_its_expected_detections[port_scan]` | passed |
| `tests.test_simulator` | `test_each_scenario_triggers_its_expected_detections[brute_force]` | passed |
| `tests.test_simulator` | `test_each_scenario_triggers_its_expected_detections[suspicious_outbound]` | passed |
| `tests.test_simulator` | `test_each_scenario_triggers_its_expected_detections[syn_flood]` | passed |
| `tests.test_simulator` | `test_each_scenario_triggers_its_expected_detections[dns_anomaly]` | passed |
| `tests.test_simulator` | `test_each_scenario_triggers_its_expected_detections[icmp_anomaly]` | passed |
| `tests.test_simulator` | `test_each_scenario_triggers_its_expected_detections[mixed]` | passed |
| `tests.test_simulator` | `test_scenarios_are_reproducible_with_the_same_seed` | passed |
| `tests.test_simulator` | `test_simulation_uses_only_reserved_or_lab_addresses` | passed |
| `tests.test_simulator` | `test_legacy_event_conversion_keeps_original_semantics` | passed |

</details>

## Frontend — unit tests (Vitest)

Command: `cd frontend && npm test`

| Total | Passed | Failed | Skipped | Duration |
|---|---|---|---|---|
| 88 | 88 | 0 | 0 | 0.29 s |

<details><summary>Individual test cases</summary>

| Test module | Test case | Result |
|---|---|---|
| `src/lib/api.test.js` | `buildQuery > skips empty values and joins arrays` | passed |
| `src/lib/api.test.js` | `parseResponse — envelope handling > unwraps success envelopes with meta` | passed |
| `src/lib/api.test.js` | `parseResponse — envelope handling > throws ApiError with code/message/details from error envelopes` | passed |
| `src/lib/api.test.js` | `parseResponse — envelope handling > maps capture errors with help details` | passed |
| `src/lib/api.test.js` | `parseResponse — envelope handling > handles FastAPI default validation errors` | passed |
| `src/lib/api.test.js` | `parseResponse — envelope handling > treats an empty 5xx (Vite proxy, backend down) as unreachable` | passed |
| `src/lib/api.test.js` | `parseResponse — envelope handling > rejects non-JSON success responses` | passed |
| `src/lib/api.test.js` | `parseResponse — envelope handling > returns raw JSON without an envelope (legacy /health)` | passed |
| `src/lib/api.test.js` | `request > sends JSON bodies and query strings` | passed |
| `src/lib/api.test.js` | `request > wraps network failures as NETWORK_ERROR` | passed |
| `src/lib/api.test.js` | `request > reports a timeout as TIMEOUT` | passed |
| `src/lib/api.test.js` | `request > re-throws caller aborts unchanged` | passed |
| `src/lib/api.test.js` | `helpers > parses Content-Disposition filenames` | passed |
| `src/lib/api.test.js` | `helpers > validates backend URLs` | passed |
| `src/lib/api.test.js` | `helpers > derives the WebSocket URL` | passed |
| `src/lib/format.test.js` | `format helpers > never invents numbers for missing values` | passed |
| `src/lib/format.test.js` | `format helpers > formats integers with separators` | passed |
| `src/lib/format.test.js` | `format helpers > formats compact numbers` | passed |
| `src/lib/format.test.js` | `format helpers > formats bytes in binary units` | passed |
| `src/lib/format.test.js` | `format helpers > formats throughput in decimal bit units` | passed |
| `src/lib/format.test.js` | `format helpers > formats rates` | passed |
| `src/lib/format.test.js` | `format helpers > formats uptime and durations` | passed |
| `src/lib/format.test.js` | `format helpers > formats relative times and parses timestamps` | passed |
| `src/lib/format.test.js` | `format helpers > formats endpoints for IPv4 and IPv6` | passed |
| `src/lib/format.test.js` | `format helpers > humanizes enums, truncates and builds initials` | passed |
| `src/lib/format.test.js` | `format helpers > converts local calendar days to ISO instants for API date filters` | passed |
| `src/lib/format.test.js` | `format helpers > labels distributed alerts without a single source or target` | passed |
| `src/lib/settingsForm.test.js` | `settings drafts > round-trips settings through drafts` | passed |
| `src/lib/settingsForm.test.js` | `settings drafts > validates sections with backend ranges` | passed |
| `src/lib/settingsForm.test.js` | `settings drafts > parses network lists separated by newlines or commas` | passed |
| `src/lib/settingsForm.test.js` | `rule drafts > detects changes, validates params and builds payloads` | passed |
| `src/lib/systemStatus.test.js` | `deriveSystemStatus > is never green when the backend health check fails` | passed |
| `src/lib/systemStatus.test.js` | `deriveSystemStatus > is degraded when the WebSocket is not connected` | passed |
| `src/lib/systemStatus.test.js` | `deriveSystemStatus > is degraded when the database is not ok` | passed |
| `src/lib/systemStatus.test.js` | `deriveSystemStatus > is operational only when health is ok and WebSocket connected` | passed |
| `src/lib/systemStatus.test.js` | `deriveMonitoringMode > shows LIVE only when live.active is true` | passed |
| `src/lib/systemStatus.test.js` | `deriveMonitoringMode > never claims a mode without a live connection` | passed |
| `src/lib/systemStatus.test.js` | `deriveMonitoringMode > shows the running scenario in simulation mode` | passed |
| `src/lib/systemStatus.test.js` | `capture and database health > reports capture capability honestly` | passed |
| `src/lib/systemStatus.test.js` | `capture and database health > reports database health` | passed |
| `src/lib/timeline.test.js` | `bucketAlerts > creates a fixed number of buckets ending at now` | passed |
| `src/lib/timeline.test.js` | `bucketAlerts > counts alerts per severity and tracks the max severity` | passed |
| `src/lib/timeline.test.js` | `bucketAlerts > ignores alerts outside the window and invalid timestamps` | passed |
| `src/lib/topologyLayout.test.js` | `IP ordering > parses IPv4 numerically` | passed |
| `src/lib/topologyLayout.test.js` | `IP ordering > expands IPv6` | passed |
| `src/lib/topologyLayout.test.js` | `IP ordering > sorts numerically, IPv4 before IPv6 before other ids` | passed |
| `src/lib/topologyLayout.test.js` | `computeTopologyLayout > returns an empty map for no nodes` | passed |
| `src/lib/topologyLayout.test.js` | `computeTopologyLayout > assigns tiers by device type and locality` | passed |
| `src/lib/topologyLayout.test.js` | `computeTopologyLayout > places the router at the centre and rings outward by tier` | passed |
| `src/lib/topologyLayout.test.js` | `computeTopologyLayout > is deterministic regardless of input order` | passed |
| `src/lib/topologyLayout.test.js` | `computeTopologyLayout > produces finite, distinct positions and ignores duplicates` | passed |
| `src/lib/topologyLayout.test.js` | `computeTopologyLayout > overflows large tiers onto extra sub-rings without overlap` | passed |
| `src/lib/topologyLayout.test.js` | `computeTopologyLayout > keeps existing nodes in the same ring when a node is added` | passed |
| `src/lib/topologyLayout.test.js` | `computeTopologyLayout > spreads multiple routers/gateways around the centre` | passed |
| `src/lib/validation.test.js` | `validation > validates IP search text` | passed |
| `src/lib/validation.test.js` | `validation > validates date ranges` | passed |
| `src/lib/validation.test.js` | `validation > validates CIDR notation` | passed |
| `src/lib/validation.test.js` | `validation > validates numbers` | passed |
| `src/lib/validation.test.js` | `validation > parses comma lists` | passed |
| `src/store/wsManager.test.js` | `backoffDelay > grows exponentially from 1 s and is capped at 15 s` | passed |
| `src/store/wsManager.test.js` | `backoffDelay > applies bounded jitter` | passed |
| `src/store/wsManager.test.js` | `createWsManager > start() is idempotent (StrictMode double-mount safe)` | passed |
| `src/store/wsManager.test.js` | `createWsManager > connects, applies the snapshot and notifies subscribers` | passed |
| `src/store/wsManager.test.js` | `createWsManager > ignores malformed JSON and unknown messages` | passed |
| `src/store/wsManager.test.js` | `createWsManager > reconnects with exponential back-off after the socket closes` | passed |
| `src/store/wsManager.test.js` | `createWsManager > ignores events from stale sockets` | passed |
| `src/store/wsManager.test.js` | `createWsManager > sends ping every 20 s and reconnects when no message arrives for 35 s` | passed |
| `src/store/wsManager.test.js` | `createWsManager > emits discrete events for new alerts only once per id` | passed |
| `src/store/wsManager.test.js` | `createWsManager > stop() closes the socket and does not reconnect` | passed |
| `src/store/wsReducer.test.js` | `reduceMessage — snapshot > fully resyncs state from a snapshot` | passed |
| `src/store/wsReducer.test.js` | `reduceMessage — snapshot > ignores a snapshot without data` | passed |
| `src/store/wsReducer.test.js` | `reduceMessage — alerts > de-duplicates alerts by id and alert_update replaces the stored alert` | passed |
| `src/store/wsReducer.test.js` | `reduceMessage — alerts > caps the alert buffer` | passed |
| `src/store/wsReducer.test.js` | `reduceMessage — alerts > ignores alerts without an id` | passed |
| `src/store/wsReducer.test.js` | `reduceMessage — robustness > ignores unknown and malformed messages without changing state` | passed |
| `src/store/wsReducer.test.js` | `reduceMessage — robustness > drops duplicate / out-of-order sequence numbers` | passed |
| `src/store/wsReducer.test.js` | `reduceMessage — robustness > accepts a lower seq after reconnect (server restart) because the snapshot resets it` | passed |
| `src/store/wsReducer.test.js` | `reduceMessage — stats, packets, topology > appends stats points per mode and keeps at most LIMITS.series points` | passed |
| `src/store/wsReducer.test.js` | `reduceMessage — stats, packets, topology > ignores out-of-order series points and replaces same-timestamp points` | passed |
| `src/store/wsReducer.test.js` | `reduceMessage — stats, packets, topology > resets the series when a new session starts` | passed |
| `src/store/wsReducer.test.js` | `reduceMessage — stats, packets, topology > keeps a rolling, de-duplicated packet buffer (newest first)` | passed |
| `src/store/wsReducer.test.js` | `reduceMessage — stats, packets, topology > stores topology per mode and annotates edge activity from packet deltas` | passed |
| `src/store/wsReducer.test.js` | `reduceMessage — stats, packets, topology > annotateTopology marks inactive edges with zero activity` | passed |
| `src/store/wsReducer.test.js` | `reduceMessage — stats, packets, topology > adds device_new nodes to the topology once` | passed |
| `src/store/wsReducer.test.js` | `reduceMessage — status, reset, heartbeat > updates monitoring status` | passed |
| `src/store/wsReducer.test.js` | `reduceMessage — status, reset, heartbeat > data_reset SIMULATION clears only simulation data` | passed |
| `src/store/wsReducer.test.js` | `reduceMessage — status, reset, heartbeat > data_reset all clears everything` | passed |
| `src/store/wsReducer.test.js` | `reduceMessage — status, reset, heartbeat > heartbeat updates server uptime` | passed |

</details>

## Frontend build and lint

**npm run build:** ran — last lines:
```
dist/assets/index-WxiNWEem.js                                    31.72 kB │ gzip:  10.62 kB
dist/assets/vendor-IPV9R1uA.js                                  262.19 kB │ gzip:  84.58 kB
dist/assets/charts-BAzKFKV5.js                                  432.23 kB │ gzip: 120.41 kB
dist/assets/three-Duggly0P.js                                   932.38 kB │ gzip: 246.42 kB

✓ built in 1.59s
```

**npm run lint:** ran — last lines:
```
node v24.21.0
(Use `node --trace-deprecation ...` to show where the warning was created)
npm notice run netsentinel-pro-frontend@2.0.0 lint
npm notice run oxlint
Found 0 warnings and 0 errors.
Finished in 176ms on 88 files with 104 rules using 8 threads.
```

## Live passive capture self-test

Result: **PASS** — 479 real packets analysed. Environment: Linux container (python:3.12-slim, root, isolated network namespace, loopback interface).
Command: `python backend/tools/live_capture_selftest.py` (run it on the Windows laptop with Npcap to verify there).

## Browser end-to-end checks

Browser: Headless Chrome (software WebGL) · Viewport: 1600x900 · Started: 2026-11-22T16:25:59Z

| # | Check | Result | Details |
|---|---|---|---|
| 1 | Backend starts and /api/health responds | PASS |  |
| 2 | Frontend dev server responds | PASS |  |
| 3 | Overview loads in IDLE state with real (zero) metrics | PASS | packets_analyzed=0 |
| 4 | WebSocket connects (System health shows Connected) | PASS |  |
| 5 | Threat History page shows an empty state before any data | PASS |  |
| 6 | Device Inventory page shows an empty state before any data | PASS |  |
| 7 | Traffic Analytics page shows an empty state before any data | PASS |  |
| 8 | RUN DEMO SCENARIO starts a SIMULATION session | PASS |  |
| 9 | Top bar shows the SIMULATION mode badge | PASS |  |
| 10 | Dashboard metrics are populated from the running simulation | PASS | packets=2596 alerts=5 |
| 11 | Demo scenario completes and every expected threat type is detected | PASS | {"detected": ["BRUTE_FORCE", "DNS_ANOMALY", "ICMP_ANOMALY", "PORT_SCAN", "SUSPICIOUS_OUTBOUND", "SYN_FLOOD"], "missing": [], "alerts_triggered": 13} |
| 12 | Threat history lists persisted alerts | PASS | rows on page: 13 |
| 13 | Alert detail shows evidence, risk-score breakdown and recommended actions | PASS |  |
| 14 | Acknowledge + investigation note are saved to the database | PASS | status=ACKNOWLEDGED notes=2 |
| 15 | Search by IP filters the threat history | PASS | 5 rows |
| 16 | Device inventory shows inferred device details | PASS |  |
| 17 | Traffic analytics has stored data | PASS | packets=6493 |
| 18 | PDF report is generated from the UI | PASS | reports=1 |
| 19 | Report PDF downloads | PASS | 21495 bytes |
| 20 | CSV export works | PASS | 13 rows |
| 21 | STOP SIMULATION ends the session | PASS |  |
| 22 | Missing capture permission is explained with a simulation fallback | PASS | Packet capture requires root privileges or the CAP_NET_RAW capability. |
| 23 | Dashboard shows the backend as offline when it stops | PASS |  |
| 24 | Dashboard reconnects automatically when the backend returns | PASS |  |
| 25 | Threat history is still there after the backend restart | PASS | alerts=13 |
| 26 | No browser console errors during normal operation | PASS | 0 error(s) |

Browser console errors during normal operation: **0**

Expected browser network errors while the backend was deliberately stopped (disconnection test): 5 (WebSocket handshake failures / 502 from the dev-server proxy; the dashboard showed *Backend offline* and recovered automatically).

## Not verified in this environment

- Windows `.bat` scripts and Npcap capture were not executed (development machine runs Linux); run `RUN_PROJECT.bat` and `backend\tools\live_capture_selftest.py` once on the Windows laptop.
- Node.js 25 was not available here; the frontend was built and tested with the Node.js version recorded in the build log.
