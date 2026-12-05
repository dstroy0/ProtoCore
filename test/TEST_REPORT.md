# Test Report

**Generated:** 2026-12-04 20:24:10
**Command:** `harness.py run` over 390 native envs
**Result:** ✅ 913 passed, 0 failed - 18419s

---

## Summary

| Suite             | Environment                 | Tests | Status | Duration |
| :---------------- | :-------------------------- | ----: | :----: | -------: |
| test_application  | native_application          |   100 |   ✅   |        - |
| test_auth         | native_auth                 |    22 |   ✅   |        - |
| test_coap         | native_coap                 |    58 |   ✅   |        - |
| test_coap         | native_coap_observe         |    66 |   ✅   |        - |
| test_coaps_server | native_coaps_server         |    17 |   ✅   |        - |
| test_coaps_server | native_coaps_server_nostack |    19 |   ✅   |        - |
| test_dispatch     | native_dispatch             |    15 |   ✅   |        - |
| test_file_serving | native_file_serving         |    26 |   ✅   |        - |
| test_forward      | native_forward              |    33 |   ✅   |        - |
| test_multipart    | native_multipart            |    33 |   ✅   |        - |
| test_presentation | native_presentation         |    67 |   ✅   |        - |
| test_sse          | native_sse                  |    50 |   ✅   |        - |
| test_comp         | native_ssh                  |     1 |   ✅   |        - |
| test_zlib         | native_ssh                  |     1 |   ✅   |        - |
| test_inflate      | native_ssh                  |     1 |   ✅   |        - |
| test_client       | native_ssh                  |     2 |   ✅   |        - |
| test_server       | native_ssh                  |    16 |   ✅   |        - |
| test_auth         | native_ssh                  |    46 |   ✅   |        - |
| test_client       | native_ssh_client           |     8 |   ✅   |        - |
| test_auth         | native_ssh_kbdint           |    57 |   ✅   |        - |
| test_transport    | native_transport            |    85 |   ✅   |        - |
| test_web_terminal | native_web_terminal         |    15 |   ✅   |        - |
| test_websocket    | native_websocket            |    84 |   ✅   |        - |
| test_websocket    | native_ws_deflate           |    96 |   ✅   |        - |

---

## test_application - native_application - ✅ 100 passed

<details>
<summary><b>Expand Suite Details</b></summary>

|   # | Test                                                       | Status | Description                                                      |
| --: | :--------------------------------------------------------- | :----: | :--------------------------------------------------------------- |
|   1 | `test_response_headers_that_do_not_fit_are_refused`        |   ✅   |                                                                  |
|   2 | `test_restart_and_stop`                                    |   ✅   |                                                                  |
|   3 | `test_route_registration_variants_table_full`              |   ✅   |                                                                  |
|   4 | `test_send_family_slot_and_conn_gone_guards`               |   ✅   |                                                                  |
|   5 | `test_send_binary_body_with_nul`                           |   ✅   |                                                                  |
|   6 | `test_redirect_response_and_code_normalization`            |   ✅   |                                                                  |
|   7 | `test_request_error_paths_te_method_ws`                    |   ✅   |                                                                  |
|   8 | `test_ws_sse_upgrade_failure_paths`                        |   ✅   |                                                                  |
|   9 | `test_sse_upgrade_pool_exhausted`                          |   ✅   |                                                                  |
|  10 | `test_handler_reads_body`                                  |   ✅   |                                                                  |
|  11 | `test_handler_reads_query_param`                           |   ✅   |                                                                  |
|  12 | `test_handler_reads_header`                                |   ✅   |                                                                  |
|  13 | `test_wildcard_before_exact_wildcard_wins`                 |   ✅   |                                                                  |
|  14 | `test_fn_on_registers_and_dispatches`                      |   ✅   |                                                                  |
|  15 | `test_fn_on_path_copied_null_terminated`                   |   ✅   |                                                                  |
|  16 | `test_fn_on_table_full_extra_routes_dropped`               |   ✅   |                                                                  |
|  17 | `test_fn_on_same_path_different_methods_are_distinct`      |   ✅   |                                                                  |
|  18 | `test_fn_on_not_found_called_when_no_match`                |   ✅   |                                                                  |
|  19 | `test_fn_on_not_found_not_called_when_match_exists`        |   ✅   |                                                                  |
|  20 | `test_fn_set_cors_options_preflight_clears_slot`           |   ✅   |                                                                  |
|  21 | `test_fn_set_cors_empty_string_disables`                   |   ✅   |                                                                  |
|  22 | `test_wrong_method_does_not_match`                         |   ✅   |                                                                  |
|  23 | `test_wrong_path_does_not_match`                           |   ✅   |                                                                  |
|  24 | `test_all_http_methods_dispatched`                         |   ✅   |                                                                  |
|  25 | `test_root_path_matches_exactly`                           |   ✅   |                                                                  |
|  26 | `test_root_path_does_not_match_subpath`                    |   ✅   |                                                                  |
|  27 | `test_wildcard_matches_any_suffix`                         |   ✅   |                                                                  |
|  28 | `test_wildcard_does_not_match_unrelated_prefix`            |   ✅   |                                                                  |
|  29 | `test_exact_route_wins_when_registered_first`              |   ✅   |                                                                  |
|  30 | `test_slot_not_stuck_in_complete_after_handle`             |   ✅   |                                                                  |
|  31 | `test_parse_error_slot_auto_reset`                         |   ✅   |                                                                  |
|  32 | `stress_last_route_dispatched_in_full_table`               |   ✅   |                                                                  |
|  33 | `stress_sequential_requests_no_state_leak`                 |   ✅   |                                                                  |
|  34 | `stress_all_slots_dispatched_simultaneously`               |   ✅   |                                                                  |
|  35 | `stress_wildcard_matches_many_paths`                       |   ✅   |                                                                  |
|  36 | `stress_handle_with_no_complete_slots_is_nop`              |   ✅   |                                                                  |
|  37 | `race_slot_complete_between_handle_calls`                  |   ✅   |                                                                  |
|  38 | `race_conn_freed_after_parse_complete`                     |   ✅   |                                                                  |
|  39 | `race_double_handle_no_double_dispatch`                    |   ✅   |                                                                  |
|  40 | `race_error_and_valid_slot_in_same_handle`                 |   ✅   |                                                                  |
|  41 | `race_callback_manually_resets_slot`                       |   ✅   |                                                                  |
|  42 | `test_uri_too_long_auto_resets_slot`                       |   ✅   |                                                                  |
|  43 | `test_transfer_encoding_chunked_is_501`                    |   ✅   |                                                                  |
|  44 | `test_transfer_encoding_identity_is_501`                   |   ✅   |                                                                  |
|  45 | `test_redirect_emits_location_and_status`                  |   ✅   |                                                                  |
|  46 | `test_redirect_invalid_code_defaults_to_302`               |   ✅   |                                                                  |
|  47 | `test_mime_type_detection`                                 |   ✅   |                                                                  |
|  48 | `test_serve_static_file_and_mime`                          |   ✅   |                                                                  |
|  49 | `test_serve_static_wildcard_and_route_full`                |   ✅   |                                                                  |
|  50 | `test_response_header_cookie_guards`                       |   ✅   |                                                                  |
|  51 | `test_serve_static_index_fallback`                         |   ✅   |                                                                  |
|  52 | `test_serve_static_gzip_when_accepted`                     |   ✅   |                                                                  |
|  53 | `test_serve_static_no_gzip_when_not_accepted`              |   ✅   |                                                                  |
|  54 | `test_serve_static_traversal_not_leaked`                   |   ✅   |                                                                  |
|  55 | `test_serve_static_missing_is_404`                         |   ✅   |                                                                  |
|  56 | `test_serve_static_etag_conditional_get`                   |   ✅   |                                                                  |
|  57 | `test_serve_static_inm_star_list_weak`                     |   ✅   |                                                                  |
|  58 | `test_serve_static_last_modified_conditional_get`          |   ✅   |                                                                  |
|  59 | `test_serve_static_ims_field_comparisons`                  |   ✅   |                                                                  |
|  60 | `test_serve_static_no_timestamp`                           |   ✅   |                                                                  |
|  61 | `test_serve_static_if_modified_since_malformed`            |   ✅   |                                                                  |
|  62 | `test_serve_static_cache_control`                          |   ✅   |                                                                  |
|  63 | `test_request_log_hook_fires`                              |   ✅   |                                                                  |
|  64 | `test_stats_endpoint_emits_json`                           |   ✅   |                                                                  |
|  65 | `test_status_text_reason_phrases`                          |   ✅   |                                                                  |
|  66 | `test_allow_header_lists_methods`                          |   ✅   |                                                                  |
|  67 | `test_listen_and_begin`                                    |   ✅   |                                                                  |
|  68 | `test_begin_port_convenience`                              |   ✅   |                                                                  |
|  69 | `test_ws_send_api`                                         |   ✅   |                                                                  |
|  70 | `test_sse_broadcast_after_upgrade_matches_path`            |   ✅   |                                                                  |
|  71 | `test_sse_send_api`                                        |   ✅   |                                                                  |
|  72 | `test_metrics_emits_prometheus`                            |   ✅   |                                                                  |
|  73 | `test_stats_counters_ignore_sub_200_status`                |   ✅   |                                                                  |
|  74 | `test_response_trailer_cors_block_and_null_disable`        |   ✅   |                                                                  |
|  75 | `test_cache_control_null_clears_header`                    |   ✅   |                                                                  |
|  76 | `test_empty_route_pattern_matches_nothing`                 |   ✅   |                                                                  |
|  77 | `test_path_param_capture_limits`                           |   ✅   |                                                                  |
|  78 | `test_path_param_segment_mismatches`                       |   ✅   |                                                                  |
|  79 | `test_worker_owner_filter_skips_foreign_slot`              |   ✅   |                                                                  |
|  80 | `test_slot_poll_requires_registered_handler_with_poll`     |   ✅   |                                                                  |
|  81 | `test_entity_too_large_auto_413`                           |   ✅   |                                                                  |
|  82 | `test_allow_header_dedupes_repeated_method`                |   ✅   |                                                                  |
|  83 | `test_error_close_head_and_dead_connection`                |   ✅   |                                                                  |
|  84 | `test_transfer_encoding_on_semantic_ingress_is_501`        |   ✅   |                                                                  |
|  85 | `test_static_mount_rejects_non_get_methods`                |   ✅   |                                                                  |
|  86 | `test_send_null_payload_and_slot_bounds`                   |   ✅   |                                                                  |
|  87 | `test_send_body_framing_paths`                             |   ✅   |                                                                  |
|  88 | `test_send_empty_and_redirect_dead_connection_guards`      |   ✅   |                                                                  |
|  89 | `test_send_template_placeholder_edges`                     |   ✅   |                                                                  |
|  90 | `test_send_chunked_without_source`                         |   ✅   |                                                                  |
|  91 | `test_chunked_pump_small_window_and_connection_lost`       |   ✅   | The head of this response, measured on one whole exchange of it. |
|  92 | `test_response_header_null_value_empty_attrs_and_overflow` |   ✅   |                                                                  |
|  93 | `test_mime_type_extension_edges`                           |   ✅   |                                                                  |
|  94 | `test_ws_upgrade_without_connect_handler`                  |   ✅   |                                                                  |
|  95 | `test_ws_dispatch_without_message_or_close_handler`        |   ✅   |                                                                  |
|  96 | `test_ws_upgrade_handshake_gate`                           |   ✅   |                                                                  |
|  97 | `test_ws_send_api_inactive_error_state_and_dead_slot`      |   ✅   |                                                                  |
|  98 | `test_upgrade_entry_points_on_dead_slot`                   |   ✅   |                                                                  |
|  99 | `test_sse_upgrade_fires_connect_handler`                   |   ✅   |                                                                  |
| 100 | `test_sse_send_on_dead_slot_writes_nothing`                |   ✅   |                                                                  |

</details>

---

## test_auth - native_auth - ✅ 22 passed

<details>
<summary><b>Expand Suite Details</b></summary>

|   # | Test                                                   | Status | Description |
| --: | :----------------------------------------------------- | :----: | :---------- |
|   1 | `test_unprotected_route_fires_handler`                 |   ✅   |             |
|   2 | `test_protected_route_no_header_returns_401`           |   ✅   |             |
|   3 | `test_protected_route_wrong_password_returns_401`      |   ✅   |             |
|   4 | `test_protected_route_wrong_username_returns_401`      |   ✅   |             |
|   5 | `test_protected_route_valid_credentials_fires_handler` |   ✅   |             |
|   6 | `test_401_includes_www_authenticate_header`            |   ✅   |             |
|   7 | `test_non_basic_scheme_returns_401`                    |   ✅   |             |
|   8 | `test_credentials_without_colon_returns_401`           |   ✅   |             |
|   9 | `test_protected_and_unprotected_routes_coexist`        |   ✅   |             |
|  10 | `test_auth_route_returns_404_for_wrong_path`           |   ✅   |             |
|  11 | `test_auth_checked_per_method`                         |   ✅   |             |
|  12 | `test_basic_auth_same_length_wrong_credentials`        |   ✅   |             |
|  13 | `test_basic_auth_invalid_base64_rejected`              |   ✅   |             |
|  14 | `test_unauth_challenge_cors_and_head`                  |   ✅   |             |
|  15 | `test_unauth_challenge_on_dead_connection`             |   ✅   |             |
|  16 | `test_digest_field_parser_boundaries`                  |   ✅   |             |
|  17 | `test_digest_token_values_and_truncation`              |   ✅   |             |
|  18 | `test_digest_nonce_shape_and_mac`                      |   ✅   |             |
|  19 | `test_digest_missing_field_rejected`                   |   ✅   |             |
|  20 | `test_digest_uri_includes_query_string`                |   ✅   |             |
|  21 | `stress_auth_50_valid_requests`                        |   ✅   |             |
|  22 | `stress_auth_50_invalid_requests`                      |   ✅   |             |

</details>

---

## test_coap - native_coap - ✅ 58 passed

<details>
<summary><b>Expand Suite Details</b></summary>

|   # | Test                                                  | Status | Description                                                                                                                                                                                                 |
| --: | :---------------------------------------------------- | :----: | :---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
|   1 | `test_response_option_capacity_stop`                  |   ✅   |                                                                                                                                                                                                             |
|   2 | `test_coap_udp_handler_basic`                         |   ✅   |                                                                                                                                                                                                             |
|   3 | `test_non_confirmable_malformed_is_silent`            |   ✅   |                                                                                                                                                                                                             |
|   4 | `test_response_code_as_request_is_method_not_allowed` |   ✅   |                                                                                                                                                                                                             |
|   5 | `test_block1_ignored_on_get`                          |   ✅   |                                                                                                                                                                                                             |
|   6 | `test_block1_block_size_change_is_incomplete`         |   ✅   |                                                                                                                                                                                                             |
|   7 | `test_block1_empty_intermediate_block`                |   ✅   |                                                                                                                                                                                                             |
|   8 | `test_error_response_carries_no_observe_or_block2`    |   ✅   |                                                                                                                                                                                                             |
|   9 | `test_block2_offset_at_end_of_representation`         |   ✅   |                                                                                                                                                                                                             |
|  10 | `test_block2_on_empty_success_body`                   |   ✅   |                                                                                                                                                                                                             |
|  11 | `test_add_resource_limits`                            |   ✅   |                                                                                                                                                                                                             |
|  12 | `test_short_and_truncated_token`                      |   ✅   |                                                                                                                                                                                                             |
|  13 | `test_malformed_options_bad_request`                  |   ✅   |                                                                                                                                                                                                             |
|  14 | `test_extended_delta_and_length_ignored`              |   ✅   |                                                                                                                                                                                                             |
|  15 | `test_oversized_path_and_query`                       |   ✅   |                                                                                                                                                                                                             |
|  16 | `test_block_option_too_wide`                          |   ✅   |                                                                                                                                                                                                             |
|  17 | `test_block1_reserved_szx`                            |   ✅   | RFC 7959 sec 2.2: a reserved SZX of 7 "MUST lead to a 4.00 Bad Request response code upon reception in a request".                                                                                          |
|  18 | `test_block1_continue_no_space`                       |   ✅   |                                                                                                                                                                                                             |
|  19 | `test_response_payload_clamped`                       |   ✅   |                                                                                                                                                                                                             |
|  20 | `test_response_buffer_too_small`                      |   ✅   |                                                                                                                                                                                                             |
|  21 | `test_well_known_core_truncates`                      |   ✅   |                                                                                                                                                                                                             |
|  22 | `test_observe_large_seq_encoding`                     |   ✅   |                                                                                                                                                                                                             |
|  23 | `test_block2_explicit_paging`                         |   ✅   |                                                                                                                                                                                                             |
|  24 | `test_block2_auto_when_large`                         |   ✅   |                                                                                                                                                                                                             |
|  25 | `test_block2_szx_clamped`                             |   ✅   |                                                                                                                                                                                                             |
|  26 | `test_block2_absent_for_small`                        |   ✅   |                                                                                                                                                                                                             |
|  27 | `test_block2_out_of_range`                            |   ✅   |                                                                                                                                                                                                             |
|  28 | `test_block2_reserved_szx`                            |   ✅   | RFC 7959 sec 2.2: "The value 7 for SZX (which would indicate a block size of 2048) is reserved, i.e., MUST NOT be sent and MUST lead to a 4.00 Bad Request response code upon reception in a request." B... |
|  29 | `test_block1_upload_two_blocks`                       |   ✅   |                                                                                                                                                                                                             |
|  30 | `test_block1_out_of_order`                            |   ✅   |                                                                                                                                                                                                             |
|  31 | `test_block1_too_large`                               |   ✅   |                                                                                                                                                                                                             |
|  32 | `test_observe_option_in_response`                     |   ✅   |                                                                                                                                                                                                             |
|  33 | `test_response_option_overflows_buffer`               |   ✅   |                                                                                                                                                                                                             |
|  34 | `test_no_observe_option_when_seq_negative`            |   ✅   |                                                                                                                                                                                                             |
|  35 | `test_get_content`                                    |   ✅   |                                                                                                                                                                                                             |
|  36 | `test_not_found`                                      |   ✅   |                                                                                                                                                                                                             |
|  37 | `test_method_not_allowed`                             |   ✅   |                                                                                                                                                                                                             |
|  38 | `test_non_request_type`                               |   ✅   |                                                                                                                                                                                                             |
|  39 | `test_put_with_payload`                               |   ✅   |                                                                                                                                                                                                             |
|  40 | `test_multi_segment_path`                             |   ✅   |                                                                                                                                                                                                             |
|  41 | `test_uri_query`                                      |   ✅   |                                                                                                                                                                                                             |
|  42 | `test_empty_con_ping_rst`                             |   ✅   |                                                                                                                                                                                                             |
|  43 | `test_bad_version_rst`                                |   ✅   |                                                                                                                                                                                                             |
|  44 | `test_delete`                                         |   ✅   |                                                                                                                                                                                                             |
|  45 | `test_token_8_bytes`                                  |   ✅   |                                                                                                                                                                                                             |
|  46 | `test_extended_option_length`                         |   ✅   |                                                                                                                                                                                                             |
|  47 | `test_ack_ignored`                                    |   ✅   |                                                                                                                                                                                                             |
|  48 | `test_root_path`                                      |   ✅   |                                                                                                                                                                                                             |
|  49 | `test_unknown_method_not_allowed`                     |   ✅   |                                                                                                                                                                                                             |
|  50 | `test_unknown_critical_option_bad_option`             |   ✅   |                                                                                                                                                                                                             |
|  51 | `test_well_known_core_discovery`                      |   ✅   |                                                                                                                                                                                                             |
|  52 | `test_well_known_core_rejects_post`                   |   ✅   |                                                                                                                                                                                                             |
|  53 | `test_dedup_store_lookup_roundtrip`                   |   ✅   |                                                                                                                                                                                                             |
|  54 | `test_dedup_full_address_keying`                      |   ✅   |                                                                                                                                                                                                             |
|  55 | `test_dedup_expiry`                                   |   ✅   |                                                                                                                                                                                                             |
|  56 | `test_dedup_too_large_not_cached`                     |   ✅   |                                                                                                                                                                                                             |
|  57 | `test_dedup_eviction_and_update`                      |   ✅   |                                                                                                                                                                                                             |
|  58 | `test_dedup_handler_replays_without_rerunning`        |   ✅   |                                                                                                                                                                                                             |

</details>

---

## test_coap - native_coap_observe - ✅ 66 passed

<details>
<summary><b>Expand Suite Details</b></summary>

|   # | Test                                                  | Status | Description                                                                                                                                                                                                 |
| --: | :---------------------------------------------------- | :----: | :---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
|   1 | `test_response_option_capacity_stop`                  |   ✅   |                                                                                                                                                                                                             |
|   2 | `test_coap_udp_handler_basic`                         |   ✅   |                                                                                                                                                                                                             |
|   3 | `test_coap_observe_over_udp`                          |   ✅   | The link is down, and the stack refuses the send.                                                                                                                                                           |
|   4 | `test_coap_observe_registry_full`                     |   ✅   |                                                                                                                                                                                                             |
|   5 | `test_coap_observe_registry_key_fields`               |   ✅   |                                                                                                                                                                                                             |
|   6 | `test_coap_observe_zero_length_token`                 |   ✅   |                                                                                                                                                                                                             |
|   7 | `test_coap_observe_targeted_removal`                  |   ✅   |                                                                                                                                                                                                             |
|   8 | `test_coap_notify_clamps_oversized_body`              |   ✅   |                                                                                                                                                                                                             |
|   9 | `test_coap_observe_on_discovery_is_not_registered`    |   ✅   |                                                                                                                                                                                                             |
|  10 | `test_coap_udp_edge_datagrams`                        |   ✅   |                                                                                                                                                                                                             |
|  11 | `test_non_confirmable_malformed_is_silent`            |   ✅   |                                                                                                                                                                                                             |
|  12 | `test_response_code_as_request_is_method_not_allowed` |   ✅   |                                                                                                                                                                                                             |
|  13 | `test_block1_ignored_on_get`                          |   ✅   |                                                                                                                                                                                                             |
|  14 | `test_block1_block_size_change_is_incomplete`         |   ✅   |                                                                                                                                                                                                             |
|  15 | `test_block1_empty_intermediate_block`                |   ✅   |                                                                                                                                                                                                             |
|  16 | `test_error_response_carries_no_observe_or_block2`    |   ✅   |                                                                                                                                                                                                             |
|  17 | `test_block2_offset_at_end_of_representation`         |   ✅   |                                                                                                                                                                                                             |
|  18 | `test_block2_on_empty_success_body`                   |   ✅   |                                                                                                                                                                                                             |
|  19 | `test_add_resource_limits`                            |   ✅   |                                                                                                                                                                                                             |
|  20 | `test_short_and_truncated_token`                      |   ✅   |                                                                                                                                                                                                             |
|  21 | `test_malformed_options_bad_request`                  |   ✅   |                                                                                                                                                                                                             |
|  22 | `test_extended_delta_and_length_ignored`              |   ✅   |                                                                                                                                                                                                             |
|  23 | `test_oversized_path_and_query`                       |   ✅   |                                                                                                                                                                                                             |
|  24 | `test_block_option_too_wide`                          |   ✅   |                                                                                                                                                                                                             |
|  25 | `test_block1_reserved_szx`                            |   ✅   | RFC 7959 sec 2.2: a reserved SZX of 7 "MUST lead to a 4.00 Bad Request response code upon reception in a request".                                                                                          |
|  26 | `test_block1_continue_no_space`                       |   ✅   |                                                                                                                                                                                                             |
|  27 | `test_response_payload_clamped`                       |   ✅   |                                                                                                                                                                                                             |
|  28 | `test_response_buffer_too_small`                      |   ✅   |                                                                                                                                                                                                             |
|  29 | `test_well_known_core_truncates`                      |   ✅   |                                                                                                                                                                                                             |
|  30 | `test_observe_large_seq_encoding`                     |   ✅   |                                                                                                                                                                                                             |
|  31 | `test_block2_explicit_paging`                         |   ✅   |                                                                                                                                                                                                             |
|  32 | `test_block2_auto_when_large`                         |   ✅   |                                                                                                                                                                                                             |
|  33 | `test_block2_szx_clamped`                             |   ✅   |                                                                                                                                                                                                             |
|  34 | `test_block2_absent_for_small`                        |   ✅   |                                                                                                                                                                                                             |
|  35 | `test_block2_out_of_range`                            |   ✅   |                                                                                                                                                                                                             |
|  36 | `test_block2_reserved_szx`                            |   ✅   | RFC 7959 sec 2.2: "The value 7 for SZX (which would indicate a block size of 2048) is reserved, i.e., MUST NOT be sent and MUST lead to a 4.00 Bad Request response code upon reception in a request." B... |
|  37 | `test_block1_upload_two_blocks`                       |   ✅   |                                                                                                                                                                                                             |
|  38 | `test_block1_out_of_order`                            |   ✅   |                                                                                                                                                                                                             |
|  39 | `test_block1_too_large`                               |   ✅   |                                                                                                                                                                                                             |
|  40 | `test_observe_option_in_response`                     |   ✅   |                                                                                                                                                                                                             |
|  41 | `test_response_option_overflows_buffer`               |   ✅   |                                                                                                                                                                                                             |
|  42 | `test_no_observe_option_when_seq_negative`            |   ✅   |                                                                                                                                                                                                             |
|  43 | `test_get_content`                                    |   ✅   |                                                                                                                                                                                                             |
|  44 | `test_not_found`                                      |   ✅   |                                                                                                                                                                                                             |
|  45 | `test_method_not_allowed`                             |   ✅   |                                                                                                                                                                                                             |
|  46 | `test_non_request_type`                               |   ✅   |                                                                                                                                                                                                             |
|  47 | `test_put_with_payload`                               |   ✅   |                                                                                                                                                                                                             |
|  48 | `test_multi_segment_path`                             |   ✅   |                                                                                                                                                                                                             |
|  49 | `test_uri_query`                                      |   ✅   |                                                                                                                                                                                                             |
|  50 | `test_empty_con_ping_rst`                             |   ✅   |                                                                                                                                                                                                             |
|  51 | `test_bad_version_rst`                                |   ✅   |                                                                                                                                                                                                             |
|  52 | `test_delete`                                         |   ✅   |                                                                                                                                                                                                             |
|  53 | `test_token_8_bytes`                                  |   ✅   |                                                                                                                                                                                                             |
|  54 | `test_extended_option_length`                         |   ✅   |                                                                                                                                                                                                             |
|  55 | `test_ack_ignored`                                    |   ✅   |                                                                                                                                                                                                             |
|  56 | `test_root_path`                                      |   ✅   |                                                                                                                                                                                                             |
|  57 | `test_unknown_method_not_allowed`                     |   ✅   |                                                                                                                                                                                                             |
|  58 | `test_unknown_critical_option_bad_option`             |   ✅   |                                                                                                                                                                                                             |
|  59 | `test_well_known_core_discovery`                      |   ✅   |                                                                                                                                                                                                             |
|  60 | `test_well_known_core_rejects_post`                   |   ✅   |                                                                                                                                                                                                             |
|  61 | `test_dedup_store_lookup_roundtrip`                   |   ✅   |                                                                                                                                                                                                             |
|  62 | `test_dedup_full_address_keying`                      |   ✅   |                                                                                                                                                                                                             |
|  63 | `test_dedup_expiry`                                   |   ✅   |                                                                                                                                                                                                             |
|  64 | `test_dedup_too_large_not_cached`                     |   ✅   |                                                                                                                                                                                                             |
|  65 | `test_dedup_eviction_and_update`                      |   ✅   |                                                                                                                                                                                                             |
|  66 | `test_dedup_handler_replays_without_rerunning`        |   ✅   |                                                                                                                                                                                                             |

</details>

---

## test_coaps_server - native_coaps_server - ✅ 17 passed

<details>
<summary><b>Expand Suite Details</b></summary>

|   # | Test                                           | Status | Description |
| --: | :--------------------------------------------- | :----: | :---------- |
|   1 | `test_server_single_peer`                      |   ✅   |             |
|   2 | `test_two_peers_routing`                       |   ✅   |             |
|   3 | `test_idle_reap`                               |   ✅   |             |
|   4 | `test_pto_retransmit_driven_by_poll`           |   ✅   |             |
|   5 | `test_cid_address_migration`                   |   ✅   |             |
|   6 | `test_begin_rejects_invalid_cfg`               |   ✅   |             |
|   7 | `test_poll_when_stopped`                       |   ✅   |             |
|   8 | `test_a_zero_length_datagram_is_dropped`       |   ✅   |             |
|   9 | `test_fatal_handshake_frees_slot`              |   ✅   |             |
|  10 | `test_pool_full_rejects_new_peer`              |   ✅   |             |
|  11 | `test_pto_ceiling_frees_slot`                  |   ✅   |             |
|  12 | `test_unknown_cid_dropped`                     |   ✅   |             |
|  13 | `test_a_refused_send_keeps_the_slot`           |   ✅   |             |
|  14 | `test_slot_lookup_same_port_different_ip`      |   ✅   |             |
|  15 | `test_slot_by_cid_skips_and_bounds`            |   ✅   |             |
|  16 | `test_cid_no_migration_when_address_unchanged` |   ✅   |             |
|  17 | `test_cid_migration_same_port_different_ip`    |   ✅   |             |

</details>

---

## test_coaps_server - native_coaps_server_nostack - ✅ 19 passed

<details>
<summary><b>Expand Suite Details</b></summary>

|   # | Test                                           | Status | Description |
| --: | :--------------------------------------------- | :----: | :---------- |
|   1 | `test_server_single_peer`                      |   ✅   |             |
|   2 | `test_two_peers_routing`                       |   ✅   |             |
|   3 | `test_idle_reap`                               |   ✅   |             |
|   4 | `test_pto_retransmit_driven_by_poll`           |   ✅   |             |
|   5 | `test_cid_address_migration`                   |   ✅   |             |
|   6 | `test_begin_rejects_invalid_cfg`               |   ✅   |             |
|   7 | `test_poll_when_stopped`                       |   ✅   |             |
|   8 | `test_ingest_rejects_bad_len`                  |   ✅   |             |
|   9 | `test_ingest_ring_full`                        |   ✅   |             |
|  10 | `test_ingest_addr_copy_edges`                  |   ✅   |             |
|  11 | `test_malformed_peer_addr`                     |   ✅   |             |
|  12 | `test_fatal_handshake_frees_slot`              |   ✅   |             |
|  13 | `test_pool_full_rejects_new_peer`              |   ✅   |             |
|  14 | `test_pto_ceiling_frees_slot`                  |   ✅   |             |
|  15 | `test_unknown_cid_dropped`                     |   ✅   |             |
|  16 | `test_slot_lookup_same_port_different_ip`      |   ✅   |             |
|  17 | `test_slot_by_cid_skips_and_bounds`            |   ✅   |             |
|  18 | `test_cid_no_migration_when_address_unchanged` |   ✅   |             |
|  19 | `test_cid_migration_same_port_different_ip`    |   ✅   |             |

</details>

---

## test_dispatch - native_dispatch - ✅ 15 passed

<details>
<summary><b>Expand Suite Details</b></summary>

|   # | Test                                                     | Status | Description              |
| --: | :------------------------------------------------------- | :----: | :----------------------- |
|   1 | `test_method_mismatch_returns_405`                       |   ✅   |                          |
|   2 | `test_405_includes_allow_header`                         |   ✅   |                          |
|   3 | `test_405_allow_lists_all_methods_for_path`              |   ✅   |                          |
|   4 | `test_unknown_path_still_404_not_405`                    |   ✅   |                          |
|   5 | `test_unknown_method_returns_501`                        |   ✅   |                          |
|   6 | `test_unknown_method_not_treated_as_get`                 |   ✅   |                          |
|   7 | `test_head_runs_get_handler_without_body`                |   ✅   |                          |
|   8 | `test_get_route_advertises_head_in_allow`                |   ✅   |                          |
|   9 | `test_head_on_post_only_route_405`                       |   ✅   |                          |
|  10 | `test_http_parse_skips_ws_upgraded_slot`                 |   ✅   |                          |
|  11 | `test_correct_method_still_dispatches`                   |   ✅   |                          |
|  12 | `test_slowloris_incomplete_request_reaped_past_deadline` |   ✅   | Only entry 0 takes part. |
|  13 | `test_incomplete_request_survives_before_deadline`       |   ✅   |                          |
|  14 | `test_completed_slow_request_not_reaped`                 |   ✅   |                          |
|  15 | `test_streaming_body_upload_not_reaped_past_deadline`    |   ✅   |                          |

</details>

---

## test_file_serving - native_file_serving - ✅ 26 passed

<details>
<summary><b>Expand Suite Details</b></summary>

|   # | Test                                                  | Status | Description                                                                             |
| --: | :---------------------------------------------------- | :----: | :-------------------------------------------------------------------------------------- |
|   1 | `test_missing_file_returns_404`                       |   ✅   |                                                                                         |
|   2 | `test_existing_file_returns_200`                      |   ✅   |                                                                                         |
|   3 | `test_response_includes_content_type_html`            |   ✅   |                                                                                         |
|   4 | `test_response_includes_content_type_js`              |   ✅   |                                                                                         |
|   5 | `test_content_length_matches_file_size`               |   ✅   |                                                                                         |
|   6 | `test_file_body_is_sent`                              |   ✅   |                                                                                         |
|   7 | `test_empty_file_returns_200_with_zero_length`        |   ✅   |                                                                                         |
|   8 | `test_large_file_body_fully_sent`                     |   ✅   | The body is larger than the send storage of the stack, and goes out over several polls. |
|   9 | `test_serve_file_does_not_affect_other_routes`        |   ✅   |                                                                                         |
|  10 | `test_multiple_content_types`                         |   ✅   |                                                                                         |
|  11 | `test_serve_static_root_join_variants`                |   ✅   |                                                                                         |
|  12 | `test_serve_static_empty_prefix_mount`                |   ✅   |                                                                                         |
|  13 | `test_serve_static_directory_and_overlong_path`       |   ✅   |                                                                                         |
|  14 | `test_serve_static_gzip_negotiation_misses`           |   ✅   |                                                                                         |
|  15 | `test_serve_static_head_and_cors_headers`             |   ✅   |                                                                                         |
|  16 | `test_serve_static_inm_non_matching_forms`            |   ✅   |                                                                                         |
|  17 | `test_file_send_pump_connection_lost_midtransfer`     |   ✅   | The body is larger than the send storage of the stack.                                  |
|  18 | `test_inm_leading_ows_still_matches`                  |   ✅   |                                                                                         |
|  19 | `test_inm_list_separators_reach_later_tag`            |   ✅   |                                                                                         |
|  20 | `test_conditional_304_carries_cors_block`             |   ✅   |                                                                                         |
|  21 | `test_serve_static_overlong_prefix_registers_nothing` |   ✅   |                                                                                         |
|  22 | `test_serve_static_param_mount_shorter_than_pattern`  |   ✅   |                                                                                         |
|  23 | `test_serve_static_trailing_slash_root_bare_prefix`   |   ✅   |                                                                                         |
|  24 | `test_serve_static_joined_path_overflow_is_404`       |   ✅   |                                                                                         |
|  25 | `stress_serve_file_50_requests`                       |   ✅   |                                                                                         |
|  26 | `stress_alternate_missing_and_found`                  |   ✅   |                                                                                         |

</details>

---

## test_forward - native_forward - ✅ 33 passed

<details>
<summary><b>Expand Suite Details</b></summary>

|   # | Test                                          | Status | Description                                                                          |
| --: | :-------------------------------------------- | :----: | :----------------------------------------------------------------------------------- |
|   1 | `test_default_deny`                           |   ✅   |                                                                                      |
|   2 | `test_allow_forwards`                         |   ✅   |                                                                                      |
|   3 | `test_no_self_forward`                        |   ✅   |                                                                                      |
|   4 | `test_deny_wins_over_allow`                   |   ✅   |                                                                                      |
|   5 | `test_multi_destination_fanout`               |   ✅   |                                                                                      |
|   6 | `test_rate_cap_drops_then_reopens`            |   ✅   |                                                                                      |
|   7 | `test_send_failure_counted`                   |   ✅   |                                                                                      |
|   8 | `test_add_if_validation_and_table_full`       |   ✅   |                                                                                      |
|   9 | `test_add_rule_table_full`                    |   ✅   |                                                                                      |
|  10 | `test_unregistered_destination_is_inert`      |   ✅   |                                                                                      |
|  11 | `test_rule_with_mismatched_src_is_ignored`    |   ✅   |                                                                                      |
|  12 | `test_duplicate_allow_rule_first_one_governs` |   ✅   |                                                                                      |
|  13 | `test_get_stats_null_pointer_is_noop`         |   ✅   | Reading the counters reports them and does not disturb them: the second read agrees. |
|  14 | `test_acl_deny_by_byte_pattern`               |   ✅   |                                                                                      |
|  15 | `test_acl_allowlist_default_deny`             |   ✅   |                                                                                      |
|  16 | `test_acl_first_match_wins`                   |   ✅   |                                                                                      |
|  17 | `test_acl_src_any_content_wildcard`           |   ✅   |                                                                                      |
|  18 | `test_acl_entry_src_mismatch_falls_through`   |   ✅   |                                                                                      |
|  19 | `test_acl_short_frame_skips_entry`            |   ✅   |                                                                                      |
|  20 | `test_acl_add_validation_and_table_full`      |   ✅   |                                                                                      |
|  21 | `test_acl_add_null_pointer_validation`        |   ✅   |                                                                                      |
|  22 | `test_route_selects_egress_and_falls_through` |   ✅   |                                                                                      |
|  23 | `test_route_never_reflects_to_source`         |   ✅   |                                                                                      |
|  24 | `test_route_unregistered_egress_fail_closed`  |   ✅   |                                                                                      |
|  25 | `test_route_src_specific_filters_by_source`   |   ✅   |                                                                                      |
|  26 | `test_route_send_failure_counted`             |   ✅   |                                                                                      |
|  27 | `test_route_rate_cap`                         |   ✅   |                                                                                      |
|  28 | `test_route_default_any_content`              |   ✅   |                                                                                      |
|  29 | `test_route_first_match_wins`                 |   ✅   |                                                                                      |
|  30 | `test_route_add_validation_and_table_full`    |   ✅   |                                                                                      |
|  31 | `test_inspect_pass_and_drop`                  |   ✅   |                                                                                      |
|  32 | `test_inspect_runs_after_acl`                 |   ✅   |                                                                                      |
|  33 | `test_inspect_cleared_by_null`                |   ✅   |                                                                                      |

</details>

---

## test_multipart - native_multipart - ✅ 33 passed

<details>
<summary><b>Expand Suite Details</b></summary>

|   # | Test                                             | Status | Description |
| --: | :----------------------------------------------- | :----: | :---------- |
|   1 | `test_no_content_type_returns_false`             |   ✅   |             |
|   2 | `test_no_boundary_in_content_type_returns_false` |   ✅   |             |
|   3 | `test_body_missing_delimiter_returns_false`      |   ✅   |             |
|   4 | `test_single_text_field_parsed`                  |   ✅   |             |
|   5 | `test_two_text_fields_parsed`                    |   ✅   |             |
|   6 | `test_three_text_fields_parsed`                  |   ✅   |             |
|   7 | `test_file_upload_part`                          |   ✅   |             |
|   8 | `test_file_upload_with_text_field`               |   ✅   |             |
|   9 | `test_get_field_found`                           |   ✅   |             |
|  10 | `test_get_field_not_found_returns_null`          |   ✅   |             |
|  11 | `test_get_field_multiple_fields`                 |   ✅   |             |
|  12 | `test_data_len_is_correct`                       |   ✅   |             |
|  13 | `test_max_parts_captured`                        |   ✅   |             |
|  14 | `test_empty_field_value`                         |   ✅   |             |
|  15 | `test_part_without_filename_has_null_filename`   |   ✅   |             |
|  16 | `test_part_without_content_type_has_null_type`   |   ✅   |             |
|  17 | `test_long_boundary_string`                      |   ✅   |             |
|  18 | `stress_parse_100_requests`                      |   ✅   |             |
|  19 | `stress_get_field_100_lookups`                   |   ✅   |             |
|  20 | `test_binary_part_not_truncated`                 |   ✅   |             |
|  21 | `test_quoted_boundary`                           |   ✅   |             |
|  22 | `test_empty_boundary_returns_false`              |   ✅   |             |
|  23 | `test_malformed_disposition_values`              |   ✅   |             |
|  24 | `test_body_shorter_than_delimiter`               |   ✅   |             |
|  25 | `test_truncated_part_fails_closed`               |   ✅   |             |
|  26 | `test_boundary_stops_at_semicolon_or_space`      |   ✅   |             |
|  27 | `test_empty_multipart_body_has_no_parts`         |   ✅   |             |
|  28 | `test_lone_cr_after_delimiter_fails_closed`      |   ✅   |             |
|  29 | `test_unrecognized_header_line_yields_null_name` |   ✅   |             |
|  30 | `test_part_data_ends_exactly_at_buffer_end`      |   ✅   |             |
|  31 | `test_content_disposition_no_space_after_colon`  |   ✅   |             |
|  32 | `test_delimiter_with_nothing_after_it`           |   ✅   |             |
|  33 | `test_lone_cr_after_data_delimiter_fails_closed` |   ✅   |             |

</details>

---

## test_presentation - native_presentation - ✅ 67 passed

<details>
<summary><b>Expand Suite Details</b></summary>

|   # | Test                                                 | Status | Description |
| --: | :--------------------------------------------------- | :----: | :---------- |
|   1 | `test_fn_reset_sets_parse_state_to_method`           |   ✅   |             |
|   2 | `test_fn_reset_sets_slot_id`                         |   ✅   |             |
|   3 | `test_fn_reset_clears_method`                        |   ✅   |             |
|   4 | `test_fn_reset_clears_path_and_idx`                  |   ✅   |             |
|   5 | `test_fn_reset_clears_query_raw_and_params`          |   ✅   |             |
|   6 | `test_fn_reset_clears_all_header_slots`              |   ✅   |             |
|   7 | `test_fn_reset_clears_body_fields`                   |   ✅   |             |
|   8 | `test_fn_reset_out_of_range_is_nop`                  |   ✅   |             |
|   9 | `test_fn_reset_is_idempotent`                        |   ✅   |             |
|  10 | `test_fn_conn_open_out_of_range_is_nop`              |   ✅   |             |
|  11 | `test_fn_parse_out_of_range_is_nop`                  |   ✅   |             |
|  12 | `test_fn_poll_trampoline_noop_before_install`        |   ✅   |             |
|  13 | `test_fn_poll_trampoline_calls_installed_fn`         |   ✅   |             |
|  14 | `test_fn_get_header_null_when_no_headers`            |   ✅   |             |
|  15 | `test_fn_get_header_finds_single_header`             |   ✅   |             |
|  16 | `test_fn_get_header_finds_first_of_many`             |   ✅   |             |
|  17 | `test_fn_get_header_finds_middle_of_many`            |   ✅   |             |
|  18 | `test_fn_get_header_finds_last_of_many`              |   ✅   |             |
|  19 | `test_fn_get_header_case_insensitive_lowercase`      |   ✅   |             |
|  20 | `test_fn_get_header_case_insensitive_uppercase`      |   ✅   |             |
|  21 | `test_fn_get_header_returns_null_for_absent_key`     |   ✅   |             |
|  22 | `test_fn_get_header_does_not_bleed_across_slots`     |   ✅   |             |
|  23 | `test_fn_get_query_null_when_no_params`              |   ✅   |             |
|  24 | `test_fn_get_query_finds_single_param`               |   ✅   |             |
|  25 | `test_fn_get_query_finds_first_param`                |   ✅   |             |
|  26 | `test_fn_get_query_finds_middle_param`               |   ✅   |             |
|  27 | `test_fn_get_query_finds_last_param`                 |   ✅   |             |
|  28 | `test_fn_get_query_returns_null_for_absent_key`      |   ✅   |             |
|  29 | `test_fn_get_query_empty_value`                      |   ✅   |             |
|  30 | `test_fn_get_query_does_not_bleed_across_slots`      |   ✅   |             |
|  31 | `test_get_parses_complete`                           |   ✅   |             |
|  32 | `test_post_body_stored`                              |   ✅   |             |
|  33 | `test_put_parses_complete`                           |   ✅   |             |
|  34 | `test_delete_parses_complete`                        |   ✅   |             |
|  35 | `test_patch_parses_complete`                         |   ✅   |             |
|  36 | `test_head_parses_complete`                          |   ✅   |             |
|  37 | `test_query_single_param`                            |   ✅   |             |
|  38 | `test_query_multiple_params`                         |   ✅   |             |
|  39 | `test_body_null_terminated`                          |   ✅   |             |
|  40 | `test_body_over_buf_size_is_413`                     |   ✅   |             |
|  41 | `test_overflow_method_sets_error`                    |   ✅   |             |
|  42 | `test_overflow_path_sets_414`                        |   ✅   |             |
|  43 | `test_bad_lf_after_cr_sets_error`                    |   ✅   |             |
|  44 | `test_headers_beyond_max_are_dropped`                |   ✅   |             |
|  45 | `test_query_params_beyond_max_are_dropped`           |   ✅   |             |
|  46 | `test_incremental_two_pushes_completes`              |   ✅   |             |
|  47 | `test_body_starting_with_newline_stored`             |   ✅   |             |
|  48 | `test_put_body_stored`                               |   ✅   |             |
|  49 | `test_content_length_header_stored_in_headers_array` |   ✅   |             |
|  50 | `stress_parse_reset_100_cycles`                      |   ✅   |             |
|  51 | `stress_all_slots_parse_simultaneously`              |   ✅   |             |
|  52 | `stress_method_at_max_7_chars_no_error`              |   ✅   |             |
|  53 | `stress_path_at_exact_limit_no_error`                |   ✅   |             |
|  54 | `stress_body_exactly_buf_size_all_stored`            |   ✅   |             |
|  55 | `stress_exactly_max_headers_all_stored`              |   ✅   |             |
|  56 | `stress_exactly_max_query_params_all_stored`         |   ✅   |             |
|  57 | `stress_incremental_byte_by_byte_no_error`           |   ✅   |             |
|  58 | `stress_sequential_requests_no_state_leak`           |   ✅   |             |
|  59 | `race_interleaved_producer_consumer_ring_buffer`     |   ✅   |             |
|  60 | `race_ring_buffer_full_prevents_write`               |   ✅   |             |
|  61 | `race_aba_slot_reuse_fresh_timestamp`                |   ✅   |             |
|  62 | `race_double_free_is_nop`                            |   ✅   |             |
|  63 | `race_concurrent_slot_parse_isolation`               |   ✅   |             |
|  64 | `race_reset_during_parse_header_val`                 |   ✅   |             |
|  65 | `race_reset_during_parse_query`                      |   ✅   |             |
|  66 | `race_reset_during_parse_body`                       |   ✅   |             |
|  67 | `race_parse_after_complete_is_nop`                   |   ✅   |             |

</details>

---

## test_sse - native_sse - ✅ 50 passed

<details>
<summary><b>Expand Suite Details</b></summary>

|   # | Test                                                | Status | Description |
| --: | :-------------------------------------------------- | :----: | :---------- |
|   1 | `test_sse_pool_size`                                |   ✅   |             |
|   2 | `test_sse_ids_match_indices_after_init`             |   ✅   |             |
|   3 | `test_sse_all_inactive_after_init`                  |   ✅   |             |
|   4 | `test_sse_path_empty_after_init`                    |   ✅   |             |
|   5 | `test_sse_alloc_returns_non_null`                   |   ✅   |             |
|   6 | `test_sse_alloc_sets_active`                        |   ✅   |             |
|   7 | `test_sse_alloc_sets_slot_id`                       |   ✅   |             |
|   8 | `test_sse_alloc_stores_path`                        |   ✅   |             |
|   9 | `test_sse_alloc_stores_different_paths_per_slot`    |   ✅   |             |
|  10 | `test_sse_alloc_path_truncated_to_max`              |   ✅   |             |
|  11 | `test_sse_alloc_pool_full_returns_null`             |   ✅   |             |
|  12 | `test_sse_alloc_sse_id_is_pool_index`               |   ✅   |             |
|  13 | `test_sse_find_returns_correct_conn`                |   ✅   |             |
|  14 | `test_sse_find_returns_null_when_empty`             |   ✅   |             |
|  15 | `test_sse_find_returns_null_for_different_slot`     |   ✅   |             |
|  16 | `test_sse_find_after_both_slots_allocated`          |   ✅   |             |
|  17 | `test_sse_find_checks_slot_id_not_sse_id`           |   ✅   |             |
|  18 | `test_sse_free_deactivates_slot`                    |   ✅   |             |
|  19 | `test_sse_free_restores_sse_id`                     |   ✅   |             |
|  20 | `test_sse_free_makes_slot_findable_as_null`         |   ✅   |             |
|  21 | `test_sse_free_clears_path`                         |   ✅   |             |
|  22 | `test_sse_free_nop_on_unallocated`                  |   ✅   |             |
|  23 | `test_sse_alloc_after_free_succeeds`                |   ✅   |             |
|  24 | `test_sse_free_only_frees_matching_slot`            |   ✅   |             |
|  25 | `test_sse_write_null_data_returns_false`            |   ✅   |             |
|  26 | `test_sse_write_returns_false_when_conn_not_active` |   ✅   |             |
|  27 | `test_sse_write_returns_false_when_pcb_null`        |   ✅   |             |
|  28 | `test_sse_write_data_only_returns_true`             |   ✅   |             |
|  29 | `test_sse_write_with_event_returns_true`            |   ✅   |             |
|  30 | `test_sse_write_with_id_returns_true`               |   ✅   |             |
|  31 | `test_sse_write_with_all_fields_returns_true`       |   ✅   |             |
|  32 | `test_sse_write_does_not_affect_other_slots`        |   ✅   |             |
|  33 | `test_http_conn_open_releases_stale_sse_binding`    |   ✅   |             |
|  34 | `test_http_conn_open_leaves_other_slot_sse_binding` |   ✅   |             |
|  35 | `test_sse_format_data_only`                         |   ✅   |             |
|  36 | `test_sse_format_event_and_data`                    |   ✅   |             |
|  37 | `test_sse_format_id_and_data`                       |   ✅   |             |
|  38 | `test_sse_format_all_fields_ordering`               |   ✅   |             |
|  39 | `test_sse_format_null_data_returns_zero`            |   ✅   |             |
|  40 | `test_sse_format_overflow_returns_zero`             |   ✅   |             |
|  41 | `test_sse_format_zero_size_returns_zero`            |   ✅   |             |
|  42 | `test_sse_format_event_prefix_itself_overflows`     |   ✅   |             |
|  43 | `test_sse_format_event_newline_overflows`           |   ✅   |             |
|  44 | `test_sse_format_id_block_failure_arms`             |   ✅   |             |
|  45 | `test_sse_format_data_block_failure_arms`           |   ✅   |             |
|  46 | `stress_sse_alloc_free_100_cycles`                  |   ✅   |             |
|  47 | `stress_sse_alloc_free_both_slots_alternating`      |   ✅   |             |
|  48 | `stress_sse_write_100_calls`                        |   ✅   |             |
|  49 | `stress_sse_find_with_full_pool`                    |   ✅   |             |
|  50 | `stress_sse_write_slot_isolation`                   |   ✅   |             |

</details>

---

## test_comp - native_ssh - ✅ 1 passed

<details>
<summary><b>Expand Suite Details</b></summary>

|   # | Test                            | Status | Description |
| --: | :------------------------------ | :----: | :---------- |
|   1 | `test_compression_is_not_built` |   ⚠️   |             |

</details>

---

## test_zlib - native_ssh - ✅ 1 passed

<details>
<summary><b>Expand Suite Details</b></summary>

|   # | Test                                        | Status | Description |
| --: | :------------------------------------------ | :----: | :---------- |
|   1 | `test_this_configuration_does_not_build_it` |   ⚠️   |             |

</details>

---

## test_inflate - native_ssh - ✅ 1 passed

<details>
<summary><b>Expand Suite Details</b></summary>

|   # | Test                                        | Status | Description |
| --: | :------------------------------------------ | :----: | :---------- |
|   1 | `test_this_configuration_does_not_build_it` |   ⚠️   |             |

</details>

---

## test_client - native_ssh - ✅ 2 passed

<details>
<summary><b>Expand Suite Details</b></summary>

|   # | Test                                        | Status | Description |
| --: | :------------------------------------------ | :----: | :---------- |
|   1 | `test_this_configuration_does_not_build_it` |   ⚠️   |             |
|   2 | `test_this_configuration_does_not_build_it` |   ⚠️   |             |

</details>

---

## test_server - native_ssh - ✅ 16 passed

<details>
<summary><b>Expand Suite Details</b></summary>

|   # | Test                                                         | Status | Description |
| --: | :----------------------------------------------------------- | :----: | :---------- |
|   1 | `test_sec4_1_the_ssh_handler_is_published`                   |   ✅   |             |
|   2 | `test_sec4_1_the_handler_covers_accept_data_and_close`       |   ✅   |             |
|   3 | `test_sec4_1_the_handler_takes_the_poll`                     |   ✅   |             |
|   4 | `test_sec4_1_the_handler_is_one_instance`                    |   ✅   |             |
|   5 | `test_sec4_1_the_close_tells_each_transfer_its_ssh_index`    |   ✅   |             |
|   6 | `test_sec6_5_sftp_subsystem_is_accepted_and_bound`           |   ✅   |             |
|   7 | `test_sec6_5_unknown_subsystem_is_not_accepted`              |   ✅   |             |
|   8 | `test_sec6_5_subsystem_name_must_match_whole`                |   ✅   |             |
|   9 | `test_sec6_5_subsystem_without_its_argument_is_not_accepted` |   ✅   |             |
|  10 | `test_sec6_5_scp_exec_binds_and_carries_the_command`         |   ✅   |             |
|  11 | `test_sec6_5_other_exec_commands_are_not_scp`                |   ✅   |             |
|  12 | `test_sec6_5_scp_must_be_followed_by_a_space`                |   ✅   |             |
|  13 | `test_sec6_5_short_exec_command_is_not_scp`                  |   ✅   |             |
|  14 | `test_sec6_5_shell_binds_no_service`                         |   ✅   |             |
|  15 | `test_other_request_names_bind_no_service`                   |   ✅   |             |
|  16 | `test_unknown_channel_binds_nothing`                         |   ✅   |             |

</details>

---

## test_auth - native_ssh - ✅ 46 passed

<details>
<summary><b>Expand Suite Details</b></summary>

|   # | Test                                                           | Status | Description |
| --: | :------------------------------------------------------------- | :----: | :---------- |
|   1 | `test_sec5_common_fields_are_parsed`                           |   ✅   |             |
|   2 | `test_sec5_wrong_message_number_is_refused`                    |   ✅   |             |
|   3 | `test_sec5_truncation_at_each_field_is_refused`                |   ✅   |             |
|   4 | `test_sec5_empty_payload_is_refused`                           |   ✅   |             |
|   5 | `test_sec5_overlong_user_name_is_refused`                      |   ✅   |             |
|   6 | `test_sec5_length_header_beyond_payload_is_refused`            |   ✅   |             |
|   7 | `test_sec5_2_none_carries_no_method_fields`                    |   ✅   |             |
|   8 | `test_sec8_password_request_is_parsed`                         |   ✅   |             |
|   9 | `test_sec8_password_change_carries_both_passwords`             |   ✅   |             |
|  10 | `test_sec8_change_without_new_password_is_refused`             |   ✅   |             |
|  11 | `test_sec8_password_method_without_fields_is_refused`          |   ✅   |             |
|  12 | `test_sec8_empty_password_parses`                              |   ✅   |             |
|  13 | `test_sec7_query_form_has_no_signature`                        |   ✅   |             |
|  14 | `test_sec7_signed_form_reports_signature_and_covered_prefix`   |   ✅   |             |
|  15 | `test_sec6_6_signature_without_a_format_identifier_is_refused` |   ✅   |             |
|  16 | `test_sec7_signature_promised_but_absent_is_refused`           |   ✅   |             |
|  17 | `test_sec7_missing_key_blob_is_refused`                        |   ✅   |             |
|  18 | `test_sec7_overlong_algorithm_name_is_refused`                 |   ✅   |             |
|  19 | `test_sec5_1_failure_has_type_namelist_and_partial_flag`       |   ✅   |             |
|  20 | `test_sec5_1_partial_success_flag_is_carried`                  |   ✅   |             |
|  21 | `test_sec5_2_none_is_not_offered_in_the_continue_list`         |   ✅   |             |
|  22 | `test_sec5_1_continue_list_is_a_well_formed_name_list`         |   ✅   |             |
|  23 | `test_sec5_1_failure_into_an_undersized_buffer_is_refused`     |   ✅   |             |
|  24 | `test_sec5_1_success_is_a_single_byte`                         |   ✅   |             |
|  25 | `test_sec5_1_success_needs_one_byte_of_room`                   |   ✅   |             |
|  26 | `test_reset_clears_any_pending_password_change`                |   ✅   |             |
|  27 | `test_outcome_for_a_slot_with_no_change_in_flight_is_ignored`  |   ✅   |             |
|  28 | `test_sec8_change_outcome_round_trip`                          |   ✅   |             |
|  29 | `test_sec8_change_refusal_round_trip`                          |   ✅   |             |
|  30 | `test_sec8_second_change_inside_the_cooldown_is_refused`       |   ✅   |             |
|  31 | `test_sec8_change_while_one_is_in_flight_is_refused`           |   ✅   |             |
|  32 | `test_sec8_change_without_a_callback_is_refused`               |   ✅   |             |
|  33 | `test_out_of_range_slot_is_ignored`                            |   ✅   |             |
|  34 | `test_sec7_ed25519_name_with_its_own_blob`                     |   ✅   |             |
|  35 | `test_sec7_ecdsa_name_with_its_own_blob`                       |   ✅   |             |
|  36 | `test_sec7_both_rsa_names_take_an_ssh_rsa_blob`                |   ✅   |             |
|  37 | `test_sec7_unsupported_algorithm_is_rejected`                  |   ✅   |             |
|  38 | `test_sec7_bare_ssh_rsa_signature_name_is_rejected`            |   ✅   |             |
|  39 | `test_sec7_name_and_blob_must_agree`                           |   ✅   |             |
|  40 | `test_sec7_truncated_blob_is_rejected`                         |   ✅   |             |
|  41 | `test_sec7_wrong_type_length_is_rejected`                      |   ✅   |             |
|  42 | `test_sec7_null_arguments_are_rejected`                        |   ✅   |             |
|  43 | `test_sec7_signed_data_field_order`                            |   ✅   |             |
|  44 | `test_sec7_request_is_the_signed_data_without_the_session_id`  |   ✅   |             |
|  45 | `test_sec7_long_session_identifier_is_carried_whole`           |   ✅   |             |
|  46 | `test_sec7_undersized_span_is_reported`                        |   ✅   |             |

</details>

---

## test_client - native_ssh_client - ✅ 8 passed

<details>
<summary><b>Expand Suite Details</b></summary>

|   # | Test                                                 | Status | Description |
| --: | :--------------------------------------------------- | :----: | :---------- |
|   1 | `test_the_role_starts_idle`                          |   ✅   |             |
|   2 | `test_a_configuration_without_a_host_does_not_start` |   ✅   |             |
|   3 | `test_a_configuration_without_a_key_does_not_start`  |   ✅   |             |
|   4 | `test_a_null_configuration_does_not_start`           |   ✅   |             |
|   5 | `test_end_returns_the_role_to_idle`                  |   ✅   |             |
|   6 | `test_end_is_idempotent`                             |   ✅   |             |
|   7 | `test_polling_an_idle_role_is_inert`                 |   ✅   |             |
|   8 | `test_crypto_work_comes_from_the_slot`               |   ✅   |             |

</details>

---

## test_auth - native_ssh_kbdint - ✅ 57 passed

<details>
<summary><b>Expand Suite Details</b></summary>

|   # | Test                                                           | Status | Description |
| --: | :------------------------------------------------------------- | :----: | :---------- |
|   1 | `test_sec5_common_fields_are_parsed`                           |   ✅   |             |
|   2 | `test_sec5_wrong_message_number_is_refused`                    |   ✅   |             |
|   3 | `test_sec5_truncation_at_each_field_is_refused`                |   ✅   |             |
|   4 | `test_sec5_empty_payload_is_refused`                           |   ✅   |             |
|   5 | `test_sec5_overlong_user_name_is_refused`                      |   ✅   |             |
|   6 | `test_sec5_length_header_beyond_payload_is_refused`            |   ✅   |             |
|   7 | `test_sec5_2_none_carries_no_method_fields`                    |   ✅   |             |
|   8 | `test_sec8_password_request_is_parsed`                         |   ✅   |             |
|   9 | `test_sec8_password_change_carries_both_passwords`             |   ✅   |             |
|  10 | `test_sec8_change_without_new_password_is_refused`             |   ✅   |             |
|  11 | `test_sec8_password_method_without_fields_is_refused`          |   ✅   |             |
|  12 | `test_sec8_empty_password_parses`                              |   ✅   |             |
|  13 | `test_sec7_query_form_has_no_signature`                        |   ✅   |             |
|  14 | `test_sec7_signed_form_reports_signature_and_covered_prefix`   |   ✅   |             |
|  15 | `test_sec6_6_signature_without_a_format_identifier_is_refused` |   ✅   |             |
|  16 | `test_sec7_signature_promised_but_absent_is_refused`           |   ✅   |             |
|  17 | `test_sec7_missing_key_blob_is_refused`                        |   ✅   |             |
|  18 | `test_sec7_overlong_algorithm_name_is_refused`                 |   ✅   |             |
|  19 | `test_sec5_1_failure_has_type_namelist_and_partial_flag`       |   ✅   |             |
|  20 | `test_sec5_1_partial_success_flag_is_carried`                  |   ✅   |             |
|  21 | `test_sec5_2_none_is_not_offered_in_the_continue_list`         |   ✅   |             |
|  22 | `test_sec5_1_continue_list_is_a_well_formed_name_list`         |   ✅   |             |
|  23 | `test_sec5_1_failure_into_an_undersized_buffer_is_refused`     |   ✅   |             |
|  24 | `test_sec5_1_success_is_a_single_byte`                         |   ✅   |             |
|  25 | `test_sec5_1_success_needs_one_byte_of_room`                   |   ✅   |             |
|  26 | `test_reset_clears_any_pending_password_change`                |   ✅   |             |
|  27 | `test_outcome_for_a_slot_with_no_change_in_flight_is_ignored`  |   ✅   |             |
|  28 | `test_sec8_change_outcome_round_trip`                          |   ✅   |             |
|  29 | `test_sec8_change_refusal_round_trip`                          |   ✅   |             |
|  30 | `test_sec8_second_change_inside_the_cooldown_is_refused`       |   ✅   |             |
|  31 | `test_sec8_change_while_one_is_in_flight_is_refused`           |   ✅   |             |
|  32 | `test_sec8_change_without_a_callback_is_refused`               |   ✅   |             |
|  33 | `test_out_of_range_slot_is_ignored`                            |   ✅   |             |
|  34 | `test_sec7_ed25519_name_with_its_own_blob`                     |   ✅   |             |
|  35 | `test_sec7_ecdsa_name_with_its_own_blob`                       |   ✅   |             |
|  36 | `test_sec7_both_rsa_names_take_an_ssh_rsa_blob`                |   ✅   |             |
|  37 | `test_sec7_unsupported_algorithm_is_rejected`                  |   ✅   |             |
|  38 | `test_sec7_bare_ssh_rsa_signature_name_is_rejected`            |   ✅   |             |
|  39 | `test_sec7_name_and_blob_must_agree`                           |   ✅   |             |
|  40 | `test_sec7_truncated_blob_is_rejected`                         |   ✅   |             |
|  41 | `test_sec7_wrong_type_length_is_rejected`                      |   ✅   |             |
|  42 | `test_sec7_null_arguments_are_rejected`                        |   ✅   |             |
|  43 | `test_sec7_signed_data_field_order`                            |   ✅   |             |
|  44 | `test_sec7_request_is_the_signed_data_without_the_session_id`  |   ✅   |             |
|  45 | `test_sec7_long_session_identifier_is_carried_whole`           |   ✅   |             |
|  46 | `test_sec7_undersized_span_is_reported`                        |   ✅   |             |
|  47 | `test_sec5_message_numbers`                                    |   ✅   |             |
|  48 | `test_sec3_2_request_field_order`                              |   ✅   |             |
|  49 | `test_sec3_4_the_one_response_reaches_the_verifier`            |   ✅   |             |
|  50 | `test_sec3_4_rejected_response_fails`                          |   ✅   |             |
|  51 | `test_sec3_4_zero_responses_against_one_prompt_fails`          |   ✅   |             |
|  52 | `test_sec3_4_two_responses_against_one_prompt_fails`           |   ✅   |             |
|  53 | `test_sec3_4_count_past_the_packet_fails`                      |   ✅   |             |
|  54 | `test_sec3_4_response_without_a_prompt_is_refused`             |   ✅   |             |
|  55 | `test_sec3_4_the_exchange_is_single_use`                       |   ✅   |             |
|  56 | `test_sec3_4_wrong_message_number_is_refused`                  |   ✅   |             |
|  57 | `test_slot_past_the_pool_is_refused`                           |   ✅   |             |

</details>

---

## test_transport - native_transport - ✅ 85 passed

<details>
<summary><b>Expand Suite Details</b></summary>

|   # | Test                                                              | Status | Description |
| --: | :---------------------------------------------------------------- | :----: | :---------- |
|   1 | `test_pool_capacity_default_is_eight`                             |   ✅   |             |
|   2 | `test_rx_buffer_size_is_one_kb`                                   |   ✅   |             |
|   3 | `test_timeout_constant_is_5000ms`                                 |   ✅   |             |
|   4 | `test_all_slots_free_after_init`                                  |   ✅   |             |
|   5 | `test_all_pcbs_null_after_init`                                   |   ✅   |             |
|   6 | `test_all_ring_buffers_empty_after_init`                          |   ✅   |             |
|   7 | `test_slot_ids_match_indices`                                     |   ✅   |             |
|   8 | `test_freeslot_bitmask_alloc`                                     |   ✅   |             |
|   9 | `test_ring_empty_when_head_equals_tail`                           |   ✅   |             |
|  10 | `test_ring_wrap_at_boundary`                                      |   ✅   |             |
|  11 | `test_ring_full_sentinel_one_slot_reserved`                       |   ✅   |             |
|  12 | `test_ring_can_store_size_minus_one_bytes`                        |   ✅   |             |
|  13 | `test_event_types_are_distinct`                                   |   ✅   |             |
|  14 | `test_timeout_does_not_fire_on_free_slot`                         |   ✅   |             |
|  15 | `test_timeout_does_not_fire_before_deadline`                      |   ✅   |             |
|  16 | `test_timeout_fires_at_deadline`                                  |   ✅   |             |
|  17 | `test_timeout_fires_only_on_stale_slots`                          |   ✅   |             |
|  18 | `test_active_send_not_reaped`                                     |   ✅   |             |
|  19 | `test_pool_init_applies_custom_config`                            |   ✅   |             |
|  20 | `test_init_succeeds_on_native`                                    |   ✅   |             |
|  21 | `test_listener_add_bounds_and_stack_failure_paths`                |   ✅   |             |
|  22 | `test_listener_stop_rejects_out_of_range_idx`                     |   ✅   |             |
|  23 | `test_listener_stop_and_stop_dynamic_tolerate_a_missing_queue`    |   ✅   |             |
|  24 | `test_all_last_activity_ms_zero_after_init`                       |   ✅   |             |
|  25 | `test_queue_not_null_after_init`                                  |   ✅   |             |
|  26 | `stress_ring_buffer_fill_drain_integrity`                         |   ✅   |             |
|  27 | `stress_ring_buffer_multi_cycle_no_corruption`                    |   ✅   |             |
|  28 | `stress_all_slots_timeout_simultaneously`                         |   ✅   |             |
|  29 | `stress_timeout_arm_recover_cycle`                                |   ✅   |             |
|  30 | `stress_check_timeouts_high_call_rate`                            |   ✅   |             |
|  31 | `stress_ring_buffer_byte_by_byte_fill_and_drain`                  |   ✅   |             |
|  32 | `test_accept_throttle_blocks_over_budget`                         |   ✅   |             |
|  33 | `test_accept_throttle_window_refills`                             |   ✅   |             |
|  34 | `test_accept_throttle_handles_rollover`                           |   ✅   |             |
|  35 | `test_per_ip_throttle_blocks_over_budget`                         |   ✅   |             |
|  36 | `test_per_ip_throttle_isolates_addresses`                         |   ✅   |             |
|  37 | `test_per_ip_throttle_window_refills`                             |   ✅   |             |
|  38 | `test_per_ip_throttle_evicts_when_full`                           |   ✅   |             |
|  39 | `test_per_ip_throttle_zero_ip_always_allowed`                     |   ✅   |             |
|  40 | `test_per_ip_throttle_v6_distinct`                                |   ✅   |             |
|  41 | `test_per_ip_throttle_handles_rollover`                           |   ✅   |             |
|  42 | `test_per_ip_throttle_scans_expired_and_lru_across_a_full_table`  |   ✅   |             |
|  43 | `test_ip_allowlist_empty_allows_all`                              |   ✅   |             |
|  44 | `test_ip_allowlist_host_match`                                    |   ✅   |             |
|  45 | `test_ip_allowlist_cidr_match`                                    |   ✅   |             |
|  46 | `test_ip_allowlist_masks_host_bits`                               |   ✅   |             |
|  47 | `test_ip_allowlist_multiple_rules`                                |   ✅   |             |
|  48 | `test_ip_allowlist_zero_prefix_matches_all`                       |   ✅   |             |
|  49 | `test_ip_allowlist_v6_cidr`                                       |   ✅   |             |
|  50 | `test_ip_allowlist_rejects_bad_prefix`                            |   ✅   |             |
|  51 | `test_ip_allowlist_table_full`                                    |   ✅   |             |
|  52 | `test_ip_allowlist_rejects_null_args`                             |   ✅   |             |
|  53 | `test_ip_allowlist_rejects_overlong_address_text`                 |   ✅   |             |
|  54 | `test_ip_allowlist_rejects_non_digit_prefix`                      |   ✅   |             |
|  55 | `test_enqueue_rejects_out_of_range_listener_id`                   |   ✅   |             |
|  56 | `test_dynamic_listener_lifecycle`                                 |   ✅   |             |
|  57 | `test_bounds_guards_reject_out_of_range_slots`                    |   ✅   |             |
|  58 | `test_null_pcb_slots_are_safe_no_ops`                             |   ✅   |             |
|  59 | `test_ack_consumed_bounds_inactive_and_real_advance`              |   ✅   |             |
|  60 | `test_send_flush_success_and_write_failure`                       |   ✅   |             |
|  61 | `test_raw_send_null_success_and_failure`                          |   ✅   |             |
|  62 | `test_close_falls_back_to_abort_on_tcp_close_failure`             |   ✅   |             |
|  63 | `test_begin_close_finalizes_immediately_with_and_without_a_pcb`   |   ✅   |             |
|  64 | `test_remote_addr_accessors_host_stub`                            |   ✅   |             |
|  65 | `test_stop_aborts_live_slots_and_skips_the_rest`                  |   ✅   |             |
|  66 | `test_check_timeouts_reaps_stale_closing_slots`                   |   ✅   |             |
|  67 | `test_check_timeouts_detaches_and_aborts_a_real_pcb`              |   ✅   |             |
|  68 | `test_touch_active_bounds_and_state_guard`                        |   ✅   |             |
|  69 | `test_recv_cb_fin_on_an_unowned_block_closes_it`                  |   ✅   |             |
|  70 | `test_recv_cb_closing_reset`                                      |   ✅   |             |
|  71 | `test_recv_cb_fin_close_falls_back_to_abort_on_tcp_close_failure` |   ✅   |             |
|  72 | `test_recv_cb_fin_close_ordinary_path_does_not_abort`             |   ✅   |             |
|  73 | `test_recv_cb_rejects_non_active_slot`                            |   ✅   |             |
|  74 | `test_recv_cb_refuses_a_segment_that_does_not_fit`                |   ✅   |             |
|  75 | `test_recv_cb_accepts_and_copies_a_two_pbuf_segment`              |   ✅   |             |
|  76 | `test_recv_cb_zero_clock_and_zero_length_segment_edge_cases`      |   ✅   |             |
|  77 | `test_sent_cb_null_active_and_closing`                            |   ✅   |             |
|  78 | `test_err_cb_null_active_and_closing`                             |   ✅   |             |
|  79 | `test_accept_cb_rejects_error_and_null_pcb`                       |   ✅   |             |
|  80 | `test_accept_cb_rejects_out_of_range_listener_idx`                |   ✅   |             |
|  81 | `test_accept_cb_rejects_when_pool_full`                           |   ✅   |             |
|  82 | `test_accept_cb_claims_slot_and_wires_connection`                 |   ✅   |             |
|  83 | `test_accept_cb_classifies_the_ap_interface`                      |   ✅   |             |
|  84 | `test_accept_cb_second_accept_claims_a_different_slot`            |   ✅   |             |
|  85 | `test_accept_cb_survives_a_failed_enqueue`                        |   ✅   |             |

</details>

---

## test_web_terminal - native_web_terminal - ✅ 15 passed

<details>
<summary><b>Expand Suite Details</b></summary>

|   # | Test                                        | Status | Description                                              |
| --: | :------------------------------------------ | :----: | :------------------------------------------------------- |
|   1 | `test_api_inert_before_begin`               |   ✅   |                                                          |
|   2 | `test_serves_terminal_page`                 |   ✅   |                                                          |
|   3 | `test_ws_upgrade_tracks_client`             |   ✅   |                                                          |
|   4 | `test_ws_upgrade_requires_connection_token` |   ✅   |                                                          |
|   5 | `test_ws_upgrade_rejects_bad_key_length`    |   ✅   |                                                          |
|   6 | `test_command_delivered_to_callback`        |   ✅   |                                                          |
|   7 | `test_broadcast_reaches_client`             |   ✅   |                                                          |
|   8 | `test_printf_broadcast`                     |   ✅   |                                                          |
|   9 | `test_no_broadcast_without_clients`         |   ✅   |                                                          |
|  10 | `test_close_clears_client`                  |   ✅   |                                                          |
|  11 | `test_println_appends_newline`              |   ✅   |                                                          |
|  12 | `test_print_null_is_ignored`                |   ✅   |                                                          |
|  13 | `test_begin_defaults_path_when_missing`     |   ✅   | The reset aborted the connection that the entries share. |
|  14 | `test_message_without_callback`             |   ✅   |                                                          |
|  15 | `test_stale_client_slot_is_skipped`         |   ✅   |                                                          |

</details>

---

## test_websocket - native_websocket - ✅ 84 passed

<details>
<summary><b>Expand Suite Details</b></summary>

|   # | Test                                                    | Status | Description                                                                                                  |
| --: | :------------------------------------------------------ | :----: | :----------------------------------------------------------------------------------------------------------- |
|   1 | `test_sha1_empty_string`                                |   ✅   |                                                                                                              |
|   2 | `test_sha1_abc`                                         |   ✅   |                                                                                                              |
|   3 | `test_sha1_rfc6455_handshake_key`                       |   ✅   |                                                                                                              |
|   4 | `test_sha1_different_inputs_different_digests`          |   ✅   |                                                                                                              |
|   5 | `test_base64_encode_one_byte`                           |   ✅   |                                                                                                              |
|   6 | `test_base64_encode_two_bytes`                          |   ✅   |                                                                                                              |
|   7 | `test_base64_encode_three_bytes`                        |   ✅   |                                                                                                              |
|   8 | `test_base64_encode_ws_accept_key`                      |   ✅   |                                                                                                              |
|   9 | `test_base64_decode_one_byte`                           |   ✅   |                                                                                                              |
|  10 | `test_base64_decode_two_bytes`                          |   ✅   |                                                                                                              |
|  11 | `test_base64_decode_three_bytes`                        |   ✅   |                                                                                                              |
|  12 | `test_base64_decode_ws_accept_key`                      |   ✅   |                                                                                                              |
|  13 | `test_base64_decode_rejects_misplaced_padding`          |   ✅   |                                                                                                              |
|  14 | `test_base64_decode_respects_capacity`                  |   ✅   |                                                                                                              |
|  15 | `test_base64_round_trip`                                |   ✅   |                                                                                                              |
|  16 | `test_ws_pool_size`                                     |   ✅   |                                                                                                              |
|  17 | `test_ws_ids_match_indices_after_init`                  |   ✅   |                                                                                                              |
|  18 | `test_ws_all_inactive_after_init`                       |   ✅   |                                                                                                              |
|  19 | `test_ws_alloc_returns_non_null`                        |   ✅   |                                                                                                              |
|  20 | `test_ws_alloc_sets_active`                             |   ✅   |                                                                                                              |
|  21 | `test_ws_alloc_sets_slot_id`                            |   ✅   |                                                                                                              |
|  22 | `test_ws_alloc_sets_parse_state_header1`                |   ✅   |                                                                                                              |
|  23 | `test_ws_alloc_pool_full_returns_null`                  |   ✅   |                                                                                                              |
|  24 | `test_ws_active_reflects_pool_state`                    |   ✅   |                                                                                                              |
|  25 | `test_ws_payload_returns_buf_or_null`                   |   ✅   |                                                                                                              |
|  26 | `test_ws_find_returns_correct_conn`                     |   ✅   |                                                                                                              |
|  27 | `test_ws_find_returns_null_when_empty`                  |   ✅   |                                                                                                              |
|  28 | `test_ws_find_returns_null_for_different_slot`          |   ✅   |                                                                                                              |
|  29 | `test_ws_find_after_both_slots_allocated`               |   ✅   |                                                                                                              |
|  30 | `test_ws_free_deactivates_slot`                         |   ✅   |                                                                                                              |
|  31 | `test_ws_free_restores_ws_id`                           |   ✅   |                                                                                                              |
|  32 | `test_ws_free_makes_slot_findable_as_null`              |   ✅   |                                                                                                              |
|  33 | `test_ws_free_nop_on_unallocated`                       |   ✅   |                                                                                                              |
|  34 | `test_ws_free_skips_active_slot_with_different_id`      |   ✅   |                                                                                                              |
|  35 | `test_ws_alloc_after_free_succeeds`                     |   ✅   |                                                                                                              |
|  36 | `test_ws_parse_text_frame_sets_ready`                   |   ✅   |                                                                                                              |
|  37 | `test_ws_parse_payload_stored_correctly`                |   ✅   |                                                                                                              |
|  38 | `test_ws_parse_binary_frame_sets_ready`                 |   ✅   |                                                                                                              |
|  39 | `test_ws_parse_zero_length_unmasked_frame`              |   ✅   |                                                                                                              |
|  40 | `test_ws_parse_zero_length_masked_frame`                |   ✅   |                                                                                                              |
|  41 | `test_ws_reject_unmasked_data_frame`                    |   ✅   |                                                                                                              |
|  42 | `test_ws_reject_reserved_opcode`                        |   ✅   |                                                                                                              |
|  43 | `test_ws_reject_fragmented_control_frame`               |   ✅   |                                                                                                              |
|  44 | `test_ws_reject_oversized_control_frame`                |   ✅   |                                                                                                              |
|  45 | `test_ws_parse_16bit_length_frame`                      |   ✅   |                                                                                                              |
|  46 | `test_ws_parse_rsv1_set_closes_protocol`                |   ✅   |                                                                                                              |
|  47 | `test_ws_parse_rsv2_set_closes_protocol`                |   ✅   |                                                                                                              |
|  48 | `test_ws_parse_rsv3_set_closes_protocol`                |   ✅   |                                                                                                              |
|  49 | `test_ws_parse_64bit_length_closes_too_big`             |   ✅   |                                                                                                              |
|  50 | `test_ws_parse_oversized_16bit_length_closes_too_big`   |   ✅   |                                                                                                              |
|  51 | `test_ws_fragment_start_waits_for_continuation`         |   ✅   |                                                                                                              |
|  52 | `test_ws_fragmented_message_reassembled`                |   ✅   |                                                                                                              |
|  53 | `test_ws_control_frame_interleaved_in_fragments`        |   ✅   |                                                                                                              |
|  54 | `test_ws_fragment_accumulation_overflow_rejected`       |   ✅   |                                                                                                              |
|  55 | `test_ws_continuation_without_start_rejected`           |   ✅   |                                                                                                              |
|  56 | `test_ws_new_data_frame_during_fragmentation_rejected`  |   ✅   |                                                                                                              |
|  57 | `test_ws_parse_ping_auto_pong_resets_frame`             |   ✅   |                                                                                                              |
|  58 | `test_ws_parse_pong_silently_ignored`                   |   ✅   |                                                                                                              |
|  59 | `test_ws_parse_close_marks_ws_closed`                   |   ✅   |                                                                                                              |
|  60 | `test_ws_parse_stops_at_frame_ready`                    |   ✅   |                                                                                                              |
|  61 | `test_ws_parse_stops_after_close`                       |   ✅   |                                                                                                              |
|  62 | `test_ws_reset_frame_clears_fields`                     |   ✅   |                                                                                                              |
|  63 | `test_ws_feed_byte_unknown_parse_state_is_nop`          |   ✅   |                                                                                                              |
|  64 | `test_ws_payload_ctl_buf_capacity_guard_direct`         |   ✅   |                                                                                                              |
|  65 | `test_ws_payload_data_buf_capacity_guard_direct`        |   ✅   |                                                                                                              |
|  66 | `test_ws_parse_mask_applied_correctly`                  |   ✅   |                                                                                                              |
|  67 | `test_ws_text_invalid_utf8_rejected`                    |   ✅   |                                                                                                              |
|  68 | `test_ws_text_valid_utf8_accepted`                      |   ✅   |                                                                                                              |
|  69 | `test_ws_binary_arbitrary_bytes_accepted`               |   ✅   |                                                                                                              |
|  70 | `test_ws_outbound_fragmentation`                        |   ✅   |                                                                                                              |
|  71 | `stress_ws_parse_reset_100_cycles`                      |   ✅   |                                                                                                              |
|  72 | `stress_ws_alloc_free_pool_cycle`                       |   ✅   |                                                                                                              |
|  73 | `stress_ws_parse_incremental_byte_by_byte`              |   ✅   |                                                                                                              |
|  74 | `stress_ws_parse_max_payload`                           |   ✅   |                                                                                                              |
|  75 | `stress_ws_parse_two_consecutive_frames`                |   ✅   |                                                                                                              |
|  76 | `test_ws_send_frame_paths_and_parse_guard`              |   ✅   |                                                                                                              |
|  77 | `test_ws_send_frame_header_write_failure`               |   ✅   | The peer holds its ACKs back, and the stack has no room left: the header does not fit.                       |
|  78 | `test_ws_send_frame_payload_write_failure`              |   ✅   | The peer holds its ACKs back, and the stack has room for the 2-octet header alone: the payload does not fit. |
|  79 | `test_ws_send_frame_zero_length_payload`                |   ✅   |                                                                                                              |
|  80 | `test_ws_send_frame_null_payload_with_nonzero_length`   |   ✅   |                                                                                                              |
|  81 | `test_ws_send_frame_fits_within_frag_size_single_frame` |   ✅   |                                                                                                              |
|  82 | `test_ws_send_frame_fragmentation_mid_send_failure`     |   ✅   | The peer holds its ACKs back, and the stack has room for the first fragment alone, its header and 4 octets.  |
|  83 | `test_ws_close_when_conn_inactive_skips_flush`          |   ✅   |                                                                                                              |
|  84 | `test_ws_ping_flush_skipped_when_conn_inactive`         |   ✅   |                                                                                                              |

</details>

---

## test_websocket - native_ws_deflate - ✅ 96 passed

<details>
<summary><b>Expand Suite Details</b></summary>

|   # | Test                                                    | Status | Description                                                                                                  |
| --: | :------------------------------------------------------ | :----: | :----------------------------------------------------------------------------------------------------------- |
|   1 | `test_sha1_empty_string`                                |   ✅   |                                                                                                              |
|   2 | `test_sha1_abc`                                         |   ✅   |                                                                                                              |
|   3 | `test_sha1_rfc6455_handshake_key`                       |   ✅   |                                                                                                              |
|   4 | `test_sha1_different_inputs_different_digests`          |   ✅   |                                                                                                              |
|   5 | `test_base64_encode_one_byte`                           |   ✅   |                                                                                                              |
|   6 | `test_base64_encode_two_bytes`                          |   ✅   |                                                                                                              |
|   7 | `test_base64_encode_three_bytes`                        |   ✅   |                                                                                                              |
|   8 | `test_base64_encode_ws_accept_key`                      |   ✅   |                                                                                                              |
|   9 | `test_base64_decode_one_byte`                           |   ✅   |                                                                                                              |
|  10 | `test_base64_decode_two_bytes`                          |   ✅   |                                                                                                              |
|  11 | `test_base64_decode_three_bytes`                        |   ✅   |                                                                                                              |
|  12 | `test_base64_decode_ws_accept_key`                      |   ✅   |                                                                                                              |
|  13 | `test_base64_decode_rejects_misplaced_padding`          |   ✅   |                                                                                                              |
|  14 | `test_base64_decode_respects_capacity`                  |   ✅   |                                                                                                              |
|  15 | `test_base64_round_trip`                                |   ✅   |                                                                                                              |
|  16 | `test_ws_pool_size`                                     |   ✅   |                                                                                                              |
|  17 | `test_ws_ids_match_indices_after_init`                  |   ✅   |                                                                                                              |
|  18 | `test_ws_all_inactive_after_init`                       |   ✅   |                                                                                                              |
|  19 | `test_ws_alloc_returns_non_null`                        |   ✅   |                                                                                                              |
|  20 | `test_ws_alloc_sets_active`                             |   ✅   |                                                                                                              |
|  21 | `test_ws_alloc_sets_slot_id`                            |   ✅   |                                                                                                              |
|  22 | `test_ws_alloc_sets_parse_state_header1`                |   ✅   |                                                                                                              |
|  23 | `test_ws_alloc_pool_full_returns_null`                  |   ✅   |                                                                                                              |
|  24 | `test_ws_active_reflects_pool_state`                    |   ✅   |                                                                                                              |
|  25 | `test_ws_payload_returns_buf_or_null`                   |   ✅   |                                                                                                              |
|  26 | `test_ws_find_returns_correct_conn`                     |   ✅   |                                                                                                              |
|  27 | `test_ws_find_returns_null_when_empty`                  |   ✅   |                                                                                                              |
|  28 | `test_ws_find_returns_null_for_different_slot`          |   ✅   |                                                                                                              |
|  29 | `test_ws_find_after_both_slots_allocated`               |   ✅   |                                                                                                              |
|  30 | `test_ws_free_deactivates_slot`                         |   ✅   |                                                                                                              |
|  31 | `test_ws_free_restores_ws_id`                           |   ✅   |                                                                                                              |
|  32 | `test_ws_free_makes_slot_findable_as_null`              |   ✅   |                                                                                                              |
|  33 | `test_ws_free_nop_on_unallocated`                       |   ✅   |                                                                                                              |
|  34 | `test_ws_free_skips_active_slot_with_different_id`      |   ✅   |                                                                                                              |
|  35 | `test_ws_alloc_after_free_succeeds`                     |   ✅   |                                                                                                              |
|  36 | `test_ws_parse_text_frame_sets_ready`                   |   ✅   |                                                                                                              |
|  37 | `test_ws_parse_payload_stored_correctly`                |   ✅   |                                                                                                              |
|  38 | `test_ws_parse_binary_frame_sets_ready`                 |   ✅   |                                                                                                              |
|  39 | `test_ws_parse_zero_length_unmasked_frame`              |   ✅   |                                                                                                              |
|  40 | `test_ws_parse_zero_length_masked_frame`                |   ✅   |                                                                                                              |
|  41 | `test_ws_reject_unmasked_data_frame`                    |   ✅   |                                                                                                              |
|  42 | `test_ws_reject_reserved_opcode`                        |   ✅   |                                                                                                              |
|  43 | `test_ws_reject_fragmented_control_frame`               |   ✅   |                                                                                                              |
|  44 | `test_ws_reject_oversized_control_frame`                |   ✅   |                                                                                                              |
|  45 | `test_ws_parse_16bit_length_frame`                      |   ✅   |                                                                                                              |
|  46 | `test_ws_parse_rsv1_set_closes_protocol`                |   ✅   |                                                                                                              |
|  47 | `test_ws_parse_rsv2_set_closes_protocol`                |   ✅   |                                                                                                              |
|  48 | `test_ws_parse_rsv3_set_closes_protocol`                |   ✅   |                                                                                                              |
|  49 | `test_ws_parse_64bit_length_closes_too_big`             |   ✅   |                                                                                                              |
|  50 | `test_ws_parse_oversized_16bit_length_closes_too_big`   |   ✅   |                                                                                                              |
|  51 | `test_ws_fragment_start_waits_for_continuation`         |   ✅   |                                                                                                              |
|  52 | `test_ws_fragmented_message_reassembled`                |   ✅   |                                                                                                              |
|  53 | `test_ws_control_frame_interleaved_in_fragments`        |   ✅   |                                                                                                              |
|  54 | `test_ws_fragment_accumulation_overflow_rejected`       |   ✅   |                                                                                                              |
|  55 | `test_ws_continuation_without_start_rejected`           |   ✅   |                                                                                                              |
|  56 | `test_ws_new_data_frame_during_fragmentation_rejected`  |   ✅   |                                                                                                              |
|  57 | `test_ws_parse_ping_auto_pong_resets_frame`             |   ✅   |                                                                                                              |
|  58 | `test_ws_parse_pong_silently_ignored`                   |   ✅   |                                                                                                              |
|  59 | `test_ws_parse_close_marks_ws_closed`                   |   ✅   |                                                                                                              |
|  60 | `test_ws_parse_stops_at_frame_ready`                    |   ✅   |                                                                                                              |
|  61 | `test_ws_parse_stops_after_close`                       |   ✅   |                                                                                                              |
|  62 | `test_ws_reset_frame_clears_fields`                     |   ✅   |                                                                                                              |
|  63 | `test_ws_feed_byte_unknown_parse_state_is_nop`          |   ✅   |                                                                                                              |
|  64 | `test_ws_payload_ctl_buf_capacity_guard_direct`         |   ✅   |                                                                                                              |
|  65 | `test_ws_payload_data_buf_capacity_guard_direct`        |   ✅   |                                                                                                              |
|  66 | `test_ws_parse_mask_applied_correctly`                  |   ✅   |                                                                                                              |
|  67 | `test_ws_text_invalid_utf8_rejected`                    |   ✅   |                                                                                                              |
|  68 | `test_ws_text_valid_utf8_accepted`                      |   ✅   |                                                                                                              |
|  69 | `test_ws_binary_arbitrary_bytes_accepted`               |   ✅   |                                                                                                              |
|  70 | `test_ws_permessage_deflate_inbound`                    |   ✅   |                                                                                                              |
|  71 | `test_ws_rsv1_without_negotiation_closes`               |   ✅   |                                                                                                              |
|  72 | `test_ws_permessage_deflate_outbound`                   |   ✅   |                                                                                                              |
|  73 | `test_ws_deflate_inflate_error_closes`                  |   ✅   |                                                                                                              |
|  74 | `test_ws_outbound_incompressible_not_flagged`           |   ✅   |                                                                                                              |
|  75 | `test_ws_permessage_deflate_inflate_overflow_closes`    |   ✅   |                                                                                                              |
|  76 | `test_ws_permessage_deflate_scratch_exhausted_closes`   |   ✅   |                                                                                                              |
|  77 | `test_ws_permessage_deflate_partial_scratch_failures`   |   ✅   |                                                                                                              |
|  78 | `test_ws_pmd_negotiated_uncompressed_frame_accepted`    |   ✅   |                                                                                                              |
|  79 | `test_ws_outbound_binary_and_scratch_starved`           |   ✅   |                                                                                                              |
|  80 | `test_ws_outbound_pmd_zero_len_and_control`             |   ✅   |                                                                                                              |
|  81 | `test_ws_pmd_continuation_with_rsv1_rejected`           |   ✅   |                                                                                                              |
|  82 | `test_ws_outbound_fragmentation`                        |   ✅   |                                                                                                              |
|  83 | `stress_ws_parse_reset_100_cycles`                      |   ✅   |                                                                                                              |
|  84 | `stress_ws_alloc_free_pool_cycle`                       |   ✅   |                                                                                                              |
|  85 | `stress_ws_parse_incremental_byte_by_byte`              |   ✅   |                                                                                                              |
|  86 | `stress_ws_parse_max_payload`                           |   ✅   |                                                                                                              |
|  87 | `stress_ws_parse_two_consecutive_frames`                |   ✅   |                                                                                                              |
|  88 | `test_ws_send_frame_paths_and_parse_guard`              |   ✅   |                                                                                                              |
|  89 | `test_ws_send_frame_header_write_failure`               |   ✅   | The peer holds its ACKs back, and the stack has no room left: the header does not fit.                       |
|  90 | `test_ws_send_frame_payload_write_failure`              |   ✅   | The peer holds its ACKs back, and the stack has room for the 2-octet header alone: the payload does not fit. |
|  91 | `test_ws_send_frame_zero_length_payload`                |   ✅   |                                                                                                              |
|  92 | `test_ws_send_frame_null_payload_with_nonzero_length`   |   ✅   |                                                                                                              |
|  93 | `test_ws_send_frame_fits_within_frag_size_single_frame` |   ✅   |                                                                                                              |
|  94 | `test_ws_send_frame_fragmentation_mid_send_failure`     |   ✅   | The peer holds its ACKs back, and the stack has room for the first fragment alone, its header and 4 octets.  |
|  95 | `test_ws_close_when_conn_inactive_skips_flush`          |   ✅   |                                                                                                              |
|  96 | `test_ws_ping_flush_skipped_when_conn_inactive`         |   ✅   |                                                                                                              |

</details>
