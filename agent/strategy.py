"""Adaptive strategy engine — the 'thinking level' that grows.

When a check finds nothing, this decides: escalate thinking, try a different
method, or give up. It combines:
  * memory (what worked before)                    -> learning/memory.py
  * a per-category method ladder (known techniques)
  * the LLM (new hypotheses) when stuck            -> 'why can't I find it?'
New winning strategies are written back to memory, so the ladder effectively
grows over time — a new 'thinking level' for the next bug.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional

from llm.client import LLM
from learning.memory import Memory, Attempt

# Thinking levels, in escalation order.
LEVELS = ["fast", "deep", "extended", "novel"]

# Built-in method ladder per category (seed knowledge; memory extends it).
METHOD_LADDER: dict[str, list[str]] = {
    "oauth-redirect": [
        "arbitrary_external_host",
        "subdomain_suffix",
        "missing_dot_prefix_bypass",
        "userinfo_at_host",
        "backslash_parser_differential",
        "path_traversal",
        "encoded_traversal",
        "open_redirect_chain",
        "parameter_pollution",
        "html_meta_js_redirect_leak",
    ],
    "oauth-csrf": [
        "missing_state",
        "weak_state_entropy",
        "state_reuse_cross_session",
        "active_state_stripping",
    ],
    "oauth-pkce": [
        "pkce_absent",
        "pkce_downgrade_drop_verifier",
        "plain_challenge_method",
        "active_pkce_strip",
    ],
    "oauth-modern": [
        "par_raw_override",
        "dpop_alg_none",
        "dpop_symmetric_alg_or_missing_claims",
        "dpop_jti_replay",
        "form_post_reflection",
        "postmessage_wildcard",
        "postmessage_weak_origin_substring",
        "refresh_token_reuse",
        "device_code_surface",
    ],
    "oauth-flow": [
        "implicit_response_type_token_exposure",
        "redirect_fragment_token_leak",
        "missing_nonce_replay_binding",
    ],
    "business-logic": [
        "workflow_step_skipping",
        "negative_quantity_price_tampering",
        "currency_or_tier_downgrade",
    ],
    "deserialization": [
        "passive_serialized_magic_signature",
        "unsigned_viewstate_or_yaml_sink",
        "malformed_serialized_parser_diff",
    ],
    "jwt": [
        "sig_not_verified", "blank_signature", "alg_none", "alg_none_case_variants",
        "rs_to_hs_confusion_via_jwks_pem", "rs_to_hs_via_x5c_and_jwks_discovery",
        "eddsa_okp_key_confusion", "jwks_private_or_oct_key_leak_audit",
        "embedded_jwk_cve_2018_0114", "embedded_ec_jwk_and_x5c_injection",
        "psychic_signature_cve_2022_21449", "blank_or_empty_hmac_key_bypass",
        "jku_x5u_oob_injection", "jku_x5u_allowlist_bypass_oob",
        "kid_path_traversal_dev_null", "kid_sqli_union_key_override", "kid_oob_ssrf_probe",
        "expired_token_replay", "nbf_future_and_ttl_claim_audit",
        "cookie_jwt_bypass", "query_and_post_jwt_transport",
        "weak_secret_brute", "target_derived_hmac_secret_crack",
        "jwe_nested_confusion", "jwe_rsa1_5_and_dir_downgrade",
        "crit_extension_enforcement", "crit_b64_unencoded_header_audit",
    ],
    "session": [
        "cookie_security_flags_and_broad_domain",
        "sequential_or_b64_session_entropy",
        "session_fixation_no_rotation",
        "token_in_url_location_referer",
        "post_logout_session_invalidation",
    ],
    "access-control": [
        "three_way_idor_and_structural_id_swap",
        "idor_relay_global_id_swap",
        "idor_hpp_duplicate_and_array_param",
        "idor_v1_internal_and_suffix_bypass",
        "idor_identity_header_override",
        "idor_json_array_wrap_and_type_confusion",
        "idor_graphql_batch_and_alias",
        "idor_wildcard_and_existence_oracle_diff",
        "idor_predictable_object_id_audit",
        "idor_recon_template_correlation",
        "mass_assignment_schema_correlation",
        "bfla_and_recon_forced_browsing",
        "passive_ab_admin_capture_diff",
        "path_norm_dotdot",
        "header_x_original_url",
    ],
    "mass-assignment": [
        "bopla_excessive_sensitive_data",
        "bopla_collection_pii_leak",
        "get_model_schema_correlation",
        "privileged_param_accepted",
        "recon_openapi_mutation_surface",
    ],
    "account-linking": [
        "unverified_email_link",
        "client_asserted_email_token_swap",
        "active_identity_swap_with_token_control",
        "json_credential_type_confusion",
        "spoofed_proxy_identity_header_trust",
        "unicode_and_case_email_collision",
        "assertion_token_omission_bypass",
        "login_user_enumeration_and_ratelimit_xff",
        "pre_register_victim",
    ],
    "oauth-mixup": ["missing_iss", "callback_missing_rfc9207_iss", "cross_idp_code_swap", "aud_confusion"],
    "oauth-code": [
        "code_exchange_without_secret_or_pkce",
        "client_confusion_aud_azp_mismatch",
        "authorization_code_replay",
        "token_missing_or_excessive_exp",
    ],
    "oauth-scope": ["requested_vs_granted_scope_diff", "prompt_none_silent_consent"],
    "oauth-userinfo": [
        "userinfo_unauthenticated",
        "userinfo_cross_user_token",
        "userinfo_idtoken_as_bearer",
        "userinfo_query_token",
        "userinfo_cors_origin_leak",
    ],
    "graphql": [
        "graphql_introspection",
        "graphql_introspection_get_and_ct_bypass",
        "graphql_field_suggestions",
        "graphql_unauth",
        "graphql_batching_and_aliases",
        "graphql_get_csrf_surface",
        "graphql_bola_idor_replay",
    ],
    "saml": [
        "saml_unsigned",
        "saml_outer_response_only_xsw",
        "saml_multi_assertion_xsw",
        "saml_comment_injection",
        "saml_weak_sha1_algorithm",
        "saml_doctype_xxe_surface",
        "saml_active_sig_strip_and_corrupt",
    ],
    "webauthn": [
        "webauthn_uv_discouraged_or_preferred",
        "webauthn_weak_or_reused_challenge",
        "webauthn_broad_rpid",
        "webauthn_clientdata_cross_origin",
        "webauthn_authenticatordata_uv_bit_false",
        "webauthn_downgrade",
    ],
    "cors": [
        "cors_evil_origin",
        "cors_null_origin",
        "cors_suffix_prefix_regex_bypass",
        "cors_subdomain_wildcard_creds",
        "cors_http_downgrade_trusted",
        "cors_private_network_access_preflight",
        "cors_vary_origin_audit",
    ],
    "headers": [
        "missing_clickjacking_headers",
        "weak_csp",
        "missing_hsts",
        "referrer_policy_sensitive_url",
        "xs_leak_isolation_coop_corp_nosniff",
        "xs_leak_search_status_timing_oracle",
        "xs_leak_fetch_metadata_sec_fetch_site",
    ],
    "xss": [
        "xss_canary_probe",
        "xss_passive_multi_surface",
        "xss_stored_ab_correlation",
        "xss_context_breakout_probe",
        "xss_url_scheme_probe",
        "xss_csti_probe",
        "css_stylesheet_and_style_breakout",
        "xss_mime_sniff_check",
        "xss_header_canary",
        "ssr_hydration_json_breakout",
        "charset_iso2022jp_differential",
        "csp_base_uri_relative_script",
        "dangling_markup_audit",
        "js_static_dom_sinks",
        "websocket_sse_markdown_sink_audit",
        "script_gadget_and_importmap_audit",
        "dom_postmessage_sink",
        "dom_clobbering_audit",
        "browser_dom_mutation_verify",
        "csp_trusted_types_audit",
        "multi_context_shotgun_polyglot",
        "html_heading_markup_injection",
    ],
    "mfa": [
        "otp_leak_body_or_header",
        "totp_secret_or_backup_codes_leak",
        "otp_in_url_or_location",
        "otp_param_split_cross_user",
        "otp_type_confusion_empty_null_zero_array_omitted",
        "mfa_step_skip_and_referer_header_bypass",
        "unprotected_mfa_management_and_verdict_exposure",
        "rate_limit_xff_bypass",
    ],
    "password-reset": [
        "reset_token_leak_body_or_header",
        "reset_token_in_url_and_weak_referrer",
        "reset_token_low_entropy_and_uuidv1_audit",
        "reset_account_enumeration_diff",
        "reset_unbound_identity_consume_idor",
        "reset_host_xfh_userinfo_and_cc_poison",
    ],
    "nosqli": [
        "json_operator_ne_gt_exists_regex_nin_elemmatch",
        "json_array_operator_type_confusion",
        "json_search_boolean_and_nested_filter_diff",
        "json_expr_and_where_top_level_injection",
        "orm_prisma_filter_operator_diff",
        "mongoose_populate_match_where_smuggle",
        "couchdb_mango_and_elasticsearch_dsl",
        "form_to_json_content_type_nosqli",
        "url_and_form_bracket_operators",
        "regex_char_bisection_oracle",
        "js_where_single_double_numeric_and_sleep_diff",
        "nosql_and_orm_error_leak",
    ],
    "file-upload": [
        "serving_headers_missing",
        "inline_svg_html_risk",
        "origin_csp_sandbox_isolation_gap",
        "content_type_mismatch",
        "magic_bytes_and_reencode_check",
        "double_extension_filter_bypass",
        "filename_preserved",
        "traversal_filename_normalization",
        "upload_idor_access",
    ],
    "web-cache-poisoning": [
        "cdn_header_vary_audit",
        "cache_deception_delimiter",
        "url_normalization_discrepancy",
        "unkeyed_xfh_poison",
        "cors_cache_poisoning",
        "parameter_cloaking_poison",
        "fat_get_poison",
        "cpdos_method_override",
        "cpdos_hop_by_hop_connection",
        "cpdos_range_bytes_zero",
        "unkeyed_scheme_port_prefix_poison",
        "error_status_caching",
    ],
    "403-and-401-bypasses": [
        "path_normalization",
        "double_url_encode_and_fullwidth_slash",
        "semicolon_and_jsessionid_mid_path",
        "trailing_whitespace_and_static_suffix",
        "nextjs_middleware_subrequest_cve_2025_29927",
        "empty_and_null_bearer_truthiness_bypass",
        "ip_spoof_and_rfc7239_forwarded",
        "cdn_client_ip_headers_bypass",
        "scheme_ssl_port_header_bypass",
        "hop_by_hop_connection_bypass",
        "url_override_headers",
        "referer_admin_trust",
        "http_verb_tampering_and_override",
    ],
    "csrf": [
        "missing_csrf_token",
        "token_omission_and_mutation",
        "cross_session_token_binding",
        "weak_or_url_leaked_token",
        "double_submit_cookie_weakness",
        "weak_samesite_and_implicit_lax_window",
        "content_type_text_plain_downgrade",
        "origin_and_sec_fetch_site_check",
        "method_override_bypass",
        "get_state_change",
        "login_form_csrf_surface",
    ],
    "open-redirect": [
        "redirect_param_external",
        "protocol_relative_redirect",
        "backslash_and_slash_confusion",
        "userinfo_and_suffix_allowlist_bypass",
        "client_side_meta_js_redirect",
        "post_body_redirect_check",
        "triple_slash_and_scheme_no_slash",
    ],
    "race-conditions": [
        "concurrent_single_use_replay",
        "duplicate_creation_limit_overrun",
        "idempotency_key_missing_surface",
    ],
    "host-header-injection": [
        "x_forwarded_host_reflection",
        "x_host_and_true_client_host_reflection",
        "base_url_and_proxy_url_override",
        "rfc7239_forwarded_single_and_chained",
        "host_userinfo_port_comma_parser_bypass",
        "ambiguous_duplicate_host_header",
        "absolute_url_request_line_discrepancy",
        "connection_state_keepalive_desync",
        "host_dangling_markup_attribute_breakout",
        "internal_vhost_localhost_routing_bypass",
        "password_reset_post_host_poisoning",
        "cache_keyed_host_poison_confirmation",
        "host_header_oob_routing_ssrf",
        "x_forwarded_port_and_proto_override",
    ],
    "ssrf": [
        "url_param_and_recon_surface",
        "nested_json_form_url_probe",
        "special_header_x_wap_profile_oob",
        "less_import_inline_oob_ssrf",
        "oidc_dynamic_registration_ssrf",
        "oob_url_param_and_userinfo_ssrf",
        "rfc2606_invalid_outbound_error_diag",
    ],
    "injection-sqli-nosqli": [
        "sql_error_leak_dbms_and_orm_fingerprint",
        "sql_quote_balance_diff",
        "numeric_arithmetic_equivalence_diff",
        "scientific_notation_and_double_url_bypass",
        "string_concatenation_diff",
        "boolean_predicate_differential",
        "waf_inline_comment_boolean_bypass",
        "postgres_jsonb_cast_and_backslash",
        "order_by_sort_case_injection",
        "post_nested_json_graphql_form_xml_sqli",
        "http_header_and_cookie_sqli",
        "time_based_bounded_sleep_diff",
        "oob_sql_lookup_probe",
        "multi_quote_paren_breakout_sqli",
    ],
    "ssti": [
        "template_error_leak",
        "benign_math_eval_probe",
        "square_bracket_expr",
        "multi_delimiter_arithmetic_polyglot",
        "header_reflection_ssti_polyglot",
        "jinja_vs_twig_safe_disambiguation",
        "thymeleaf_erb_razor_pug_delimiters",
        "polyglot_delimiter_syntax_anomaly",
        "post_json_form_template_probe",
    ],
    "subdomain-takeover": [
        "provider_unclaimed_fingerprint",
        "dangling_cname_nxdomain_check",
        "cloud_assets_and_scope_escalation",
    ],
    "websocket": [
        "websocket_cleartext_ws",
        "websocket_token_in_url",
        "websocket_cswsh_origin_bypass",
    ],
    "prototype-pollution": [
        "prototype_pollution_passive_sink",
        "server_side_prototype_pollution_json_spaces",
        "prototype_pollution_query_script_reflection",
    ],
    "path-traversal": [
        "path_traversal_fs_error_leak",
        "traversal_dotdot_etc_passwd",
        "traversal_deep_absolute_file_uri",
        "traversal_post_json_form_and_nullbyte",
        "less_import_inline_file_read",
        "traversal_double_slash_bypass",
    ],
    "xxe": [
        "xxe_xml_parser_error_leak",
        "xxe_dtd_entity_expansion",
        "xxe_oob_confirmed",
    ],
    "http-smuggling": [
        "request_smuggling_cl_te_headers_seen",
        "request_smuggling_cl_te_differential",
        "http2_settings_and_alpn_posture_audit",
        "http2_h2_cl_downgrade_anomaly",
        "http2_h2c_cleartext_upgrade_audit",
    ],
    "secrets-exposure": [
        "js_secret_and_sourcemap_audit",
        "exposed_git_head_and_dotenv",
        "actuator_env_and_cloud_bucket_listing",
    ],
    "crlf-injection": [
        "crlf_query_header_splitting",
        "crlf_query_prefix_and_cr",
        "crlf_path_header_injection",
        "crlf_response_splitting_double_crlf",
        "crlf_double_and_unicode_bypass",
        "crlf_set_cookie_session_fixation",
        "crlf_location_redirect_hijack",
        "crlf_form_and_header_injection",
    ],
    "command-surface": [
        "subprocess_error_leak_audit",
        "os_utility_sink_param_audit",
        "cmdi_echo_concat_and_arith_eval",
        "cmdi_ifs_brace_quote_wildcard_bypass",
        "cmdi_argument_flag_injection",
        "cmdi_time_differential_blind",
        "cmdi_oob_dns_http_lookup",
        "cmdi_windows_caret_powershell",
    ],
    "cspt": [
        "cspt_js_source_to_fetch_audit",
        "cspt_passive_flow_path_taint",
        "cspt_unencoded_dotdot_hydration_probe",
        "cspt_waf_encoding_level_differential",
        "cspt_cache_deception_static_suffix_ato",
        "cspt2csrf_upload_and_state_change_audit",
    ],
    "modern-api": [
        "modern_api_nextjs_server_action_unauth",
        "modern_api_nextjs_rsc_unauth_leak",
        "modern_api_next_data_sensitive_props",
        "modern_api_trpc_unauth_access",
        "modern_api_grpc_unauth_access",
        "modern_api_sse_unauth_access",
        "modern_api_trpc_ab_bola",
        "modern_api_sse_ab_bola",
    ],
    "ai-security": [
        "ai_endpoint_surface",
        "ai_system_prompt_or_key_leak",
        "ai_unauth_endpoint_accessible",
        "ai_cross_tenant_context_leak",
        "ai_tool_ssrf_oob",
    ],
    "webhook-security": [
        "webhook_hmac_signature_bypass",
        "webhook_hmac_missing_signature",
        "webhook_stale_timestamp_replay",
        "webhook_delivery_ssrf_oob",
        "webhook_async_job_unauth",
    ],
    "oauth-native": [
        "oauth_native_missing_pkce",
        "oauth_native_loopback_port_hijack",
        "oauth_native_loopback_host_confusion",
        "oauth_native_custom_scheme_hijack",
    ],
}

# Executable probe specs for methods that can be tested safely via yaml_probe.
METHOD_PROBE_MAP: dict[str, dict] = {
    "path_norm_dotdot": {
        "target": "flows", "methods": ["GET", "HEAD"],
        "path_variants": ["/public/../{trimmed}", "//{trimmed}", "/..;/{trimmed}"],
        "expect": {"status_in": [200]},
    },
    "header_x_original_url": {
        "target": "flows", "methods": ["GET"],
        "inject_headers": [{"X-Original-URL": "{path}"}, {"X-Rewrite-URL": "{path}"}],
        "expect": {"status_in": [200]},
    },
    "method_override": {
        "target": "flows", "methods": ["GET"],
        "inject_headers": [{"X-HTTP-Method-Override": "POST"}, {"X-Method-Override": "PUT"}],
        "expect": {"status_in": [200]},
    },
    "cors_evil_origin": {
        "target": "flows", "methods": ["GET"],
        "inject_headers": [{"Origin": "https://evil.example"}],
        "expect": {"status_in": [200], "header_contains": {"access-control-allow-origin": "evil.example", "access-control-allow-credentials": "true"}},
    },
    "cors_null_origin": {
        "target": "flows", "methods": ["GET"],
        "inject_headers": [{"Origin": "null"}],
        "expect": {"status_in": [200], "header_contains": {"access-control-allow-origin": "null", "access-control-allow-credentials": "true"}},
    },
    "par_raw_override": {
        "target": "authorize", "methods": ["GET"],
        "inject_params": [{"redirect_uri": "https://evil.example/cb"}],
        "expect": {"status_in": [301, 302, 303, 307], "header_contains": {"location": "evil.example"}},
    },
    "rate_limit_xff": {
        "target": "flows", "methods": ["POST"], "path_regex": r"(?i)(login|otp|2fa|mfa|verify)",
        "inject_headers": [{"X-Forwarded-For": "127.0.0.2"}, {"X-Real-IP": "127.0.0.2"}],
        "expect": {"status_in": [200]},
    },
    "url_bracket_ne": {
        "target": "flows", "methods": ["GET"],
        "inject_params": [{"q[$ne]": "__ar_impossible_9x__"}],
        "expect": {"status_in": [200]},
    },
    "xss_header_canary": {
        "target": "flows", "methods": ["GET"],
        "inject_headers": [{"Referer": "ar7k9z'\"<>"}],
        "expect": {"status_in": [200], "body_regex": "ar7k9z", "negative_control": True},
    },
    # ── New probes for P1/P2 coverage ──
    "sqli_error_canary": {
        "target": "flows", "methods": ["GET"],
        "inject_params": [{"id": "1'"}],
        "expect": {
            "status_in": [200, 500],
            "body_regex": r"(?i)(sql\s*syntax|mysql|postgresql|sqlite|ORA-\d|ODBC|unclosed\s+quotation)",
            "negative_control": True,
        },
    },
    "sqli_boolean_diff": {
        "target": "flows", "methods": ["GET"],
        "inject_params": [{"id": "1 AND 1=1"}],
        "expect": {"status_in": [200], "length_similar_to_baseline": True, "negative_control": True},
    },
    "ssti_polyglot": {
        "target": "flows", "methods": ["GET"],
        "inject_params": [{"q": "{{7*7}}"}],
        "expect": {
            "status_in": [200],
            "body_regex": "49",
            "body_not_regex": r"\{\{7\*7\}\}",
            "negative_control": True,
        },
    },
    "ssrf_metadata": {
        "target": "flows", "methods": ["POST", "GET"],
        "path_regex": r"(?i)(url|fetch|proxy|preview|webhook|callback|import|load)",
        "inject_params": [{"url": "http://169.254.169.254/latest/meta-data/"}],
        "expect": {
            "status_in": [200],
            "body_regex": r"(?i)(ami-id|instance-id|iam|security-credentials)",
            "negative_control": True,
        },
    },
    "cache_unkeyed_header": {
        "target": "flows", "methods": ["GET"],
        "inject_headers": [{"X-Forwarded-Host": "ar-cache-probe.example"}],
        "expect": {"status_in": [200], "body_regex": r"ar-cache-probe\.example", "negative_control": True},
    },
    "csrf_token_omission": {
        "target": "flows", "methods": ["POST"],
        "path_regex": r"(?i)(settings|update|profile|password|delete|transfer|create)",
        "inject_headers": [{"Content-Type": "text/plain"}],
        "expect": {"status_in": [200, 201, 204], "negative_control": True},
    },
    "proto_pollution_json": {
        "target": "flows", "methods": ["POST", "PUT", "PATCH"],
        "path_regex": r"(?i)(settings|config|preferences|profile|update|merge)",
        "raw_body": '{"__proto__":{"ar_polluted":"true"}}',
        "expect": {
            "status_in": [200, 201, 204],
            "body_not_regex": r"(?i)(invalid|rejected|blocked|__proto__.*not\s+allowed)",
            "negative_control": True,
        },
    },
    "graphql_introspection_probe": {
        "target": "graphql", "methods": ["POST"],
        "raw_body": '{"query":"{ __schema { types { name } } }"}',
        "expect": {"status_in": [200], "body_regex": "__schema", "negative_control": True},
    },
    # ── Newly connected upgraded probes (IDOR / Auth bypass / SQLi / NoSQLi / MFA / Reset) ──
    "path_normalization": {
        "target": "flows", "methods": ["GET", "HEAD"],
        "path_variants": ["/public/../{trimmed}", "//{trimmed}", "/..;/{trimmed}"],
        "expect": {"status_in": [200]},
    },
    "url_override_headers": {
        "target": "flows", "methods": ["GET"],
        "inject_headers": [{"X-Original-URL": "{path}"}, {"X-Rewrite-URL": "{path}"}],
        "expect": {"status_in": [200]},
    },
    "nextjs_middleware_subrequest_cve_2025_29927": {
        "target": "flows", "methods": ["GET", "POST"],
        "inject_headers": [{"X-Middleware-Subrequest": "middleware:middleware:middleware:middleware:middleware"}],
        "expect": {"status_in": [200], "negative_control": True},
    },
    "empty_and_null_bearer_truthiness_bypass": {
        "target": "flows", "methods": ["GET"],
        "inject_headers": [{"Authorization": "Bearer null"}, {"Authorization": "Bearer undefined"}],
        "expect": {"status_in": [200], "negative_control": True},
    },
    "http_verb_tampering_and_override": {
        "target": "flows", "methods": ["GET", "POST"],
        "inject_headers": [{"X-HTTP-Method-Override": "POST"}, {"X-Method-Override": "PUT"}],
        "expect": {"status_in": [200]},
    },
    "order_by_sort_case_injection": {
        "target": "flows", "methods": ["GET"],
        "inject_params": [{"sort": "(CASE WHEN 1=1 THEN id ELSE (SELECT 1 UNION SELECT 2) END)"}],
        "expect": {"status_in": [200, 500], "negative_control": True},
    },
    "scientific_notation_and_double_url_bypass": {
        "target": "flows", "methods": ["GET"],
        "inject_params": [{"id": "1%27"}],
        "expect": {
            "status_in": [200, 500],
            "body_regex": r"(?i)(sql\s*syntax|mysql|postgresql|sqlite|ORA-\d|ODBC)",
            "negative_control": True,
        },
    },
    "http_header_and_cookie_sqli": {
        "target": "flows", "methods": ["GET"],
        "inject_headers": [{"X-Forwarded-For": "127.0.0.1'"}, {"Cookie": "pref=1'"}],
        "expect": {
            "status_in": [200, 500],
            "body_regex": r"(?i)(sql\s*syntax|mysql|postgresql|sqlite|ORA-\d|ODBC)",
            "negative_control": True,
        },
    },
    "mongoose_populate_match_where_smuggle": {
        "target": "flows", "methods": ["GET"],
        "inject_params": [{"populate[path]": "author", "populate[match][$where]": "1==1"}],
        "expect": {"status_in": [200], "negative_control": True},
    },
    "json_expr_and_where_top_level_injection": {
        "target": "flows", "methods": ["POST"],
        "path_regex": r"(?i)(login|auth|search|query|filter|users)",
        "raw_body": '{"$expr":{"$eq":[1,1]}}',
        "expect": {"status_in": [200], "negative_control": True},
    },
    "json_credential_type_confusion": {
        "target": "flows", "methods": ["POST"],
        "path_regex": r"(?i)(login|signin|auth)",
        "raw_body": '{"email":"admin@example.com","password":{"$ne":""}}',
        "expect": {
            "status_in": [200],
            "body_regex": r"(?i)(token|jwt|session|access_token|user)",
            "negative_control": True,
        },
    },
    "mfa_step_skip_and_referer_header_bypass": {
        "target": "flows", "methods": ["GET", "POST"],
        "path_regex": r"(?i)(dashboard|account|settings|profile|admin)",
        "inject_headers": [{"X-MFA-Verified": "true"}, {"X-2FA-Bypass": "1"}],
        "expect": {"status_in": [200], "negative_control": True},
    },
    "reset_host_xfh_userinfo_and_cc_poison": {
        "target": "flows", "methods": ["POST"],
        "path_regex": r"(?i)(forgot|reset|recover|password)",
        "inject_headers": [{"X-Forwarded-Host": "ar-reset-probe.example"}],
        "expect": {"status_in": [200, 202, 204], "negative_control": True},
    },
    "websocket_cswsh_origin_bypass": {
        "target": "flows", "methods": ["GET"],
        "path_regex": r"(?i)(/ws|/socket\.io|/websocket|/realtime)",
        "inject_headers": [{
            "Connection": "Upgrade",
            "Upgrade": "websocket",
            "Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ==",
            "Sec-WebSocket-Version": "13",
            "Origin": "https://evil-cswsh.example",
        }],
        "expect": {"status_in": [101], "header_contains": {"upgrade": "websocket"}, "negative_control": False},
    },
    "traversal_dotdot_etc_passwd": {
        "target": "flows", "methods": ["GET"],
        "path_regex": r"(?i)(download|file|doc|template|view|export)",
        "inject_params": [{"file": "../../../../etc/passwd"}],
        "expect": {"status_in": [200], "body_regex": r"root:[x*]:0:0:", "negative_control": True},
    },
    "prototype_pollution_query_script_reflection": {
        "target": "flows", "methods": ["GET"],
        "inject_params": [{"__proto__[ar_pp_prop]": "ar7k9z_pp"}],
        "expect": {"status_in": [200], "body_regex": r'"ar_pp_prop".*ar7k9z_pp', "negative_control": True},
    },
    "rfc7239_forwarded_single_and_chained": {
        "target": "flows", "methods": ["GET"],
        "inject_headers": [{"Forwarded": "host=evil.ar7k9z.example;proto=https"}],
        "expect": {"status_in": [200, 301, 302], "body_regex": r"evil\.ar7k9z\.example", "negative_control": True},
    },
    "internal_vhost_localhost_routing_bypass": {
        "target": "flows", "methods": ["GET"],
        "inject_headers": [{"Host": "localhost"}, {"Host": "127.0.0.1"}],
        "expect": {"status_in": [200], "negative_control": True},
    },
    "hop_by_hop_connection_bypass": {
        "target": "flows", "methods": ["GET"],
        "inject_headers": [
            {"Connection": "close, X-Forwarded-For"},
            {"Connection": "close, X-Real-IP, True-Client-IP"},
            {"Connection": "close, X-Forwarded-Host"},
        ],
        "expect": {"status_in": [200], "negative_control": True},
    },
    "scheme_ssl_port_header_bypass": {
        "target": "flows", "methods": ["GET"],
        "inject_headers": [
            {"X-Forwarded-Proto": "https"},
            {"X-Forwarded-Scheme": "https"},
            {"Front-End-Https": "on"},
            {"X-Forwarded-SSL": "on"},
            {"X-Forwarded-Port": "443"},
        ],
        "expect": {"status_in": [200], "negative_control": True},
    },
    "cdn_client_ip_headers_bypass": {
        "target": "flows", "methods": ["GET"],
        "inject_headers": [
            {"CF-Connecting-IP": "127.0.0.1"},
            {"Fastly-Client-IP": "127.0.0.1"},
            {"X-Cluster-Client-IP": "127.0.0.1"},
            {"X-Azure-ClientIP": "127.0.0.1"},
            {"X-ProxyUser-Ip": "127.0.0.1"},
        ],
        "expect": {"status_in": [200], "negative_control": True},
    },
    "multi_context_shotgun_polyglot": {
        "target": "flows", "methods": ["GET"],
        "inject_params": [{"q": "ar7k9z'\"<><b>ar7</b>{{1337*3}}[1337*3]${1337*3}"}],
        "expect": {"status_in": [200], "body_regex": r"(ar74011|4011|ar7k9z'\"<>|<b>ar7</b>)", "negative_control": True},
    },
    "multi_delimiter_arithmetic_polyglot": {
        "target": "flows", "methods": ["GET"],
        "inject_params": [{"q": "ar7{{1337*3}}${1337*3}<%= 1337*3 %>#{1337*3}[1337*3]z"}],
        "expect": {"status_in": [200], "body_regex": r"(ar74011|4011)", "negative_control": True},
    },
    "triple_slash_and_scheme_no_slash": {
        "target": "flows", "methods": ["GET"],
        "path_regex": r"(?i)(login|redir|next|return|go|callback)",
        "inject_params": [{"next": "///evil.example/ar"}, {"redirect": "https:evil.example/ar"}],
        "expect": {"status_in": [301, 302, 303, 307], "header_contains": {"location": "evil.example"}, "negative_control": True},
    },
    "traversal_deep_absolute_file_uri": {
        "target": "flows", "methods": ["GET"],
        "path_regex": r"(?i)(download|file|doc|template|view|export|include)",
        "inject_params": [{"file": "../../../../../../etc/passwd"}, {"file": "file:///etc/passwd"}],
        "expect": {"status_in": [200], "body_regex": r"root:[x*]:0:0:", "negative_control": True},
    },
    "xs_leak_fetch_metadata_sec_fetch_site": {
        "target": "flows", "methods": ["GET"],
        "path_regex": r"(?i)(search|filter|query|find|users|messages|profile|api/)",
        "inject_headers": [{"Sec-Fetch-Site": "cross-site", "Sec-Fetch-Mode": "no-cors", "Sec-Fetch-Dest": "document"}],
        "expect": {"status_in": [200], "min_length": 40, "negative_control": False},
    },
    "css_stylesheet_and_style_breakout": {
        "target": "flows", "methods": ["GET"],
        "inject_params": [{"style": "ar7k9z--ar:1;}z9k7"}, {"theme": "ar7k9z--ar:1;}z9k7"}],
        "expect": {"status_in": [200], "body_regex": r"ar7k9z--ar:1;\}", "negative_control": True},
    },
    "less_import_inline_file_read": {
        "target": "flows", "methods": ["GET"],
        "path_regex": r"(?i)(css|style|less|theme|preview)",
        "inject_params": [{"style": '; @import (inline) "/etc/passwd";'}, {"theme": '} @import (inline) "../../../../../../etc/passwd";'}],
        "expect": {"status_in": [200], "body_regex": r"root:[x*]:0:0:", "negative_control": True},
    },
    "crlf_double_and_unicode_bypass": {
        "target": "flows", "methods": ["GET"],
        "path_variants": ["{path}/%E5%98%8D%E5%98%8AX-Janus-CRLF:%20ar7k9z_crlf"],
        "inject_params": [{"next": "\u560d\u560aX-Janus-CRLF: ar7k9z_crlf"}],
        "expect": {"status_in": [200, 301, 302, 303, 307], "header_contains": {"x-janus-crlf": "ar7k9z_crlf"}, "negative_control": True},
    },
    "crlf_set_cookie_session_fixation": {
        "target": "flows", "methods": ["GET"],
        "inject_params": [{"next": "\r\nSet-Cookie: ar7k9z_ck=1"}, {"lang": "\u560d\u560aSet-Cookie: ar7k9z_ck=1"}],
        "expect": {"status_in": [200, 301, 302, 303, 307], "header_contains": {"set-cookie": "ar7k9z_ck=1"}, "negative_control": True},
    },
    "crlf_location_redirect_hijack": {
        "target": "flows", "methods": ["GET"],
        "path_regex": r"(?i)(redir|next|return|goto|login|callback|lang|view)",
        "inject_params": [{"next": "\r\nLocation: https://evil.ar7k9z.example/crlf"}],
        "expect": {"status_in": [200, 301, 302, 303, 307], "header_contains": {"location": "evil.ar7k9z.example"}, "negative_control": True},
    },
    "cmdi_echo_concat_and_arith_eval": {
        "target": "flows", "methods": ["GET"],
        "path_regex": r"(?i)(ping|dig|nslookup|traceroute|convert|ffmpeg|exec|shell|runcmd|diag|export)",
        "inject_params": [{"cmd": ";echo ar7k9z''_cmd9x;"}, {"host": "1.1.1.1$(echo _cmd9x)"}],
        "expect": {"status_in": [200], "body_regex": r"ar7k9z_cmd9x", "body_not_regex": r"\$\(echo _cmd9x\)", "negative_control": True},
    },
    "cmdi_ifs_brace_quote_wildcard_bypass": {
        "target": "flows", "methods": ["GET"],
        "inject_params": [{"cmd": ";e'c'h'o'${IFS}ar7k9z\"\"_cmd9x;"}, {"q": ";{printf,ar7k9z%s,_cmd9x};"}],
        "expect": {"status_in": [200], "body_regex": r"ar7k9z_cmd9x", "body_not_regex": r"\{printf,ar7k9z%s", "negative_control": True},
    },
    "cmdi_argument_flag_injection": {
        "target": "flows", "methods": ["GET"],
        "path_regex": r"(?i)(git|curl|tar|rsync|ssh|find|convert|ffmpeg|ping|dig)",
        "inject_params": [{"url": "--help"}, {"repo": "--help"}, {"file": "--ar-invalid-flag-9x"}],
        "expect": {"status_in": [200, 400, 422, 500], "body_regex": r"(?i)(usage:\s+\S+|unrecognized option|unknown option|options:)", "negative_control": True},
    },
    "cspt_unencoded_dotdot_hydration_probe": {
        "target": "flows", "methods": ["GET"],
        "inject_params": [{"id": "../ar7k9z_cspt"}, {"user": "..;/ar7k9z_cspt"}],
        "expect": {"status_in": [200], "body_regex": r"(?:fetch|axios|xhr\.open|hx-get|data-url|apiUrl)[^\n<]{0,180}\.\.[;/]ar7k9z_cspt", "negative_control": True},
    },
    "cspt_cache_deception_static_suffix_ato": {
        "target": "flows", "methods": ["GET"],
        "path_variants": ["{path}.css", "{path}/ar7k9z_cspt.css", "/assets/..%2f{trimmed}.css"],
        "expect": {"status_in": [200], "min_length": 20, "negative_control": True},
    },
    "cspt_waf_encoding_level_differential": {
        "target": "flows", "methods": ["GET"],
        "path_variants": ["{path}/%252e%252e%2far7k9z_cspt", "{path}/a%252fa/../../ar7k9z_cspt"],
        "expect": {"status_in": [200], "body_regex": r"(?:fetch|axios|xhr\.open|apiUrl)[^\n<]{0,180}(?:%2e%2e/|\.\./|a%2fa/\.\./\.\./)ar7k9z_cspt", "negative_control": True},
    },
}


def select_xss_strategies(profile: dict) -> list[str]:
    """Select & prioritize XSS strategies based on app architecture, stack, and defenses."""
    chosen: list[str] = []

    def _add(name: str) -> None:
        if name not in chosen:
            chosen.append(name)

    if profile.get("has_html", True):
        _add("xss_canary_probe")
        _add("xss_context_breakout_probe")
        _add("xss_url_scheme_probe")
        _add("charset_iso2022jp_differential")
        _add("dangling_markup_audit")
    if profile.get("has_ab_users") or profile.get("has_post_flows"):
        _add("xss_stored_ab_correlation")
        _add("xss_passive_multi_surface")
    frameworks = {str(f).lower() for f in (profile.get("frameworks") or [])}
    if frameworks & {"angularjs", "vue", "react", "angular", "htmx", "alpinejs"} or profile.get("has_templates"):
        _add("xss_csti_probe")
        _add("ssr_hydration_json_breakout")
        _add("js_static_dom_sinks")
        _add("browser_dom_mutation_verify")
    if profile.get("has_js") or profile.get("has_dom_sinks"):
        _add("js_static_dom_sinks")
        _add("websocket_sse_markdown_sink_audit")
        _add("script_gadget_and_importmap_audit")
        _add("dom_postmessage_sink")
        _add("dom_clobbering_audit")
        _add("csp_trusted_types_audit")
    if profile.get("has_non_html_api"):
        _add("xss_mime_sniff_check")
    if profile.get("has_csp") is False:
        _add("csp_trusted_types_audit")
    else:
        _add("csp_base_uri_relative_script")

    for fallback in METHOD_LADDER["xss"]:
        _add(fallback)
    return chosen


@dataclass
class StrategyDecision:
    category: str
    thinking_level: str
    methods: list[str]              # ordered methods to try next
    hypotheses: list[str] = field(default_factory=list)
    give_up: bool = False
    reasoning: str = ""


HYPOTHESIS_SYSTEM = """You are an application-security researcher who just FAILED to
find a vulnerability of a given class on a target. Generate NEW hypotheses for WHY
the standard methods failed and WHAT different method to try next. Be concrete and
technique-level. Respond ONLY as JSON:
{"why_failed":["..."],"new_methods":["..."],"new_thinking":"one sentence on the shift in approach"}"""


def prioritize_methods_for_sig(category: str, ladder: list[str], target_sig: str) -> list[str]:
    """Re-order candidate techniques dynamically using detected stack/WAF/auth signals."""
    if not target_sig or not ladder:
        return list(ladder)
    toks = {t.strip().lower() for t in target_sig.split(",") if t.strip()}
    boost: list[str] = []

    def _boost_matching(*substrs: str) -> None:
        for m in ladder:
            ml = m.lower()
            if any(sub in ml for sub in substrs) and m not in boost:
                boost.append(m)

    if any(t.startswith("waf:") for t in toks):
        _boost_matching("double_url", "inline_comment", "unicode", "encoding", "semicolon", "parser", "comma", "null", "hop_by_hop", "cdn_client_ip", "scheme_ssl_port", "polyglot")
    if "style" in toks:
        _boost_matching("css_stylesheet", "less_import", "html_heading")
    if "xsleak" in toks:
        _boost_matching("xs_leak", "cors", "samesite")
    if "cache" in toks:
        _boost_matching("cpdos", "hop_by_hop", "range", "unkeyed", "cache")
    if "h2" in toks:
        _boost_matching("http2", "h2c", "smuggling")
    if "admin" in toks:
        _boost_matching("hop_by_hop", "cdn_client_ip", "scheme_ssl_port", "middleware", "original_url")
    if "nextjs" in toks or "react" in toks:
        _boost_matching("nextjs_middleware", "ssr_hydration", "csti", "header_x_original_url")
    if "spring" in toks or "java" in toks:
        _boost_matching("semicolon", "el", "thymeleaf", "java_object", "actuator", "deserialization")
    if "express" in toks or "node" in toks:
        _boost_matching("mongoose", "json_expr", "prototype", "header_x_original_url", "path_norm")
    if "cookie" in toks:
        _boost_matching("cookie", "samesite", "csrf", "cswsh")
    if "graphql" in toks:
        _boost_matching("graphql", "batch", "alias", "get_csrf")
    if "ab" in toks:
        _boost_matching("swap", "cross_user", "stored", "ab_")
    if any(t.startswith(("jwt", "bearer_jwt")) for t in toks):
        _boost_matching("kid", "jku", "alg_none", "weak_secret", "jwe", "bearer_null")

    return list(dict.fromkeys(boost + list(ladder)))


class Strategy:
    def __init__(self, memory: Optional[Memory] = None, llm: Optional[LLM] = None):
        self.memory = memory or Memory()
        self.llm = llm

    def next_methods(self, category: str, target_sig: str = "",
                     attempt_round: int = 0) -> StrategyDecision:
        level = LEVELS[min(attempt_round, len(LEVELS) - 1)]
        ladder = list(METHOD_LADDER.get(category, []))

        # pull rules from the methodology library and merge their method slugs
        # into the ladder, so parsed playbooks extend the seed ladder.
        try:
            from learning import methodology_rag
            for r in methodology_rag.rules_for(category):
                if r["method"] not in ladder:
                    ladder.append(r["method"])
        except Exception:
            pass

        # 1) prefer methods that worked before (memory), then target-aware prioritized ladder
        if category == "xss" and target_sig:
            sig_tokens = {tok.strip().lower() for tok in target_sig.split(",") if tok.strip()}
            prioritized = select_xss_strategies({
                "has_html": "html" in sig_tokens or not sig_tokens,
                "has_js": "js" in sig_tokens or "spa" in sig_tokens,
                "has_dom_sinks": "dom" in sig_tokens,
                "has_ab_users": "ab" in sig_tokens,
                "has_post_flows": "post" in sig_tokens,
                "frameworks": [t for t in sig_tokens if t in ("angularjs", "vue", "react", "angular")],
            })
            ladder = list(dict.fromkeys(prioritized + ladder))
        elif target_sig:
            ladder = prioritize_methods_for_sig(category, ladder, target_sig)

        ranked = self.memory.methods_for(category, target_sig)
        proven = [m for m, rate in ranked if rate > 0.0]
        untried = self.memory.untried_methods(category, ladder, target_sig)
        methods = list(dict.fromkeys(proven + untried + [m for m in ladder if m not in proven and m not in untried]))

        decision = StrategyDecision(category=category, thinking_level=level,
                                    methods=methods,
                                    reasoning=f"round {attempt_round}: {len(proven)} proven, "
                                              f"{len(untried)} untried")

        # Ask LLM WHY previous methods failed during deep/extended escalation when available
        if level in ("deep", "extended") and self.llm and self.llm.available() and ranked:
            tried_bad = [m for m, rate in ranked if rate <= 0.0][:8]
            if tried_bad:
                diag = self.llm.json(
                    HYPOTHESIS_SYSTEM,
                    f"Category: {category}\nTarget signature: {target_sig}\nFailed methods: {tried_bad}",
                    max_tokens=500,
                )
                if isinstance(diag, dict):
                    for nm in diag.get("new_methods") or []:
                        nms = str(nm).strip()
                        if nms and nms not in decision.methods:
                            decision.methods.insert(0, nms)
                            self.learn_new_method(category, nms)
                    decision.hypotheses = [str(w) for w in (diag.get("why_failed") or [])[:4]]
                    if diag.get("new_thinking"):
                        decision.reasoning += f" | pivot: {diag['new_thinking']}"

        # 2) at 'novel', DISCOVER new methodologies (smart reasoning) and add them
        #    to the ladder so they get tried — LLM-backed, heuristic fallback.
        if level == "novel":
            from learning.methodology import discover_new_methods
            discovered = discover_new_methods(category, methods, target_sig, self.llm)
            new_names = [d.name for d in discovered if d.name not in methods]
            for d in discovered:
                self.learn_new_method(category, d.name)      # permanently extend the ladder
            decision.methods = methods + new_names
            decision.hypotheses = [f"{d.name}: {d.signal}" for d in discovered] or \
                ["standard methods exhausted"]
            decision.reasoning += f" | discovered {len(new_names)} new method(s)"

        # 3) web search: at deep+ levels, search for new techniques online
        if level in ("deep", "extended", "novel"):
            try:
                from agent.web_search import research_for_strategy, available as ws_available
                if ws_available():
                    tried_bad = [m for m, rate in ranked if rate <= 0.0][:5] if ranked else []
                    web_methods = research_for_strategy(category, target_sig, tried_bad, self.llm)
                    for wm in web_methods:
                        if wm not in decision.methods:
                            decision.methods.append(wm)
                            self.learn_new_method(category, wm)
                    if web_methods:
                        decision.reasoning += f" | web-search added {len(web_methods)} method(s)"
            except Exception:
                pass

        if not decision.methods:
            decision.give_up = True
        return decision

    def generate_mixed_methods(self, found_cats: set[str], target_sig: str = "") -> list[tuple[str, str]]:
        """Propose `(category, mixed_technique_label)` combinations across observed primitives."""
        mixes: list[tuple[str, str]] = []
        toks = {t.strip().lower() for t in (target_sig or "").split(",") if t.strip()}
        if "access-control" in found_cats or "admin" in toks or any(t.startswith("waf:") for t in toks):
            mixes.extend([
                ("403-and-401-bypasses", "hop_by_hop_connection_bypass"),
                ("403-and-401-bypasses", "cdn_client_ip_headers_bypass"),
                ("403-and-401-bypasses", "scheme_ssl_port_header_bypass"),
                ("injection-sqli-nosqli", "403_bypass_header_to_sqli"),
                ("mass-assignment", "admin_override_mass_assign"),
            ])
        if "cors" in found_cats or "cache" in toks:
            mixes.extend([
                ("headers", "xs_leak_fetch_metadata_sec_fetch_site"),
                ("web-cache-poisoning", "cache_keyed_cors_origin_poison"),
            ])
        if "xsleak" in toks or "headers" in found_cats or "session" in found_cats:
            mixes.append(("headers", "xs_leak_fetch_metadata_sec_fetch_site"))
        if "style" in toks or "xss" in found_cats:
            mixes.extend([
                ("xss", "css_stylesheet_and_style_breakout"),
                ("path-traversal", "less_import_inline_file_read"),
            ])
        if "html" in toks:
            mixes.extend([
                ("xss", "multi_context_shotgun_polyglot"),
                ("ssti", "multi_delimiter_arithmetic_polyglot"),
            ])
        if "traversal" in toks:
            mixes.append(("path-traversal", "traversal_deep_absolute_file_uri"))
        if "host-header-injection" in found_cats or "web-cache-poisoning" in found_cats:
            mixes.append(("xss", "host_header_cached_dangling_markup_xss"))
        if "graphql" in toks or "graphql" in found_cats:
            mixes.append(("nosqli", "graphql_vars_operator_injection"))
            mixes.append(("csrf", "graphql_get_downgrade_csrf"))
        if "oauth" in toks or "oauth-redirect" in found_cats:
            mixes.extend([
                ("open-redirect", "triple_slash_and_scheme_no_slash"),
                ("open-redirect", "same_origin_open_redirect_to_oauth_theft"),
            ])
        if "prototype-pollution" in found_cats:
            mixes.append(("xss", "prototype_pollution_dom_gadget"))
        if "crlf-injection" in found_cats or "ssrf" in found_cats:
            mixes.extend([
                ("crlf-injection", "crlf_set_cookie_session_fixation"),
                ("crlf-injection", "crlf_double_and_unicode_bypass"),
                ("crlf-injection", "crlf_location_redirect_hijack"),
            ])
        if "command-surface" in found_cats or "file-upload" in found_cats or "path-traversal" in found_cats:
            mixes.extend([
                ("command-surface", "cmdi_echo_concat_and_arith_eval"),
                ("command-surface", "cmdi_ifs_brace_quote_wildcard_bypass"),
                ("command-surface", "cmdi_argument_flag_injection"),
            ])
        if "cspt" in found_cats or "web-cache-poisoning" in found_cats or "csrf" in found_cats or "file-upload" in found_cats or "cspt" in toks or any(t.startswith("waf:") for t in toks):
            mixes.extend([
                ("cspt", "cspt_waf_encoding_level_differential"),
                ("cspt", "cspt_cache_deception_static_suffix_ato"),
                ("cspt", "cspt_unencoded_dotdot_hydration_probe"),
                ("web-cache-poisoning", "cache_keyed_cors_origin_poison"),
            ])
        dedup_mixes: list[tuple[str, str]] = []
        seen_mix: set[tuple[str, str]] = set()
        for pair in mixes:
            if pair not in seen_mix:
                seen_mix.add(pair)
                dedup_mixes.append(pair)
        mixes = dedup_mixes
        if self.llm and self.llm.available() and found_cats:
            res = self.llm.json(
                HYPOTHESIS_SYSTEM,
                f"Found primitives: {sorted(found_cats)}\nTarget sig: {target_sig}\n"
                "Suggest 2 cross-vulnerability mix ideas combining these primitives.",
                max_tokens=400,
            )
            if isinstance(res, dict):
                for m in (res.get("new_methods") or [])[:2]:
                    mixes.append(("attack-chain", str(m)))
        return mixes

    def record_result(self, category: str, method: str, target_sig: str,
                      outcome: str, confidence: int = 0, detail: str = "") -> None:
        """Persist the result so the ladder/strategy improves next time."""
        self.memory.record(Attempt(category=category, method=method, target_sig=target_sig,
                                   outcome=outcome, confidence=confidence, detail=detail))

    def learn_new_method(self, category: str, method: str) -> None:
        """Permanently add a newly-discovered method to the in-memory ladder."""
        METHOD_LADDER.setdefault(category, [])
        if method not in METHOD_LADDER[category]:
            METHOD_LADDER[category].append(method)

    def learn_from_success(self, category: str, method: str, detail: str,
                           probe: dict | None = None) -> str:
        """A bug was found via a method NOT in our standard methodology — generalize
        it into a reusable methodology + candidate signature, and extend the ladder.
        Returns the candidate-signature path. This is how the methodology upgrades."""
        from learning.methodology import synthesize_methodology, record_methodology
        dm = synthesize_methodology(category, method, detail, self.llm)
        self.learn_new_method(category, dm.name)
        self.record_result(category, dm.name, "", "found", confidence=90, detail=detail)
        return record_methodology(dm, probe=probe)
