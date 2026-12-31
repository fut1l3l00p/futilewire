//! Headless pure-Rust offline packet indexing, reassembly, and filtering core.

pub mod auth_lateral;
pub mod bluetooth;
pub mod ctf;
pub mod dbc;
pub mod decode;
pub mod diff_pcap;
pub mod dns_deep;
pub mod error;
pub mod evidence;
pub mod extract;
pub mod filter;
pub mod fs_safe;
pub mod graph;
pub mod handoff;
pub mod http;
pub mod ics;
pub mod intel;
pub mod ioc;
pub mod iov;
pub mod lan_anomaly;
pub mod mail;
pub mod merge_pcap;
pub mod model;
pub mod noise;
pub mod preview;
pub mod protocols;
pub mod reader;
pub mod reassembly;
pub mod search;
pub mod subpcap;
pub mod timeline;
pub mod tls;
pub mod triage_dir;
pub mod web_audit;
pub mod webshell;
pub mod websocket;
pub mod wifi;
pub mod yara_scan;

pub use auth_lateral::{
    AuthEvent, AuthGroup, AuthLateralReport, AuthOutcome, JwtSafeClaims, LATERAL_PORTS,
    LateralMovementHint, MAX_AUTH_EVENTS, MAX_AUTH_GROUPS, MAX_AUTH_HEADER_BYTES,
    MAX_CLAIM_STR_LEN, MAX_JWT_PART_BYTES, MAX_LATERAL_PORTS_PER_HINT, MAX_LATERAL_TARGETS,
    MAX_STREAM_SCAN_BYTES, MAX_USERNAME_LEN, analyze_auth_lateral,
};
pub use bluetooth::{
    BtAdvReport, BtAttHandleSummary, BtDevice, BtHidReport, BtObexFile, BtReport, BtRfcommChannel,
    MAX_BT_ADV_REPORTS, MAX_BT_ATT_HANDLES, MAX_BT_ATT_STREAM_BYTES, MAX_BT_DEVICES,
    MAX_BT_HID_REPORTS, MAX_BT_L2CAP_REASM_BYTES, MAX_BT_OBEX_FILE_BYTES, MAX_BT_OBEX_FILES,
    MAX_BT_OBEX_GLOBAL_BYTES, MAX_BT_RFCOMM_CHANNELS, MAX_BT_RFCOMM_STREAM_BYTES,
    analyze_bluetooth, analyze_bluetooth_cancellable, analyze_bluetooth_with_budget,
};
pub use ctf::{
    DnsCovertChannel, IcmpCovertResult, MAX_DNS_CONCAT_BYTES, MAX_DNS_ENTRIES,
    MAX_ICMP_CONCAT_BYTES, MAX_ICMP_SAMPLE_BYTES, MAX_ICMP_SAMPLES, MAX_USB_ENDPOINTS,
    MAX_USB_KBD_BYTES, MAX_USB_MOUSE_POINTS, MAX_USB_REPORTS, MousePoint, SqlBlindChar,
    SqlBlindResult, UsbHidResult, analyze_dns_covert, analyze_dns_covert_cancellable,
    analyze_icmp_covert, analyze_icmp_covert_cancellable, analyze_sql_blind,
    analyze_sql_blind_cancellable, analyze_usb_hid, analyze_usb_hid_cancellable,
};
pub use dbc::{
    DbcByteOrder, DbcDatabase, DbcMessage, DbcMux, DbcSignal, DecodedDbcSignal, MAX_DBC_FILE_BYTES,
    MAX_DBC_MESSAGES, MAX_DBC_SIGNALS, decode_can_signals, extract_signal_raw, load_dbc_file,
    parse_dbc_str,
};
pub use decode::{
    DEFAULT_AUTO_MAX_DEPTH, DEFAULT_MAX_EXPANSION_RATIO, DEFAULT_MAX_STEP_BYTES,
    DEFAULT_MAX_STREAM_SEGMENTS, DEFAULT_MAX_STREAM_TOTAL_BYTES, DecodeLimits, DecodeOp,
    DecodeResult, DecodeStepResult, apply_decode_op, auto_decode, auto_decode_cancellable,
    builtin_decode_presets, decode_stream_segments, decode_stream_segments_cancellable,
    run_decode_chain, run_decode_chain_cancellable,
};
pub use diff_pcap::{
    DiffAlertCategoryDelta, DiffCaptureOverview, DiffEndpointItem, DiffNewAlert, DiffOverviewDelta,
    DiffPortItem, DiffSection, DiffStringItem, MAX_DIFF_ITEMS, MAX_DIFF_RAW_KEYS, PcapDiffReport,
    diff_captures_cancellable,
};
pub use dns_deep::{
    DNS_FAST_FLUX_MIN_IPS, DNS_FAST_FLUX_TTL_SECS, DgaCandidate, DnsDeepReport, DohDotEndpoint,
    FastFluxDomain, MAX_DNS_DOH_ENDPOINTS, MAX_DNS_FINDINGS, MAX_DNS_IPS_PER_DOMAIN,
    MAX_DNS_NX_GROUPS, MAX_DNS_SUBDOMAINS_PER_GROUP, MAX_DNS_TRACKED_DOMAINS, NxdomainBurst,
    analyze_dns_deep, analyze_dns_deep_cancellable,
};
pub use error::{CoreError, FilterError};
pub use evidence::{
    EVIDENCE_BUNDLE_VERSION, EvidenceBundleOptions, EvidenceBundleReport, EvidenceInput,
    MAX_REDACTION_CONFIG_BYTES, MAX_REDACTION_LITERALS, MAX_REDACTION_REGEX_SIZE,
    MAX_REDACTION_REGEXES, RedactionConfig, Redactor, csv_field, escape_html,
    export_evidence_bundle, load_redaction_config_file, redact_storyline_report,
};
pub use extract::{
    ArtifactRisk, ArtifactSource, ExtractDiagnostics, ExtractedArtifact, MAX_CARVED_GLOBAL_BYTES,
    MAX_EXTRACTED_ARTIFACTS, build_obex_artifact, carve_polyglot_children,
    carve_polyglot_children_with_base_id, carve_polyglot_children_with_budget,
    default_quarantine_dir, export_artifact, export_artifact_checked, extract_artifacts,
    extract_artifacts_cancellable, is_dangerous_extension, shannon_entropy,
    try_is_inside_capture_tree, try_is_same_or_inside_dir, write_quarantined_artifact,
};
pub use filter::filter_packets;
pub use graph::{
    CorrelationGraph, GraphBuildInput, GraphEdge, GraphNode, GraphNodeKind, MAX_GRAPH_EDGES,
    MAX_GRAPH_LAYOUT_ITERS, MAX_GRAPH_NODES, MAX_GRAPH_RAW_EDGES, MAX_GRAPH_RAW_NODES,
    build_correlation_graph,
};
pub use handoff::{
    ExternalToolConfig, HANDOFF_MANIFEST_VERSION, HandoffArtifactRecord, HandoffBundleReport,
    HandoffInput, HandoffIocSummary, HandoffManifest, MAX_EXTERNAL_TOOL_ARGS,
    MAX_EXTERNAL_TOOL_STR_LEN, MAX_EXTERNAL_TOOLS, MAX_HANDOFF_ARTIFACT_BYTES,
    MAX_HANDOFF_ARTIFACTS, MAX_HANDOFF_TOTAL_BYTES, PreparedExternalLaunch,
    export_handoff_bundle_cancellable, normalize_external_tools, prepare_external_tool_launch,
    revalidate_external_tool_exe,
};
pub use http::{
    HttpPathNode, HttpTransaction, MultipartFile, build_http_path_tree, decode_chunked,
    decompress_body, extract_http_transactions, extract_http_transactions_budgeted,
    extract_http_transactions_budgeted_cancellable,
};
pub use ics::{
    IcsAnomaly, IcsDevice, IcsEvent, IcsProtocol, IcsProtocolSummary, IcsReport, MAX_ICS_ANOMALIES,
    MAX_ICS_DEVICES, MAX_ICS_EVENTS, MAX_ICS_STREAM_BYTES, MAX_ICS_TOTAL_SCAN_BYTES,
    MAX_ICS_TRACKED_FLOWS, PacketIcsMatch, analyze_ics, analyze_ics_cancellable, dnp3_crc16,
    probe_ics_packet,
};
pub use intel::{
    AlertBreakdown, AttackMapping, BEACON_FILTER_LEN, BEACON_PACKET_MIN_SAMPLES,
    BEACON_STREAM_MIN_SAMPLES, BeaconBucket, BeaconCandidate, BeaconPulse, EndpointRisk,
    IntelReport, LongConnFinding, MAX_BEACON_CANDIDATES, MAX_BEACON_PULSE_POINTS,
    MAX_BEACON_SAMPLES_PER_KEY, MAX_BEACON_STREAM_KEYS, MAX_ENDPOINT_ROWS, MAX_LONG_CONNS,
    MAX_PACKET_FALLBACK_PACKETS, MAX_PORT_MISMATCHES, MAX_RARE_SNIS, MAX_SCAN_FINDINGS,
    MAX_STORYLINE_CLUES, MAX_STORYLINE_EVENTS, MAX_STORYLINE_TOP_LIST, MAX_TRACKED_SNIS,
    PortMismatchFinding, RareSniFinding, ScanFinding, StorylineEvent, StorylineReport,
    StorylineStage, analyze_intel, analyze_intel_cancellable, build_storyline,
    extend_storyline_with_ics_iov, extend_storyline_with_m4, render_storyline_markdown,
};
pub use ioc::{
    EveAlertEntry, IocEntry, IocFormat, IocMatch, IocMatchKind, IocMatchReport, IocMatchTarget,
    IocRuleSet, MAX_EVE_EVENTS, MAX_IOC_ENTRIES, MAX_IOC_FILE_BYTES, MAX_IOC_MATCHES,
    MAX_IOC_RULE_FILES, MAX_SIGMA_RULES, SigmaBlock, SigmaCondition, SigmaMatcher, SigmaModifier,
    SigmaRule, extend_storyline_with_ioc, load_ioc_rule_files, match_ioc_rules_cancellable,
    parse_ioc_str,
};
pub use iov::{
    CanIdSummary, DbcSignalPoint, DbcSignalSeries, IovAnomaly, IovEvent, IovProtocol,
    IovProtocolSummary, IovReport, MAX_IOV_ANOMALIES, MAX_IOV_CAN_IDS,
    MAX_IOV_CAN_TIMESTAMPS_PER_ID, MAX_IOV_DBC_POINTS_PER_SERIES, MAX_IOV_DBC_SERIES,
    MAX_IOV_EVENTS, MAX_IOV_ISOTP_CHANNELS, MAX_IOV_ISOTP_PDU_BYTES, MAX_IOV_J1939_SESSIONS,
    MAX_IOV_TCP_STREAM_BYTES, MAX_IOV_TOTAL_SCAN_BYTES, PacketIovMatch, analyze_iov,
    analyze_iov_cancellable, probe_iov_packet,
};
pub use lan_anomaly::{
    ArpAnomalyEntry, DhcpServerEntry, Dhcpv6ServerEntry, GRATUITOUS_ARP_FLOOD_THRESHOLD,
    IcmpRedirectEntry, Icmpv6RedirectEntry, LanAnomalyReport, MAX_ARP_IPS, MAX_DHCP_SERVERS,
    MAX_ICMP_REDIRECTS, MAX_MACS_PER_IP, analyze_lan_anomalies,
};
pub use mail::{
    MAX_MAIL_ATTACHMENTS, MAX_MAIL_BODY_PREVIEW_BYTES, MAX_MAIL_MESSAGES, MAX_MAIL_MIME_DEPTH,
    MAX_MAIL_MIME_PARTS, MAX_MAIL_RECEIVED_HOPS, MAX_MAIL_TOTAL_BYTES, MAX_MAIL_URLS,
    MailAttachment, MailAuthVerdicts, MailMessage, MailReport, analyze_mail,
    analyze_mail_cancellable, decode_rfc2047,
};
pub use merge_pcap::{
    MAX_MERGE_INPUTS, MAX_MERGE_INTERFACES, MAX_MERGE_PACKET_BYTES, MIN_MERGE_INPUTS,
    MergeInputSummary, MergeOffset, MergePcapReport, merge_captures_cancellable,
    parse_merge_offset,
};
pub use model::{
    CaptureFormat, CaptureIndex, CaptureStats, DecryptionSecret, IndexProgress, NO_STREAM,
    PacketDetail, PacketLayer, PacketMeta, PacketRecord, ReassemblyConfig, StreamPayload,
    StreamSegment, StreamSummary, TransportProto, linktype, proto, sanitize_terminal_inline,
    sanitize_terminal_text,
};
pub use noise::{
    Ja3AlertContext, MAX_NOISE_RULE_FILE_BYTES, MAX_NOISE_RULE_STR_LEN, MAX_NOISE_RULES_TOTAL,
    NoiseDecision, NoiseSafetySignals, NoiseWhitelistConfig, load_noise_whitelist_file,
};
pub use preview::{
    HexPreviewPage, ImagePreviewMeta, MAX_PE_ENTROPY_TOTAL_BYTES, MAX_PE_SECTIONS,
    MAX_PREVIEW_HEX_PAGE_BYTES, MAX_PREVIEW_IMAGE_BYTES, MAX_PREVIEW_IMAGE_DIM,
    MAX_PREVIEW_IMAGE_PIXELS, MAX_PREVIEW_TEXT_BYTES, MAX_PREVIEW_TEXT_LINES,
    PE_HIGH_ENTROPY_THRESHOLD, PePreview, PeSectionInfo, TextPreview, inspect_image_metadata,
    parse_pe_sections, preview_hex_page, preview_text,
};
pub use protocols::{ParsedPacket, parse_packet};
pub use reader::{index_capture, index_capture_cancellable};
pub use reassembly::{FragmentKey, FragmentOutcome, IpFragmentReassembler, TcpStreamAssembler};
pub use search::{
    ClueHit, ClueKind, find_default_clues, find_default_clues_cancellable, search_clues,
    search_clues_cancellable, search_clues_decoded, search_clues_decoded_cancellable,
};
pub use subpcap::{
    DEFAULT_MAX_SUBPCAP_PACKETS, MAX_FRAME_NUMBER, MAX_FRAME_RANGE_SEGMENTS, MAX_FRAME_SPEC_LEN,
    MAX_SUBPCAP_PACKET_BYTES, SubPcapExportReport, SubPcapSelector, export_subpcap,
    export_subpcap_all, export_subpcap_by_filter, export_subpcap_by_indices,
    export_subpcap_by_ranges, parse_frame_ranges,
};
pub use timeline::{
    MAX_TIMELINE_BUCKETS, MIN_TIMELINE_BUCKETS, TimeWindow, TimelineBucket, TimelineHistogram,
    build_timeline_histogram, format_relative_ts_us,
};
pub use tls::{
    Ja3Fingerprint, MAX_JA3_ENTRIES, MAX_JA3_RAW_LEN, MAX_JA3S_ENTRIES, MAX_TLS_ALPN_ENTRIES,
    MAX_TLS_ENTRY_SAMPLES, MAX_TLS_SNI_ENTRIES, MAX_TLS_VERSION_ENTRIES, PCAPNG_DSB_TYPE_TLSK,
    TlsClientHelloInfo, TlsCountEntry, TlsServerHelloInfo, TlsSummary, analyze_tls_summary,
    analyze_tls_summary_cancellable, format_tls_version, is_grease_value, parse_tls_handshake_info,
};
pub use triage_dir::{
    DEFAULT_TRIAGE_MAX_FILES, DEFAULT_TRIAGE_TIMEOUT_SECS, MAX_TRIAGE_DIR_DEPTH,
    MAX_TRIAGE_MAX_FILES, MAX_TRIAGE_TIMEOUT_SECS, TriageDirEntry, TriageDirError,
    TriageDirOptions, TriageDirReport, render_triage_dir_markdown, render_triage_dir_text,
    triage_directory_cancellable, validate_triage_dir_output_path, write_triage_dir_output,
};
pub use web_audit::{
    DEFAULT_MAX_SURFACE_BYTES, Severity, WebFinding, WebVulnCategory, audit_http_transactions,
    audit_http_transactions_cancellable, normalize_for_audit,
};
pub use webshell::{
    MAX_AUTO_CANDIDATE_KEYS, MAX_KEY_FILE_BYTES, MAX_KEY_FILE_KEYS, MAX_KEY_LEN_BYTES,
    MAX_TUNNEL_FINDINGS, MAX_TUNNEL_STREAMS, MAX_WEBSHELL_BODY_BYTES,
    MAX_WEBSHELL_DECRYPTED_PREVIEW_BYTES, MAX_WEBSHELL_FINDINGS, MAX_WEBSHELL_KEYS, TunnelFinding,
    TunnelKind, WebshellConfidence, WebshellFamily, WebshellFinding, WebshellKeyConfig,
    analyze_proxy_tunnels, analyze_proxy_tunnels_cancellable, analyze_webshells,
    analyze_webshells_cancellable, analyze_webshells_with_extra_keys,
    extract_candidate_keys_from_artifacts, load_webshell_key_file,
};
pub use websocket::{
    MAX_WS_HEX_PREVIEW_BYTES, MAX_WS_MESSAGE_BYTES, MAX_WS_MESSAGES_PER_SESSION,
    MAX_WS_PREVIEW_BYTES, MAX_WS_SESSIONS, MAX_WS_TOTAL_BYTES, MAX_WS_TOTAL_MESSAGES, WsDirection,
    WsMessage, WsOpcode, WsReport, WsSession, analyze_websocket, analyze_websocket_cancellable,
};
pub use wifi::{
    DeauthEvent, Hc22000Entry, Hc22000Kind, MAX_HC22000_LINES, MAX_WIFI_APS, MAX_WIFI_CLIENTS,
    MAX_WIFI_DEAUTH_ENTRIES, MAX_WIFI_HANDSHAKES, MAX_WIFI_PMKIDS, RadiotapMeta, RogueApAlert,
    WifiAp, WifiClient, WifiEncryption, WifiReport, analyze_wifi, analyze_wifi_cancellable,
    parse_radiotap_meta, render_hc22000,
};
pub use yara_scan::{
    CompiledYaraRules, DEFAULT_YARA_RULES, MAX_YARA_DISK_READ_BYTES, MAX_YARA_RULE_BYTES,
    YaraMatch, compile_yara_rules, is_yara_enabled, load_yara_rules_file,
    read_quarantined_artifact_bytes, scan_bytes_with_compiled, scan_bytes_with_yara,
};

#[cfg(test)]
mod tests;
