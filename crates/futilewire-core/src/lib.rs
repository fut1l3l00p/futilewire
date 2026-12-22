//! Headless pure-Rust offline packet indexing, reassembly, and filtering core.

pub mod ctf;
pub mod decode;
pub mod error;
pub mod extract;
pub mod filter;
pub mod http;
pub mod intel;
pub mod model;
pub mod protocols;
pub mod reader;
pub mod reassembly;
pub mod search;
pub mod web_audit;
pub mod webshell;
pub mod yara_scan;

pub use ctf::{
    DnsCovertChannel, IcmpCovertResult, MAX_DNS_CONCAT_BYTES, MAX_DNS_ENTRIES,
    MAX_ICMP_CONCAT_BYTES, MAX_ICMP_SAMPLE_BYTES, MAX_ICMP_SAMPLES, MAX_USB_ENDPOINTS,
    MAX_USB_KBD_BYTES, MAX_USB_MOUSE_POINTS, MAX_USB_REPORTS, MousePoint, SqlBlindChar,
    SqlBlindResult, UsbHidResult, analyze_dns_covert, analyze_dns_covert_cancellable,
    analyze_icmp_covert, analyze_icmp_covert_cancellable, analyze_sql_blind,
    analyze_sql_blind_cancellable, analyze_usb_hid, analyze_usb_hid_cancellable,
};
pub use decode::{
    DEFAULT_AUTO_MAX_DEPTH, DEFAULT_MAX_EXPANSION_RATIO, DEFAULT_MAX_STEP_BYTES,
    DEFAULT_MAX_STREAM_SEGMENTS, DEFAULT_MAX_STREAM_TOTAL_BYTES, DecodeLimits, DecodeOp,
    DecodeResult, DecodeStepResult, apply_decode_op, auto_decode, auto_decode_cancellable,
    builtin_decode_presets, decode_stream_segments, decode_stream_segments_cancellable,
    run_decode_chain, run_decode_chain_cancellable,
};
pub use error::{CoreError, FilterError};
pub use extract::{
    ArtifactRisk, ArtifactSource, ExtractedArtifact, carve_polyglot_children,
    carve_polyglot_children_with_base_id, default_quarantine_dir, export_artifact,
    extract_artifacts, is_dangerous_extension, shannon_entropy, write_quarantined_artifact,
};
pub use filter::filter_packets;
pub use http::{
    HttpPathNode, HttpTransaction, MultipartFile, build_http_path_tree, decode_chunked,
    decompress_body, extract_http_transactions, extract_http_transactions_budgeted,
};
pub use intel::{
    AlertBreakdown, BEACON_FILTER_LEN, BEACON_PACKET_MIN_SAMPLES, BEACON_STREAM_MIN_SAMPLES,
    BeaconBucket, BeaconCandidate, BeaconPulse, EndpointRisk, IntelReport, LongConnFinding,
    MAX_BEACON_CANDIDATES, MAX_BEACON_PULSE_POINTS, MAX_BEACON_SAMPLES_PER_KEY,
    MAX_BEACON_STREAM_KEYS, MAX_ENDPOINT_ROWS, MAX_LONG_CONNS, MAX_PACKET_FALLBACK_PACKETS,
    MAX_PORT_MISMATCHES, MAX_RARE_SNIS, MAX_SCAN_FINDINGS, MAX_STORYLINE_CLUES,
    MAX_STORYLINE_EVENTS, MAX_STORYLINE_TOP_LIST, MAX_TRACKED_SNIS, PortMismatchFinding,
    RareSniFinding, ScanFinding, StorylineEvent, StorylineReport, StorylineStage, analyze_intel,
    analyze_intel_cancellable, build_storyline, render_storyline_markdown,
};
pub use model::{
    CaptureFormat, CaptureIndex, CaptureStats, DecryptionSecret, IndexProgress, NO_STREAM,
    PacketDetail, PacketLayer, PacketMeta, PacketRecord, ReassemblyConfig, StreamPayload,
    StreamSegment, StreamSummary, TransportProto, proto,
};
pub use protocols::{ParsedPacket, parse_packet};
pub use reader::index_capture;
pub use reassembly::{FragmentKey, FragmentOutcome, IpFragmentReassembler, TcpStreamAssembler};
pub use search::{
    ClueHit, ClueKind, find_default_clues, find_default_clues_cancellable, search_clues,
    search_clues_cancellable, search_clues_decoded, search_clues_decoded_cancellable,
};
pub use web_audit::{
    DEFAULT_MAX_SURFACE_BYTES, Severity, WebFinding, WebVulnCategory, audit_http_transactions,
    audit_http_transactions_cancellable, normalize_for_audit,
};
pub use webshell::{
    MAX_TUNNEL_FINDINGS, MAX_TUNNEL_STREAMS, MAX_WEBSHELL_BODY_BYTES,
    MAX_WEBSHELL_DECRYPTED_PREVIEW_BYTES, MAX_WEBSHELL_FINDINGS, MAX_WEBSHELL_KEYS, TunnelFinding,
    TunnelKind, WebshellConfidence, WebshellFamily, WebshellFinding, WebshellKeyConfig,
    analyze_proxy_tunnels, analyze_proxy_tunnels_cancellable, analyze_webshells,
    analyze_webshells_cancellable,
};
pub use yara_scan::{
    CompiledYaraRules, DEFAULT_YARA_RULES, MAX_YARA_RULE_BYTES, YaraMatch, compile_yara_rules,
    is_yara_enabled, load_yara_rules_file, scan_bytes_with_compiled, scan_bytes_with_yara,
};

#[cfg(test)]
mod tests;
