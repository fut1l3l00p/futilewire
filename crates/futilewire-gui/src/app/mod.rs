#[cfg(feature = "yara")]
use std::collections::HashMap;
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;

use crossbeam_channel::{Receiver, Sender, unbounded};
use egui::{
    Color32, CornerRadius, CursorIcon, Frame, Margin, RichText, ScrollArea, Stroke, Ui, vec2,
};
use egui_extras::{Column, TableBuilder};
use futilewire_core::{
    AuthLateralReport, BtReport, CaptureIndex, ClueHit, CorrelationGraph, DecodeResult,
    DnsCovertChannel, DnsDeepReport, EvidenceBundleOptions, EvidenceBundleReport, EvidenceInput,
    ExtractedArtifact, FilterError, GraphBuildInput, HttpPathNode, HttpTransaction,
    IcmpCovertResult, IcsReport, IndexProgress, IntelReport, IovReport, LanAnomalyReport,
    MailReport, NO_STREAM, PacketDetail, ReassemblyConfig, Severity, SqlBlindResult,
    StorylineReport, StreamPayload, SubPcapExportReport, TimeWindow, TimelineHistogram, TlsSummary,
    TunnelFinding, UsbHidResult, WebFinding, WebshellConfidence, WebshellFinding,
    WebshellKeyConfig, WifiReport, WsReport, analyze_auth_lateral, analyze_bluetooth_cancellable,
    analyze_dns_covert_cancellable, analyze_dns_deep_cancellable, analyze_icmp_covert_cancellable,
    analyze_ics_cancellable, analyze_intel_cancellable, analyze_iov_cancellable,
    analyze_lan_anomalies, analyze_mail_cancellable, analyze_proxy_tunnels_cancellable,
    analyze_sql_blind_cancellable, analyze_tls_summary_cancellable, analyze_usb_hid_cancellable,
    analyze_webshells_cancellable, analyze_webshells_with_extra_keys,
    analyze_websocket_cancellable, analyze_wifi_cancellable, audit_http_transactions_cancellable,
    auto_decode_cancellable, build_correlation_graph, build_http_path_tree, build_storyline,
    build_timeline_histogram, decode_stream_segments_cancellable, default_quarantine_dir,
    export_evidence_bundle, export_subpcap_by_indices, extend_storyline_with_ics_iov,
    extend_storyline_with_m4, extract_candidate_keys_from_artifacts,
    find_default_clues_cancellable, index_capture_cancellable, load_dbc_file,
    load_noise_whitelist_file, load_webshell_key_file, proto, render_storyline_markdown,
    run_decode_chain_cancellable, search_clues_cancellable, write_quarantined_artifact,
};
#[cfg(feature = "yara")]
use futilewire_core::{
    DEFAULT_YARA_RULES, YaraMatch, compile_yara_rules, load_yara_rules_file,
    read_quarantined_artifact_bytes, scan_bytes_with_compiled,
};
use futilewire_tshark::{
    LateralEnrichReport, TlsDecryptReport, TsharkBridge, TsharkError, TsharkStatus,
};

use crate::analysis_ui::{AnalysisAction, AnalysisUiState, show_analysis_view};
use crate::decode_ui::{DecodeAction, DecodeUiState, show_decode_view};
use crate::fonts::LoadedFonts;
use crate::graph_ui::GraphUiState;
use crate::hex::show_hex_view;
use crate::icons::{IconKind, paint_brand_mark, paint_icon};
use crate::ics_iov_ui::{IcsIovAction, IcsIovUiState, show_ics_iov_view};
use crate::intel_ui::{IntelAction, IntelUiState, show_intel_view, show_storyline_view};
use crate::lateral_ui::{LateralAction, LateralUiState, show_lateral_view};
use crate::overview::{
    OverviewAction, OverviewStats, OverviewUiState, TimelineBrushState, TimelineWidgetAction,
    show_overview_dashboard, show_time_window_banner,
};
use crate::prefs::UserPrefs;
use crate::theme::{AppTheme, ThemeTokens, apply_theme};
use crate::tls_ui::{TlsAction, TlsUiState, show_tls_view};
use crate::wireless_ui::{WirelessAction, WirelessUiState, show_wireless_view};
use crate::workbench::{
    Bookmark, DecodedImagePayload, WorkbenchAction, WorkbenchState, decode_bounded_image,
    show_workbench,
};

mod events;
mod views;
mod workers;

#[cfg(test)]
mod tests;

#[derive(Clone, Copy, PartialEq, Eq)]
enum ActiveTab {
    Overview,
    Packets,
    Stream,
    Workbench,
    Decode,
    Analysis,
    Intel,
    Storyline,
    Tls,
    Lateral,
    Wireless,
    IcsIov,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FilterEngine {
    None,
    RustCore,
    TsharkFallback,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum StreamViewMode {
    Text,
    Hex,
}

const STREAM_PAGE_SIZE: usize = 16;

#[derive(Clone, Debug)]
enum PacketSet {
    All(usize),
    Filtered(Arc<[u32]>),
}

impl Default for PacketSet {
    fn default() -> Self {
        Self::All(0)
    }
}

enum PacketSetIter<'a> {
    All(std::ops::Range<u32>),
    Filtered(std::slice::Iter<'a, u32>),
}

impl Iterator for PacketSetIter<'_> {
    type Item = u32;

    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::All(range) => range.next(),
            Self::Filtered(iter) => iter.next().copied(),
        }
    }
}

impl PacketSet {
    fn from_vec(indices: Vec<u32>) -> Self {
        Self::Filtered(Arc::from(indices))
    }

    fn len(&self) -> usize {
        match self {
            Self::All(len) => *len,
            Self::Filtered(indices) => indices.len(),
        }
    }

    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn get(&self, pos: usize) -> Option<u32> {
        match self {
            Self::All(len) => (pos < *len).then_some(pos as u32),
            Self::Filtered(indices) => indices.get(pos).copied(),
        }
    }

    fn index_of(&self, packet_idx: u32) -> Option<usize> {
        match self {
            Self::All(len) => {
                let idx = packet_idx as usize;
                (idx < *len).then_some(idx)
            }
            Self::Filtered(indices) => indices.binary_search(&packet_idx).ok(),
        }
    }

    fn iter(&self) -> PacketSetIter<'_> {
        match self {
            Self::All(len) => PacketSetIter::All(0..*len as u32),
            Self::Filtered(indices) => PacketSetIter::Filtered(indices.iter()),
        }
    }

    fn to_vec(&self) -> Vec<u32> {
        self.iter().collect()
    }
}

struct WorkbenchAuxParts {
    wifi: WifiReport,
    bt: BtReport,
    tls_summary: TlsSummary,
    auth_lateral: AuthLateralReport,
    lan_anomaly: LanAnomalyReport,
    ws_report: WsReport,
    mail_report: MailReport,
    dns_deep_report: DnsDeepReport,
    dbc_reload_outcome: Option<Result<(usize, usize), String>>,
    ics: IcsReport,
    iov: IovReport,
    wireless_err: Option<String>,
}

type WebAnalysisScan = (
    Vec<WebFinding>,
    Vec<SqlBlindResult>,
    Vec<WebshellFinding>,
    Vec<TunnelFinding>,
);

struct WorkbenchScanParts {
    web_findings: Vec<WebFinding>,
    sql_blinds: Vec<SqlBlindResult>,
    webshell_findings: Vec<WebshellFinding>,
    tunnel_findings: Vec<TunnelFinding>,
    dns_coverts: Vec<DnsCovertChannel>,
    icmp_coverts: Vec<IcmpCovertResult>,
    usb_hid: UsbHidResult,
    intel: IntelReport,
    aux: WorkbenchAuxParts,
}

fn split_endpoint_ip(ep: &str) -> (&str, bool) {
    if let Some(rest) = ep.strip_prefix('[')
        && let Some(end) = rest.find(']')
    {
        return (&rest[..end], true);
    }
    if ep.matches(':').count() >= 2 {
        return (ep, true);
    }
    if let Some((host, _)) = ep.rsplit_once(':') {
        return (host, false);
    }
    (ep, false)
}

#[cfg(feature = "yara")]
type YaraScanPayload = (HashMap<usize, Vec<YaraMatch>>, usize, usize, Vec<String>);

type WebshellRescanPayload = (Vec<WebshellFinding>, Box<IntelReport>, usize, usize);

pub(crate) fn should_confirm_close(
    has_capture: bool,
    is_busy: bool,
    has_quarantine_files: bool,
) -> bool {
    has_capture || is_busy || has_quarantine_files
}

/// Remove entries from `paths` that no longer exist on disk.
pub(crate) fn prune_missing_quarantine_files(paths: &mut HashSet<PathBuf>) {
    paths.retain(|p| std::fs::symlink_metadata(p).is_ok());
}

/// Remove only regular, non-symlink, quarantine-managed files directly inside
/// `quarantine_root` (the system temp quarantine dir). Returns `(removed, skipped_or_failed)`.
pub(crate) fn cleanup_session_quarantine_files(
    paths: &HashSet<PathBuf>,
    quarantine_root: &Path,
) -> (usize, usize) {
    let Ok(root_meta) = std::fs::symlink_metadata(quarantine_root) else {
        return (0, paths.len());
    };
    if root_meta.file_type().is_symlink() || !root_meta.file_type().is_dir() {
        return (0, paths.len());
    }
    let Ok(root_canon) = std::fs::canonicalize(quarantine_root) else {
        return (0, paths.len());
    };
    let mut removed = 0usize;
    let mut skipped = 0usize;
    for path in paths {
        // Must sit directly under quarantine_root without `..` traversal components.
        if path
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            skipped += 1;
            continue;
        }
        let parent_ok = path
            .parent()
            .is_some_and(|p| std::fs::canonicalize(p).is_ok_and(|cp| cp == root_canon));
        if !parent_ok {
            skipped += 1;
            continue;
        }
        let managed = path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(crate::workbench::is_quarantine_managed_file);
        if !managed {
            skipped += 1;
            continue;
        }
        let Ok(link_meta) = std::fs::symlink_metadata(path) else {
            skipped += 1;
            continue;
        };
        if link_meta.file_type().is_symlink() || !link_meta.file_type().is_file() {
            skipped += 1;
            continue;
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt as _;
            const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
            if link_meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                skipped += 1;
                continue;
            }
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            if link_meta.nlink() != 1 {
                skipped += 1;
                continue;
            }
        }
        let mut perms = link_meta.permissions();
        if perms.readonly() {
            #[cfg(unix)]
            {
                use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
                if let Ok(f) = std::fs::File::open(path)
                    && let Ok(open_meta) = f.metadata()
                    && open_meta.dev() == link_meta.dev()
                    && open_meta.ino() == link_meta.ino()
                    && open_meta.nlink() == 1
                {
                    perms.set_mode(0o600);
                    let _ = f.set_permissions(perms);
                } else {
                    skipped += 1;
                    continue;
                }
            }
            #[cfg(windows)]
            {
                use std::os::windows::fs::{MetadataExt as _, OpenOptionsExt as _};
                const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
                const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
                const FILE_READ_ATTRIBUTES: u32 = 0x0080;
                const FILE_WRITE_ATTRIBUTES: u32 = 0x0100;
                if let Ok(f) = std::fs::OpenOptions::new()
                    .access_mode(FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES)
                    .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
                    .open(path)
                    && let Ok(open_meta) = f.metadata()
                    && open_meta.file_type().is_file()
                    && open_meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0
                {
                    #[allow(clippy::permissions_set_readonly_false)]
                    perms.set_readonly(false);
                    let _ = f.set_permissions(perms);
                } else {
                    skipped += 1;
                    continue;
                }
            }
            #[cfg(not(any(unix, windows)))]
            {
                #[allow(clippy::permissions_set_readonly_false)]
                perms.set_readonly(false);
                let _ = std::fs::set_permissions(path, perms);
            }
        }
        if std::fs::symlink_metadata(path).is_ok_and(|m| {
            let not_reparse = {
                #[cfg(windows)]
                {
                    use std::os::windows::fs::MetadataExt as _;
                    m.file_attributes() & 0x0400 == 0
                }
                #[cfg(not(windows))]
                {
                    true
                }
            };
            !m.file_type().is_symlink() && m.file_type().is_file() && not_reparse
        }) && std::fs::remove_file(path).is_ok()
        {
            removed += 1;
        } else {
            skipped += 1;
        }
    }
    (removed, skipped)
}

#[derive(Clone, Debug, Default)]
struct BtEnrichOutcome {
    att_rows: usize,
    obex_rows: usize,
    att_missing: bool,
    obex_missing: bool,
    att_truncated: bool,
    obex_truncated: bool,
    limit: usize,
}

fn apply_bt_enrich_outcome(bt: &mut BtReport, outcome: &BtEnrichOutcome) -> String {
    if outcome.att_missing {
        let m = "tshark 缺少 btatt 字段，跳过 ATT 交叉计数".to_string();
        if !bt.notes.contains(&m) {
            bt.notes.push(m);
        }
    }
    if outcome.obex_missing {
        let m = "tshark 缺少 obex 字段，跳过 OBEX 交叉计数".to_string();
        if !bt.notes.contains(&m) {
            bt.notes.push(m);
        }
    }
    if outcome.att_missing && outcome.obex_missing {
        let m = "tshark 缺少全部蓝牙交叉统计字段，未完成交叉计数".to_string();
        if !bt.notes.contains(&m) {
            bt.notes.push(m.clone());
        }
        return m;
    }
    let useful = outcome.att_rows + outcome.obex_rows;
    if useful > 0 {
        bt.tshark_enriched = true;
    }
    let trunc_hint = if outcome.att_truncated || outcome.obex_truncated {
        format!("（已达 {} 行上限，结果可能截断）", outcome.limit)
    } else {
        String::new()
    };
    let note = format!(
        "tshark 交叉计数：ATT 行 {} 条，OBEX 行 {} 条{trunc_hint}",
        outcome.att_rows, outcome.obex_rows
    );
    if !bt.notes.contains(&note) {
        bt.notes.push(note.clone());
    }
    note
}

fn bytes_to_hex_fast(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

enum WorkerEvent {
    IndexProgress {
        capture_gen: u64,
        progress: IndexProgress,
    },
    IndexDone {
        capture_gen: u64,
        result: Result<Box<(CaptureIndex, OverviewStats)>, String>,
    },
    WorkbenchScanDone {
        capture_gen: u64,
        scan_gen: u64,
        clues_gen: u64,
        dbc_gen: u64,
        dbc_reload_outcome: Option<Result<(usize, usize), String>>,
        txns: Vec<HttpTransaction>,
        paths: Vec<HttpPathNode>,
        artifacts: Vec<ExtractedArtifact>,
        clues: Vec<ClueHit>,
        web_findings: Vec<WebFinding>,
        webshell_findings: Vec<WebshellFinding>,
        tunnel_findings: Vec<TunnelFinding>,
        sql_blinds: Vec<SqlBlindResult>,
        dns_coverts: Vec<DnsCovertChannel>,
        icmp_coverts: Vec<IcmpCovertResult>,
        usb_hid: Box<UsbHidResult>,
        intel: Box<IntelReport>,
        wifi: Box<WifiReport>,
        bt: Box<BtReport>,
        ics: Box<IcsReport>,
        iov: Box<IovReport>,
        tls_summary: Box<TlsSummary>,
        auth_lateral: Box<AuthLateralReport>,
        lan_anomaly: Box<LanAnomalyReport>,
        m1_reports: Box<(WsReport, MailReport, DnsDeepReport)>,
        wireless_err: Option<String>,
    },
    LateralEnrichDone {
        capture_gen: u64,
        enrich_gen: u64,
        result: Result<LateralEnrichReport, String>,
    },
    TlsDecryptDone {
        capture_gen: u64,
        decrypt_gen: u64,
        result: Result<TlsDecryptReport, String>,
    },
    WifiDecryptDone {
        capture_gen: u64,
        decrypt_gen: u64,
        result: Result<PathBuf, String>,
    },
    BtTsharkEnrichDone {
        capture_gen: u64,
        enrich_gen: u64,
        result: Result<BtEnrichOutcome, String>,
    },
    DbcRescanReady {
        r#gen: u64,
        dbc_path: Option<PathBuf>,
        result: Result<IovReport, String>,
    },
    WorkbenchScanFailed {
        capture_gen: u64,
        scan_gen: u64,
        message: String,
    },
    WebshellRescanDone {
        capture_gen: u64,
        rescan_gen: u64,
        result: Result<WebshellRescanPayload, String>,
    },
    CluesDone {
        capture_gen: u64,
        clues_gen: u64,
        result: Result<Vec<ClueHit>, String>,
    },
    StorylineReady {
        capture_gen: u64,
        storyline_gen: u64,
        result: Result<Box<StorylineReport>, String>,
    },
    TimelineGraphReady {
        capture_gen: u64,
        derive_gen: u64,
        result: Result<(TimelineHistogram, CorrelationGraph), String>,
    },
    RustFilterDone {
        capture_gen: u64,
        filter_gen: u64,
        expr: String,
        result: Result<Vec<u32>, FilterError>,
    },
    TsharkFilterDone {
        capture_gen: u64,
        filter_gen: u64,
        expr: String,
        result: Result<Vec<u32>, String>,
    },
    TsharkTreeDone {
        capture_gen: u64,
        tree_gen: u64,
        frame: u32,
        result: Result<String, String>,
    },
    StreamLoaded {
        capture_gen: u64,
        stream_gen: u64,
        result: Result<(Arc<StreamPayload>, Vec<String>), String>,
    },
    DecodeDone {
        capture_gen: u64,
        decode_gen: u64,
        label: &'static str,
        result: Result<DecodeResult, String>,
    },
    DecodeStreamDone {
        capture_gen: u64,
        decode_gen: u64,
        stream_id: u32,
        result: Result<Vec<(bool, DecodeResult)>, String>,
    },
    SubPcapExportDone {
        capture_gen: u64,
        export_gen: u64,
        result: Result<SubPcapExportReport, String>,
    },
    EvidenceBundleDone {
        capture_gen: u64,
        export_gen: u64,
        result: Result<EvidenceBundleReport, String>,
    },
    HandoffBundleDone {
        capture_gen: u64,
        export_gen: u64,
        result: Result<futilewire_core::HandoffBundleReport, String>,
    },
    IocCorrelateDone {
        capture_gen: u64,
        ioc_gen: u64,
        result: Result<futilewire_core::IocMatchReport, String>,
    },
    IocRulesLoaded {
        import_gen: u64,
        result: Result<futilewire_core::IocRuleSet, String>,
    },
    StorylineExportDone {
        export_gen: u64,
        dest: PathBuf,
        result: Result<(), String>,
    },
    #[cfg(feature = "yara")]
    YaraScanDone {
        capture_gen: u64,
        yara_gen: u64,
        result: Result<YaraScanPayload, String>,
    },
    ImagePreviewDecoded {
        capture_gen: u64,
        preview_gen: u64,
        key: (usize, String),
        result: DecodedImagePayload,
    },
    TsharkDetected(TsharkBridge),
}

pub struct FutilewireApp {
    tx: Sender<WorkerEvent>,
    rx: Receiver<WorkerEvent>,

    theme: AppTheme,
    tokens: ThemeTokens,
    loaded_fonts: LoadedFonts,
    prefs: UserPrefs,

    tshark: TsharkBridge,
    tshark_detecting: bool,
    tshark_path_input: String,
    show_tshark_window: bool,

    // Monotonic generation counters to prevent stale async event races (H-01)
    loading_capture_gen: u64,
    active_capture_gen: u64,
    scan_gen: u64,
    filter_gen: u64,
    clues_gen: u64,
    storyline_gen: u64,
    derive_gen: u64,
    decode_gen: u64,
    preview_gen: u64,
    ioc_import_gen: u64,
    storyline_export_gen: u64,
    decode_cancel: Option<Arc<AtomicBool>>,
    webshell_rescan_gen: u64,
    webshell_rescan_cancel: Option<Arc<AtomicBool>>,
    webshell_rescanning: bool,
    webshell_status_msg: Option<(String, bool)>,

    // Auto-hide hover sidebar state (smooth animated drawer + optional pin)
    sidebar_pinned: bool,
    sidebar_hover_open: bool,

    active_tab: ActiveTab,
    capture: Option<Arc<CaptureIndex>>,
    overview_stats: OverviewStats,
    overview_ui: OverviewUiState,
    loading_path: Option<PathBuf>,
    load_progress: IndexProgress,
    error_banner: Option<String>,

    // Display filter state
    filter_input: String,
    applied_filter: String,
    filter_engine: FilterEngine,
    filter_error: Option<String>,
    filter_running: bool,
    filter_cancel: Option<Arc<AtomicBool>>,
    filter_matched: PacketSet,
    visible_packets: PacketSet,
    time_window: Option<TimeWindow>,
    timeline_histogram: TimelineHistogram,
    timeline_brush: TimelineBrushState,
    correlation_graph: CorrelationGraph,
    graph_ui: GraphUiState,

    // Resizable Wireshark split ratios
    packet_split_ratio: f32,
    detail_split_ratio: f32,

    // Selected packet & detail pane
    selected_frame_idx: Option<u32>,
    scroll_to_selected: bool,
    selected_detail: Option<Arc<PacketDetail>>,
    detail_error: Option<String>,
    tshark_tree_frame: Option<u32>,
    tshark_tree_text: Option<String>,
    tshark_tree_loading: bool,
    tshark_tree_gen: u64,

    // Filter focus trigger (Ctrl+F)
    focus_filter_next: bool,

    // M1b Workbench state
    http_txns: Arc<Vec<HttpTransaction>>,
    http_paths: Vec<HttpPathNode>,
    artifacts: Arc<Vec<ExtractedArtifact>>,
    clues: Arc<Vec<ClueHit>>,
    web_findings: Arc<Vec<WebFinding>>,
    webshell_findings: Arc<Vec<WebshellFinding>>,
    tunnel_findings: Arc<Vec<TunnelFinding>>,
    sql_blinds: Arc<Vec<SqlBlindResult>>,
    dns_coverts: Arc<Vec<DnsCovertChannel>>,
    icmp_coverts: Arc<Vec<IcmpCovertResult>>,
    usb_hid: UsbHidResult,
    intel_report: Arc<IntelReport>,
    storyline_report: Option<Arc<StorylineReport>>,
    wifi_report: WifiReport,
    bt_report: BtReport,
    tls_summary: Arc<TlsSummary>,
    tls_ui: TlsUiState,
    tls_decrypt_gen: u64,
    auth_lateral_report: Arc<AuthLateralReport>,
    lan_anomaly_report: Arc<LanAnomalyReport>,
    ws_report: WsReport,
    mail_report: Arc<MailReport>,
    dns_deep_report: Arc<DnsDeepReport>,
    lateral_ui: LateralUiState,
    lateral_enrich_gen: u64,
    wireless_ui: WirelessUiState,
    ics_report: Arc<IcsReport>,
    iov_report: Arc<IovReport>,
    ics_iov_ui: IcsIovUiState,
    dbc_load_gen: u64,
    dbc_applied_gen: u64,
    dbc_cancel: Option<Arc<AtomicBool>>,
    origin_capture_path: Option<PathBuf>,
    pending_origin_path: Option<PathBuf>,
    pending_decrypted_reopen: bool,
    decrypt_gen: u64,
    decrypt_cancel: Option<Arc<AtomicBool>>,
    bt_enrich_gen: u64,
    pending_bt_enrich: Option<(u64, BtEnrichOutcome)>,
    subpcap_export_gen: u64,
    subpcap_exporting: bool,
    subpcap_export_cancel: Option<Arc<AtomicBool>>,
    subpcap_status: Option<(String, bool)>,
    evidence_export_gen: u64,
    handoff_export_gen: u64,
    last_handoff_dir: Option<PathBuf>,
    ioc_gen: u64,
    ioc_cancel: Option<Arc<AtomicBool>>,
    ioc_rules: Option<Arc<futilewire_core::IocRuleSet>>,
    ioc_report: Option<Arc<futilewire_core::IocMatchReport>>,
    ioc_status: Option<(String, bool)>,
    pending_external_launch: Option<futilewire_core::PreparedExternalLaunch>,
    temp_decrypt_files: Vec<PathBuf>,
    temp_decrypt_dirs: Arc<Mutex<Vec<PathBuf>>>,
    index_cancel: Option<Arc<AtomicBool>>,
    decode_ui: DecodeUiState,
    analysis_ui: AnalysisUiState,
    intel_ui: IntelUiState,
    workbench_scanning_gen: Option<u64>,
    scan_cancel: Option<Arc<AtomicBool>>,
    clues_searching: bool,
    clues_cancel: Option<Arc<AtomicBool>>,
    #[cfg(feature = "yara")]
    yara_gen: u64,
    #[cfg(feature = "yara")]
    yara_cancel: Option<Arc<AtomicBool>>,
    session_quarantine_files: HashSet<PathBuf>,
    allow_close: bool,
    show_close_confirm: bool,
    workbench_ui: WorkbenchState,

    // Stream follower state
    stream_id_input: String,
    stream_gen: u64,
    stream_loading: bool,
    active_stream: Option<Arc<StreamPayload>>,
    cached_stream_texts: Vec<String>,
    stream_error: Option<String>,
    stream_mode: StreamViewMode,
    stream_page: usize,
}

impl FutilewireApp {
    pub fn new(
        initial_file: Option<PathBuf>,
        loaded_fonts: LoadedFonts,
        tokens: ThemeTokens,
        prefs: UserPrefs,
    ) -> Self {
        let (tx, rx) = unbounded();
        let tshark_path_input = prefs
            .tshark_path
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_default();
        let mut workbench_ui = WorkbenchState::default();
        workbench_ui.export_preserve_name = prefs.export_preserve_name;
        let mut app = Self {
            tx,
            rx,
            theme: tokens.kind,
            tokens,
            loaded_fonts,
            sidebar_pinned: prefs.sidebar_pinned,
            packet_split_ratio: prefs.packet_split_ratio.clamp(0.25, 0.8),
            detail_split_ratio: prefs.detail_split_ratio.clamp(0.25, 0.72),
            prefs,
            tshark: TsharkBridge::undetected(),
            tshark_detecting: false,
            tshark_path_input,
            show_tshark_window: false,
            loading_capture_gen: 0,
            active_capture_gen: 0,
            scan_gen: 0,
            filter_gen: 0,
            clues_gen: 0,
            storyline_gen: 0,
            derive_gen: 0,
            decode_gen: 0,
            preview_gen: 0,
            ioc_import_gen: 0,
            storyline_export_gen: 0,
            decode_cancel: None,
            webshell_rescan_gen: 0,
            webshell_rescan_cancel: None,
            webshell_rescanning: false,
            webshell_status_msg: None,
            sidebar_hover_open: false,
            active_tab: ActiveTab::Overview,
            capture: None,
            overview_stats: OverviewStats::default(),
            overview_ui: OverviewUiState::default(),
            loading_path: None,
            load_progress: IndexProgress::default(),
            error_banner: None,
            filter_input: String::new(),
            applied_filter: String::new(),
            filter_engine: FilterEngine::None,
            filter_error: None,
            filter_running: false,
            filter_cancel: None,
            filter_matched: PacketSet::All(0),
            visible_packets: PacketSet::All(0),
            time_window: None,
            timeline_histogram: TimelineHistogram::default(),
            timeline_brush: TimelineBrushState::default(),
            correlation_graph: CorrelationGraph::default(),
            graph_ui: GraphUiState::default(),
            selected_frame_idx: None,
            scroll_to_selected: false,
            selected_detail: None,
            detail_error: None,
            tshark_tree_frame: None,
            tshark_tree_text: None,
            tshark_tree_loading: false,
            tshark_tree_gen: 0,
            focus_filter_next: false,
            http_txns: Arc::new(Vec::new()),
            http_paths: Vec::new(),
            artifacts: Arc::new(Vec::new()),
            clues: Arc::new(Vec::new()),
            web_findings: Arc::new(Vec::new()),
            webshell_findings: Arc::new(Vec::new()),
            tunnel_findings: Arc::new(Vec::new()),
            sql_blinds: Arc::new(Vec::new()),
            dns_coverts: Arc::new(Vec::new()),
            icmp_coverts: Arc::new(Vec::new()),
            usb_hid: UsbHidResult::default(),
            intel_report: Arc::new(IntelReport::default()),
            storyline_report: None,
            wifi_report: WifiReport::default(),
            bt_report: BtReport::default(),
            tls_summary: Arc::new(TlsSummary::default()),
            tls_ui: TlsUiState::default(),
            tls_decrypt_gen: 0,
            auth_lateral_report: Arc::new(AuthLateralReport::default()),
            lan_anomaly_report: Arc::new(LanAnomalyReport::default()),
            ws_report: WsReport::default(),
            mail_report: Arc::new(MailReport::default()),
            dns_deep_report: Arc::new(DnsDeepReport::default()),
            lateral_ui: LateralUiState::default(),
            lateral_enrich_gen: 0,
            wireless_ui: WirelessUiState::default(),
            ics_report: Arc::new(IcsReport::default()),
            iov_report: Arc::new(IovReport::default()),
            ics_iov_ui: IcsIovUiState::default(),
            dbc_load_gen: 0,
            dbc_applied_gen: 0,
            dbc_cancel: None,
            origin_capture_path: None,
            pending_origin_path: None,
            pending_decrypted_reopen: false,
            decrypt_gen: 0,
            decrypt_cancel: None,
            bt_enrich_gen: 0,
            pending_bt_enrich: None,
            subpcap_export_gen: 0,
            subpcap_exporting: false,
            subpcap_export_cancel: None,
            subpcap_status: None,
            evidence_export_gen: 0,
            handoff_export_gen: 0,
            last_handoff_dir: None,
            ioc_gen: 0,
            ioc_cancel: None,
            ioc_rules: None,
            ioc_report: None,
            ioc_status: None,
            pending_external_launch: None,
            temp_decrypt_files: Vec::new(),
            temp_decrypt_dirs: Arc::new(Mutex::new(Vec::new())),
            index_cancel: None,
            decode_ui: DecodeUiState::default(),
            analysis_ui: AnalysisUiState::default(),
            intel_ui: IntelUiState::default(),
            workbench_scanning_gen: None,
            scan_cancel: None,
            clues_searching: false,
            clues_cancel: None,
            #[cfg(feature = "yara")]
            yara_gen: 0,
            #[cfg(feature = "yara")]
            yara_cancel: None,
            session_quarantine_files: HashSet::new(),
            allow_close: false,
            show_close_confirm: false,
            workbench_ui,
            stream_id_input: String::new(),
            stream_gen: 0,
            stream_loading: false,
            active_stream: None,
            cached_stream_texts: Vec::new(),
            stream_error: None,
            stream_mode: StreamViewMode::Text,
            stream_page: 0,
        };

        app.redetect_tshark();
        if let Some(path) = initial_file {
            app.open_capture(path);
        }
        app
    }

    fn save_prefs(&self) {
        let mut caps: Vec<&Path> = Vec::with_capacity(4);
        for candidate in [
            self.capture.as_ref().map(|c| c.path.as_path()),
            self.origin_capture_path.as_deref(),
            self.loading_path.as_deref(),
            self.pending_origin_path.as_deref(),
        ]
        .into_iter()
        .flatten()
        {
            if !caps.contains(&candidate) {
                caps.push(candidate);
            }
        }
        if let Err(err) = self.prefs.save_avoiding_captures(&caps) {
            eprintln!("保存偏好设置失败：{err}");
        }
    }

    fn record_quarantined_file(&mut self, path: PathBuf) {
        let qdir = default_quarantine_dir();
        if path.parent() == Some(qdir.as_path())
            && path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(crate::workbench::is_quarantine_managed_file)
        {
            self.session_quarantine_files.insert(path);
        }
    }

    fn has_active_background_tasks(&self) -> bool {
        self.loading_path.is_some()
            || self.workbench_scanning_gen.is_some()
            || self.filter_running
            || self.stream_loading
            || self.tshark_tree_loading
            || self.clues_searching
            || self.decode_ui.running
            || self.webshell_rescanning
            || self.tls_ui.decrypting
            || self.lateral_ui.enriching
            || self.wireless_ui.decrypting
            || self.wireless_ui.enriching_bt
            || self.ics_iov_ui.dbc_loading
            || self.subpcap_exporting
            || self.intel_ui.evidence_exporting
            || self.workbench_ui.yara_scanning
            || self.workbench_ui.handoff_exporting
            || self.ioc_cancel.is_some()
    }
}

impl eframe::App for FutilewireApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        self.drain_events(&ctx);
        self.handle_dropped_files(&ctx);
        self.handle_shortcuts(&ctx);
        if self.has_active_background_tasks() {
            ctx.request_repaint_after(std::time::Duration::from_millis(100));
        }

        if ctx.input(|i| i.viewport().close_requested()) && !self.allow_close {
            if !self.show_close_confirm {
                prune_missing_quarantine_files(&mut self.session_quarantine_files);
            }
            if should_confirm_close(
                self.capture.is_some(),
                self.has_active_background_tasks(),
                !self.session_quarantine_files.is_empty(),
            ) {
                ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
                if !self.show_close_confirm {
                    self.show_close_confirm = true;
                }
            }
        }

        if self.sidebar_pinned {
            self.show_pinned_sidebar(ui);
        }
        self.show_header_bar(ui);
        self.show_status_bar(ui);
        self.show_tshark_dialog(&ctx);
        self.show_external_launch_modal(&ctx);
        self.show_close_confirm_dialog(&ctx);

        let bg_app = self.tokens.bg_app;
        egui::CentralPanel::default()
            .frame(
                Frame::new()
                    .fill(bg_app)
                    .inner_margin(Margin::symmetric(14, 10)),
            )
            .show(ui, |ui| match self.active_tab {
                ActiveTab::Overview => self.show_overview(ui),
                ActiveTab::Packets => self.show_packets_view(ui),
                ActiveTab::Stream => self.show_stream_view(ui),
                ActiveTab::Workbench => self.show_workbench_view(ui),
                ActiveTab::Decode => {
                    let t = self.tokens;
                    let active_stream = self.active_stream.clone();
                    if let Some(action) =
                        show_decode_view(ui, &t, &mut self.decode_ui, active_stream.as_deref())
                    {
                        match action {
                            DecodeAction::RunSingle {
                                input,
                                ops,
                                auto,
                                limits,
                            } => {
                                if let Some(prev) = self.decode_cancel.take() {
                                    prev.store(true, Ordering::Relaxed);
                                }
                                let cancel = Arc::new(AtomicBool::new(false));
                                self.decode_cancel = Some(cancel.clone());
                                self.decode_gen = self.decode_gen.wrapping_add(1);
                                let capture_gen = self.active_capture_gen;
                                let decode_gen = self.decode_gen;
                                self.decode_ui.running = true;
                                self.decode_ui.status_msg =
                                    Some(("正在后台解码...".to_string(), false));
                                let tx = self.tx.clone();
                                thread::spawn(move || {
                                    let (label, result) = match std::panic::catch_unwind(
                                        std::panic::AssertUnwindSafe(|| {
                                            if auto {
                                                (
                                                    "自动递归完成",
                                                    Ok(auto_decode_cancellable(
                                                        &input,
                                                        &limits,
                                                        Some(&cancel),
                                                    )),
                                                )
                                            } else {
                                                (
                                                    "链式解码完成",
                                                    run_decode_chain_cancellable(
                                                        &input,
                                                        &ops,
                                                        &limits,
                                                        Some(&cancel),
                                                    )
                                                    .map_err(|e| e.to_string()),
                                                )
                                            }
                                        }),
                                    ) {
                                        Ok(v) => v,
                                        Err(_) => (
                                            "解码后台线程异常",
                                            Err("解码后台线程发生内部异常".to_string()),
                                        ),
                                    };
                                    if cancel.load(Ordering::Relaxed) {
                                        return;
                                    }
                                    let _ = tx.send(WorkerEvent::DecodeDone {
                                        capture_gen,
                                        decode_gen,
                                        label,
                                        result,
                                    });
                                });
                            }
                            DecodeAction::RunStream { ops, auto, limits } => {
                                if let Some(stream) = active_stream {
                                    if let Some(prev) = self.decode_cancel.take() {
                                        prev.store(true, Ordering::Relaxed);
                                    }
                                    let cancel = Arc::new(AtomicBool::new(false));
                                    self.decode_cancel = Some(cancel.clone());
                                    self.decode_gen = self.decode_gen.wrapping_add(1);
                                    let capture_gen = self.active_capture_gen;
                                    let decode_gen = self.decode_gen;
                                    self.decode_ui.running = true;
                                    self.decode_ui.status_msg = Some((
                                        format!("正在批量解码流 #{}...", stream.stream_id),
                                        false,
                                    ));
                                    let tx = self.tx.clone();
                                    thread::spawn(move || {
                                        let use_ops: &[futilewire_core::DecodeOp] =
                                            if auto { &[] } else { &ops };
                                        let result = match std::panic::catch_unwind(
                                            std::panic::AssertUnwindSafe(|| {
                                                decode_stream_segments_cancellable(
                                                    &stream.segments,
                                                    use_ops,
                                                    &limits,
                                                    Some(&cancel),
                                                )
                                            }),
                                        ) {
                                            Ok(results) => Ok(results),
                                            Err(_) => {
                                                Err("流批量解码后台线程发生内部异常".to_string())
                                            }
                                        };
                                        if cancel.load(Ordering::Relaxed) {
                                            return;
                                        }
                                        let _ = tx.send(WorkerEvent::DecodeStreamDone {
                                            capture_gen,
                                            decode_gen,
                                            stream_id: stream.stream_id,
                                            result,
                                        });
                                    });
                                }
                            }
                            DecodeAction::Cancel => {
                                self.cancel_decode_task(false);
                                self.decode_ui.status_msg =
                                    Some(("已取消当前解码任务".to_string(), false));
                            }
                        }
                    }
                }
                ActiveTab::Analysis => {
                    let Some(cap) = self.capture.clone() else {
                        self.show_empty_state(ui);
                        return;
                    };
                    let t = self.tokens;
                    let scanning = self.workbench_scanning_gen == Some(self.active_capture_gen);
                    let act = show_analysis_view(
                        ui,
                        &t,
                        &cap,
                        &self.web_findings,
                        &self.webshell_findings,
                        &self.tunnel_findings,
                        &self.ws_report,
                        &self.mail_report,
                        &self.dns_deep_report,
                        &self.sql_blinds,
                        &self.dns_coverts,
                        &self.icmp_coverts,
                        &self.usb_hid,
                        scanning,
                        self.webshell_rescanning,
                        self.webshell_status_msg.as_ref(),
                        &mut self.analysis_ui,
                    );
                    if let Some(a) = act {
                        match a {
                            AnalysisAction::FollowStream(sid) => self.open_stream(sid),
                            AnalysisAction::JumpPacket(pkt_idx) => {
                                self.active_tab = ActiveTab::Packets;
                                self.select_packet(pkt_idx);
                            }
                            AnalysisAction::Rescan => self.spawn_workbench_scan(),
                            AnalysisAction::RescanWebshell {
                                keys,
                                try_defaults,
                                extract_artifact_keys,
                            } => {
                                let kf = self.analysis_ui.webshell_key_file.clone();
                                self.spawn_webshell_rescan(
                                    keys,
                                    try_defaults,
                                    kf,
                                    extract_artifact_keys,
                                );
                            }
                            AnalysisAction::PickWebshellKeyFile => {
                                if let Some(path) = rfd::FileDialog::new()
                                    .add_filter("密钥字典", &["txt", "dict", "keys", "lst"])
                                    .add_filter("所有文件", &["*"])
                                    .pick_file()
                                {
                                    self.analysis_ui.webshell_key_file = Some(path);
                                }
                            }
                            AnalysisAction::ClearWebshellKeyFile => {
                                self.analysis_ui.webshell_key_file = None;
                            }
                            AnalysisAction::SendToDecode(raw) => {
                                self.decode_ui.input_text = raw;
                                self.active_tab = ActiveTab::Decode;
                            }
                        }
                    }
                }
                ActiveTab::Intel => {
                    let Some(cap) = self.capture.clone() else {
                        self.show_empty_state(ui);
                        return;
                    };
                    let t = self.tokens;
                    let scanning = self.workbench_scanning_gen == Some(self.active_capture_gen);
                    if let Some(act) = show_intel_view(
                        ui,
                        &t,
                        &cap,
                        &self.intel_report,
                        &self.correlation_graph,
                        &mut self.graph_ui,
                        self.ioc_report.as_deref(),
                        self.ioc_status.as_ref(),
                        scanning,
                        &mut self.intel_ui,
                    ) {
                        self.handle_intel_action(act, &cap);
                    }
                }
                ActiveTab::Storyline => {
                    let Some(cap) = self.capture.clone() else {
                        self.show_empty_state(ui);
                        return;
                    };
                    let t = self.tokens;
                    let scanning = self.workbench_scanning_gen == Some(self.active_capture_gen);
                    let fallback = StorylineReport {
                        file: cap.path.display().to_string(),
                        format: format!("{:?}", cap.format),
                        stats: cap.stats.clone(),
                        summary: "尚未完成后台扫描，点击“重新生成”即可构建攻击线。".to_string(),
                        top_endpoints: Vec::new(),
                        beacons: Vec::new(),
                        scans: Vec::new(),
                        events: Vec::new(),
                        total_events: 0,
                        truncated: false,
                        total_clues: 0,
                        clues_truncated: false,
                        top_lists_truncated: false,
                        packet_fallback_skipped: false,
                        beacon_samples_truncated: false,
                        beacon_keys_truncated: false,
                        beacons_truncated: false,
                        sni_truncated: false,
                        endpoint_accumulator_truncated: false,
                        stream_tracker_truncated: false,
                        scan_accumulator_truncated: false,
                        tracker_items_truncated: false,
                    };
                    let sl: &StorylineReport = self
                        .storyline_report
                        .as_deref()
                        .unwrap_or(&fallback);
                    if let Some(act) = show_storyline_view(
                        ui,
                        &t,
                        &cap,
                        sl,
                        &self.timeline_histogram,
                        self.time_window,
                        &mut self.timeline_brush,
                        self.ioc_rules.is_some(),
                        scanning,
                        &mut self.intel_ui,
                    ) {
                        self.handle_intel_action(act, &cap);
                    }
                }
                ActiveTab::Tls => {
                    let Some(cap) = self.capture.clone() else {
                        self.show_empty_state(ui);
                        return;
                    };
                    let t = self.tokens;
                    let scanning = self.workbench_scanning_gen == Some(self.active_capture_gen);
                    let ja3_alerts = futilewire_core::Ja3AlertContext::from_reports(
                        &self.web_findings,
                        &self.webshell_findings,
                        &self.tunnel_findings,
                        Some(self.intel_report.as_ref()),
                    );
                    if let Some(act) = show_tls_view(
                        ui,
                        &t,
                        &self.tls_summary,
                        &self.prefs.noise_whitelist,
                        &ja3_alerts,
                        &self.tshark,
                        scanning,
                        &mut self.tls_ui,
                    ) {
                        match act {
                            TlsAction::ApplyFilter(expr) => {
                                self.filter_input = expr;
                                self.apply_filter();
                                self.active_tab = ActiveTab::Packets;
                            }
                            TlsAction::Rescan => self.spawn_workbench_scan(),
                            TlsAction::PickKeylogFile => {
                                if let Some(path) = rfd::FileDialog::new()
                                    .add_filter("TLS Key Log", &["log", "txt", "keylog"])
                                    .pick_file()
                                {
                                    self.tls_ui.keylog_path = path.display().to_string();
                                }
                            }
                            TlsAction::DecryptWithTshark { keylog_path } => {
                                if !self.tls_ui.decrypting {
                                    let capture_gen = self.active_capture_gen;
                                    self.tls_decrypt_gen = self.tls_decrypt_gen.wrapping_add(1);
                                    let decrypt_gen = self.tls_decrypt_gen;
                                    let src = cap.path.clone();
                                    let evidence_src = self.evidence_capture_path(&cap).clone();
                                    let extra_forbidden =
                                        (evidence_src != src).then_some(evidence_src);
                                    let bridge = self.tshark.clone();
                                    let pcapng_dsb = self.tls_summary.pcapng_dsb_count;
                                    let tls_dsb = self.tls_summary.tls_dsb_count;
                                    let tx = self.tx.clone();
                                    self.tls_ui.decrypting = true;
                                    self.tls_ui.status_msg = Some((
                                        "正在调用 tshark 进行 TLS 解密回灌...".to_string(),
                                        false,
                                    ));
                                    thread::spawn(move || {
                                        let res = std::panic::catch_unwind(
                                            std::panic::AssertUnwindSafe(|| {
                                                bridge
                                                    .decrypt_tls_summary_with_evidence(
                                                        &src,
                                                        extra_forbidden.as_deref(),
                                                        keylog_path.as_deref(),
                                                        pcapng_dsb,
                                                        tls_dsb,
                                                        None,
                                                        500,
                                                    )
                                                    .map_err(|e| e.to_string())
                                            }),
                                        )
                                        .unwrap_or_else(|_| {
                                            Err("TLS 解密后台线程发生内部异常".to_string())
                                        });
                                        let _ = tx.send(WorkerEvent::TlsDecryptDone {
                                            capture_gen,
                                            decrypt_gen,
                                            result: res,
                                        });
                                    });
                                }
                            }
                        }
                    }
                }
                ActiveTab::Lateral => {
                    let Some(cap) = self.capture.clone() else {
                        self.show_empty_state(ui);
                        return;
                    };
                    let t = self.tokens;
                    let scanning = self.workbench_scanning_gen == Some(self.active_capture_gen);
                    if let Some(act) = show_lateral_view(
                        ui,
                        &t,
                        &self.auth_lateral_report,
                        &self.lan_anomaly_report,
                        &self.tshark,
                        scanning,
                        &mut self.lateral_ui,
                    ) {
                        match act {
                            LateralAction::ApplyFilter(expr) => {
                                self.filter_input = expr;
                                self.apply_filter();
                                self.active_tab = ActiveTab::Packets;
                            }
                            LateralAction::JumpPacket(pkt_idx) => {
                                self.active_tab = ActiveTab::Packets;
                                self.select_packet(pkt_idx);
                            }
                            LateralAction::Rescan => self.spawn_workbench_scan(),
                            LateralAction::EnrichWithTshark => {
                                if !self.lateral_ui.enriching {
                                    let capture_gen = self.active_capture_gen;
                                    self.lateral_enrich_gen =
                                        self.lateral_enrich_gen.wrapping_add(1);
                                    let enrich_gen = self.lateral_enrich_gen;
                                    let src = cap.path.clone();
                                    let bridge = self.tshark.clone();
                                    let tx = self.tx.clone();
                                    self.lateral_ui.enriching = true;
                                    self.lateral_ui.status_msg = Some((
                                        "正在调用 tshark 提取 NTLM/Kerberos/SMB2-3/HTTP2-QUIC 元数据..."
                                            .to_string(),
                                        false,
                                    ));
                                    thread::spawn(move || {
                                        let res = std::panic::catch_unwind(
                                            std::panic::AssertUnwindSafe(|| {
                                                bridge.enrich_lateral_metadata(&src, 500, Some(30))
                                            }),
                                        )
                                        .unwrap_or_else(|_| {
                                            Err("tshark 增强后台线程发生内部异常".to_string())
                                        });
                                        let _ = tx.send(WorkerEvent::LateralEnrichDone {
                                            capture_gen,
                                            enrich_gen,
                                            result: res,
                                        });
                                    });
                                }
                            }
                        }
                    }
                }
                ActiveTab::Wireless => {
                    let Some(cap) = self.capture.clone() else {
                        self.show_empty_state(ui);
                        return;
                    };
                    let t = self.tokens;
                    let scanning = self.workbench_scanning_gen == Some(self.active_capture_gen);
                    if let Some(act) = show_wireless_view(
                        ui,
                        &t,
                        &self.wifi_report,
                        &self.bt_report,
                        &self.tshark,
                        scanning,
                        &mut self.wireless_ui,
                    ) {
                        match act {
                            WirelessAction::JumpPacket(pkt_idx) => {
                                self.active_tab = ActiveTab::Packets;
                                self.select_packet(pkt_idx);
                            }
                            WirelessAction::ApplyFilter(expr) => {
                                self.filter_input = expr;
                                self.apply_filter();
                                self.active_tab = ActiveTab::Packets;
                            }
                            WirelessAction::Rescan => self.spawn_workbench_scan(),
                            WirelessAction::SendToDecode(raw) => {
                                self.decode_ui.input_text = raw;
                                self.active_tab = ActiveTab::Decode;
                            }
                            WirelessAction::ExportHc22000(content) => {
                                if let Some(path) = rfd::FileDialog::new()
                                    .add_filter("Hashcat 22000", &["hc22000"])
                                    .set_file_name("capture.hc22000")
                                    .save_file()
                                {
                                    let evidence_path = self.evidence_capture_path(&cap);
                                    let out_dir = path
                                        .parent()
                                        .filter(|d| !d.as_os_str().is_empty())
                                        .unwrap_or_else(|| std::path::Path::new("."));
                                    let in_cap_dir =
                                        futilewire_core::extract::try_is_inside_capture_tree(
                                            evidence_path,
                                            out_dir,
                                        )
                                        .unwrap_or(true);
                                    let target_is_link = std::fs::symlink_metadata(&path)
                                        .is_ok_and(|m| m.file_type().is_symlink() || !m.file_type().is_file());
                                    if in_cap_dir || target_is_link {
                                        self.wireless_ui.status_msg = Some((
                                            "安全拒绝：禁止覆盖符号链接/目录，或将 .hc22000 导出至原始抓包目录树内"
                                                .to_string(),
                                            true,
                                        ));
                                    } else {
                                        let write_res = std::fs::OpenOptions::new()
                                            .write(true)
                                            .create_new(true)
                                            .open(&path)
                                            .and_then(|mut f| {
                                                use std::io::Write as _;
                                                f.write_all(content.as_bytes())
                                            });
                                        match write_res {
                                            Ok(()) => {
                                                self.wireless_ui.status_msg = Some((
                                                    format!(
                                                        "已导出 .hc22000：{}",
                                                        path.display()
                                                    ),
                                                    false,
                                                ));
                                            }
                                            Err(err) => {
                                                self.wireless_ui.status_msg = Some((
                                                    format!("写入 .hc22000 失败（请指定不存在的新文件）：{err}"),
                                                    true,
                                                ));
                                            }
                                        }
                                    }
                                }
                            }
                            WirelessAction::DecryptWifiAndOpen { wpa_pwds } => {
                                if !self.wireless_ui.decrypting {
                                    let capture_gen = self.active_capture_gen;
                                    self.decrypt_gen = self.decrypt_gen.wrapping_add(1);
                                    let decrypt_gen = self.decrypt_gen;
                                    let cancel = Arc::new(AtomicBool::new(false));
                                    self.decrypt_cancel = Some(cancel.clone());
                                    // Always decrypt from the original capture file so retrying with a
                                    // different password after a previous decrypt-reopen still works.
                                    let src = self.evidence_capture_path(&cap).clone();
                                    let bridge = self.tshark.clone();
                                    let temp_registry = self.temp_decrypt_dirs.clone();
                                    let tx = self.tx.clone();
                                    self.wireless_ui.decrypting = true;
                                    self.wireless_ui.status_msg = Some((
                                        "正在调用 tshark 解密并准备回灌分析...".to_string(),
                                        false,
                                    ));
                                    thread::spawn(move || {
                                        let res = std::panic::catch_unwind(
                                            std::panic::AssertUnwindSafe(|| {
                                                if cancel.load(Ordering::Relaxed) {
                                                    return Err("已取消 WiFi 解密".to_string());
                                                }
                                                static DECRYPT_SEQ: std::sync::atomic::AtomicU64 =
                                                    std::sync::atomic::AtomicU64::new(0);
                                                let ts_ns = std::time::SystemTime::now()
                                                    .duration_since(std::time::UNIX_EPOCH)
                                                    .unwrap_or_default()
                                                    .as_nanos();
                                                let seq =
                                                    DECRYPT_SEQ.fetch_add(1, Ordering::Relaxed);
                                                let dir = std::env::temp_dir().join(format!(
                                                    "futilewire_wdec_{}_{}_{}",
                                                    std::process::id(),
                                                    ts_ns,
                                                    seq
                                                ));
                                                struct TempDecryptDirGuard {
                                                    dir: Option<PathBuf>,
                                                    registry: Arc<Mutex<Vec<PathBuf>>>,
                                                }
                                                impl Drop for TempDecryptDirGuard {
                                                    fn drop(&mut self) {
                                                        let Some(d) = self.dir.take() else {
                                                            return;
                                                        };
                                                        if let Ok(mut dirs) =
                                                            self.registry.lock()
                                                        {
                                                            dirs.retain(|p| p != &d);
                                                        }
                                                        if let Ok(m) =
                                                            std::fs::symlink_metadata(&d)
                                                            && !m.file_type().is_symlink()
                                                            && m.file_type().is_dir()
                                                            && d.file_name()
                                                                .and_then(|n| n.to_str())
                                                                .is_some_and(|s| {
                                                                    s.starts_with(
                                                                        "futilewire_wdec_",
                                                                    )
                                                                })
                                                        {
                                                            let _ = std::fs::remove_dir_all(&d);
                                                        }
                                                    }
                                                }
                                                if futilewire_core::extract::try_is_inside_capture_tree(
                                                    &src, &dir,
                                                )
                                                .unwrap_or(true)
                                                {
                                                    return Err(
                                                        "安全拒绝：系统临时目录位于原抓包目录树内（例如抓包直接位于临时目录或家目录根），拒绝自动写入临时解密文件"
                                                            .to_string(),
                                                    );
                                                }
                                                {
                                                    #[cfg_attr(not(unix), allow(unused_mut))]
                                                    let mut db = std::fs::DirBuilder::new();
                                                    #[cfg(unix)]
                                                    {
                                                        use std::os::unix::fs::DirBuilderExt as _;
                                                        db.mode(0o700);
                                                    }
                                                    db.create(&dir).map_err(|e| {
                                                        format!("创建隔离目录失败：{e}")
                                                    })?;
                                                }
                                                if let Ok(mut dirs) = temp_registry.lock() {
                                                    dirs.push(dir.clone());
                                                }
                                                let mut dir_guard = TempDecryptDirGuard {
                                                    dir: Some(dir.clone()),
                                                    registry: temp_registry.clone(),
                                                };
                                                let out_pcap = dir.join("decrypted.pcap");
                                                if let Err(e) = bridge.decrypt_wifi_to_pcap(
                                                    &src, &out_pcap, &wpa_pwds,
                                                ) {
                                                    return Err(e.to_string());
                                                }
                                                if cancel.load(Ordering::Relaxed) {
                                                    return Err("已取消 WiFi 解密".to_string());
                                                }
                                                dir_guard.dir = None;
                                                Ok(out_pcap)
                                            }),
                                        )
                                        .unwrap_or_else(|_| {
                                            Err("解密后台线程发生内部异常".to_string())
                                        });
                                        if cancel.load(Ordering::Relaxed) {
                                            if let Ok(orphan) = res.as_ref() {
                                                let _ =
                                                    Self::remove_ephemeral_decrypt_path(orphan);
                                                Self::unregister_temp_decrypt_dir(
                                                    &temp_registry,
                                                    orphan,
                                                );
                                            }
                                            return;
                                        }
                                        let cleanup_on_drop = res.as_ref().ok().cloned();
                                        if tx
                                            .send(WorkerEvent::WifiDecryptDone {
                                                capture_gen,
                                                decrypt_gen,
                                                result: res,
                                            })
                                            .is_err()
                                            && let Some(orphan) = cleanup_on_drop
                                        {
                                            let _ =
                                                Self::remove_ephemeral_decrypt_path(&orphan);
                                            Self::unregister_temp_decrypt_dir(
                                                &temp_registry,
                                                &orphan,
                                            );
                                        }
                                    });
                                }
                            }
                            WirelessAction::EnrichBluetoothTshark => {
                                if !self.wireless_ui.enriching_bt {
                                    let capture_gen = self.active_capture_gen;
                                    self.bt_enrich_gen = self.bt_enrich_gen.wrapping_add(1);
                                    let enrich_gen = self.bt_enrich_gen;
                                    let src = cap.path.clone();
                                    let bridge = self.tshark.clone();
                                    let tx = self.tx.clone();
                                    self.wireless_ui.enriching_bt = true;
                                    self.wireless_ui.status_msg =
                                        Some(("正在执行 tshark 交叉统计...".to_string(), false));
                                    thread::spawn(move || {
                                        let result = std::panic::catch_unwind(
                                            std::panic::AssertUnwindSafe(|| {
                                                const TSHARK_BT_LIMIT: usize = 2000;
                                                let mut out = BtEnrichOutcome {
                                                    limit: TSHARK_BT_LIMIT,
                                                    ..Default::default()
                                                };
                                                match bridge.extract_bt_att_rows_bounded(
                                                    &src,
                                                    TSHARK_BT_LIMIT,
                                                ) {
                                                    Ok((att, trunc)) => {
                                                        out.att_rows = att.len();
                                                        out.att_truncated = trunc;
                                                    }
                                                    Err(TsharkError::FieldMissing(_)) => {
                                                        out.att_missing = true;
                                                    }
                                                    Err(e) => return Err(e.to_string()),
                                                }
                                                match bridge.extract_bt_obex_rows_bounded(
                                                    &src,
                                                    TSHARK_BT_LIMIT,
                                                ) {
                                                    Ok((obex, trunc)) => {
                                                        out.obex_rows = obex.len();
                                                        out.obex_truncated = trunc;
                                                    }
                                                    Err(TsharkError::FieldMissing(_)) => {
                                                        out.obex_missing = true;
                                                    }
                                                    Err(e) => return Err(e.to_string()),
                                                }
                                                Ok(out)
                                            }),
                                        )
                                        .unwrap_or_else(|_| {
                                            Err("tshark 统计后台线程发生内部异常".to_string())
                                        });
                                        let _ = tx.send(WorkerEvent::BtTsharkEnrichDone {
                                            capture_gen,
                                            enrich_gen,
                                            result,
                                        });
                                    });
                                }
                            }
                            WirelessAction::QuarantineObex(idx) => {
                                if let Some(obex) = self.bt_report.obex_files.get(idx) {
                                    let qdir = default_quarantine_dir();
                                    let evidence_path = self.evidence_capture_path(&cap);
                                    match write_quarantined_artifact(
                                        &obex.artifact,
                                        evidence_path,
                                        &qdir,
                                    ) {
                                        Ok(p) => {
                                            self.wireless_ui.status_msg = Some((
                                                format!("已只读隔离落盘：{}", p.display()),
                                                false,
                                            ));
                                            self.record_quarantined_file(p);
                                        }
                                        Err(e) => {
                                            self.wireless_ui.status_msg =
                                                Some((format!("隔离失败：{e}"), true));
                                        }
                                    }
                                }
                            }
                            WirelessAction::ExportObex(idx) => {
                                if let Some(obex) = self.bt_report.obex_files.get(idx)
                                    && let Some(dir) = rfd::FileDialog::new().pick_folder()
                                {
                                    let evidence_path = self.evidence_capture_path(&cap);
                                    let in_cap_dir =
                                        futilewire_core::extract::try_is_inside_capture_tree(
                                            evidence_path,
                                            &dir,
                                        )
                                        .unwrap_or(true);
                                    if in_cap_dir {
                                        self.wireless_ui.status_msg = Some((
                                            "安全拒绝：禁止将 OBEX 文件导出至原始抓包目录或其子目录内"
                                                .to_string(),
                                            true,
                                        ));
                                    } else {
                                        match futilewire_core::export_artifact_checked(
                                            &obex.artifact,
                                            &dir,
                                            Some(evidence_path),
                                            false,
                                        ) {
                                            Ok(p) => {
                                                self.wireless_ui.status_msg = Some((
                                                    format!("已安全导出 OBEX 文件：{}", p.display()),
                                                    false,
                                                ));
                                            }
                                            Err(e) => {
                                                self.wireless_ui.status_msg =
                                                    Some((format!("导出失败：{e}"), true));
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                ActiveTab::IcsIov => {
                    if self.capture.is_none() {
                        self.show_empty_state(ui);
                        return;
                    }
                    let t = self.tokens;
                    let scanning = self.workbench_scanning_gen == Some(self.active_capture_gen);
                    if let Some(act) = show_ics_iov_view(
                        ui,
                        &t,
                        &self.ics_report,
                        &self.iov_report,
                        scanning,
                        &mut self.ics_iov_ui,
                    ) {
                        match act {
                            IcsIovAction::JumpPacket(pkt_idx) => {
                                self.active_tab = ActiveTab::Packets;
                                self.select_packet(pkt_idx);
                            }
                            IcsIovAction::FollowStream(sid) => self.open_stream(sid),
                            IcsIovAction::ApplyFilter(expr) => {
                                self.filter_input = expr;
                                self.apply_filter();
                                self.active_tab = ActiveTab::Packets;
                            }
                            IcsIovAction::LoadDbc => {
                                if let Some(path) = rfd::FileDialog::new()
                                    .add_filter("CAN DBC", &["dbc"])
                                    .pick_file()
                                {
                                    self.spawn_dbc_rescan(
                                        Some(path),
                                        "正在只读加载 DBC 并重算车联网信号波形...".to_string(),
                                    );
                                }
                            }
                            IcsIovAction::ClearDbc => {
                                self.spawn_dbc_rescan(
                                    None,
                                    "正在清除 DBC 并重算车联网统计...".to_string(),
                                );
                            }
                            IcsIovAction::Rescan => {
                                if let Some(flag) = self.dbc_cancel.take() {
                                    flag.store(true, Ordering::Relaxed);
                                }
                                self.dbc_load_gen = self.dbc_load_gen.wrapping_add(1);
                                self.ics_iov_ui.dbc_loading = false;
                                self.spawn_workbench_scan();
                            }
                        }
                    }
                }
            });

        if !self.sidebar_pinned {
            self.show_autohide_sidebar(&ctx);
        }
    }
}

impl Drop for FutilewireApp {
    fn drop(&mut self) {
        self.cancel_workbench_tasks();
        self.cancel_decode_task(false);
        if let Some(flag) = self.decrypt_cancel.take() {
            flag.store(true, Ordering::Relaxed);
        }
        if let Some(prev) = self.index_cancel.take() {
            prev.store(true, Ordering::Relaxed);
        }
        self.loading_path = None;
        while let Ok(ev) = self.rx.try_recv() {
            if let WorkerEvent::WifiDecryptDone {
                result: Ok(path), ..
            } = ev
            {
                let _ = Self::remove_ephemeral_decrypt_path(&path);
                Self::unregister_temp_decrypt_dir(&self.temp_decrypt_dirs, &path);
            }
        }
        self.cleanup_temp_decrypt_files(None);
        let leftover_dirs: Vec<PathBuf> = self
            .temp_decrypt_dirs
            .lock()
            .map(|mut dirs| dirs.drain(..).collect())
            .unwrap_or_default();
        for dir in leftover_dirs {
            if let Ok(m) = std::fs::symlink_metadata(&dir)
                && !m.file_type().is_symlink()
                && m.file_type().is_dir()
                && dir
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|s| s.starts_with("futilewire_wdec_"))
            {
                let _ = std::fs::remove_dir_all(&dir);
            }
        }
    }
}

#[cfg(feature = "yara")]
fn format_yara_scan_error(raw: &str) -> String {
    let sanitized = futilewire_core::sanitize_terminal_inline(raw);
    let inner = sanitized.strip_prefix("参数错误：").unwrap_or(&sanitized);
    let detail = inner.strip_prefix("YARA 扫描失败：").unwrap_or(inner);
    let mut msg = detail.to_string();
    if msg.chars().count() > 240 {
        msg = msg.chars().take(240).collect();
        msg.push_str("...");
    }
    format!("YARA 扫描失败：{msg}")
}

#[allow(clippy::too_many_arguments)]
fn apply_dbc_rescan_ready(
    result: Result<IovReport, String>,
    dbc_path: Option<PathBuf>,
    iov_report: &mut Arc<IovReport>,
    ui_dbc_path: &mut Option<PathBuf>,
    selected_series: &mut Option<usize>,
    status_msg: &mut Option<(String, bool)>,
    dbc_applied_gen: &mut u64,
) {
    match result {
        Ok(report) => {
            *dbc_applied_gen = dbc_applied_gen.wrapping_add(1);
            let loaded = report.dbc_loaded;
            if loaded {
                let msg = format!(
                    "已加载 DBC：消息 {} / 信号 {}，波形信号 {} 路",
                    report.dbc_message_count,
                    report.dbc_signal_count,
                    report.dbc_series.len()
                );
                *iov_report = Arc::new(report);
                *ui_dbc_path = dbc_path;
                *status_msg = Some((msg, false));
            } else {
                *iov_report = Arc::new(report);
                *ui_dbc_path = None;
                *selected_series = None;
                *status_msg = Some(("已清除 DBC，恢复纯 CAN 统计".to_string(), false));
            }
        }
        Err(err) => {
            *status_msg = Some((err, true));
        }
    }
}

fn apply_workbench_iov_report(
    workbench_dbc_gen: u64,
    dbc_applied_gen: u64,
    iov_report: &mut Arc<IovReport>,
    incoming: IovReport,
) -> bool {
    if workbench_dbc_gen == dbc_applied_gen {
        *iov_report = Arc::new(incoming);
        true
    } else {
        false
    }
}

fn apply_workbench_dbc_reload_outcome(
    outcome: Option<Result<(usize, usize), String>>,
    iov_report: &IovReport,
    ui_dbc_path: &mut Option<PathBuf>,
    selected_series: &mut Option<usize>,
    status_msg: &mut Option<(String, bool)>,
) {
    match outcome {
        Some(Err(err)) => {
            *ui_dbc_path = None;
            *selected_series = None;
            *status_msg = Some((format!("重载 DBC 失败，已退回无 DBC 视图：{err}"), true));
        }
        Some(Ok((msgs, sigs))) => {
            *status_msg = Some((
                format!(
                    "已重载 DBC：消息 {msgs} / 信号 {sigs}，波形信号 {} 路",
                    iov_report.dbc_series.len()
                ),
                false,
            ));
        }
        None => {}
    }
}
