#[cfg(feature = "yara")]
use std::collections::HashMap;
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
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

type WebshellRescanPayload = (
    Vec<WebshellFinding>,
    Box<IntelReport>,
    Box<StorylineReport>,
    usize,
    usize,
);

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
        storyline: Box<StorylineReport>,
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
        results: Vec<(bool, DecodeResult)>,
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
        report: futilewire_core::IocMatchReport,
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
    capture_gen: u64,
    scan_gen: u64,
    filter_gen: u64,
    clues_gen: u64,
    decode_gen: u64,
    preview_gen: u64,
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
    filter_matched_indices: Vec<u32>,
    visible_indices: Vec<u32>,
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
    selected_detail: Option<Arc<PacketDetail>>,
    detail_error: Option<String>,
    tshark_tree_frame: Option<u32>,
    tshark_tree_text: Option<String>,
    tshark_tree_loading: bool,

    // Filter focus trigger (Ctrl+F)
    focus_filter_next: bool,

    // M1b Workbench state
    http_txns: Arc<Vec<HttpTransaction>>,
    http_paths: Vec<HttpPathNode>,
    artifacts: Arc<Vec<ExtractedArtifact>>,
    clues: Vec<ClueHit>,
    web_findings: Vec<WebFinding>,
    webshell_findings: Vec<WebshellFinding>,
    tunnel_findings: Vec<TunnelFinding>,
    sql_blinds: Vec<SqlBlindResult>,
    dns_coverts: Vec<DnsCovertChannel>,
    icmp_coverts: Vec<IcmpCovertResult>,
    usb_hid: UsbHidResult,
    intel_report: IntelReport,
    storyline_report: Option<StorylineReport>,
    wifi_report: WifiReport,
    bt_report: BtReport,
    tls_summary: TlsSummary,
    tls_ui: TlsUiState,
    tls_decrypt_gen: u64,
    auth_lateral_report: AuthLateralReport,
    lan_anomaly_report: LanAnomalyReport,
    ws_report: WsReport,
    mail_report: MailReport,
    dns_deep_report: DnsDeepReport,
    lateral_ui: LateralUiState,
    lateral_enrich_gen: u64,
    wireless_ui: WirelessUiState,
    ics_report: IcsReport,
    iov_report: IovReport,
    ics_iov_ui: IcsIovUiState,
    dbc_load_gen: u64,
    dbc_applied_gen: u64,
    dbc_cancel: Option<Arc<AtomicBool>>,
    origin_capture_path: Option<PathBuf>,
    pending_origin_path: Option<PathBuf>,
    pending_decrypted_reopen: bool,
    decrypt_gen: u64,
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
    ioc_rules: Option<futilewire_core::IocRuleSet>,
    ioc_report: Option<futilewire_core::IocMatchReport>,
    ioc_status: Option<(String, bool)>,
    pending_external_launch: Option<futilewire_core::PreparedExternalLaunch>,
    temp_decrypt_files: Vec<PathBuf>,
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
            capture_gen: 0,
            scan_gen: 0,
            filter_gen: 0,
            clues_gen: 0,
            decode_gen: 0,
            preview_gen: 0,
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
            filter_matched_indices: Vec::new(),
            visible_indices: Vec::new(),
            time_window: None,
            timeline_histogram: TimelineHistogram::default(),
            timeline_brush: TimelineBrushState::default(),
            correlation_graph: CorrelationGraph::default(),
            graph_ui: GraphUiState::default(),
            selected_frame_idx: None,
            selected_detail: None,
            detail_error: None,
            tshark_tree_frame: None,
            tshark_tree_text: None,
            tshark_tree_loading: false,
            focus_filter_next: false,
            http_txns: Arc::new(Vec::new()),
            http_paths: Vec::new(),
            artifacts: Arc::new(Vec::new()),
            clues: Vec::new(),
            web_findings: Vec::new(),
            webshell_findings: Vec::new(),
            tunnel_findings: Vec::new(),
            sql_blinds: Vec::new(),
            dns_coverts: Vec::new(),
            icmp_coverts: Vec::new(),
            usb_hid: UsbHidResult::default(),
            intel_report: IntelReport::default(),
            storyline_report: None,
            wifi_report: WifiReport::default(),
            bt_report: BtReport::default(),
            tls_summary: TlsSummary::default(),
            tls_ui: TlsUiState::default(),
            tls_decrypt_gen: 0,
            auth_lateral_report: AuthLateralReport::default(),
            lan_anomaly_report: LanAnomalyReport::default(),
            ws_report: WsReport::default(),
            mail_report: MailReport::default(),
            dns_deep_report: DnsDeepReport::default(),
            lateral_ui: LateralUiState::default(),
            lateral_enrich_gen: 0,
            wireless_ui: WirelessUiState::default(),
            ics_report: IcsReport::default(),
            iov_report: IovReport::default(),
            ics_iov_ui: IcsIovUiState::default(),
            dbc_load_gen: 0,
            dbc_applied_gen: 0,
            dbc_cancel: None,
            origin_capture_path: None,
            pending_origin_path: None,
            pending_decrypted_reopen: false,
            decrypt_gen: 0,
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
        };

        app.redetect_tshark();
        if let Some(path) = initial_file {
            app.open_capture(path);
        }
        app
    }

    fn save_prefs(&self) {
        let mut caps: Vec<&Path> = Vec::with_capacity(2);
        if let Some(ref c) = self.capture {
            caps.push(c.path.as_path());
        }
        if let Some(ref origin) = self.origin_capture_path
            && self
                .capture
                .as_ref()
                .is_none_or(|c| c.path.as_path() != origin.as_path())
        {
            caps.push(origin.as_path());
        }
        self.prefs.save_avoiding_captures(&caps);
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

    fn rebuild_full_storyline(&mut self) {
        if let Some(ref cap) = self.capture {
            let mut storyline = build_storyline(
                cap.path.display().to_string(),
                cap,
                &self.intel_report,
                &self.web_findings,
                &self.webshell_findings,
                &self.tunnel_findings,
                &self.sql_blinds,
                &self.dns_coverts,
                &self.icmp_coverts,
                &self.artifacts,
                &self.clues,
            );
            extend_storyline_with_m4(
                &mut storyline,
                &self.auth_lateral_report,
                &self.lan_anomaly_report,
            );
            extend_storyline_with_ics_iov(
                &mut storyline,
                cap,
                Some(&self.ics_report),
                Some(&self.iov_report),
            );
            self.storyline_report = Some(storyline);
        }
    }

    fn show_close_confirm_dialog(&mut self, ctx: &egui::Context) {
        if !self.show_close_confirm {
            return;
        }
        prune_missing_quarantine_files(&mut self.session_quarantine_files);
        let q_count = self.session_quarantine_files.len();
        let is_busy = self.has_active_background_tasks();
        let has_cap = self.capture.is_some();
        let t = self.tokens;
        let mut action: Option<u8> = None;
        egui::Window::new("确认退出")
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
            .show(ctx, |ui| {
                ui.set_min_width(360.0);
                if is_busy {
                    ui.label(
                        RichText::new("当前仍有后台扫描、解密或导出任务正在运行。")
                            .color(t.warn),
                    );
                }
                if has_cap {
                    ui.label(RichText::new("已打开抓包会话与分析结果。").color(t.text_primary));
                }
                if q_count > 0 {
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new(format!(
                            "本次会话在系统临时隔离区写入了 {q_count} 个只读文件（不会触碰用户导出目录）："
                        ))
                        .color(t.text_secondary),
                    );
                    ui.label(
                        RichText::new(default_quarantine_dir().display().to_string())
                            .monospace()
                            .size(10.8)
                            .color(t.text_muted),
                    );
                }
                ui.add_space(10.0);
                ui.horizontal(|ui| {
                    if q_count > 0 {
                        if ui.button("清理本次隔离文件并退出").clicked() {
                            action = Some(1);
                        }
                        if ui.button("保留隔离文件并退出").clicked() {
                            action = Some(2);
                        }
                        if ui.button("取消").clicked() {
                            action = Some(3);
                        }
                    } else {
                        if ui.button("确认退出").clicked() {
                            action = Some(2);
                        }
                        if ui.button("取消").clicked() {
                            action = Some(3);
                        }
                    }
                });
            });
        match action {
            Some(1) => {
                let qdir = default_quarantine_dir();
                let _ = cleanup_session_quarantine_files(&self.session_quarantine_files, &qdir);
                self.session_quarantine_files.clear();
                self.show_close_confirm = false;
                self.allow_close = true;
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            }
            Some(2) => {
                self.show_close_confirm = false;
                self.allow_close = true;
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            }
            Some(3) => {
                self.show_close_confirm = false;
            }
            _ => {}
        }
    }

    fn set_theme(&mut self, ctx: &egui::Context, next: AppTheme) {
        if self.theme != next {
            self.theme = next;
            self.tokens = apply_theme(ctx, next);
            self.prefs.set_theme_kind(next);
            self.save_prefs();
        }
    }

    fn cancel_decode_task(&mut self, clear_stream_previews: bool) {
        if let Some(flag) = self.decode_cancel.take() {
            flag.store(true, Ordering::Relaxed);
        }
        self.decode_gen = self.decode_gen.wrapping_add(1);
        self.decode_ui.running = false;
        if clear_stream_previews {
            self.decode_ui.stream_previews.clear();
            self.decode_ui.status_msg = None;
        }
    }

    fn cancel_workbench_tasks(&mut self) {
        if let Some(flag) = self.scan_cancel.take() {
            flag.store(true, Ordering::Relaxed);
        }
        if let Some(flag) = self.clues_cancel.take() {
            flag.store(true, Ordering::Relaxed);
        }
        if let Some(flag) = self.webshell_rescan_cancel.take() {
            flag.store(true, Ordering::Relaxed);
        }
        #[cfg(feature = "yara")]
        {
            if let Some(flag) = self.yara_cancel.take() {
                flag.store(true, Ordering::Relaxed);
            }
            self.yara_gen = self.yara_gen.wrapping_add(1);
        }
        self.workbench_ui.yara_scanning = false;
        self.scan_gen = self.scan_gen.wrapping_add(1);
        self.workbench_scanning_gen = None;
        self.clues_searching = false;
        self.clues_gen = self.clues_gen.wrapping_add(1);
        self.webshell_rescanning = false;
        self.webshell_rescan_gen = self.webshell_rescan_gen.wrapping_add(1);
        self.webshell_status_msg = None;
        self.decrypt_gen = self.decrypt_gen.wrapping_add(1);
        self.tls_decrypt_gen = self.tls_decrypt_gen.wrapping_add(1);
        self.lateral_enrich_gen = self.lateral_enrich_gen.wrapping_add(1);
        self.bt_enrich_gen = self.bt_enrich_gen.wrapping_add(1);
        self.pending_bt_enrich = None;
        if let Some(flag) = self.subpcap_export_cancel.take() {
            flag.store(true, Ordering::Relaxed);
        }
        self.subpcap_export_gen = self.subpcap_export_gen.wrapping_add(1);
        self.subpcap_exporting = false;
        self.evidence_export_gen = self.evidence_export_gen.wrapping_add(1);
        if let Some(flag) = self.ioc_cancel.take() {
            flag.store(true, Ordering::Relaxed);
        }
        self.ioc_gen = self.ioc_gen.wrapping_add(1);
        self.preview_gen = self.preview_gen.wrapping_add(1);
        self.intel_ui.evidence_exporting = false;
        self.tls_ui.decrypting = false;
        self.lateral_ui.enriching = false;
        self.wireless_ui.decrypting = false;
        self.wireless_ui.enriching_bt = false;
        if let Some(flag) = self.filter_cancel.take() {
            flag.store(true, Ordering::Relaxed);
        }
        if let Some(flag) = self.dbc_cancel.take() {
            flag.store(true, Ordering::Relaxed);
        }
        self.dbc_load_gen = self.dbc_load_gen.wrapping_add(1);
        self.ics_iov_ui.dbc_loading = false;
    }

    fn spawn_workbench_scan(&mut self) {
        let Some(cap) = self.capture.clone() else {
            return;
        };
        let capture_gen = self.capture_gen;
        let clues_gen = self.clues_gen;
        let dbc_gen = self.dbc_applied_gen;
        let dbc_path_for_scan = self.ics_iov_ui.dbc_path.clone();
        if self.workbench_scanning_gen == Some(capture_gen) {
            return;
        }
        if let Some(prev) = self.scan_cancel.take() {
            prev.store(true, Ordering::Relaxed);
        }
        self.scan_gen = self.scan_gen.wrapping_add(1);
        let scan_gen = self.scan_gen;
        let cancel = Arc::new(AtomicBool::new(false));
        self.scan_cancel = Some(cancel.clone());
        self.workbench_scanning_gen = Some(capture_gen);
        let tx = self.tx.clone();
        thread::spawn(move || {
            let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let txns = futilewire_core::extract_http_transactions_budgeted_cancellable(
                    &cap,
                    16 * 1024 * 1024,
                    cap.max_global_bytes,
                    Some(&cancel),
                );
                if cancel.load(Ordering::Relaxed) {
                    return None;
                }
                let paths = build_http_path_tree(&txns);
                let (mut artifacts, _extract_diag) = futilewire_core::extract_artifacts_cancellable(
                    &cap,
                    &txns,
                    32 * 1024 * 1024,
                    Some(&cancel),
                );
                if cancel.load(Ordering::Relaxed) {
                    return None;
                }
                let clues = find_default_clues_cancellable(&cap, &txns, 300, Some(&cancel));
                if cancel.load(Ordering::Relaxed) {
                    return None;
                }
                let (web_findings, sql_blinds) = if txns.is_empty() {
                    (Vec::new(), Vec::new())
                } else {
                    let wf = audit_http_transactions_cancellable(&txns, 500, Some(&cancel));
                    if cancel.load(Ordering::Relaxed) {
                        return None;
                    }
                    let sb = analyze_sql_blind_cancellable(&cap, &txns, Some(&cancel));
                    (wf, sb)
                };
                if cancel.load(Ordering::Relaxed) {
                    return None;
                }
                let webshell_findings = if txns.is_empty() {
                    Vec::new()
                } else {
                    analyze_webshells_cancellable(
                        &txns,
                        &WebshellKeyConfig::default(),
                        Some(&cancel),
                    )
                };
                if cancel.load(Ordering::Relaxed) {
                    return None;
                }
                let tunnel_findings = analyze_proxy_tunnels_cancellable(&cap, &txns, Some(&cancel));
                if cancel.load(Ordering::Relaxed) {
                    return None;
                }
                let mut has_dns = false;
                let mut has_icmp = false;
                let mut has_usb = false;
                for rec in &cap.packets {
                    if rec.proto_flags & proto::DNS != 0 {
                        has_dns = true;
                    }
                    if rec.proto_flags & proto::ICMP != 0 {
                        has_icmp = true;
                    }
                    if matches!(rec.link_type, 189 | 220 | 249) {
                        has_usb = true;
                    }
                    if has_dns && has_icmp && has_usb {
                        break;
                    }
                }
                let dns_coverts = if has_dns {
                    analyze_dns_covert_cancellable(&cap, Some(&cancel))
                } else {
                    Vec::new()
                };
                if cancel.load(Ordering::Relaxed) {
                    return None;
                }
                let icmp_coverts = if has_icmp {
                    analyze_icmp_covert_cancellable(&cap, Some(&cancel))
                } else {
                    Vec::new()
                };
                if cancel.load(Ordering::Relaxed) {
                    return None;
                }
                let usb_hid = if has_usb {
                    analyze_usb_hid_cancellable(&cap, Some(&cancel))
                } else {
                    UsbHidResult::default()
                };
                if cancel.load(Ordering::Relaxed) {
                    return None;
                }
                let intel = analyze_intel_cancellable(
                    &cap,
                    &txns,
                    &web_findings,
                    &webshell_findings,
                    &tunnel_findings,
                    &sql_blinds,
                    &dns_coverts,
                    &icmp_coverts,
                    Some(&cancel),
                );
                if cancel.load(Ordering::Relaxed) {
                    return None;
                }
                let mut wireless_errs: Vec<String> = Vec::new();
                let wifi = if cap.stats.has_wireless {
                    match analyze_wifi_cancellable(&cap, Some(&cancel)) {
                        Ok(w) => w,
                        Err(e) => {
                            wireless_errs.push(format!("WiFi 分析异常：{e}"));
                            WifiReport::default()
                        }
                    }
                } else {
                    WifiReport::default()
                };
                if cancel.load(Ordering::Relaxed) {
                    return None;
                }
                let bt = if cap.stats.has_bluetooth {
                    match analyze_bluetooth_cancellable(&cap, Some(&cancel)) {
                        Ok(b) => b,
                        Err(e) => {
                            wireless_errs.push(format!("蓝牙分析异常：{e}"));
                            BtReport::default()
                        }
                    }
                } else {
                    BtReport::default()
                };
                if !bt.obex_files.is_empty() {
                    let mut existing_shas: std::collections::HashSet<String> =
                        artifacts.iter().map(|a| a.sha256.clone()).collect();
                    for obex in &bt.obex_files {
                        if artifacts.len() >= futilewire_core::MAX_EXTRACTED_ARTIFACTS {
                            break;
                        }
                        if existing_shas.insert(obex.artifact.sha256.clone()) {
                            let mut art = obex.artifact.clone();
                            art.source = futilewire_core::ArtifactSource::BluetoothObex;
                            art.id = artifacts.len();
                            artifacts.push(art);
                        }
                    }
                }
                let tls_summary = analyze_tls_summary_cancellable(&cap, Some(&cancel));
                if cancel.load(Ordering::Relaxed) {
                    return None;
                }
                let auth_lateral = analyze_auth_lateral(&cap, &txns, Some(&cancel));
                if cancel.load(Ordering::Relaxed) {
                    return None;
                }
                let lan_anomaly = analyze_lan_anomalies(&cap, Some(&cancel));
                if cancel.load(Ordering::Relaxed) {
                    return None;
                }
                let ws_report = analyze_websocket_cancellable(&cap, Some(&cancel));
                if cancel.load(Ordering::Relaxed) {
                    return None;
                }
                let mail_report = analyze_mail_cancellable(&cap, Some(&cancel));
                if cancel.load(Ordering::Relaxed) {
                    return None;
                }
                let dns_deep_report = analyze_dns_deep_cancellable(&cap, &txns, Some(&cancel));
                if cancel.load(Ordering::Relaxed) {
                    return None;
                }
                let mut dbc_reload_outcome: Option<Result<(usize, usize), String>> = None;
                let dbc_db = match dbc_path_for_scan.as_ref() {
                    Some(path) => match load_dbc_file(path) {
                        Ok(db) => {
                            dbc_reload_outcome = Some(Ok((db.message_count, db.signal_count)));
                            Some(db)
                        }
                        Err(e) => {
                            let msg = format!("DBC 重载失败：{e}");
                            dbc_reload_outcome = Some(Err(msg));
                            None
                        }
                    },
                    None => None,
                };
                let ics = match analyze_ics_cancellable(&cap, Some(&cancel)) {
                    Ok(report) => report,
                    Err(e) => {
                        let mut report = IcsReport::default();
                        report.notes.push(format!("工控分析失败：{e}"));
                        report
                    }
                };
                if cancel.load(Ordering::Relaxed) {
                    return None;
                }
                let mut iov = match analyze_iov_cancellable(&cap, dbc_db.as_ref(), Some(&cancel)) {
                    Ok(report) => report,
                    Err(e) => {
                        let mut report = IovReport::default();
                        report.notes.push(format!("车联网分析失败：{e}"));
                        report
                    }
                };
                if let Some(Err(err)) = &dbc_reload_outcome {
                    iov.notes.push(err.clone());
                }
                if cancel.load(Ordering::Relaxed) {
                    return None;
                }
                let mut storyline = build_storyline(
                    cap.path.display().to_string(),
                    &cap,
                    &intel,
                    &web_findings,
                    &webshell_findings,
                    &tunnel_findings,
                    &sql_blinds,
                    &dns_coverts,
                    &icmp_coverts,
                    &artifacts,
                    &clues,
                );
                extend_storyline_with_m4(&mut storyline, &auth_lateral, &lan_anomaly);
                extend_storyline_with_ics_iov(&mut storyline, &cap, Some(&ics), Some(&iov));
                let wireless_err = (!wireless_errs.is_empty()).then(|| wireless_errs.join("；"));
                if cancel.load(Ordering::Relaxed) {
                    return None;
                }
                Some(WorkerEvent::WorkbenchScanDone {
                    capture_gen,
                    scan_gen,
                    clues_gen,
                    dbc_gen,
                    dbc_reload_outcome,
                    txns,
                    paths,
                    artifacts,
                    clues,
                    web_findings,
                    webshell_findings,
                    tunnel_findings,
                    sql_blinds,
                    dns_coverts,
                    icmp_coverts,
                    usb_hid: Box::new(usb_hid),
                    intel: Box::new(intel),
                    storyline: Box::new(storyline),
                    wifi: Box::new(wifi),
                    bt: Box::new(bt),
                    ics: Box::new(ics),
                    iov: Box::new(iov),
                    tls_summary: Box::new(tls_summary),
                    auth_lateral: Box::new(auth_lateral),
                    lan_anomaly: Box::new(lan_anomaly),
                    m1_reports: Box::new((ws_report, mail_report, dns_deep_report)),
                    wireless_err,
                })
            }));
            match outcome {
                Ok(Some(ev)) => {
                    let _ = tx.send(ev);
                }
                Ok(None) => {}
                Err(_) => {
                    let _ = tx.send(WorkerEvent::WorkbenchScanFailed {
                        capture_gen,
                        scan_gen,
                        message: "后台自动扫描发生内部异常，请重新尝试或反馈样本特征".to_string(),
                    });
                }
            }
        });
    }

    fn spawn_dbc_rescan(&mut self, dbc_path: Option<PathBuf>, status: String) {
        let Some(cap) = self.capture.clone() else {
            self.ics_iov_ui.status_msg = Some(("当前无抓包，无法加载 DBC".to_string(), true));
            return;
        };
        if self.ics_iov_ui.dbc_loading {
            return;
        }
        if let Some(prev) = self.dbc_cancel.take() {
            prev.store(true, Ordering::Relaxed);
        }
        let cancel = Arc::new(AtomicBool::new(false));
        self.dbc_cancel = Some(cancel.clone());
        self.dbc_load_gen = self.dbc_load_gen.wrapping_add(1);
        let load_gen = self.dbc_load_gen;
        self.ics_iov_ui.dbc_loading = true;
        self.ics_iov_ui.status_msg = Some((status, false));
        let tx = self.tx.clone();
        thread::spawn(move || {
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let db = match dbc_path.as_ref() {
                    Some(path) => {
                        Some(load_dbc_file(path).map_err(|e| format!("加载 DBC 失败：{e}"))?)
                    }
                    None => None,
                };
                if cancel.load(Ordering::Relaxed) {
                    return Ok(IovReport::default());
                }
                analyze_iov_cancellable(&cap, db.as_ref(), Some(&cancel))
                    .map_err(|e| format!("车联网分析失败：{e}"))
            }))
            .unwrap_or_else(|_| Err("DBC 重扫后台线程发生内部异常".to_string()));
            if cancel.load(Ordering::Relaxed) {
                return;
            }
            let _ = tx.send(WorkerEvent::DbcRescanReady {
                r#gen: load_gen,
                dbc_path,
                result,
            });
        });
    }

    #[cfg(feature = "yara")]
    fn spawn_yara_scan(&mut self, custom_rules_path: Option<PathBuf>) {
        if self.workbench_ui.yara_scanning {
            return;
        }
        if self.artifacts.is_empty() {
            self.workbench_ui.yara_status = Some(("当前无已提取文件可供扫描".to_string(), true));
            return;
        }
        if let Some(prev) = self.yara_cancel.take() {
            prev.store(true, Ordering::Relaxed);
        }
        let cancel = Arc::new(AtomicBool::new(false));
        self.yara_cancel = Some(cancel.clone());
        self.yara_gen = self.yara_gen.wrapping_add(1);
        let yara_gen = self.yara_gen;
        let capture_gen = self.capture_gen;
        let artifacts = self.artifacts.clone();
        let quarantine_dir = default_quarantine_dir();
        let tx = self.tx.clone();
        self.workbench_ui.yara_scanning = true;
        self.workbench_ui.yara_status =
            Some(("正在后台编译并执行 YARA 扫描...".to_string(), false));
        thread::spawn(move || {
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let rules_src = match custom_rules_path {
                    Some(ref path) => load_yara_rules_file(path).map_err(|e| e.to_string())?,
                    None => DEFAULT_YARA_RULES.to_string(),
                };
                let compiled = compile_yara_rules(&rules_src).map_err(|e| e.to_string())?;
                let mut matches_map: HashMap<usize, Vec<YaraMatch>> = HashMap::new();
                let mut scanned = 0usize;
                let mut hit_files = 0usize;
                let mut read_warnings: Vec<String> = Vec::new();
                for art in artifacts.iter() {
                    if cancel.load(Ordering::Relaxed) {
                        return Ok(None);
                    }
                    let disk_bytes =
                        match read_quarantined_artifact_bytes(&quarantine_dir, &art.sha256) {
                            Ok(bytes) => bytes,
                            Err(e) => {
                                let clean_text = |s: &str, max_chars: usize| -> String {
                                    s.chars()
                                        .map(|c| if c.is_control() { ' ' } else { c })
                                        .take(max_chars)
                                        .collect()
                                };
                                let safe_name = clean_text(&art.filename, 120);
                                let safe_err = clean_text(&e.to_string(), 200);
                                let msg =
                                    format!("跳过隔离产物 #{}（{safe_name}）：{safe_err}", art.id);
                                eprintln!("[futilewire] {msg}");
                                if read_warnings.len() < 5 {
                                    read_warnings.push(msg);
                                }
                                None
                            }
                        };
                    let target: &[u8] = if let Some(ref full) = disk_bytes {
                        full.as_slice()
                    } else if art.content_retained && !art.data.is_empty() {
                        art.data.as_slice()
                    } else {
                        continue;
                    };
                    if target.is_empty() {
                        continue;
                    }
                    scanned += 1;
                    let hits =
                        scan_bytes_with_compiled(target, &compiled).map_err(|e| e.to_string())?;
                    if !hits.is_empty() {
                        hit_files += 1;
                        matches_map.insert(art.id, hits);
                    }
                }
                Ok(Some((matches_map, scanned, hit_files, read_warnings)))
            }))
            .unwrap_or_else(|_| Err("YARA 扫描后台线程发生内部异常".to_string()));
            if cancel.load(Ordering::Relaxed) {
                return;
            }
            if let Ok(Some(payload)) = result {
                let _ = tx.send(WorkerEvent::YaraScanDone {
                    capture_gen,
                    yara_gen,
                    result: Ok(payload),
                });
            } else if let Err(e) = result {
                let _ = tx.send(WorkerEvent::YaraScanDone {
                    capture_gen,
                    yara_gen,
                    result: Err(e),
                });
            }
        });
    }

    fn spawn_webshell_rescan(
        &mut self,
        keys: Vec<String>,
        try_defaults: bool,
        key_file: Option<PathBuf>,
        extract_artifact_keys: bool,
    ) {
        let Some(cap) = self.capture.clone() else {
            self.webshell_status_msg = Some(("当前抓包无 HTTP 事务，无法重解密".to_string(), true));
            return;
        };
        if self.http_txns.is_empty() {
            self.webshell_status_msg = Some(("当前抓包无 HTTP 事务，无法重解密".to_string(), true));
            return;
        }
        if let Some(prev) = self.webshell_rescan_cancel.take() {
            prev.store(true, Ordering::Relaxed);
        }
        let cancel = Arc::new(AtomicBool::new(false));
        self.webshell_rescan_cancel = Some(cancel.clone());
        self.webshell_rescan_gen = self.webshell_rescan_gen.wrapping_add(1);
        let rescan_gen = self.webshell_rescan_gen;
        let capture_gen = self.capture_gen;
        let txns = self.http_txns.clone();
        let web_findings = self.web_findings.clone();
        let tunnel_findings = self.tunnel_findings.clone();
        let sql_blinds = self.sql_blinds.clone();
        let dns_coverts = self.dns_coverts.clone();
        let icmp_coverts = self.icmp_coverts.clone();
        let artifacts = self.artifacts.clone();
        let clues = self.clues.clone();
        let tx = self.tx.clone();
        self.webshell_rescanning = true;
        self.webshell_status_msg = Some(("正在重解密...".to_string(), false));
        let cfg = WebshellKeyConfig {
            keys,
            try_defaults,
            try_xor_fallback: true,
        };
        thread::spawn(move || {
            let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let mut extra_keys = Vec::new();
                let mut kf_count = 0usize;
                if let Some(ref kf) = key_file {
                    let loaded = load_webshell_key_file(kf).map_err(|e| e.to_string())?;
                    kf_count = loaded.len();
                    extra_keys.extend(loaded);
                }
                if cancel.load(Ordering::Relaxed) {
                    return Ok(None);
                }
                let mut auto_count = 0usize;
                if extract_artifact_keys {
                    let extracted = extract_candidate_keys_from_artifacts(&artifacts);
                    auto_count = extracted.len();
                    extra_keys.extend(extracted);
                }
                let ws = analyze_webshells_with_extra_keys(&txns, &cfg, &extra_keys, Some(&cancel));
                if cancel.load(Ordering::Relaxed) {
                    return Ok(None);
                }
                let intel = analyze_intel_cancellable(
                    &cap,
                    &txns,
                    &web_findings,
                    &ws,
                    &tunnel_findings,
                    &sql_blinds,
                    &dns_coverts,
                    &icmp_coverts,
                    Some(&cancel),
                );
                if cancel.load(Ordering::Relaxed) {
                    return Ok(None);
                }
                let storyline = build_storyline(
                    cap.path.display().to_string(),
                    &cap,
                    &intel,
                    &web_findings,
                    &ws,
                    &tunnel_findings,
                    &sql_blinds,
                    &dns_coverts,
                    &icmp_coverts,
                    &artifacts,
                    &clues,
                );
                Ok(Some((
                    ws,
                    Box::new(intel),
                    Box::new(storyline),
                    kf_count,
                    auto_count,
                )))
            }));
            if cancel.load(Ordering::Relaxed) {
                return;
            }
            let result = match outcome {
                Ok(Ok(Some(v))) => Ok(v),
                Ok(Ok(None)) => return,
                Ok(Err(e)) => Err(e),
                Err(_) => Err("Webshell 重解密发生内部异常".to_string()),
            };
            let _ = tx.send(WorkerEvent::WebshellRescanDone {
                capture_gen,
                rescan_gen,
                result,
            });
        });
    }

    fn spawn_regex_search(&mut self, pattern: String) {
        let Some(cap) = self.capture.clone() else {
            return;
        };
        if let Some(prev) = self.clues_cancel.take() {
            prev.store(true, Ordering::Relaxed);
        }
        let cancel = Arc::new(AtomicBool::new(false));
        self.clues_cancel = Some(cancel.clone());
        let capture_gen = self.capture_gen;
        self.clues_gen = self.clues_gen.wrapping_add(1);
        let clues_gen = self.clues_gen;
        let txns = self.http_txns.clone();
        let tx = self.tx.clone();
        self.clues_searching = true;
        thread::spawn(move || {
            let result = search_clues_cancellable(&cap, &txns, &pattern, 500, Some(&cancel))
                .map_err(|e| e.to_string());
            if cancel.load(Ordering::Relaxed) {
                return;
            }
            let _ = tx.send(WorkerEvent::CluesDone {
                capture_gen,
                clues_gen,
                result,
            });
        });
    }

    fn spawn_default_clues(&mut self) {
        let Some(cap) = self.capture.clone() else {
            return;
        };
        if let Some(prev) = self.clues_cancel.take() {
            prev.store(true, Ordering::Relaxed);
        }
        let cancel = Arc::new(AtomicBool::new(false));
        self.clues_cancel = Some(cancel.clone());
        let capture_gen = self.capture_gen;
        self.clues_gen = self.clues_gen.wrapping_add(1);
        let clues_gen = self.clues_gen;
        let txns = self.http_txns.clone();
        let tx = self.tx.clone();
        self.clues_searching = true;
        thread::spawn(move || {
            let hits = find_default_clues_cancellable(&cap, &txns, 300, Some(&cancel));
            if cancel.load(Ordering::Relaxed) {
                return;
            }
            let _ = tx.send(WorkerEvent::CluesDone {
                capture_gen,
                clues_gen,
                result: Ok(hits),
            });
        });
    }

    fn redetect_tshark(&mut self) {
        if self.tshark_detecting {
            return;
        }
        self.tshark_detecting = true;
        let custom = self.prefs.tshark_path.clone();
        let timeout_secs = self.prefs.tshark_timeout_secs;
        let tx = self.tx.clone();
        thread::spawn(move || {
            let bridge = TsharkBridge::detect_with_timeout(custom.as_deref(), Some(timeout_secs));
            let _ = tx.send(WorkerEvent::TsharkDetected(bridge));
        });
    }

    fn pick_and_open(&mut self) {
        if let Some(path) = rfd::FileDialog::new()
            .add_filter("抓包文件", &["pcap", "pcapng", "cap", "log", "btsnoop"])
            .add_filter("所有文件", &["*"])
            .pick_file()
        {
            self.open_capture(path);
        }
    }

    fn remove_ephemeral_decrypt_path(path: &std::path::Path) -> Result<(), std::io::Error> {
        let res = std::fs::remove_file(path);
        if let Some(dir) = path.parent()
            && dir
                .file_name()
                .and_then(|s| s.to_str())
                .is_some_and(|n| n.starts_with("futilewire_wdec_"))
        {
            let _ = std::fs::remove_dir(dir);
        }
        res
    }

    fn cleanup_temp_decrypt_files(&mut self, keep: Option<&PathBuf>) {
        let mut retained = Vec::new();
        let loading = self.loading_path.as_ref();
        for p in self.temp_decrypt_files.drain(..) {
            if keep == Some(&p) || loading == Some(&p) {
                retained.push(p);
                continue;
            }
            match Self::remove_ephemeral_decrypt_path(&p) {
                Ok(()) => {}
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(_) => {
                    // Retain failed removals so subsequent transitions / Drop retry cleanup (DS3-15).
                    retained.push(p);
                }
            }
        }
        self.temp_decrypt_files = retained;
    }

    fn evidence_capture_path<'a>(&'a self, cap: &'a CaptureIndex) -> &'a PathBuf {
        self.origin_capture_path.as_ref().unwrap_or(&cap.path)
    }

    fn open_capture(&mut self, path: PathBuf) {
        self.open_capture_inner(path, false);
    }

    fn open_capture_inner(&mut self, path: PathBuf, is_decrypted_reopen: bool) {
        // Defer updating `origin_capture_path` and deleting previous temp decrypt files
        // until the new index succeeds so a failed open keeps the current session intact.
        self.pending_decrypted_reopen = is_decrypted_reopen;
        if is_decrypted_reopen {
            self.pending_origin_path = self.origin_capture_path.clone();
        } else {
            self.pending_origin_path = Some(path.clone());
        }
        if let Some(prev) = self.index_cancel.take() {
            prev.store(true, Ordering::Relaxed);
        }
        let index_cancel = Arc::new(AtomicBool::new(false));
        self.index_cancel = Some(index_cancel.clone());
        self.cancel_workbench_tasks();
        self.cancel_decode_task(true);
        self.capture_gen = self.capture_gen.wrapping_add(1);
        let capture_gen = self.capture_gen;
        self.filter_gen = self.filter_gen.wrapping_add(1);
        self.stream_gen = self.stream_gen.wrapping_add(1);
        self.stream_loading = false;
        self.filter_running = false;
        self.tshark_tree_loading = false;

        self.error_banner = None;
        self.loading_path = Some(path.clone());
        self.load_progress = IndexProgress::default();
        self.selected_frame_idx = None;
        self.selected_detail = None;
        self.detail_error = None;
        self.tshark_tree_frame = None;
        self.tshark_tree_text = None;
        self.active_stream = None;
        self.cached_stream_texts.clear();
        self.stream_error = None;
        self.filter_error = None;
        self.applied_filter.clear();
        self.filter_engine = FilterEngine::None;

        let tx = self.tx.clone();
        thread::spawn(move || {
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let config = ReassemblyConfig::default();
                let mut last_emit = 0u64;
                index_capture_cancellable(&path, &config, Some(&index_cancel), |progress| {
                    if progress.packets_indexed.saturating_sub(last_emit) >= 2_000
                        || progress.bytes_read == progress.total_bytes
                    {
                        last_emit = progress.packets_indexed;
                        let _ = tx.send(WorkerEvent::IndexProgress {
                            capture_gen,
                            progress,
                        });
                    }
                })
                .map(|idx| {
                    let stats = OverviewStats::compute(&idx);
                    Box::new((idx, stats))
                })
                .map_err(|e| e.to_string())
            }))
            .unwrap_or_else(|_| Err("索引后台线程发生内部异常".to_string()));
            if index_cancel.load(Ordering::Relaxed) {
                return;
            }
            let _ = tx.send(WorkerEvent::IndexDone {
                capture_gen,
                result,
            });
        });
    }

    fn handle_intel_action(&mut self, action: IntelAction, cap: &CaptureIndex) {
        match action {
            IntelAction::FollowStream(sid) => self.open_stream(sid),
            IntelAction::JumpPacket(pkt_idx) => {
                self.active_tab = ActiveTab::Packets;
                self.select_packet(pkt_idx);
            }
            IntelAction::FilterIp(ip) => {
                let field = if ip.parse::<std::net::IpAddr>().is_ok_and(|a| a.is_ipv6()) {
                    "ipv6.addr"
                } else {
                    "ip.addr"
                };
                self.filter_input = format!("{field} == {ip}");
                self.active_tab = ActiveTab::Packets;
                self.apply_filter();
            }
            IntelAction::ApplyFilterExpr(expr) => {
                self.filter_input = expr;
                self.active_tab = ActiveTab::Packets;
                self.apply_filter();
            }
            IntelAction::SetTimeWindow(tw) => self.set_time_window(Some(tw)),
            IntelAction::ClearTimeWindow => self.set_time_window(None),
            IntelAction::Rescan => self.spawn_workbench_scan(),
            IntelAction::ExportStorylineMd | IntelAction::ExportStorylineJson => {
                let is_json = matches!(action, IntelAction::ExportStorylineJson);
                let Some(ref sl) = self.storyline_report else {
                    self.intel_ui.export_status =
                        Some(("暂无攻击线可导出，请先完成扫描".to_string(), true));
                    return;
                };
                let default_name = if is_json {
                    "futilewire-storyline.json"
                } else {
                    "futilewire-storyline.md"
                };
                let ext = if is_json { "json" } else { "md" };
                let Some(dest) = rfd::FileDialog::new()
                    .set_file_name(default_name)
                    .add_filter("Report", &[ext])
                    .save_file()
                else {
                    return;
                };
                let evidence_path = self.evidence_capture_path(cap);
                let dest_dir = dest
                    .parent()
                    .filter(|d| !d.as_os_str().is_empty())
                    .unwrap_or_else(|| std::path::Path::new("."));
                if futilewire_core::extract::try_is_inside_capture_tree(evidence_path, dest_dir)
                    .unwrap_or(true)
                {
                    self.intel_ui.export_status =
                        Some(("禁止将报告导出到原抓包文件所在目录树内".to_string(), true));
                    return;
                }
                if std::fs::symlink_metadata(&dest)
                    .is_ok_and(|m| m.file_type().is_symlink() || !m.file_type().is_file())
                {
                    self.intel_ui.export_status =
                        Some(("安全拒绝：目标路径是符号链接或非常规文件".to_string(), true));
                    return;
                }
                let content = if is_json {
                    serde_json::to_string_pretty(sl).map_err(|e| e.to_string())
                } else {
                    Ok(render_storyline_markdown(sl))
                };
                match content.and_then(|txt| {
                    use std::io::Write as _;
                    let mut f = std::fs::OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .open(&dest)
                        .map_err(|e| format!("排他创建失败（请指定不存在的新文件）：{e}"))?;
                    f.write_all(txt.as_bytes())
                        .map_err(|e| format!("写入失败：{e}"))
                }) {
                    Ok(()) => {
                        self.intel_ui.export_status =
                            Some((format!("已导出：{}", dest.display()), false));
                    }
                    Err(e) => {
                        self.intel_ui.export_status = Some((e, true));
                    }
                }
            }
            IntelAction::ExportEvidenceBundle { redact } => {
                if self.intel_ui.evidence_exporting {
                    return;
                }
                let Some(ref sl) = self.storyline_report else {
                    self.intel_ui.export_status =
                        Some(("暂无扫描结果可导出，请先完成后台扫描".to_string(), true));
                    return;
                };
                let Some(parent_dir) = rfd::FileDialog::new().pick_folder() else {
                    return;
                };
                let evidence_path = self.evidence_capture_path(cap).clone();
                if futilewire_core::extract::try_is_inside_capture_tree(&evidence_path, &parent_dir)
                    .unwrap_or(true)
                {
                    self.intel_ui.export_status =
                        Some(("禁止将证据包导出到原抓包文件所在目录树内".to_string(), true));
                    return;
                }
                let ts = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                let out_dir = parent_dir.join(format!(
                    "futilewire-evidence-{ts}-{}",
                    self.evidence_export_gen.wrapping_add(1)
                ));
                let Some(index) = self.capture.clone() else {
                    return;
                };
                if self.filter_running {
                    self.intel_ui.export_status = Some((
                        "过滤尚未完成，请等待过滤结束后再导出离线证据包".to_string(),
                        true,
                    ));
                    return;
                }
                let capture_gen = self.capture_gen;
                self.evidence_export_gen = self.evidence_export_gen.wrapping_add(1);
                let export_gen = self.evidence_export_gen;
                self.intel_ui.evidence_exporting = true;
                self.intel_ui.export_status = Some(("正在生成离线证据包...".to_string(), false));

                let filter_expr =
                    (!self.applied_filter.is_empty()).then(|| self.applied_filter.clone());
                let matched_packets = ((!self.applied_filter.is_empty()
                    || self.time_window.is_some())
                    && !self.filter_running)
                    .then_some(self.visible_indices.len());
                let matched_frames: Option<HashSet<u32>> = ((!self.applied_filter.is_empty()
                    || self.time_window.is_some())
                    && !self.filter_running)
                    .then(|| {
                        self.visible_indices
                            .iter()
                            .map(|&i| i.saturating_add(1))
                            .collect()
                    });
                let storyline = sl.clone();
                let intel = self.intel_report.clone();
                let web_findings = self.web_findings.clone();
                let webshell_findings = self.webshell_findings.clone();
                let tunnel_findings = self.tunnel_findings.clone();
                let artifacts = self.artifacts.clone();
                let tls_summary = self.tls_summary.clone();
                let auth_lat = self.auth_lateral_report.clone();
                let lan_anom = self.lan_anomaly_report.clone();
                let tx = self.tx.clone();
                thread::spawn(move || {
                    let input = EvidenceInput {
                        capture_path: &evidence_path,
                        index: &index,
                        filter_expr: filter_expr.as_deref(),
                        matched_packets,
                        matched_frames: matched_frames.as_ref(),
                        storyline: &storyline,
                        intel: &intel,
                        web_findings: &web_findings,
                        webshell_findings: &webshell_findings,
                        tunnel_findings: &tunnel_findings,
                        artifacts: &artifacts,
                        tls_summary: &tls_summary,
                        auth_lateral: Some(&auth_lat),
                        lan_anomaly: Some(&lan_anom),
                        diagnostics: &[],
                    };
                    let opts = EvidenceBundleOptions {
                        redact,
                        redaction_config: None,
                        ..EvidenceBundleOptions::default()
                    };
                    let result =
                        export_evidence_bundle(&input, &out_dir, &opts).map_err(|e| e.to_string());
                    let _ = tx.send(WorkerEvent::EvidenceBundleDone {
                        capture_gen,
                        export_gen,
                        result,
                    });
                });
            }
            IntelAction::ImportIocRules => self.import_ioc_rules_dialog(),
            IntelAction::ClearIocRules => self.clear_ioc_rules(),
        }
    }

    fn spawn_subpcap_export(&mut self) {
        if self.subpcap_exporting {
            return;
        }
        let Some(cap) = self.capture.clone() else {
            return;
        };
        if self.visible_indices.is_empty() {
            self.subpcap_status = Some(("当前没有匹配的包可导出".to_string(), true));
            return;
        }
        let default_ext = match cap.format {
            futilewire_core::CaptureFormat::Pcap => "pcap",
            futilewire_core::CaptureFormat::PcapNg => "pcapng",
            futilewire_core::CaptureFormat::Btsnoop => "log",
        };
        let default_name = format!("futilewire-sub.{default_ext}");
        let Some(dest) = rfd::FileDialog::new()
            .set_file_name(default_name)
            .add_filter("Capture", &[default_ext])
            .save_file()
        else {
            return;
        };
        let evidence_path = self.evidence_capture_path(&cap).clone();
        let dest_dir = dest
            .parent()
            .filter(|d| !d.as_os_str().is_empty())
            .unwrap_or_else(|| std::path::Path::new("."));
        if futilewire_core::extract::try_is_inside_capture_tree(&evidence_path, dest_dir)
            .unwrap_or(true)
        {
            self.subpcap_status =
                Some(("禁止将子抓包导出到原抓包文件所在目录树内".to_string(), true));
            return;
        }
        if std::fs::symlink_metadata(&dest).is_ok() {
            self.subpcap_status = Some((
                "安全拒绝：目标文件已存在或为符号链接，请指定新文件名".to_string(),
                true,
            ));
            return;
        }
        let cancel = Arc::new(AtomicBool::new(false));
        self.subpcap_export_cancel = Some(cancel.clone());
        let capture_gen = self.capture_gen;
        self.subpcap_export_gen = self.subpcap_export_gen.wrapping_add(1);
        let export_gen = self.subpcap_export_gen;
        self.subpcap_exporting = true;
        self.subpcap_status = Some(("正在流式导出子抓包...".to_string(), false));
        let selected = self.visible_indices.clone();
        let tx = self.tx.clone();
        thread::spawn(move || {
            let result = export_subpcap_by_indices(
                &cap,
                &evidence_path,
                &selected,
                &dest,
                None,
                Some(&cancel),
            )
            .map_err(|e| e.to_string());
            let _ = tx.send(WorkerEvent::SubPcapExportDone {
                capture_gen,
                export_gen,
                result,
            });
        });
    }

    fn set_time_window(&mut self, window: Option<TimeWindow>) {
        self.time_window = window;
        self.recompute_visible_indices();
    }

    fn recompute_visible_indices(&mut self) {
        let Some(cap) = &self.capture else {
            self.visible_indices.clear();
            return;
        };
        let Some(tw) = self.time_window else {
            self.visible_indices = self.filter_matched_indices.clone();
            return;
        };
        self.visible_indices = self
            .filter_matched_indices
            .iter()
            .copied()
            .filter(|&idx| {
                let i = idx as usize;
                if i >= cap.packets.len() || !cap.packet_has_timestamp(i) {
                    return false;
                }
                let abs_ts = cap.base_ts_us.saturating_add(cap.packets[i].ts_rel_us);
                tw.contains(abs_ts)
            })
            .collect();
    }

    fn rebuild_timeline_and_graph(&mut self) {
        let Some(cap) = self.capture.clone() else {
            self.timeline_histogram = TimelineHistogram::default();
            self.correlation_graph = CorrelationGraph::default();
            return;
        };
        let frame_ts = |frame_no: u32| -> Option<i64> {
            let idx = frame_no.checked_sub(1)? as usize;
            let rec = cap.packets.get(idx)?;
            if !cap.packet_has_timestamp(idx) {
                return None;
            }
            Some(cap.base_ts_us.saturating_add(rec.ts_rel_us))
        };

        let mut alerts: Vec<(i64, bool)> = Vec::new();
        for f in &self.web_findings {
            if let Some(fno) = f.frame_number
                && let Some(ts) = frame_ts(fno)
            {
                alerts.push((
                    ts,
                    matches!(f.severity, Severity::High | Severity::Critical),
                ));
            }
        }
        for f in &self.webshell_findings {
            if let Some(fno) = f.frame_number
                && let Some(ts) = frame_ts(fno)
            {
                alerts.push((
                    ts,
                    matches!(
                        f.confidence,
                        WebshellConfidence::High | WebshellConfidence::Confirmed
                    ),
                ));
            }
        }
        for f in &self.tunnel_findings {
            if let Some(fno) = f.frame_number
                && let Some(ts) = frame_ts(fno)
            {
                alerts.push((
                    ts,
                    matches!(
                        f.confidence,
                        WebshellConfidence::High | WebshellConfidence::Confirmed
                    ),
                ));
            }
        }
        for ev in &self.auth_lateral_report.events {
            if matches!(ev.outcome, futilewire_core::AuthOutcome::Failure)
                && let Some(ts) = frame_ts(ev.frame_number)
            {
                alerts.push((ts, true));
            }
        }
        for hint in &self.auth_lateral_report.lateral_hints {
            if let Some(ts) = frame_ts(hint.first_frame) {
                alerts.push((ts, true));
            }
        }
        for a in &self.lan_anomaly_report.arp_anomalies {
            if a.is_spoof_suspected
                && let Some(ts) = frame_ts(a.first_frame)
            {
                alerts.push((ts, true));
            }
        }
        if self.lan_anomaly_report.rogue_dhcp_suspected {
            for d in &self.lan_anomaly_report.dhcp_servers {
                if let Some(ts) = frame_ts(d.first_frame) {
                    alerts.push((ts, true));
                }
            }
        }
        for r in &self.lan_anomaly_report.icmp_redirects {
            if let Some(ts) = frame_ts(r.first_frame) {
                alerts.push((ts, false));
            }
        }
        for nx in &self.dns_deep_report.nxdomain_bursts {
            if let Some(ts) = frame_ts(nx.first_frame) {
                alerts.push((ts, true));
            }
        }
        for dga in &self.dns_deep_report.dga_candidates {
            if let Some(ts) = frame_ts(dga.first_frame) {
                alerts.push((ts, true));
            }
        }
        for ff in &self.dns_deep_report.fast_flux_domains {
            if let Some(ts) = frame_ts(ff.first_frame) {
                alerts.push((ts, true));
            }
        }
        for doh in &self.dns_deep_report.doh_dot_endpoints {
            if let Some(ts) = frame_ts(doh.first_frame) {
                alerts.push((ts, false));
            }
        }
        if let Some(ref sl) = self.storyline_report {
            for ev in &sl.events {
                // Skip modules already counted directly from granular reports above.
                if matches!(
                    ev.source_module.as_str(),
                    "web_audit" | "webshell" | "tunnel" | "auth_lateral" | "lan_anomaly"
                ) {
                    continue;
                }
                let ts_opt = ev.frame_number.and_then(frame_ts).or_else(|| {
                    ev.ts_rel_ms
                        .map(|ms| cap.base_ts_us.saturating_add(ms.saturating_mul(1_000)))
                });
                if let Some(ts) = ts_opt {
                    alerts.push((
                        ts,
                        matches!(ev.severity, Severity::High | Severity::Critical),
                    ));
                }
            }
        }
        self.timeline_histogram = build_timeline_histogram(&cap, &alerts, 80);

        let g_input = GraphBuildInput {
            index: &cap,
            http_txns: &self.http_txns,
            tls_summary: Some(&self.tls_summary),
            artifacts: &self.artifacts,
            web_findings: &self.web_findings,
            webshell_findings: &self.webshell_findings,
            tunnel_findings: &self.tunnel_findings,
            intel: Some(&self.intel_report),
            auth_lateral: Some(&self.auth_lateral_report),
            dns_deep: Some(&self.dns_deep_report),
            mail: Some(&self.mail_report),
        };
        self.correlation_graph = build_correlation_graph(&g_input);
    }

    fn apply_filter(&mut self) {
        let Some(cap) = self.capture.clone() else {
            return;
        };
        let expr = self.filter_input.trim().to_string();
        if let Some(flag) = self.filter_cancel.take() {
            flag.store(true, Ordering::Relaxed);
        }
        self.filter_gen = self.filter_gen.wrapping_add(1);
        let filter_gen = self.filter_gen;
        let capture_gen = self.capture_gen;
        self.filter_error = None;

        if expr.is_empty() {
            self.filter_running = false;
            self.filter_matched_indices = (0..cap.packets.len() as u32).collect();
            self.recompute_visible_indices();
            self.applied_filter.clear();
            self.filter_engine = FilterEngine::None;
            return;
        }

        // Run Rust core filter off the UI thread so large captures never freeze egui (H-02).
        // Do not overwrite `applied_filter` until the async filter succeeds atomically.
        self.filter_running = true;
        let cancel = Arc::new(AtomicBool::new(false));
        self.filter_cancel = Some(cancel.clone());
        let tx = self.tx.clone();
        thread::spawn(move || {
            if cancel.load(Ordering::Relaxed) {
                return;
            }
            let result =
                futilewire_core::filter::filter_packets_with_cancel(&cap, &expr, Some(&cancel));
            if cancel.load(Ordering::Relaxed) {
                return;
            }
            let _ = tx.send(WorkerEvent::RustFilterDone {
                capture_gen,
                filter_gen,
                expr,
                result,
            });
        });
    }

    fn select_packet(&mut self, pkt_idx: u32) {
        let Some(cap) = &self.capture else {
            return;
        };
        if self.selected_frame_idx == Some(pkt_idx) && self.selected_detail.is_some() {
            return;
        }
        self.selected_frame_idx = Some(pkt_idx);
        self.tshark_tree_frame = None;
        self.tshark_tree_text = None;
        self.tshark_tree_loading = false;

        match cap.read_packet_detail(pkt_idx as usize) {
            Ok(detail) => {
                self.selected_detail = Some(Arc::new(detail));
                self.detail_error = None;
            }
            Err(err) => {
                self.selected_detail = None;
                self.detail_error = Some(err.to_string());
            }
        }
    }

    fn request_tshark_tree(&mut self, frame_number: u32) {
        let Some(cap) = &self.capture else {
            return;
        };
        if !self.tshark.is_available() || self.tshark_tree_loading {
            return;
        }
        let capture_gen = self.capture_gen;
        self.tshark_tree_loading = true;
        self.tshark_tree_frame = Some(frame_number);
        let bridge = self.tshark.clone();
        let path = cap.path.clone();
        let tx = self.tx.clone();
        thread::spawn(move || {
            let result = bridge
                .packet_detail_tree(&path, frame_number)
                .map_err(|e| e.to_string());
            let _ = tx.send(WorkerEvent::TsharkTreeDone {
                capture_gen,
                frame: frame_number,
                result,
            });
        });
    }

    fn open_stream(&mut self, stream_id: u32) {
        let Some(cap) = self.capture.clone() else {
            return;
        };
        let capture_gen = self.capture_gen;
        self.stream_gen = self.stream_gen.wrapping_add(1);
        let stream_gen = self.stream_gen;
        self.decode_gen = self.decode_gen.wrapping_add(1);
        self.decode_ui.running = false;
        self.stream_id_input = self
            .capture
            .as_ref()
            .and_then(|c| c.proto_stream_ord_for(stream_id))
            .unwrap_or(stream_id)
            .to_string();
        self.active_tab = ActiveTab::Stream;
        self.stream_loading = true;
        self.stream_error = None;
        let tx = self.tx.clone();
        thread::spawn(move || {
            let result = cap
                .follow_stream(stream_id, 4 * 1024 * 1024)
                .map(|payload| {
                    // Precompute UTF-8 lossy previews off the UI thread (M-08, R-07).
                    const MAX_INLINE_TEXT_BYTES: usize = 256 * 1024;
                    let texts = payload
                        .segments
                        .iter()
                        .map(|seg| {
                            let shown = seg.data.len().min(MAX_INLINE_TEXT_BYTES);
                            let mut s = String::from_utf8_lossy(&seg.data[..shown]).into_owned();
                            if seg.data.len() > MAX_INLINE_TEXT_BYTES {
                                s.push_str(&format!(
                                    "\n\n...（仅内联显示前 {} KB，共 {} 字节；可切换 Hex 视图查看）",
                                    MAX_INLINE_TEXT_BYTES / 1024,
                                    seg.data.len()
                                ));
                            }
                            s
                        })
                        .collect();
                    (Arc::new(payload), texts)
                })
                .map_err(|e| e.to_string());
            let _ = tx.send(WorkerEvent::StreamLoaded {
                capture_gen,
                stream_gen,
                result,
            });
        });
    }

    fn drain_events(&mut self, ctx: &egui::Context) {
        while let Ok(ev) = self.rx.try_recv() {
            match ev {
                WorkerEvent::IndexProgress {
                    capture_gen,
                    progress,
                } => {
                    if capture_gen != self.capture_gen {
                        continue;
                    }
                    self.load_progress = progress;
                    ctx.request_repaint();
                }
                WorkerEvent::IndexDone {
                    capture_gen,
                    result,
                } => {
                    if capture_gen != self.capture_gen {
                        continue;
                    }
                    let failed_path = self.loading_path.take();
                    self.index_cancel = None;
                    match result {
                        Ok(boxed) => {
                            let (index, stats) = *boxed;
                            let cap_path = index.path.clone();
                            let was_decrypted_reopen = self.pending_decrypted_reopen;
                            self.pending_decrypted_reopen = false;
                            if let Some(pending_origin) = self.pending_origin_path.take() {
                                self.origin_capture_path = Some(pending_origin);
                            }
                            if was_decrypted_reopen {
                                self.cleanup_temp_decrypt_files(Some(&cap_path));
                            } else {
                                self.cleanup_temp_decrypt_files(None);
                                self.prefs.push_recent(cap_path);
                                self.save_prefs();
                            }
                            let prev_wireless_msg = if was_decrypted_reopen {
                                self.wireless_ui.status_msg.clone()
                            } else {
                                None
                            };
                            self.overview_stats = stats;
                            self.overview_ui.reset_caches();
                            self.time_window = None;
                            self.timeline_brush = TimelineBrushState::default();
                            self.graph_ui.reset_for_new_capture();
                            self.filter_matched_indices = (0..index.packets.len() as u32).collect();
                            self.visible_indices = self.filter_matched_indices.clone();
                            let has_packets = !index.packets.is_empty();
                            self.http_txns = Arc::new(Vec::new());
                            self.http_paths.clear();
                            self.artifacts = Arc::new(Vec::new());
                            self.clues.clear();
                            self.web_findings.clear();
                            self.webshell_findings.clear();
                            self.tunnel_findings.clear();
                            self.sql_blinds.clear();
                            self.dns_coverts.clear();
                            self.icmp_coverts.clear();
                            self.usb_hid = UsbHidResult::default();
                            self.intel_report = IntelReport::default();
                            self.storyline_report = None;
                            self.wifi_report = WifiReport::default();
                            self.bt_report = BtReport::default();
                            self.tls_summary = TlsSummary::default();
                            self.tls_ui.reset_for_new_capture();
                            self.auth_lateral_report = AuthLateralReport::default();
                            self.lan_anomaly_report = LanAnomalyReport::default();
                            self.ws_report = WsReport::default();
                            self.mail_report = MailReport::default();
                            self.dns_deep_report = DnsDeepReport::default();
                            self.lateral_ui.reset_for_new_capture();
                            self.wireless_ui.reset_for_new_capture(
                                index.stats.has_wireless,
                                index.stats.has_bluetooth,
                            );
                            if let Some(msg) = prev_wireless_msg {
                                self.wireless_ui.status_msg = Some(msg);
                            }
                            self.ics_report = IcsReport::default();
                            self.iov_report = IovReport::default();
                            self.dbc_load_gen = self.dbc_load_gen.wrapping_add(1);
                            let ics_ports = [502u16, 102, 2404, 20000, 44818, 47808, 4840, 4843];
                            let has_ics = index.streams.iter().any(|s| {
                                ics_ports.contains(&s.src_port) || ics_ports.contains(&s.dst_port)
                            });
                            self.ics_iov_ui
                                .reset_for_new_capture(has_ics, index.stats.has_can);
                            self.intel_ui.reset_for_new_capture();
                            self.subpcap_status = None;
                            self.ioc_report = None;
                            if let Some(flag) = self.ioc_cancel.take() {
                                flag.store(true, Ordering::Relaxed);
                            }
                            self.ioc_gen = self.ioc_gen.wrapping_add(1);
                            self.last_handoff_dir = None;
                            self.workbench_ui.handoff_exporting = false;
                            self.pending_external_launch = None;
                            self.analysis_ui.reset_for_new_capture();
                            self.workbench_ui.reset_for_new_capture();
                            self.workbench_scanning_gen = None;
                            self.clues_searching = false;
                            self.capture = Some(Arc::new(index));
                            self.rebuild_timeline_and_graph();
                            if has_packets {
                                self.select_packet(0);
                            }
                            self.active_tab = if was_decrypted_reopen {
                                ActiveTab::Wireless
                            } else {
                                ActiveTab::Overview
                            };
                            // Kick off M1b extraction & clues scan unconditionally for this capture_gen.
                            self.spawn_workbench_scan();
                        }
                        Err(msg) => {
                            if self.pending_decrypted_reopen
                                && let Some(bad_path) = failed_path.as_ref()
                            {
                                self.temp_decrypt_files.retain(|p| p != bad_path);
                                let _ = Self::remove_ephemeral_decrypt_path(bad_path);
                            }
                            self.pending_origin_path = None;
                            self.pending_decrypted_reopen = false;
                            self.error_banner = Some(format!("打开抓包失败：{msg}"));
                        }
                    }
                    ctx.request_repaint();
                }
                WorkerEvent::WorkbenchScanDone {
                    capture_gen,
                    scan_gen,
                    clues_gen,
                    dbc_gen,
                    dbc_reload_outcome,
                    txns,
                    paths,
                    artifacts,
                    clues,
                    web_findings,
                    webshell_findings,
                    tunnel_findings,
                    sql_blinds,
                    dns_coverts,
                    icmp_coverts,
                    usb_hid,
                    intel,
                    storyline,
                    wifi,
                    bt,
                    ics,
                    iov,
                    tls_summary,
                    auth_lateral,
                    lan_anomaly,
                    m1_reports,
                    wireless_err,
                } => {
                    if capture_gen != self.capture_gen || scan_gen != self.scan_gen {
                        continue;
                    }
                    self.workbench_scanning_gen = None;
                    self.scan_cancel = None;
                    self.http_txns = Arc::new(txns);
                    self.http_paths = paths;
                    self.artifacts = Arc::new(artifacts);
                    self.web_findings = web_findings;
                    self.webshell_findings = webshell_findings;
                    self.tunnel_findings = tunnel_findings;
                    self.sql_blinds = sql_blinds;
                    self.dns_coverts = dns_coverts;
                    self.icmp_coverts = icmp_coverts;
                    self.usb_hid = *usb_hid;
                    self.intel_report = *intel;
                    self.storyline_report = Some(*storyline);
                    self.wifi_report = *wifi;
                    self.bt_report = *bt;
                    self.ics_report = *ics;
                    if apply_workbench_iov_report(
                        dbc_gen,
                        self.dbc_applied_gen,
                        &mut self.iov_report,
                        *iov,
                    ) {
                        self.ics_iov_ui.iov_cache.clear();
                        apply_workbench_dbc_reload_outcome(
                            dbc_reload_outcome,
                            &self.iov_report,
                            &mut self.ics_iov_ui.dbc_path,
                            &mut self.ics_iov_ui.selected_dbc_series,
                            &mut self.ics_iov_ui.status_msg,
                        );
                    }
                    self.tls_summary = *tls_summary;
                    self.auth_lateral_report = *auth_lateral;
                    self.lan_anomaly_report = *lan_anomaly;
                    let (ws_report, mail_report, dns_deep_report) = *m1_reports;
                    self.ws_report = ws_report;
                    self.mail_report = mail_report;
                    self.dns_deep_report = dns_deep_report;
                    if let Some((enrich_cap_gen, outcome)) = self.pending_bt_enrich.as_ref()
                        && *enrich_cap_gen == capture_gen
                    {
                        apply_bt_enrich_outcome(&mut self.bt_report, outcome);
                    }
                    if let Some(err) = wireless_err {
                        self.wireless_ui.status_msg = Some((err, true));
                    }
                    self.recorrelate_ioc();
                    self.analysis_ui.reset_caches();
                    // Only commit scan clues if no newer user clues search ran in the meantime (N-04).
                    // If user clues are newer, preserve them and rebuild storyline with all latest reports.
                    if clues_gen == self.clues_gen {
                        self.clues = clues;
                    } else {
                        self.rebuild_full_storyline();
                    }
                    self.rebuild_timeline_and_graph();
                    ctx.request_repaint();
                }
                WorkerEvent::TlsDecryptDone {
                    capture_gen,
                    decrypt_gen,
                    result,
                } => {
                    if decrypt_gen != self.tls_decrypt_gen || capture_gen != self.capture_gen {
                        if decrypt_gen == self.tls_decrypt_gen {
                            self.tls_ui.decrypting = false;
                        }
                        continue;
                    }
                    self.tls_ui.decrypting = false;
                    match result {
                        Ok(rep) => {
                            let msg = if !rep.tshark_available {
                                "未检测到可用 tshark，已降级保留纯 Rust JA3/JA3S 指纹".to_string()
                            } else {
                                format!(
                                    "tshark 解密回灌完成：HTTP {} 行，TLS 元数据 {} 行",
                                    rep.decrypted_http_rows.len(),
                                    rep.tls_metadata.len()
                                )
                            };
                            let is_warn = !rep.tshark_available;
                            self.tls_ui.decrypt_report = Some(rep);
                            self.tls_ui.status_msg = Some((msg, is_warn));
                        }
                        Err(err) => {
                            self.tls_ui.status_msg =
                                Some((format!("TLS 解密回灌失败：{err}"), true));
                        }
                    }
                    ctx.request_repaint();
                }
                WorkerEvent::LateralEnrichDone {
                    capture_gen,
                    enrich_gen,
                    result,
                } => {
                    if enrich_gen != self.lateral_enrich_gen || capture_gen != self.capture_gen {
                        if enrich_gen == self.lateral_enrich_gen {
                            self.lateral_ui.enriching = false;
                        }
                        continue;
                    }
                    self.lateral_ui.enriching = false;
                    match result {
                        Ok(rep) => {
                            let msg = if !rep.tshark_available {
                                "未检测到可用 tshark，已降级保留纯 Rust 检测结果".to_string()
                            } else {
                                format!(
                                    "tshark 增强完成：NTLM {}，Kerberos {}，SMB2 {}，HTTP2/QUIC {}",
                                    rep.ntlm_rows.len(),
                                    rep.kerberos_rows.len(),
                                    rep.smb2_rows.len(),
                                    rep.http2_quic_rows.len()
                                )
                            };
                            let is_warn = !rep.tshark_available;
                            self.lateral_ui.enrich_report = Some(rep);
                            self.lateral_ui.status_msg = Some((msg, is_warn));
                        }
                        Err(err) => {
                            self.lateral_ui.status_msg =
                                Some((format!("tshark 增强失败：{err}"), true));
                        }
                    }
                    ctx.request_repaint();
                }
                WorkerEvent::WifiDecryptDone {
                    capture_gen,
                    decrypt_gen,
                    result,
                } => {
                    if decrypt_gen != self.decrypt_gen || capture_gen != self.capture_gen {
                        if let Ok(stale_path) = result
                            && self.loading_path.as_ref() != Some(&stale_path)
                        {
                            let _ = Self::remove_ephemeral_decrypt_path(&stale_path);
                        }
                        if decrypt_gen == self.decrypt_gen {
                            self.wireless_ui.decrypting = false;
                        }
                        continue;
                    }
                    self.wireless_ui.decrypting = false;
                    match result {
                        Ok(dec_path) => {
                            if !self.temp_decrypt_files.contains(&dec_path) {
                                self.temp_decrypt_files.push(dec_path.clone());
                            }
                            self.wireless_ui.status_msg = Some((
                                format!("解密成功，正在重新打开回灌分析：{}", dec_path.display()),
                                false,
                            ));
                            self.open_capture_inner(dec_path, true);
                        }
                        Err(err) => {
                            self.wireless_ui.status_msg =
                                Some((format!("wpa-pwd 解密失败：{err}"), true));
                        }
                    }
                    ctx.request_repaint();
                }
                WorkerEvent::BtTsharkEnrichDone {
                    capture_gen,
                    enrich_gen,
                    result,
                } => {
                    if enrich_gen != self.bt_enrich_gen || capture_gen != self.capture_gen {
                        if enrich_gen == self.bt_enrich_gen {
                            self.wireless_ui.enriching_bt = false;
                        }
                        continue;
                    }
                    self.wireless_ui.enriching_bt = false;
                    match result {
                        Ok(outcome) => {
                            let summary = apply_bt_enrich_outcome(&mut self.bt_report, &outcome);
                            let is_warn = outcome.att_missing && outcome.obex_missing;
                            self.pending_bt_enrich = Some((capture_gen, outcome));
                            self.wireless_ui.status_msg = Some((summary, is_warn));
                        }
                        Err(err) => {
                            self.wireless_ui.status_msg =
                                Some((format!("tshark 交叉计数失败：{err}"), true));
                        }
                    }
                    ctx.request_repaint();
                }
                WorkerEvent::DbcRescanReady {
                    r#gen,
                    dbc_path,
                    result,
                } => {
                    if r#gen != self.dbc_load_gen {
                        continue;
                    }
                    self.dbc_cancel = None;
                    self.ics_iov_ui.dbc_loading = false;
                    apply_dbc_rescan_ready(
                        result,
                        dbc_path,
                        &mut self.iov_report,
                        &mut self.ics_iov_ui.dbc_path,
                        &mut self.ics_iov_ui.selected_dbc_series,
                        &mut self.ics_iov_ui.status_msg,
                        &mut self.dbc_applied_gen,
                    );
                    self.ics_iov_ui.iov_cache.clear();
                    ctx.request_repaint();
                }
                WorkerEvent::WorkbenchScanFailed {
                    capture_gen,
                    scan_gen,
                    message,
                } => {
                    if capture_gen != self.capture_gen || scan_gen != self.scan_gen {
                        continue;
                    }
                    self.workbench_scanning_gen = None;
                    self.scan_cancel = None;
                    self.error_banner = Some(message);
                    ctx.request_repaint();
                }
                WorkerEvent::WebshellRescanDone {
                    capture_gen,
                    rescan_gen,
                    result,
                } => {
                    if capture_gen != self.capture_gen || rescan_gen != self.webshell_rescan_gen {
                        continue;
                    }
                    self.webshell_rescanning = false;
                    self.webshell_rescan_cancel = None;
                    match result {
                        Ok((findings, intel, _storyline, kf_count, auto_count)) => {
                            let n = findings.len();
                            self.webshell_findings = findings;
                            self.intel_report = *intel;
                            self.rebuild_full_storyline();
                            self.analysis_ui.selected_webshell_idx = None;
                            self.rebuild_timeline_and_graph();
                            let extra_note = if kf_count > 0 || auto_count > 0 {
                                format!("（字典 {kf_count} 条，上传包候选 {auto_count} 条）")
                            } else {
                                String::new()
                            };
                            self.webshell_status_msg = Some((
                                format!(
                                    "重解密完成：{n} 条 Webshell{extra_note}（端点风险与攻击线已同步刷新）"
                                ),
                                false,
                            ));
                        }
                        Err(e) => {
                            self.webshell_status_msg = Some((e, true));
                        }
                    }
                    ctx.request_repaint();
                }
                WorkerEvent::CluesDone {
                    capture_gen,
                    clues_gen,
                    result,
                } => {
                    if capture_gen != self.capture_gen || clues_gen != self.clues_gen {
                        continue;
                    }
                    self.clues_searching = false;
                    self.clues_cancel = None;
                    match result {
                        Ok(hits) => {
                            self.clues = hits;
                            self.workbench_ui.status_msg = None;
                            self.rebuild_full_storyline();
                            self.rebuild_timeline_and_graph();
                        }
                        Err(e) => {
                            self.workbench_ui.status_msg = Some((format!("检索失败：{e}"), true));
                        }
                    }
                    ctx.request_repaint();
                }
                WorkerEvent::RustFilterDone {
                    capture_gen,
                    filter_gen,
                    expr,
                    result,
                } => {
                    if capture_gen != self.capture_gen || filter_gen != self.filter_gen {
                        continue;
                    }
                    match result {
                        Ok(matched) => {
                            self.filter_running = false;
                            self.filter_matched_indices = matched;
                            self.recompute_visible_indices();
                            self.applied_filter = expr;
                            self.filter_engine = FilterEngine::RustCore;
                            self.filter_error = None;
                        }
                        Err(FilterError::NeedsTshark(field)) => {
                            if !self.tshark.is_available() {
                                self.filter_running = false;
                                self.filter_error = Some(format!(
                                    "字段 `{field}` 需要本机 tshark 支持；{}",
                                    self.tshark.summary_line()
                                ));
                                ctx.request_repaint();
                                continue;
                            }
                            if let Some(cap) = self.capture.clone() {
                                let bridge = self.tshark.clone();
                                let path = cap.path.clone();
                                let tx = self.tx.clone();
                                thread::spawn(move || {
                                    let res = bridge
                                        .filter_frame_numbers(&path, &expr)
                                        .map_err(|e| e.to_string());
                                    let _ = tx.send(WorkerEvent::TsharkFilterDone {
                                        capture_gen,
                                        filter_gen,
                                        expr,
                                        result: res,
                                    });
                                });
                            } else {
                                self.filter_running = false;
                            }
                        }
                        Err(err) => {
                            self.filter_running = false;
                            self.filter_error = Some(err.to_string());
                        }
                    }
                    ctx.request_repaint();
                }
                WorkerEvent::TsharkFilterDone {
                    capture_gen,
                    filter_gen,
                    expr,
                    result,
                } => {
                    if capture_gen != self.capture_gen || filter_gen != self.filter_gen {
                        continue;
                    }
                    self.filter_running = false;
                    self.filter_cancel = None;
                    match result {
                        Ok(frames) => {
                            let max_len = self
                                .capture
                                .as_ref()
                                .map(|c| c.packets.len() as u32)
                                .unwrap_or(0);
                            self.filter_matched_indices = frames
                                .into_iter()
                                .filter_map(|f| f.checked_sub(1))
                                .filter(|&idx| idx < max_len)
                                .collect();
                            self.recompute_visible_indices();
                            self.applied_filter = expr;
                            self.filter_engine = FilterEngine::TsharkFallback;
                            self.filter_error = None;
                        }
                        Err(msg) => {
                            self.filter_error = Some(format!("tshark 过滤失败：{msg}"));
                        }
                    }
                    ctx.request_repaint();
                }
                WorkerEvent::TsharkTreeDone {
                    capture_gen,
                    frame,
                    result,
                } => {
                    if capture_gen != self.capture_gen {
                        continue;
                    }
                    if self.tshark_tree_frame == Some(frame) {
                        self.tshark_tree_loading = false;
                        match result {
                            Ok(text) => self.tshark_tree_text = Some(text),
                            Err(msg) => {
                                self.tshark_tree_text = Some(format!("tshark -V 执行失败：{msg}"))
                            }
                        }
                    }
                    ctx.request_repaint();
                }
                WorkerEvent::StreamLoaded {
                    capture_gen,
                    stream_gen,
                    result,
                } => {
                    if capture_gen != self.capture_gen || stream_gen != self.stream_gen {
                        continue;
                    }
                    self.stream_loading = false;
                    match result {
                        Ok((payload, texts)) => {
                            self.active_stream = Some(payload);
                            self.cached_stream_texts = texts;
                            self.stream_error = None;
                        }
                        Err(err) => {
                            self.active_stream = None;
                            self.cached_stream_texts.clear();
                            self.stream_error = Some(err);
                        }
                    }
                    ctx.request_repaint();
                }
                WorkerEvent::DecodeDone {
                    capture_gen,
                    decode_gen,
                    label,
                    result,
                } => {
                    if capture_gen != self.capture_gen || decode_gen != self.decode_gen {
                        continue;
                    }
                    match result {
                        Ok(res) => self.decode_ui.set_single_result(res, label),
                        Err(e) => {
                            self.decode_ui.running = false;
                            self.decode_ui.status_msg = Some((format!("解码失败：{e}"), true));
                        }
                    }
                    ctx.request_repaint();
                }
                WorkerEvent::DecodeStreamDone {
                    capture_gen,
                    decode_gen,
                    stream_id,
                    results,
                } => {
                    if capture_gen != self.capture_gen || decode_gen != self.decode_gen {
                        continue;
                    }
                    if self
                        .active_stream
                        .as_ref()
                        .is_none_or(|s| s.stream_id != stream_id)
                    {
                        self.decode_ui.running = false;
                        continue;
                    }
                    self.decode_ui.set_stream_results(stream_id, results);
                    ctx.request_repaint();
                }
                WorkerEvent::SubPcapExportDone {
                    capture_gen,
                    export_gen,
                    result,
                } => {
                    if capture_gen != self.capture_gen || export_gen != self.subpcap_export_gen {
                        if export_gen == self.subpcap_export_gen {
                            self.subpcap_exporting = false;
                            self.subpcap_export_cancel = None;
                        }
                        continue;
                    }
                    self.subpcap_exporting = false;
                    self.subpcap_export_cancel = None;
                    match result {
                        Ok(rep) => {
                            let dsb_note = if rep.dsb_omitted {
                                "，已剔除 DSB 密钥块"
                            } else {
                                ""
                            };
                            self.subpcap_status = Some((
                                format!(
                                    "已导出 {} 包（跳过 {} 包{dsb_note}）：{}",
                                    rep.written_packets,
                                    rep.skipped_packets,
                                    rep.output_path.display()
                                ),
                                false,
                            ));
                        }
                        Err(e) => {
                            self.subpcap_status = Some((format!("子抓包导出失败：{e}"), true));
                        }
                    }
                    ctx.request_repaint();
                }
                WorkerEvent::EvidenceBundleDone {
                    capture_gen,
                    export_gen,
                    result,
                } => {
                    if capture_gen != self.capture_gen || export_gen != self.evidence_export_gen {
                        if export_gen == self.evidence_export_gen {
                            self.intel_ui.evidence_exporting = false;
                        }
                        continue;
                    }
                    self.intel_ui.evidence_exporting = false;
                    match result {
                        Ok(rep) => {
                            self.intel_ui.export_status = Some((
                                format!(
                                    "证据包已导出（{} 个文件，脱敏={}）：{}",
                                    rep.files.len(),
                                    rep.redacted,
                                    rep.out_dir.display()
                                ),
                                false,
                            ));
                        }
                        Err(e) => {
                            self.intel_ui.export_status =
                                Some((format!("证据包导出失败：{e}"), true));
                        }
                    }
                    ctx.request_repaint();
                }
                WorkerEvent::HandoffBundleDone {
                    capture_gen,
                    export_gen,
                    result,
                } => {
                    if capture_gen != self.capture_gen || export_gen != self.handoff_export_gen {
                        if export_gen == self.handoff_export_gen {
                            self.workbench_ui.handoff_exporting = false;
                        }
                        continue;
                    }
                    self.workbench_ui.handoff_exporting = false;
                    match result {
                        Ok(rep) => {
                            self.last_handoff_dir = Some(rep.out_dir.clone());
                            self.workbench_ui.status_msg = Some((
                                format!(
                                    "交接包已导出（{} 个文件，产物 {} 个）：{}",
                                    rep.files.len(),
                                    rep.exported_artifacts,
                                    rep.out_dir.display()
                                ),
                                false,
                            ));
                        }
                        Err(e) => {
                            self.workbench_ui.status_msg =
                                Some((format!("交接包导出失败：{e}"), true));
                        }
                    }
                    ctx.request_repaint();
                }
                WorkerEvent::IocCorrelateDone {
                    capture_gen,
                    ioc_gen,
                    report,
                } => {
                    if capture_gen != self.capture_gen || ioc_gen != self.ioc_gen {
                        continue;
                    }
                    self.ioc_cancel = None;
                    if let Some(ref mut sl) = self.storyline_report {
                        futilewire_core::extend_storyline_with_ioc(sl, &report);
                    }
                    let msg = format!(
                        "已关联 {} 个文件（IOC {} / EVE {} / Sigma {}）· 命中 {} 条",
                        report.loaded_files.len(),
                        report.total_ioc_entries,
                        report.total_eve_alerts,
                        report.total_sigma_rules,
                        report.total_matches
                    );
                    self.ioc_status = Some((msg.clone(), false));
                    self.workbench_ui.status_msg = Some((msg, false));
                    self.ioc_report = Some(report);
                    ctx.request_repaint();
                }
                #[cfg(feature = "yara")]
                WorkerEvent::YaraScanDone {
                    capture_gen,
                    yara_gen,
                    result,
                } => {
                    if capture_gen != self.capture_gen || yara_gen != self.yara_gen {
                        if yara_gen == self.yara_gen {
                            self.workbench_ui.yara_scanning = false;
                            self.yara_cancel = None;
                        }
                        continue;
                    }
                    self.workbench_ui.yara_scanning = false;
                    self.yara_cancel = None;
                    match result {
                        Ok((matches_map, scanned, hit_files, read_warnings)) => {
                            self.workbench_ui.yara_matches = matches_map;
                            let warn_suffix = if read_warnings.is_empty() {
                                String::new()
                            } else {
                                format!(
                                    "（{} 项隔离读取告警：{}）",
                                    read_warnings.len(),
                                    read_warnings[0]
                                )
                            };
                            let has_warn = !read_warnings.is_empty();
                            self.workbench_ui.yara_status = Some((
                                format!(
                                    "YARA 扫描完成：检查 {scanned} 个文件，命中 {hit_files} 个文件{warn_suffix}"
                                ),
                                hit_files > 0 || has_warn,
                            ));
                        }
                        Err(e) => {
                            self.workbench_ui.yara_status =
                                Some((format_yara_scan_error(&e), true));
                        }
                    }
                    ctx.request_repaint();
                }
                WorkerEvent::ImagePreviewDecoded {
                    capture_gen,
                    preview_gen,
                    key,
                    result,
                } => {
                    if capture_gen != self.capture_gen || preview_gen != self.preview_gen {
                        continue;
                    }
                    self.workbench_ui.apply_decoded_image(ctx, key, result);
                    ctx.request_repaint();
                }
                WorkerEvent::TsharkDetected(bridge) => {
                    self.tshark_detecting = false;
                    self.tshark = bridge;
                    ctx.request_repaint();
                }
            }
        }
    }

    fn handle_dropped_files(&mut self, ctx: &egui::Context) {
        let dropped = ctx.input(|i| i.raw.dropped_files.clone());
        if let Some(file) = dropped.into_iter().next() {
            let path = file.path().to_path_buf();
            if path.is_file() {
                self.open_capture(path);
            }
        }
    }

    fn format_bytes(bytes: u64) -> String {
        const KB: f64 = 1024.0;
        const MB: f64 = 1024.0 * 1024.0;
        const GB: f64 = 1024.0 * 1024.0 * 1024.0;
        let b = bytes as f64;
        if b >= GB {
            format!("{:.2} GB", b / GB)
        } else if b >= MB {
            format!("{:.2} MB", b / MB)
        } else if b >= KB {
            format!("{:.1} KB", b / KB)
        } else {
            format!("{bytes} B")
        }
    }

    fn card_frame(t: &ThemeTokens) -> Frame {
        Frame::new()
            .fill(t.bg_panel)
            .stroke(Stroke::new(1.0, t.border))
            .corner_radius(CornerRadius::same(8))
            .shadow(t.shadow_card)
            .inner_margin(Margin::symmetric(14, 12))
    }

    fn nav_item(
        ui: &mut Ui,
        t: &ThemeTokens,
        icon: IconKind,
        label: &str,
        badge: Option<&str>,
        active: bool,
        enabled: bool,
    ) -> bool {
        let desired = vec2(ui.available_width(), 34.0);
        let (rect, resp) = ui.allocate_exact_size(
            desired,
            if enabled {
                egui::Sense::click()
            } else {
                egui::Sense::hover()
            },
        );

        let painter = ui.painter();
        let bg = if active {
            t.bg_active_nav
        } else if enabled && resp.hovered() {
            t.bg_hover
        } else {
            Color32::TRANSPARENT
        };
        if bg != Color32::TRANSPARENT {
            painter.rect_filled(rect, CornerRadius::same(6), bg);
        }
        if active {
            let strip = egui::Rect::from_min_size(
                egui::pos2(rect.left(), rect.top() + 7.0),
                vec2(3.0, rect.height() - 14.0),
            );
            painter.rect_filled(strip, CornerRadius::same(2), t.primary);
        }

        let fg = if !enabled {
            t.text_muted
        } else if active {
            t.primary
        } else {
            t.text_secondary
        };

        let icon_rect = egui::Rect::from_center_size(
            egui::pos2(rect.left() + 20.0, rect.center().y),
            vec2(18.0, 18.0),
        );
        paint_icon(painter, icon_rect, icon, fg);

        let text_pos = egui::pos2(rect.left() + 36.0, rect.center().y);
        let font_id = egui::FontId::proportional(13.0);
        painter.text(text_pos, egui::Align2::LEFT_CENTER, label, font_id, fg);

        if let Some(b) = badge {
            let b_rect = egui::Rect::from_min_size(
                egui::pos2(rect.right() - 40.0, rect.center().y - 9.0),
                vec2(32.0, 18.0),
            );
            painter.rect_filled(b_rect, CornerRadius::same(4), t.bg_elevated);
            painter.text(
                b_rect.center(),
                egui::Align2::CENTER_CENTER,
                b,
                egui::FontId::proportional(10.0),
                t.text_muted,
            );
        }

        if enabled && resp.hovered() {
            ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
        }
        enabled && resp.clicked()
    }

    fn sidebar_contents(&mut self, ui: &mut Ui) {
        let t = self.tokens;

        // Brand header (LovelyMem style) + pin/auto-hide toggle
        ui.horizontal(|ui| {
            let (rect, _) = ui.allocate_exact_size(vec2(30.0, 30.0), egui::Sense::hover());
            paint_brand_mark(ui.painter(), rect, t.primary, t.primary_text);
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 0.0;
                ui.label(
                    RichText::new("futilewire")
                        .size(15.0)
                        .strong()
                        .color(t.text_primary),
                );
                ui.label(RichText::new("离线流量取证").size(10.5).color(t.text_muted));
            });
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let pin_label = if self.sidebar_pinned {
                    "已固定"
                } else {
                    "固定"
                };
                let pin_btn = egui::Button::new(RichText::new(pin_label).size(10.5).color(
                    if self.sidebar_pinned {
                        t.primary
                    } else {
                        t.text_secondary
                    },
                ))
                .fill(if self.sidebar_pinned {
                    t.bg_active_nav
                } else {
                    t.bg_elevated
                })
                .stroke(Stroke::new(
                    1.0,
                    if self.sidebar_pinned {
                        t.primary
                    } else {
                        t.border
                    },
                ))
                .corner_radius(CornerRadius::same(4))
                .min_size(vec2(42.0, 22.0));
                if ui
                    .add(pin_btn)
                    .on_hover_text("固定常驻或取消固定改为鼠标靠左自动唤起")
                    .clicked()
                {
                    self.sidebar_pinned = !self.sidebar_pinned;
                    self.prefs.sidebar_pinned = self.sidebar_pinned;
                    self.save_prefs();
                }
            });
        });

        ui.add_space(16.0);
        ui.label(RichText::new("分析工作台").size(11.0).color(t.text_muted));
        ui.add_space(4.0);

        if Self::nav_item(
            ui,
            &t,
            IconKind::Overview,
            "总览与统计",
            None,
            self.active_tab == ActiveTab::Overview,
            true,
        ) {
            self.active_tab = ActiveTab::Overview;
            if !self.sidebar_pinned {
                self.sidebar_hover_open = false;
            }
        }
        if Self::nav_item(
            ui,
            &t,
            IconKind::Packets,
            "包与会话",
            None,
            self.active_tab == ActiveTab::Packets,
            true,
        ) {
            self.active_tab = ActiveTab::Packets;
            if !self.sidebar_pinned {
                self.sidebar_hover_open = false;
            }
        }
        if Self::nav_item(
            ui,
            &t,
            IconKind::Stream,
            "流追踪",
            None,
            self.active_tab == ActiveTab::Stream,
            true,
        ) {
            self.active_tab = ActiveTab::Stream;
            if !self.sidebar_pinned {
                self.sidebar_hover_open = false;
            }
        }

        let file_badge = if !self.artifacts.is_empty() {
            Some(format!("{}", self.artifacts.len()))
        } else {
            None
        };
        if Self::nav_item(
            ui,
            &t,
            IconKind::Files,
            "文件与线索",
            file_badge.as_deref(),
            self.active_tab == ActiveTab::Workbench,
            true,
        ) {
            self.active_tab = ActiveTab::Workbench;
            if !self.sidebar_pinned {
                self.sidebar_hover_open = false;
            }
        }

        if Self::nav_item(
            ui,
            &t,
            IconKind::Decode,
            "解码工作台",
            None,
            self.active_tab == ActiveTab::Decode,
            true,
        ) {
            self.active_tab = ActiveTab::Decode;
            if !self.sidebar_pinned {
                self.sidebar_hover_open = false;
            }
        }

        let alert_total = self.web_findings.len()
            + self.webshell_findings.len()
            + self.tunnel_findings.len()
            + self.sql_blinds.len()
            + self.dns_coverts.len()
            + self.icmp_coverts.len();
        let alert_badge = if alert_total > 0 {
            Some(format!("{alert_total}"))
        } else {
            None
        };
        if Self::nav_item(
            ui,
            &t,
            IconKind::Search,
            "检测与专项",
            alert_badge.as_deref(),
            self.active_tab == ActiveTab::Analysis,
            true,
        ) {
            self.active_tab = ActiveTab::Analysis;
            if !self.sidebar_pinned {
                self.sidebar_hover_open = false;
            }
        }

        let intel_badge = if !self.intel_report.beacons.is_empty() {
            Some(format!("{}", self.intel_report.beacons.len()))
        } else {
            None
        };
        if Self::nav_item(
            ui,
            &t,
            IconKind::Endpoints,
            "端点与心跳",
            intel_badge.as_deref(),
            self.active_tab == ActiveTab::Intel,
            true,
        ) {
            self.active_tab = ActiveTab::Intel;
            if !self.sidebar_pinned {
                self.sidebar_hover_open = false;
            }
        }
        let sl_badge = self
            .storyline_report
            .as_ref()
            .filter(|s| !s.events.is_empty())
            .map(|s| format!("{}", s.events.len()));
        if Self::nav_item(
            ui,
            &t,
            IconKind::Timeline,
            "攻击线",
            sl_badge.as_deref(),
            self.active_tab == ActiveTab::Storyline,
            true,
        ) {
            self.active_tab = ActiveTab::Storyline;
            if !self.sidebar_pinned {
                self.sidebar_hover_open = false;
            }
        }
        let tls_badge = if self.tls_summary.tls_packets > 0 || self.tls_summary.tls_dsb_count > 0 {
            Some(format!(
                "{}",
                self.tls_summary.ja3_top.len() + self.tls_summary.ja3s_top.len()
            ))
        } else {
            None
        };
        if Self::nav_item(
            ui,
            &t,
            IconKind::Search,
            "TLS / JA3",
            tls_badge.as_deref(),
            self.active_tab == ActiveTab::Tls,
            true,
        ) {
            self.active_tab = ActiveTab::Tls;
            if !self.sidebar_pinned {
                self.sidebar_hover_open = false;
            }
        }
        let lateral_total = self
            .auth_lateral_report
            .groups
            .iter()
            .filter(|g| g.is_bruteforce || g.compromised_suspected)
            .count()
            + self.auth_lateral_report.lateral_hints.len()
            + self.lan_anomaly_report.arp_spoof_count
            + usize::from(self.lan_anomaly_report.rogue_dhcp_suspected)
            + self.lan_anomaly_report.icmp_redirects.len();
        let lateral_badge = (lateral_total > 0).then(|| format!("{lateral_total}"));
        if Self::nav_item(
            ui,
            &t,
            IconKind::Endpoints,
            "认证 / 内网",
            lateral_badge.as_deref(),
            self.active_tab == ActiveTab::Lateral,
            true,
        ) {
            self.active_tab = ActiveTab::Lateral;
            if !self.sidebar_pinned {
                self.sidebar_hover_open = false;
            }
        }
        let wireless_total = self.wifi_report.aps.len()
            + self.wifi_report.hc22000_entries.len()
            + self.bt_report.devices.len()
            + self.bt_report.obex_files.len();
        let wireless_badge = if wireless_total > 0 {
            Some(format!("{wireless_total}"))
        } else {
            None
        };
        if Self::nav_item(
            ui,
            &t,
            IconKind::Wireless,
            "无线专项",
            wireless_badge.as_deref(),
            self.active_tab == ActiveTab::Wireless,
            true,
        ) {
            self.active_tab = ActiveTab::Wireless;
            if !self.sidebar_pinned {
                self.sidebar_hover_open = false;
            }
        }
        let ics_iov_total = self.ics_report.total_anomalies + self.iov_report.total_anomalies;
        let ics_iov_badge = (ics_iov_total > 0).then(|| format!("{ics_iov_total}"));
        if Self::nav_item(
            ui,
            &t,
            IconKind::Industrial,
            "工控/车联",
            ics_iov_badge.as_deref(),
            self.active_tab == ActiveTab::IcsIov,
            true,
        ) {
            self.active_tab = ActiveTab::IcsIov;
            if !self.sidebar_pinned {
                self.sidebar_hover_open = false;
            }
        }

        // Bottom area: theme switcher + engine pill
        ui.with_layout(egui::Layout::bottom_up(egui::Align::Min), |ui| {
            ui.add_space(2.0);
            let (dot_color, engine_label) = match self.tshark.status() {
                TsharkStatus::Available(info) => (
                    t.ok,
                    format!(
                        "tshark v{}.{}.{}",
                        info.version.major, info.version.minor, info.version.patch
                    ),
                ),
                TsharkStatus::NotFound => (t.text_muted, "纯 Rust 引擎".to_string()),
                TsharkStatus::TooOld { .. } => (t.warn, "tshark 版本过旧".to_string()),
                TsharkStatus::Error(_) => (t.err, "tshark 异常".to_string()),
            };

            let engine_btn = Frame::new()
                .fill(t.bg_elevated)
                .stroke(Stroke::new(1.0, t.border))
                .corner_radius(CornerRadius::same(6))
                .inner_margin(Margin::symmetric(10, 6))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal(|ui| {
                        let (dot_r, _) =
                            ui.allocate_exact_size(vec2(8.0, 8.0), egui::Sense::hover());
                        ui.painter().circle_filled(dot_r.center(), 3.6, dot_color);
                        ui.label(
                            RichText::new(engine_label)
                                .size(11.5)
                                .color(t.text_secondary),
                        );
                    });
                });
            if engine_btn
                .response
                .interact(egui::Sense::click())
                .on_hover_text("点击查看 tshark 动态字段映射")
                .clicked()
            {
                self.show_tshark_window = !self.show_tshark_window;
            }

            ui.add_space(8.0);
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 4.0;
                let mut next_theme = None;
                for candidate in AppTheme::ALL {
                    let active = self.theme == candidate;
                    let btn = egui::Button::new(RichText::new(candidate.label()).size(11.5).color(
                        if active {
                            t.primary_text
                        } else {
                            t.text_secondary
                        },
                    ))
                    .fill(if active { t.primary } else { t.bg_elevated })
                    .stroke(Stroke::new(1.0, if active { t.primary } else { t.border }))
                    .corner_radius(CornerRadius::same(5))
                    .min_size(vec2(54.0, 26.0));
                    if ui.add(btn).clicked() {
                        next_theme = Some(candidate);
                    }
                }
                if let Some(kind) = next_theme {
                    self.set_theme(ui.ctx(), kind);
                }
            });
            ui.label(RichText::new("界面主题").size(11.0).color(t.text_muted));
        });
    }

    fn show_pinned_sidebar(&mut self, ui: &mut Ui) {
        let t = self.tokens;
        egui::Panel::left("lovely_sidebar")
            .resizable(false)
            .exact_size(204.0)
            .frame(
                Frame::new()
                    .fill(t.bg_sidebar)
                    .stroke(Stroke::new(1.0, t.border))
                    .inner_margin(Margin::symmetric(12, 14)),
            )
            .show(ui, |ui| {
                self.sidebar_contents(ui);
            });
    }

    fn show_autohide_sidebar(&mut self, ctx: &egui::Context) {
        let t = self.tokens;
        let pointer = ctx.pointer_hover_pos();
        let screen = ctx.content_rect();
        const DRAWER_W: f32 = 208.0;

        // Open when pointer approaches left edge; keep open while pointer stays inside drawer.
        if let Some(p) = pointer {
            if p.x <= 18.0 && p.y >= screen.top() && p.y <= screen.bottom() {
                self.sidebar_hover_open = true;
            } else if p.x > DRAWER_W + 18.0 {
                self.sidebar_hover_open = false;
            }
        }

        // Smooth easing animation (~160ms, drives high-FPS slide without reflowing main workspace).
        let open_t = ctx.animate_bool_with_time(
            egui::Id::unique("autohide_sidebar_anim"),
            self.sidebar_hover_open,
            0.16,
        );

        // Subtle left-edge hover trigger rail when collapsed.
        if open_t < 0.99 {
            egui::Area::new(egui::Id::unique("sidebar_edge_rail"))
                .order(egui::Order::Foreground)
                .fixed_pos(egui::pos2(0.0, screen.top()))
                .interactable(false)
                .show(ctx, |ui| {
                    let rail_rect = egui::Rect::from_min_size(
                        egui::pos2(0.0, screen.top()),
                        vec2(10.0, screen.height()),
                    );
                    let hovered = pointer.is_some_and(|p| p.x <= 22.0);
                    if hovered {
                        ui.painter().rect_filled(
                            egui::Rect::from_min_size(
                                egui::pos2(0.0, screen.top()),
                                vec2(3.0, screen.height()),
                            ),
                            0.0,
                            Color32::from_rgba_unmultiplied(
                                t.primary.r(),
                                t.primary.g(),
                                t.primary.b(),
                                140,
                            ),
                        );
                    }
                    // Centered subtle pill handle
                    let pill = egui::Rect::from_center_size(
                        egui::pos2(4.0, rail_rect.center().y),
                        vec2(4.0, 56.0),
                    );
                    ui.painter().rect_filled(
                        pill,
                        CornerRadius::same(2),
                        if hovered { t.primary } else { t.border_strong },
                    );
                });
        }

        // Floating drawer overlay (slides from -DRAWER_W to 0)
        if open_t > 0.01 {
            // Subtle backdrop scrim
            let scrim_alpha = (open_t * 38.0) as u8;
            if scrim_alpha > 0 {
                egui::Area::new(egui::Id::unique("sidebar_scrim"))
                    .order(egui::Order::Middle)
                    .fixed_pos(screen.min)
                    .interactable(false)
                    .show(ctx, |ui| {
                        ui.painter().rect_filled(
                            screen,
                            0.0,
                            Color32::from_black_alpha(scrim_alpha),
                        );
                    });
            }

            let slide_x = -DRAWER_W * (1.0 - open_t);
            let drawer_h = screen.height();
            egui::Area::new(egui::Id::unique("sidebar_drawer"))
                .order(egui::Order::Foreground)
                .fixed_pos(egui::pos2(slide_x, screen.top()))
                .show(ctx, |ui| {
                    Frame::new()
                        .fill(t.bg_sidebar)
                        .stroke(Stroke::new(1.0, t.border_strong))
                        .shadow(egui::Shadow {
                            offset: [4, 0],
                            blur: 18,
                            spread: 0,
                            color: Color32::from_black_alpha(48),
                        })
                        .inner_margin(Margin::symmetric(12, 14))
                        .show(ui, |ui| {
                            ui.allocate_ui_with_layout(
                                vec2(DRAWER_W - 24.0, (drawer_h - 28.0).max(200.0)),
                                egui::Layout::top_down(egui::Align::Min),
                                |ui| {
                                    self.sidebar_contents(ui);
                                },
                            );
                        });
                });
        }
    }

    fn show_header_bar(&mut self, ui: &mut Ui) {
        let t = self.tokens;
        egui::Panel::top("header_bar")
            .frame(
                Frame::new()
                    .fill(t.bg_panel)
                    .stroke(Stroke::new(1.0, t.border))
                    .inner_margin(Margin::symmetric(14, 9)),
            )
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    let open_btn = egui::Button::new(
                        RichText::new("打开抓包")
                            .strong()
                            .size(12.5)
                            .color(t.primary_text),
                    )
                    .fill(t.primary)
                    .stroke(Stroke::NONE)
                    .corner_radius(CornerRadius::same(6))
                    .min_size(vec2(84.0, 28.0));
                    if ui.add(open_btn).clicked() {
                        self.pick_and_open();
                    }

                    if let Some(cap) = self.capture.clone() {
                        if ui
                            .add(
                                egui::Button::new(RichText::new("重新索引").size(12.5))
                                    .min_size(vec2(72.0, 28.0)),
                            )
                            .clicked()
                        {
                            let reindex_path = cap.path.clone();
                            let is_decrypted = self
                                .origin_capture_path
                                .as_ref()
                                .is_some_and(|orig| orig != &reindex_path);
                            self.open_capture_inner(reindex_path, is_decrypted);
                        }
                        ui.separator();
                        let fname = cap
                            .path
                            .file_name()
                            .map(|s| s.to_string_lossy().into_owned())
                            .unwrap_or_else(|| cap.path.display().to_string());
                        ui.label(
                            RichText::new(fname)
                                .strong()
                                .size(13.5)
                                .color(t.text_primary),
                        )
                        .on_hover_text(cap.path.display().to_string());

                        Frame::new()
                            .fill(t.bg_elevated)
                            .stroke(Stroke::new(1.0, t.border))
                            .corner_radius(CornerRadius::same(4))
                            .inner_margin(Margin::symmetric(6, 2))
                            .show(ui, |ui| {
                                ui.label(
                                    RichText::new(format!("{:?}", cap.format))
                                        .size(11.0)
                                        .color(t.text_secondary),
                                );
                            });

                        ui.label(
                            RichText::new(format!(
                                "{}  |  {} 包  |  {} 条流",
                                Self::format_bytes(cap.stats.file_size),
                                cap.stats.packet_count,
                                cap.streams.len()
                            ))
                            .size(12.0)
                            .color(t.text_muted),
                        );
                    } else {
                        ui.label(
                            RichText::new("将 .pcap / .pcapng / btsnoop 拖入窗口即可开始只读分析")
                                .size(12.5)
                                .color(t.text_muted),
                        );
                    }

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        // Quick theme dots on right so users can flip theme even without opening sidebar
                        let mut next_theme = None;
                        for candidate in AppTheme::ALL.into_iter().rev() {
                            let active = self.theme == candidate;
                            if ui
                                .add(
                                    egui::Button::new(
                                        RichText::new(candidate.label()).size(11.0).color(
                                            if active {
                                                t.primary_text
                                            } else {
                                                t.text_secondary
                                            },
                                        ),
                                    )
                                    .fill(if active { t.primary } else { t.bg_elevated })
                                    .stroke(Stroke::new(
                                        1.0,
                                        if active { t.primary } else { t.border },
                                    ))
                                    .corner_radius(CornerRadius::same(5))
                                    .min_size(vec2(42.0, 24.0)),
                                )
                                .clicked()
                            {
                                next_theme = Some(candidate);
                            }
                        }
                        if let Some(kind) = next_theme {
                            self.set_theme(ui.ctx(), kind);
                        }
                    });
                });

                if let Some(err) = self.error_banner.clone() {
                    ui.add_space(6.0);
                    Frame::new()
                        .fill(t.err_bg)
                        .stroke(Stroke::new(1.0, t.err))
                        .corner_radius(CornerRadius::same(6))
                        .inner_margin(Margin::symmetric(10, 6))
                        .show(ui, |ui| {
                            ui.horizontal(|ui| {
                                ui.label(RichText::new(err).color(t.err).size(12.5));
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        if ui.small_button("关闭").clicked() {
                                            self.error_banner = None;
                                        }
                                    },
                                );
                            });
                        });
                }

                if let Some(path) = &self.loading_path {
                    ui.add_space(6.0);
                    let frac = if self.load_progress.total_bytes > 0 {
                        (self.load_progress.bytes_read as f32
                            / self.load_progress.total_bytes as f32)
                            .clamp(0.0, 1.0)
                    } else {
                        0.0
                    };
                    let bar = egui::ProgressBar::new(frac).fill(t.primary).text(format!(
                        "正在索引 {}：已扫描 {} 包（{} / {}）",
                        path.file_name()
                            .map(|s| s.to_string_lossy().into_owned())
                            .unwrap_or_default(),
                        self.load_progress.packets_indexed,
                        Self::format_bytes(self.load_progress.bytes_read),
                        Self::format_bytes(self.load_progress.total_bytes),
                    ));
                    ui.add(bar);
                }
            });
    }

    fn show_status_bar(&mut self, ui: &mut Ui) {
        let t = self.tokens;
        egui::Panel::bottom("status_bar")
            .frame(
                Frame::new()
                    .fill(t.bg_panel)
                    .stroke(Stroke::new(1.0, t.border))
                    .inner_margin(Margin::symmetric(14, 4)),
            )
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    if let Some(cap) = &self.capture {
                        ui.label(
                            RichText::new(format!(
                                "索引结构 {} B/包  |  稀疏元数据 {} 条  |  畸形 {}  截断 {}  分片丢弃 {}  DSB {}",
                                std::mem::size_of::<futilewire_core::PacketRecord>(),
                                cap.meta.len(),
                                cap.stats.malformed_count,
                                cap.stats.truncated_count,
                                cap.stats.fragment_drops,
                                cap.stats.dsb_count
                            ))
                            .size(11.0)
                            .color(t.text_muted),
                        );
                    } else {
                        ui.label(
                            RichText::new("只读证据保护已启用 · 未打开抓包文件")
                                .size(11.0)
                                .color(t.text_muted),
                        );
                    }
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let (dot_color, engine_label) = match self.tshark.status() {
                            TsharkStatus::Available(info) => (
                                t.ok,
                                format!(
                                    "tshark v{}.{}.{}",
                                    info.version.major, info.version.minor, info.version.patch
                                ),
                            ),
                            TsharkStatus::NotFound => (t.text_muted, "纯 Rust".to_string()),
                            TsharkStatus::TooOld { .. } => (t.warn, "tshark 过旧".to_string()),
                            TsharkStatus::Error(_) => (t.err, "tshark 异常".to_string()),
                        };
                        if ui
                            .add(
                                egui::Button::new(
                                    RichText::new(engine_label).size(11.0).color(t.text_secondary),
                                )
                                .frame(false),
                            )
                            .on_hover_text("点击查看 tshark 动态字段映射")
                            .clicked()
                        {
                            self.show_tshark_window = !self.show_tshark_window;
                        }
                        let (dot_r, _) =
                            ui.allocate_exact_size(vec2(8.0, 8.0), egui::Sense::hover());
                        ui.painter().circle_filled(dot_r.center(), 3.2, dot_color);
                        ui.separator();
                        let font_state = match (&self.loaded_fonts.ui, &self.loaded_fonts.mono) {
                            (Some(_), Some(_)) => "系统字体就绪",
                            (Some(_), None) => "中文字体就绪",
                            _ => "默认字体",
                        };
                        ui.label(
                            RichText::new(format!("{font_state}  |  v{}", env!("CARGO_PKG_VERSION")))
                                .size(11.0)
                                .color(t.text_muted),
                        );
                    });
                });
            });
    }

    fn show_tshark_dialog(&mut self, ctx: &egui::Context) {
        if !self.show_tshark_window {
            return;
        }
        let t = self.tokens;
        let mut open = self.show_tshark_window;
        egui::Window::new("tshark 增强引擎诊断")
            .open(&mut open)
            .resizable(true)
            .default_width(560.0)
            .show(ctx, |ui| {
                ui.label(
                    RichText::new(self.tshark.summary_line())
                        .strong()
                        .color(t.text_primary),
                );
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new("自定义路径")
                            .size(12.0)
                            .color(t.text_secondary),
                    );
                    ui.add(
                        egui::TextEdit::singleline(&mut self.tshark_path_input)
                            .hint_text("留空则自动探测 PATH / 默认目录")
                            .desired_width(290.0)
                            .font(egui::TextStyle::Monospace),
                    );
                    if ui.button("浏览...").clicked()
                        && let Some(p) = rfd::FileDialog::new().pick_file()
                    {
                        self.tshark_path_input = p.display().to_string();
                    }
                    if ui
                        .add_enabled(!self.tshark_detecting, egui::Button::new("应用并探测"))
                        .clicked()
                    {
                        let trimmed = self.tshark_path_input.trim();
                        self.prefs.tshark_path = if trimmed.is_empty() {
                            None
                        } else {
                            Some(PathBuf::from(trimmed))
                        };
                        self.save_prefs();
                        self.redetect_tshark();
                    }
                    if ui
                        .add_enabled(!self.tshark_detecting, egui::Button::new("重置"))
                        .clicked()
                    {
                        self.tshark_path_input.clear();
                        self.prefs.tshark_path = None;
                        self.prefs.tshark_timeout_secs = 30;
                        self.save_prefs();
                        self.redetect_tshark();
                    }
                });
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new("超时（秒，1–600）")
                            .size(12.0)
                            .color(t.text_secondary),
                    );
                    let changed = ui
                        .add(
                            egui::DragValue::new(&mut self.prefs.tshark_timeout_secs)
                                .range(1..=600)
                                .speed(1.0),
                        )
                        .changed();
                    if changed {
                        self.tshark = self
                            .tshark
                            .clone()
                            .with_timeout_secs(Some(self.prefs.tshark_timeout_secs));
                        self.save_prefs();
                    }
                });
                ui.separator();
                ui.label(
                    RichText::new("通过 `-G fields` 动态验证的跨版本字段映射：")
                        .size(12.0)
                        .color(t.text_secondary),
                );
                ui.add_space(4.0);
                ScrollArea::vertical().max_height(320.0).show(ui, |ui| {
                    egui::Grid::new("tshark_fields_grid")
                        .striped(true)
                        .num_columns(2)
                        .spacing([18.0, 5.0])
                        .show(ui, |ui| {
                            for (key, val) in self.tshark.resolved_mappings() {
                                ui.label(RichText::new(key).monospace().color(t.primary));
                                match val {
                                    Some(field) => {
                                        ui.label(RichText::new(field).monospace().color(t.ok));
                                    }
                                    None => {
                                        ui.label(
                                            RichText::new("当前版本未提供")
                                                .small()
                                                .color(t.text_muted),
                                        );
                                    }
                                }
                                ui.end_row();
                            }
                        });
                });
            });
        self.show_tshark_window = open;
    }

    fn recorrelate_ioc(&mut self) {
        if let Some(flag) = self.ioc_cancel.take() {
            flag.store(true, Ordering::Relaxed);
        }
        self.ioc_gen = self.ioc_gen.wrapping_add(1);
        let Some(rules) = self.ioc_rules.clone() else {
            self.ioc_report = None;
            if let Some(ref mut sl) = self.storyline_report {
                futilewire_core::extend_storyline_with_ioc(
                    sl,
                    &futilewire_core::IocMatchReport::default(),
                );
            }
            return;
        };
        let Some(cap) = self.capture.clone() else {
            return;
        };
        let cancel = Arc::new(AtomicBool::new(false));
        self.ioc_cancel = Some(cancel.clone());
        let ioc_gen = self.ioc_gen;
        let capture_gen = self.capture_gen;
        let txns = self.http_txns.clone();
        let artifacts = self.artifacts.clone();
        let tls = self.tls_summary.clone();
        let dns_deep = self.dns_deep_report.clone();
        let tx = self.tx.clone();
        let total = rules.total_rules();
        self.ioc_status = Some((format!("正在后台关联 {total} 条 IOC/规则..."), false));
        thread::spawn(move || {
            let report = futilewire_core::match_ioc_rules_cancellable(
                &rules,
                &cap,
                &txns,
                &artifacts,
                &tls,
                Some(&dns_deep),
                Some(&cancel),
            );
            if cancel.load(Ordering::Relaxed) {
                return;
            }
            let _ = tx.send(WorkerEvent::IocCorrelateDone {
                capture_gen,
                ioc_gen,
                report,
            });
        });
    }

    fn import_ioc_rules_dialog(&mut self) {
        let Some(paths) = rfd::FileDialog::new()
            .add_filter(
                "IOC / 规则文件",
                &["csv", "json", "jsonl", "eve", "yml", "yaml"],
            )
            .add_filter("所有文件", &["*"])
            .pick_files()
        else {
            return;
        };
        match futilewire_core::load_ioc_rule_files(&paths) {
            Ok(rs) => {
                let total = rs.total_rules();
                self.ioc_rules = Some(rs);
                if self.capture.is_some() {
                    let msg = format!("已导入 {total} 条 IOC/规则，正在后台关联...");
                    self.ioc_status = Some((msg.clone(), false));
                    self.workbench_ui.status_msg = Some((msg, false));
                    self.recorrelate_ioc();
                } else {
                    let msg = format!("已导入 {total} 条 IOC/规则（打开抓包后自动关联）");
                    self.ioc_status = Some((msg.clone(), false));
                    self.workbench_ui.status_msg = Some((msg, false));
                }
            }
            Err(e) => {
                let msg = format!("导入 IOC/规则失败：{e}");
                self.ioc_status = Some((msg.clone(), true));
                self.workbench_ui.status_msg = Some((msg, true));
            }
        }
    }

    fn clear_ioc_rules(&mut self) {
        if let Some(flag) = self.ioc_cancel.take() {
            flag.store(true, Ordering::Relaxed);
        }
        self.ioc_gen = self.ioc_gen.wrapping_add(1);
        self.ioc_rules = None;
        self.ioc_report = None;
        if let Some(ref mut sl) = self.storyline_report {
            futilewire_core::extend_storyline_with_ioc(
                sl,
                &futilewire_core::IocMatchReport::default(),
            );
        }
        self.ioc_status = Some(("已清除 IOC / 规则集".to_string(), false));
        self.workbench_ui.status_msg = Some(("已清除 IOC / 规则集".to_string(), false));
    }

    fn spawn_handoff_bundle_export(&mut self, cap: Arc<CaptureIndex>) {
        if self.workbench_ui.handoff_exporting {
            return;
        }
        let Some(parent_dir) = rfd::FileDialog::new().pick_folder() else {
            return;
        };
        let evidence_path = self.evidence_capture_path(&cap).clone();
        if futilewire_core::extract::try_is_inside_capture_tree(&evidence_path, &parent_dir)
            .unwrap_or(true)
        {
            self.workbench_ui.status_msg = Some((
                "安全拒绝：禁止将交接包导出至原抓包目录或其子目录内".to_string(),
                true,
            ));
            return;
        }
        let ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        self.handoff_export_gen = self.handoff_export_gen.wrapping_add(1);
        let export_gen = self.handoff_export_gen;
        let capture_gen = self.capture_gen;
        let out_dir = parent_dir.join(format!("futilewire-handoff-{ts}-{export_gen}"));
        self.workbench_ui.handoff_exporting = true;
        self.workbench_ui.status_msg = Some(("正在导出受控交接包...".to_string(), false));

        let artifacts = self.artifacts.clone();
        let storyline = self.storyline_report.clone();
        let ioc_report = self.ioc_report.clone();
        let qdir = default_quarantine_dir();
        let redact = self.intel_ui.evidence_redact;
        let tx = self.tx.clone();
        thread::spawn(move || {
            let input = futilewire_core::HandoffInput {
                capture_path: &evidence_path,
                index: &cap,
                artifacts: &artifacts,
                storyline: storyline.as_ref(),
                ioc_report: ioc_report.as_ref(),
                quarantine_dir: Some(&qdir),
                redact,
                generated_at: None,
            };
            let result = futilewire_core::export_handoff_bundle_cancellable(&input, &out_dir, None)
                .map_err(|e| e.to_string());
            let _ = tx.send(WorkerEvent::HandoffBundleDone {
                capture_gen,
                export_gen,
                result,
            });
        });
    }

    fn show_external_launch_modal(&mut self, ctx: &egui::Context) {
        let Some(prepared) = self.pending_external_launch.clone() else {
            return;
        };
        let t = self.tokens;
        let mut cancel = false;
        let mut confirm = false;
        egui::Window::new("确认唤起外部工具（接口 C）")
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
            .show(ctx, |ui| {
                ui.set_min_width(420.0);
                ui.label(
                    RichText::new(format!(
                        "即将直接启动外部程序（不使用 Shell）：{}",
                        futilewire_core::sanitize_terminal_inline(&prepared.name)
                    ))
                    .strong()
                    .color(t.warn),
                );
                ui.add_space(6.0);
                ui.label(
                    RichText::new("可执行文件完整路径：")
                        .size(11.0)
                        .color(t.text_muted),
                );
                ui.label(
                    RichText::new(prepared.exe_path.display().to_string())
                        .monospace()
                        .size(11.0)
                        .color(t.text_primary),
                );
                ui.add_space(6.0);
                ui.label(
                    RichText::new("独立参数数组 (argv)：")
                        .size(11.0)
                        .color(t.text_muted),
                );
                if prepared.argv.is_empty() {
                    ui.label(
                        RichText::new("（无参数）")
                            .size(11.0)
                            .color(t.text_secondary),
                    );
                } else {
                    for (i, a) in prepared.argv.iter().enumerate() {
                        ui.label(
                            RichText::new(format!("  [{i}] {a}"))
                                .monospace()
                                .size(11.0)
                                .color(t.text_primary),
                        );
                    }
                }
                ui.add_space(10.0);
                ui.horizontal(|ui| {
                    if ui
                        .add(
                            egui::Button::new(RichText::new("确认启动").color(t.primary_text))
                                .fill(t.primary),
                        )
                        .clicked()
                    {
                        confirm = true;
                    }
                    if ui.button("取消").clicked() {
                        cancel = true;
                    }
                });
            });
        if cancel {
            self.pending_external_launch = None;
        } else if confirm {
            self.pending_external_launch = None;
            if let Err(e) = futilewire_core::revalidate_external_tool_exe(&prepared.exe_path) {
                self.workbench_ui.status_msg =
                    Some((format!("安全拒绝：外部工具校验失败：{e}"), true));
                return;
            }
            match std::process::Command::new(&prepared.exe_path)
                .args(&prepared.argv)
                .spawn()
            {
                Ok(_) => {
                    self.workbench_ui.status_msg =
                        Some((format!("已启动外部工具：{}", prepared.name), false));
                }
                Err(e) => {
                    self.workbench_ui.status_msg = Some((format!("启动外部工具失败：{e}"), true));
                }
            }
        }
    }

    fn show_empty_state(&mut self, ui: &mut Ui) {
        let t = self.tokens;
        ui.vertical_centered(|ui| {
            let top_pad = (ui.available_height() * 0.16).max(36.0);
            ui.add_space(top_pad);

            Frame::new()
                .fill(t.bg_panel)
                .stroke(Stroke::new(1.0, t.border))
                .corner_radius(CornerRadius::same(14))
                .shadow(t.shadow_card)
                .inner_margin(Margin::symmetric(44, 38))
                .show(ui, |ui| {
                    ui.set_max_width(480.0);
                    ui.vertical_centered(|ui| {
                        let (mark_rect, _) =
                            ui.allocate_exact_size(vec2(56.0, 56.0), egui::Sense::hover());
                        paint_brand_mark(ui.painter(), mark_rect, t.primary, t.primary_text);
                        ui.add_space(16.0);
                        ui.label(
                            RichText::new("打开离线抓包文件")
                                .size(22.0)
                                .strong()
                                .color(t.text_primary),
                        );
                        ui.add_space(8.0);
                        ui.label(
                            RichText::new(
                                "支持 PCAP、PCAPNG（含 DSB 密钥块）与 Android btsnoop 日志。\n原始文件全程只读打开，大文件采用流式偏移索引保持低内存。",
                            )
                            .size(13.0)
                            .color(t.text_secondary),
                        );
                        ui.add_space(22.0);
                        let cta = egui::Button::new(
                            RichText::new("选择抓包文件")
                                .size(14.0)
                                .strong()
                                .color(t.primary_text),
                        )
                        .fill(t.primary)
                        .stroke(Stroke::NONE)
                        .corner_radius(CornerRadius::same(8))
                        .min_size(vec2(168.0, 38.0));
                        if ui.add(cta).clicked() {
                            self.pick_and_open();
                        }
                        ui.add_space(12.0);
                        ui.label(
                            RichText::new("也可直接拖拽文件到本窗口任意区域")
                                .size(12.0)
                                .color(t.text_muted),
                        );
                    });
                });
        });
    }

    fn show_overview(&mut self, ui: &mut Ui) {
        let Some(cap) = self.capture.clone() else {
            self.show_empty_state(ui);
            return;
        };
        let t = self.tokens;

        if let Some(act) = show_overview_dashboard(
            ui,
            &t,
            &cap,
            &self.overview_stats,
            &self.timeline_histogram,
            self.time_window,
            &mut self.timeline_brush,
            &mut self.overview_ui,
        ) {
            match act {
                OverviewAction::ApplyFilter(expr) => {
                    self.filter_input = expr;
                    self.apply_filter();
                    self.active_tab = ActiveTab::Packets;
                }
                OverviewAction::FollowStream(id) => {
                    self.open_stream(id);
                }
                OverviewAction::GoToPackets => {
                    self.active_tab = ActiveTab::Packets;
                }
                OverviewAction::SetTimeWindow(tw) => self.set_time_window(Some(tw)),
                OverviewAction::ClearTimeWindow => self.set_time_window(None),
            }
        }
    }

    fn show_filter_bar(&mut self, ui: &mut Ui) {
        let t = self.tokens;

        // Wireshark-style semantic filter tint
        let (bar_bg, bar_border) = if self.filter_error.is_some() {
            (t.err_bg, t.err)
        } else if self.filter_running || self.filter_engine == FilterEngine::TsharkFallback {
            (t.warn_bg, t.warn)
        } else if self.filter_engine == FilterEngine::RustCore {
            (t.ok_bg, t.ok)
        } else {
            (t.bg_input, t.border_strong)
        };

        Frame::new()
            .fill(t.bg_panel)
            .stroke(Stroke::new(1.0, t.border))
            .corner_radius(CornerRadius::same(8))
            .shadow(t.shadow_card)
            .inner_margin(Margin::symmetric(12, 8))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    let right_controls_w = 240.0;
                    let input_w = (ui.available_width() - right_controls_w).max(180.0);
                    Frame::new()
                        .fill(bar_bg)
                        .stroke(Stroke::new(1.2, bar_border))
                        .corner_radius(CornerRadius::same(6))
                        .inner_margin(Margin::symmetric(8, 3))
                        .show(ui, |ui| {
                            ui.set_width(input_w);
                            ui.horizontal(|ui| {
                                let (icon_r, _) =
                                    ui.allocate_exact_size(vec2(15.0, 15.0), egui::Sense::hover());
                                paint_icon(ui.painter(), icon_r, IconKind::Search, t.text_muted);

                                let resp = ui.add(
                                    egui::TextEdit::singleline(&mut self.filter_input)
                                        .hint_text("Wireshark 显示过滤（Ctrl+F 聚焦），如 http || frame.time_relative >= 10")
                                        .desired_width((input_w - 26.0).max(120.0))
                                        .font(egui::TextStyle::Monospace)
                                        .frame(Frame::NONE),
                                );
                                if self.focus_filter_next {
                                    resp.request_focus();
                                    self.focus_filter_next = false;
                                }
                                let enter =
                                    resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                                if enter {
                                    self.apply_filter();
                                }
                            });
                        });

                    if ui
                        .add(
                            egui::Button::new(RichText::new("应用").color(t.primary_text).size(12.5))
                                .fill(t.primary)
                                .stroke(Stroke::NONE)
                                .min_size(vec2(52.0, 26.0)),
                        )
                        .clicked()
                    {
                        self.apply_filter();
                    }
                    if ui
                        .add(egui::Button::new(RichText::new("清空").size(12.5)).min_size(vec2(48.0, 26.0)))
                        .clicked()
                    {
                        self.filter_input.clear();
                        self.apply_filter();
                    }

                    if self.filter_running {
                        ui.spinner();
                        ui.label(RichText::new("tshark").small().color(t.warn));
                    } else {
                        let (tag, fg) = match self.filter_engine {
                            FilterEngine::None => ("全部", t.text_secondary),
                            FilterEngine::RustCore => ("Rust", t.ok),
                            FilterEngine::TsharkFallback => ("tshark", t.warn),
                        };
                        ui.label(
                            RichText::new(format!("{} 包 ({tag})", self.visible_indices.len()))
                                .size(11.5)
                                .strong()
                                .color(fg),
                        );
                    }
                });

                ui.add_space(4.0);
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = 5.0;
                    ui.label(RichText::new("快捷过滤：").size(11.5).color(t.text_muted));
                    for preset in ["http", "dns", "tls", "tcp", "udp", "icmp", "ftp", "smtp"] {
                        let active = self.applied_filter == preset;
                        let chip = egui::Button::new(
                            RichText::new(preset)
                                .size(11.5)
                                .color(if active { t.primary } else { t.text_secondary }),
                        )
                        .fill(if active { t.bg_active_nav } else { t.bg_elevated })
                        .stroke(Stroke::new(1.0, if active { t.primary } else { t.border }))
                        .corner_radius(CornerRadius::same(4))
                        .min_size(vec2(0.0, 20.0));
                        if ui.add(chip).clicked() {
                            self.filter_input = preset.to_string();
                            self.apply_filter();
                        }
                    }
                    if let Some(ref cap) = self.capture
                        && let Some(tw_act) =
                            show_time_window_banner(ui, &t, self.time_window, cap.base_ts_us)
                    {
                        match tw_act {
                            TimelineWidgetAction::SetWindow(tw) => self.set_time_window(Some(tw)),
                            TimelineWidgetAction::ClearWindow => self.set_time_window(None),
                        }
                    }
                    if let Some(err) = &self.filter_error {
                        ui.label(RichText::new(err).size(11.5).color(t.err));
                    }
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let busy = self.subpcap_exporting;
                        if ui
                            .add_enabled(!busy, egui::Button::new("导出子 PCAP").small())
                            .on_hover_text("将当前筛选命中的包流式导出为新文件（剔除 PCAPNG DSB 密钥块）")
                            .clicked()
                        {
                            self.spawn_subpcap_export();
                        }
                        if busy {
                            ui.spinner();
                        }
                        if let Some((ref msg, is_err)) = self.subpcap_status {
                            ui.label(
                                RichText::new(msg)
                                    .size(11.0)
                                    .color(if is_err { t.err } else { t.ok }),
                            );
                        }
                    });
                });
            });
    }

    fn show_packets_view(&mut self, ui: &mut Ui) {
        let Some(cap) = self.capture.clone() else {
            self.show_empty_state(ui);
            return;
        };
        let t = self.tokens;

        self.show_filter_bar(ui);
        ui.add_space(8.0);

        let avail_h = ui.available_height();
        let splitter_h = 8.0;
        let list_h = ((avail_h - splitter_h) * self.packet_split_ratio)
            .clamp(140.0, (avail_h - 160.0).max(140.0));

        let mut clicked_pkt = None;
        let mut follow_stream_id = None;
        let mut ctx_filter_expr: Option<String> = None;
        let mut ctx_bookmark: Option<Bookmark> = None;
        let mut ctx_copy_text: Option<String> = None;
        let mut ctx_copy_hex_pkt: Option<u32> = None;

        // Top pane: Wireshark-style packet table inside a crisp LovelyMem card
        Frame::new()
            .fill(t.bg_panel)
            .stroke(Stroke::new(1.0, t.border))
            .corner_radius(CornerRadius::same(8))
            .shadow(t.shadow_card)
            .inner_margin(Margin::symmetric(0, 2))
            .show(ui, |ui| {
                ui.set_height(list_h);
                // Eliminate inter-column gaps so Wireshark protocol row tinting is seamless.
                ui.spacing_mut().item_spacing = vec2(0.0, 0.0);
                let row_count = self.visible_indices.len();

                TableBuilder::new(ui)
                    .striped(false)
                    .resizable(true)
                    .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
                    .column(Column::initial(58.0).at_least(44.0))
                    .column(Column::initial(88.0).at_least(68.0))
                    .column(Column::initial(156.0).at_least(96.0))
                    .column(Column::initial(156.0).at_least(96.0))
                    .column(Column::initial(74.0).at_least(58.0))
                    .column(Column::initial(58.0).at_least(44.0))
                    .column(Column::initial(46.0).at_least(36.0))
                    .column(Column::remainder().at_least(160.0))
                    .header(26.0, |mut header| {
                        for h in [
                            "编号",
                            "相对时间(s)",
                            "源地址",
                            "目的地址",
                            "协议",
                            "长度",
                            "流",
                            "摘要",
                        ] {
                            header.col(|ui| {
                                let r = ui.max_rect();
                                ui.painter().rect_filled(r, 0.0, t.bg_elevated);
                                ui.painter().line_segment(
                                    [
                                        egui::pos2(r.left(), r.bottom()),
                                        egui::pos2(r.right(), r.bottom()),
                                    ],
                                    Stroke::new(1.0, t.border),
                                );
                                ui.add_space(7.0);
                                ui.label(
                                    RichText::new(h).size(11.5).strong().color(t.text_secondary),
                                );
                            });
                        }
                    })
                    .body(|body| {
                        body.rows(24.0, row_count, |mut row| {
                            let pkt_idx = self.visible_indices[row.index()];
                            let rec = &cap.packets[pkt_idx as usize];
                            let proto_label = cap.packet_protocol_label(pkt_idx as usize);
                            let is_selected = self.selected_frame_idx == Some(pkt_idx);
                            let (src, dst) = cap.packet_endpoints_fast(pkt_idx as usize);
                            let summary = cap.packet_summary(pkt_idx as usize);

                            let row_bg = if is_selected {
                                Some(t.bg_selected)
                            } else {
                                t.proto_row_tint(proto_label)
                            };

                            let mut row_clicked = false;
                            let mut row_dbl_clicked = false;

                            let paint_bg = |ui: &mut Ui, first_col: bool| {
                                let r = ui.max_rect();
                                if let Some(bg) = row_bg {
                                    ui.painter().rect_filled(r, 0.0, bg);
                                }
                                ui.painter().line_segment(
                                    [
                                        egui::pos2(r.left(), r.bottom()),
                                        egui::pos2(r.right(), r.bottom()),
                                    ],
                                    Stroke::new(0.5, t.border),
                                );
                                if first_col && is_selected {
                                    let strip =
                                        egui::Rect::from_min_size(r.min, vec2(3.0, r.height()));
                                    ui.painter().rect_filled(strip, 0.0, t.primary);
                                }
                            };

                            row.col(|ui| {
                                paint_bg(ui, true);
                                ui.add_space(8.0);
                                let resp = ui.add(
                                    egui::Label::new(
                                        RichText::new((pkt_idx + 1).to_string())
                                            .monospace()
                                            .size(11.8)
                                            .color(t.text_secondary),
                                    )
                                    .truncate()
                                    .sense(egui::Sense::click()),
                                );
                                row_clicked |= resp.clicked();
                                row_dbl_clicked |= resp.double_clicked();
                            });

                            row.col(|ui| {
                                paint_bg(ui, false);
                                ui.add_space(6.0);
                                let ts_text = if cap.packet_has_timestamp(pkt_idx as usize) {
                                    format!("{:.6}", rec.ts_rel_us as f64 / 1_000_000.0)
                                } else {
                                    "—".to_string()
                                };
                                let resp = ui.add(
                                    egui::Label::new(
                                        RichText::new(ts_text).monospace().size(11.8).color(
                                            if cap.packet_has_timestamp(pkt_idx as usize) {
                                                t.text_primary
                                            } else {
                                                t.text_muted
                                            },
                                        ),
                                    )
                                    .truncate()
                                    .sense(egui::Sense::click()),
                                );
                                row_clicked |= resp.clicked();
                                row_dbl_clicked |= resp.double_clicked();
                            });

                            row.col(|ui| {
                                paint_bg(ui, false);
                                ui.add_space(6.0);
                                let resp = ui.add(
                                    egui::Label::new(
                                        RichText::new(&src)
                                            .monospace()
                                            .size(11.8)
                                            .color(t.text_primary),
                                    )
                                    .truncate()
                                    .sense(egui::Sense::click()),
                                );
                                row_clicked |= resp.clicked();
                                row_dbl_clicked |= resp.double_clicked();
                            });

                            row.col(|ui| {
                                paint_bg(ui, false);
                                ui.add_space(6.0);
                                let resp = ui.add(
                                    egui::Label::new(
                                        RichText::new(&dst)
                                            .monospace()
                                            .size(11.8)
                                            .color(t.text_primary),
                                    )
                                    .truncate()
                                    .sense(egui::Sense::click()),
                                );
                                row_clicked |= resp.clicked();
                                row_dbl_clicked |= resp.double_clicked();
                            });

                            row.col(|ui| {
                                paint_bg(ui, false);
                                ui.add_space(6.0);
                                let fg = t.proto_badge_fg(proto_label);
                                let bg = t.proto_badge_bg(proto_label);
                                let badge_resp = Frame::new()
                                    .fill(bg)
                                    .corner_radius(CornerRadius::same(4))
                                    .inner_margin(Margin::symmetric(6, 1))
                                    .show(ui, |ui| {
                                        ui.label(
                                            RichText::new(proto_label)
                                                .size(11.0)
                                                .strong()
                                                .color(fg),
                                        );
                                    })
                                    .response
                                    .interact(egui::Sense::click());
                                row_clicked |= badge_resp.clicked();
                                row_dbl_clicked |= badge_resp.double_clicked();
                            });

                            row.col(|ui| {
                                paint_bg(ui, false);
                                ui.add_space(6.0);
                                let resp = ui.add(
                                    egui::Label::new(
                                        RichText::new(rec.origlen.to_string())
                                            .monospace()
                                            .size(11.8)
                                            .color(t.text_secondary),
                                    )
                                    .truncate()
                                    .sense(egui::Sense::click()),
                                );
                                row_clicked |= resp.clicked();
                                row_dbl_clicked |= resp.double_clicked();
                            });

                            row.col(|ui| {
                                paint_bg(ui, false);
                                ui.add_space(6.0);
                                let st = if rec.stream_id == NO_STREAM {
                                    "—".to_string()
                                } else {
                                    cap.proto_stream_ord_for(rec.stream_id)
                                        .unwrap_or(rec.stream_id)
                                        .to_string()
                                };
                                let resp = ui.add(
                                    egui::Label::new(
                                        RichText::new(st).monospace().size(11.8).color(
                                            if rec.stream_id == NO_STREAM {
                                                t.text_muted
                                            } else {
                                                t.primary
                                            },
                                        ),
                                    )
                                    .truncate()
                                    .sense(egui::Sense::click()),
                                );
                                row_clicked |= resp.clicked();
                                row_dbl_clicked |= resp.double_clicked();
                            });

                            row.col(|ui| {
                                paint_bg(ui, false);
                                ui.add_space(6.0);
                                let resp = ui.add(
                                    egui::Label::new(
                                        RichText::new(summary.clone())
                                            .size(12.0)
                                            .color(t.text_primary),
                                    )
                                    .truncate()
                                    .sense(egui::Sense::click()),
                                );
                                row_clicked |= resp.clicked();
                                row_dbl_clicked |= resp.double_clicked();
                                let (src_ip_only, src_is_v6) = split_endpoint_ip(&src);
                                let (dst_ip_only, dst_is_v6) = split_endpoint_ip(&dst);
                                let src_ip_owned = src_ip_only.to_string();
                                let dst_ip_owned = dst_ip_only.to_string();
                                let sid_val = rec.stream_id;
                                resp.context_menu(|ui| {
                                    if sid_val != NO_STREAM
                                        && ui.button(format!("追踪流 #{sid_val}")).clicked()
                                    {
                                        follow_stream_id = Some(sid_val);
                                        ui.close();
                                    }
                                    if sid_val != NO_STREAM {
                                        let is_udp =
                                            rec.proto_flags & futilewire_core::proto::UDP != 0;
                                        let want_proto = if is_udp {
                                            futilewire_core::TransportProto::Udp
                                        } else {
                                            futilewire_core::TransportProto::Tcp
                                        };
                                        let ord = cap
                                            .streams
                                            .iter()
                                            .filter(|s| s.proto == want_proto)
                                            .position(|s| s.id == sid_val)
                                            .unwrap_or(sid_val as usize);
                                        let field =
                                            if is_udp { "udp.stream" } else { "tcp.stream" };
                                        let expr = format!("{field} == {ord}");
                                        if ui.button(format!("过滤此会话流 ({expr})")).clicked()
                                        {
                                            ctx_filter_expr = Some(expr);
                                            ui.close();
                                        }
                                    }
                                    if !src_ip_owned.is_empty()
                                        && (src_is_v6 || src_ip_owned.contains('.'))
                                    {
                                        let field = if src_is_v6 { "ipv6.src" } else { "ip.src" };
                                        let label = if src_is_v6 {
                                            "过滤源 IPv6"
                                        } else {
                                            "过滤源 IP"
                                        };
                                        if ui.button(format!("{label} ({src_ip_owned})")).clicked()
                                        {
                                            ctx_filter_expr =
                                                Some(format!("{field} == {src_ip_owned}"));
                                            ui.close();
                                        }
                                    }
                                    if !dst_ip_owned.is_empty()
                                        && (dst_is_v6 || dst_ip_owned.contains('.'))
                                    {
                                        let field = if dst_is_v6 { "ipv6.dst" } else { "ip.dst" };
                                        let label = if dst_is_v6 {
                                            "过滤目的 IPv6"
                                        } else {
                                            "过滤目的 IP"
                                        };
                                        if ui.button(format!("{label} ({dst_ip_owned})")).clicked()
                                        {
                                            ctx_filter_expr =
                                                Some(format!("{field} == {dst_ip_owned}"));
                                            ui.close();
                                        }
                                    }
                                    ui.separator();
                                    if ui.button("添加到书签").clicked() {
                                        ctx_bookmark = Some(Bookmark {
                                            frame_idx: Some(pkt_idx),
                                            stream_id: if sid_val == NO_STREAM {
                                                None
                                            } else {
                                                Some(sid_val)
                                            },
                                            label: summary.clone(),
                                            note: String::new(),
                                        });
                                        ui.close();
                                    }
                                    if ui.button("复制摘要").clicked() {
                                        ctx_copy_text = Some(summary.clone());
                                        ui.close();
                                    }
                                    if ui.button("复制原始 Hex").clicked() {
                                        ctx_copy_hex_pkt = Some(pkt_idx);
                                        ui.close();
                                    }
                                });
                            });

                            if row_clicked {
                                clicked_pkt = Some(pkt_idx);
                            }
                            if row_dbl_clicked && rec.stream_id != NO_STREAM {
                                follow_stream_id = Some(rec.stream_id);
                            }
                        });
                    });
            });

        if let Some(pkt_idx) = clicked_pkt {
            self.select_packet(pkt_idx);
        }
        if let Some(expr) = ctx_filter_expr {
            self.filter_input = expr;
            self.apply_filter();
        }
        if let Some(bm) = ctx_bookmark {
            self.workbench_ui.bookmarks.push(bm);
            self.workbench_ui.status_msg =
                Some(("已添加书签到「文件与线索 → 书签与批注」".to_string(), false));
        }
        if let Some(txt) = ctx_copy_text {
            ui.ctx().copy_text(txt);
        }
        if let Some(pkt_idx) = ctx_copy_hex_pkt
            && let Ok(raw) = cap.read_packet_bytes(pkt_idx as usize)
        {
            ui.ctx().copy_text(bytes_to_hex_fast(&raw));
        }
        if let Some(sid) = follow_stream_id {
            self.open_stream(sid);
            return;
        }

        // Draggable horizontal splitter (Wireshark classic feel)
        let (h_rect, h_resp) =
            ui.allocate_exact_size(vec2(ui.available_width(), splitter_h), egui::Sense::drag());
        if h_resp.hovered() || h_resp.dragged() {
            ui.ctx().set_cursor_icon(CursorIcon::ResizeVertical);
        }
        if h_resp.dragged() && avail_h > 240.0 {
            let delta = h_resp.drag_delta().y / (avail_h - splitter_h);
            self.packet_split_ratio = (self.packet_split_ratio + delta).clamp(0.25, 0.8);
        }
        if h_resp.drag_stopped() {
            self.prefs.packet_split_ratio = self.packet_split_ratio;
            self.save_prefs();
        }
        let grip_color = if h_resp.hovered() || h_resp.dragged() {
            t.primary
        } else {
            t.border_strong
        };
        ui.painter().rect_filled(
            egui::Rect::from_center_size(h_rect.center(), vec2(44.0, 3.0)),
            CornerRadius::same(2),
            grip_color,
        );

        // Bottom resizable split: Left = Protocol Layer Tree, Right = Hex / ASCII Bytes
        let detail = self.selected_detail.clone();
        let bottom_h = ui.available_height().max(120.0);
        let total_w = ui.available_width();
        let v_splitter_w = 10.0;
        let left_w = ((total_w - v_splitter_w) * self.detail_split_ratio)
            .clamp(220.0, (total_w - 280.0).max(220.0));
        let right_w = (total_w - left_w - v_splitter_w).max(200.0);

        ui.horizontal_top(|ui| {
            ui.spacing_mut().item_spacing.x = 0.0;

            // Bottom-left: Protocol tree card (explicit vertical layout inside horizontal_top!)
            Frame::new()
                .fill(t.bg_panel)
                .stroke(Stroke::new(1.0, t.border))
                .corner_radius(CornerRadius::same(8))
                .shadow(t.shadow_card)
                .inner_margin(Margin::symmetric(12, 8))
                .show(ui, |ui| {
                    ui.allocate_ui_with_layout(
                        vec2((left_w - 26.0).max(160.0), (bottom_h - 18.0).max(80.0)),
                        egui::Layout::top_down(egui::Align::Min),
                        |ui| {
                            ui.spacing_mut().item_spacing = vec2(6.0, 4.0);
                            ui.horizontal(|ui| {
                                ui.label(
                                    RichText::new("协议层详情")
                                        .strong()
                                        .size(12.5)
                                        .color(t.text_primary),
                                );
                                if let Some(ref d) = detail {
                                    if let Some(sid) = d.stream_id
                                        && ui.small_button(format!("追踪流 #{sid}")).clicked()
                                    {
                                        self.open_stream(sid);
                                    }
                                    if self.tshark.is_available() {
                                        if ui
                                            .add_enabled(
                                                !self.tshark_tree_loading,
                                                egui::Button::new(
                                                    RichText::new("tshark -V").small(),
                                                ),
                                            )
                                            .clicked()
                                        {
                                            self.request_tshark_tree(d.frame_number);
                                        }
                                        if self.tshark_tree_loading {
                                            ui.spinner();
                                        }
                                    }
                                }
                            });
                            ui.separator();

                            ScrollArea::both()
                                .id_salt("packet_tree_scroll")
                                .auto_shrink([false, false])
                                .show(ui, |ui| {
                                    if let Some(err) = &self.detail_error {
                                        ui.label(RichText::new(err).color(t.err));
                                    } else if let Some(ref d) = detail {
                                        for layer in &d.layers {
                                            egui::CollapsingHeader::new(
                                                RichText::new(&layer.name)
                                                    .strong()
                                                    .size(12.5)
                                                    .color(t.primary),
                                            )
                                            .default_open(true)
                                            .show(
                                                ui,
                                                |ui| {
                                                    for (k, v) in &layer.fields {
                                                        ui.horizontal(|ui| {
                                                            ui.label(
                                                                RichText::new(format!("{k}:"))
                                                                    .monospace()
                                                                    .size(11.6)
                                                                    .color(t.text_secondary),
                                                            );
                                                            ui.label(
                                                                RichText::new(v)
                                                                    .monospace()
                                                                    .size(11.6)
                                                                    .color(t.text_primary),
                                                            );
                                                        });
                                                    }
                                                },
                                            );
                                        }

                                        if let Some(tree) = &self.tshark_tree_text {
                                            ui.add_space(6.0);
                                            egui::CollapsingHeader::new(
                                                RichText::new("tshark -V 完整协议树")
                                                    .strong()
                                                    .color(t.ok),
                                            )
                                            .default_open(true)
                                            .show(
                                                ui,
                                                |ui| {
                                                    let mut s = tree.as_str();
                                                    ui.add(
                                                        egui::TextEdit::multiline(&mut s)
                                                            .font(egui::TextStyle::Monospace)
                                                            .desired_width(f32::INFINITY)
                                                            .frame(Frame::NONE),
                                                    );
                                                },
                                            );
                                        }
                                    } else {
                                        ui.label(
                                            RichText::new("点击上方任意数据包查看分层解析")
                                                .color(t.text_muted),
                                        );
                                    }
                                });
                        },
                    );
                });

            // Vertical draggable splitter
            let (v_rect, v_resp) =
                ui.allocate_exact_size(vec2(v_splitter_w, bottom_h), egui::Sense::drag());
            if v_resp.hovered() || v_resp.dragged() {
                ui.ctx().set_cursor_icon(CursorIcon::ResizeHorizontal);
            }
            if v_resp.dragged() && total_w > 480.0 {
                let delta = v_resp.drag_delta().x / (total_w - v_splitter_w);
                self.detail_split_ratio = (self.detail_split_ratio + delta).clamp(0.25, 0.72);
            }
            if v_resp.drag_stopped() {
                self.prefs.detail_split_ratio = self.detail_split_ratio;
                self.save_prefs();
            }
            let v_grip = if v_resp.hovered() || v_resp.dragged() {
                t.primary
            } else {
                t.border_strong
            };
            ui.painter().rect_filled(
                egui::Rect::from_center_size(v_rect.center(), vec2(3.0, 38.0)),
                CornerRadius::same(2),
                v_grip,
            );

            // Bottom-right: Hex / ASCII card (explicit vertical layout!)
            Frame::new()
                .fill(t.bg_panel)
                .stroke(Stroke::new(1.0, t.border))
                .corner_radius(CornerRadius::same(8))
                .shadow(t.shadow_card)
                .inner_margin(Margin::symmetric(12, 8))
                .show(ui, |ui| {
                    ui.allocate_ui_with_layout(
                        vec2((right_w - 26.0).max(160.0), (bottom_h - 18.0).max(80.0)),
                        egui::Layout::top_down(egui::Align::Min),
                        |ui| {
                            ui.spacing_mut().item_spacing = vec2(6.0, 4.0);
                            ui.horizontal(|ui| {
                                ui.label(
                                    RichText::new("原始字节（Hex / ASCII）")
                                        .strong()
                                        .size(12.5)
                                        .color(t.text_primary),
                                );
                                if let Some(ref d) = detail {
                                    ui.label(
                                        RichText::new(format!("{} 字节", d.raw.len()))
                                            .size(11.5)
                                            .color(t.text_muted),
                                    );
                                }
                            });
                            ui.separator();

                            if let Some(ref d) = detail {
                                show_hex_view(ui, &d.raw, 64 * 1024, &t, "pkt_hex_scroll");
                            } else {
                                ui.label(RichText::new("未选中数据包").color(t.text_muted));
                            }
                        },
                    );
                });
        });
    }

    fn show_stream_view(&mut self, ui: &mut Ui) {
        if self.capture.is_none() {
            self.show_empty_state(ui);
            return;
        }
        let t = self.tokens;

        Frame::new()
            .fill(t.bg_panel)
            .stroke(Stroke::new(1.0, t.border))
            .corner_radius(CornerRadius::same(8))
            .shadow(t.shadow_card)
            .inner_margin(Margin::symmetric(12, 8))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("流 ID").color(t.text_secondary));
                    let resp = ui.add(
                        egui::TextEdit::singleline(&mut self.stream_id_input)
                            .desired_width(84.0)
                            .font(egui::TextStyle::Monospace),
                    );
                    let enter = resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                    if (ui
                        .add(
                            egui::Button::new(
                                RichText::new("加载流").color(t.primary_text).size(12.5),
                            )
                            .fill(t.primary)
                            .stroke(Stroke::NONE)
                            .min_size(vec2(64.0, 26.0)),
                        )
                        .clicked()
                        || enter)
                        && let Ok(input_num) = self.stream_id_input.trim().parse::<u32>()
                    {
                        let target_id = if let Some(cap) = self.capture.as_ref() {
                            if let Some(active) = self.active_stream.as_ref()
                                && let Some(cur_s) = cap.streams.get(active.stream_id as usize)
                                && let Some(resolved) =
                                    cap.stream_id_for_proto_ord(cur_s.proto, input_num)
                            {
                                resolved
                            } else {
                                cap.stream_id_for_proto_ord(
                                    futilewire_core::TransportProto::Tcp,
                                    input_num,
                                )
                                .or_else(|| {
                                    cap.stream_id_for_proto_ord(
                                        futilewire_core::TransportProto::Udp,
                                        input_num,
                                    )
                                })
                                .unwrap_or(input_num)
                            }
                        } else {
                            input_num
                        };
                        self.open_stream(target_id);
                    }
                    ui.separator();
                    ui.selectable_value(&mut self.stream_mode, StreamViewMode::Text, "文本视图");
                    ui.selectable_value(&mut self.stream_mode, StreamViewMode::Hex, "Hex 视图");
                    if self.active_stream.is_some()
                        && ui.small_button("送入解码台").clicked()
                        && let Some(first_text) = self.cached_stream_texts.first()
                    {
                        self.decode_ui.input_text = first_text.clone();
                        self.active_tab = ActiveTab::Decode;
                    }

                    if let Some(s) = &self.active_stream
                        && s.truncated
                    {
                        ui.label(
                            RichText::new("已达单流重组上限，载荷已截断")
                                .size(12.0)
                                .color(t.warn),
                        );
                    }
                });
            });

        ui.add_space(8.0);

        if self.stream_loading {
            Self::card_frame(&t).show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label(RichText::new("正在后台重组流载荷...").color(t.text_secondary));
                });
            });
            return;
        }

        if let Some(err) = &self.stream_error {
            ui.label(RichText::new(err).color(t.err));
            return;
        }

        let Some(stream) = self.active_stream.clone() else {
            Self::card_frame(&t).show(ui, |ui| {
                ui.label(
                    RichText::new(
                        "输入流 ID 加载内容，或在「总览与线索」「包与会话」中双击任意会话行直接跳转。",
                    )
                    .color(t.text_secondary),
                );
            });
            return;
        };

        if stream.segments.is_empty() {
            Self::card_frame(&t).show(ui, |ui| {
                ui.label(RichText::new("该流没有可显示的应用层载荷。").color(t.text_muted));
            });
            return;
        }

        ScrollArea::vertical()
            .id_salt("stream_follow_scroll")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                for (i, seg) in stream.segments.iter().enumerate() {
                    let (dir, fg, bg) = if seg.is_b2a {
                        ("B → A（响应）", t.stream_b_fg, t.stream_b_bg)
                    } else {
                        ("A → B（请求）", t.stream_a_fg, t.stream_a_bg)
                    };
                    Frame::new()
                        .fill(bg)
                        .stroke(Stroke::new(1.0, t.border))
                        .corner_radius(CornerRadius::same(8))
                        .inner_margin(Margin::symmetric(12, 8))
                        .show(ui, |ui| {
                            ui.label(
                                RichText::new(format!(
                                    "片段 #{}  |  {}  |  {} 字节",
                                    i,
                                    dir,
                                    seg.data.len()
                                ))
                                .size(11.5)
                                .strong()
                                .color(fg),
                            );
                            ui.add_space(4.0);
                            match self.stream_mode {
                                StreamViewMode::Text => {
                                    let text = self
                                        .cached_stream_texts
                                        .get(i)
                                        .map(String::as_str)
                                        .unwrap_or("");
                                    let mut s = text;
                                    ui.add(
                                        egui::TextEdit::multiline(&mut s)
                                            .font(egui::TextStyle::Monospace)
                                            .text_color(t.text_primary)
                                            .desired_width(f32::INFINITY)
                                            .frame(Frame::NONE),
                                    );
                                }
                                StreamViewMode::Hex => {
                                    show_hex_view(
                                        ui,
                                        &seg.data,
                                        32 * 1024,
                                        &t,
                                        &format!("stream_hex_{i}"),
                                    );
                                }
                            }
                        });
                    ui.add_space(6.0);
                }
            });
    }
    fn show_workbench_view(&mut self, ui: &mut Ui) {
        let Some(cap) = self.capture.clone() else {
            self.show_empty_state(ui);
            return;
        };
        let t = self.tokens;
        let scanning =
            self.workbench_scanning_gen == Some(self.capture_gen) || self.clues_searching;
        let prev_preserve = self.workbench_ui.export_preserve_name;
        let evidence_path = self.evidence_capture_path(&cap).clone();
        let act = show_workbench(
            ui,
            &t,
            &cap,
            &evidence_path,
            Arc::make_mut(&mut self.artifacts),
            &self.http_paths,
            &self.http_txns,
            &self.web_findings,
            &self.webshell_findings,
            &mut self.prefs.noise_whitelist,
            &mut self.prefs.external_tools,
            self.ioc_report.as_ref(),
            self.last_handoff_dir.as_deref(),
            &mut self.intel_ui.evidence_redact,
            &self.clues,
            scanning,
            &mut self.workbench_ui,
        );
        if self.workbench_ui.export_preserve_name != prev_preserve {
            self.prefs.export_preserve_name = self.workbench_ui.export_preserve_name;
            self.save_prefs();
        }
        if let Some(a) = act {
            match a {
                WorkbenchAction::FollowStream(sid) => self.open_stream(sid),
                WorkbenchAction::JumpPacket(pkt_idx) => {
                    self.active_tab = ActiveTab::Packets;
                    self.select_packet(pkt_idx);
                }
                WorkbenchAction::ApplyFilter(expr) => {
                    self.filter_input = expr;
                    self.apply_filter();
                    self.active_tab = ActiveTab::Packets;
                }
                WorkbenchAction::RunRegexSearch(pat) => self.spawn_regex_search(pat),
                WorkbenchAction::LoadDefaultClues => self.spawn_default_clues(),
                WorkbenchAction::RescanArtifacts => self.spawn_workbench_scan(),
                WorkbenchAction::CancelScan => {
                    self.cancel_workbench_tasks();
                    self.workbench_ui.status_msg =
                        Some(("已取消当前扫描/检索任务".to_string(), false));
                }
                WorkbenchAction::QuarantinedFile(p) => {
                    self.record_quarantined_file(p);
                }
                WorkbenchAction::QuarantineCleaned => {
                    prune_missing_quarantine_files(&mut self.session_quarantine_files);
                }
                WorkbenchAction::DecodeImagePreview {
                    artifact_idx,
                    artifact_id,
                    sha256,
                } => {
                    let key = (artifact_id, sha256);
                    if let Some(art) = self.artifacts.get(artifact_idx)
                        && art.id == artifact_id
                        && art.sha256 == key.1
                    {
                        self.preview_gen = self.preview_gen.wrapping_add(1);
                        let preview_gen = self.preview_gen;
                        let capture_gen = self.capture_gen;
                        if art.data.len() > futilewire_core::MAX_PREVIEW_IMAGE_BYTES {
                            self.workbench_ui.apply_decoded_image(
                                ui.ctx(),
                                key,
                                DecodedImagePayload {
                                    color_image: None,
                                    meta_line: String::new(),
                                    error: Some(format!(
                                        "超过图片预览体积上限 {} B",
                                        futilewire_core::MAX_PREVIEW_IMAGE_BYTES
                                    )),
                                },
                            );
                        } else if let Some(meta) =
                            futilewire_core::inspect_image_metadata(&art.data)
                            && !meta.within_limits
                        {
                            self.workbench_ui.apply_decoded_image(
                                ui.ctx(),
                                key,
                                DecodedImagePayload {
                                    color_image: None,
                                    meta_line: format!(
                                        "{} · {}×{} px",
                                        meta.format, meta.width, meta.height
                                    ),
                                    error: meta.reject_reason,
                                },
                            );
                        } else {
                            let data = art.data.clone();
                            let tx = self.tx.clone();
                            let ctx = ui.ctx().clone();
                            thread::spawn(move || {
                                let result =
                                    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                                        decode_bounded_image(&data)
                                    }))
                                    .unwrap_or_else(|_| {
                                        DecodedImagePayload {
                                            color_image: None,
                                            meta_line: String::new(),
                                            error: Some("图片后台解码发生内部异常".to_string()),
                                        }
                                    });
                                let _ = tx.send(WorkerEvent::ImagePreviewDecoded {
                                    capture_gen,
                                    preview_gen,
                                    key,
                                    result,
                                });
                                ctx.request_repaint();
                            });
                        }
                    }
                }
                #[cfg(feature = "yara")]
                WorkbenchAction::PickYaraRules => {
                    if let Some(path) = rfd::FileDialog::new()
                        .add_filter("YARA 规则", &["yar", "yara"])
                        .pick_file()
                    {
                        self.workbench_ui.yara_rule_path = Some(path);
                    }
                }
                #[cfg(feature = "yara")]
                WorkbenchAction::ClearYaraRules => {
                    self.workbench_ui.yara_rule_path = None;
                }
                #[cfg(feature = "yara")]
                WorkbenchAction::RunYaraScan { custom_rules_path } => {
                    self.spawn_yara_scan(custom_rules_path);
                }
                #[cfg(feature = "yara")]
                WorkbenchAction::CancelYaraScan => {
                    if let Some(flag) = self.yara_cancel.take() {
                        flag.store(true, Ordering::Relaxed);
                    }
                    self.yara_gen = self.yara_gen.wrapping_add(1);
                    self.workbench_ui.yara_scanning = false;
                    self.workbench_ui.yara_status = Some(("已取消 YARA 扫描".to_string(), false));
                }
                WorkbenchAction::NoiseWhitelistChanged => {
                    self.save_prefs();
                    self.workbench_ui.status_msg = Some((
                        format!(
                            "已更新并保存降噪白名单（共 {} 条规则）",
                            self.prefs.noise_whitelist.rule_count()
                        ),
                        false,
                    ));
                }
                WorkbenchAction::ImportNoiseRules => {
                    if let Some(path) = rfd::FileDialog::new()
                        .add_filter("降噪规则 JSON", &["json"])
                        .add_filter("所有文件", &["*"])
                        .pick_file()
                    {
                        match load_noise_whitelist_file(&path) {
                            Ok(cfg) => {
                                let cnt = cfg.rule_count();
                                self.prefs.noise_whitelist = cfg;
                                self.workbench_ui.noise_inputs_synced = false;
                                self.save_prefs();
                                self.workbench_ui.status_msg = Some((
                                    format!("已安全导入降噪白名单（共 {cnt} 条规则）"),
                                    false,
                                ));
                            }
                            Err(e) => {
                                self.workbench_ui.status_msg =
                                    Some((format!("导入降噪白名单失败：{e}"), true));
                            }
                        }
                    }
                }
                WorkbenchAction::ImportIocRules => self.import_ioc_rules_dialog(),
                WorkbenchAction::ClearIocRules => self.clear_ioc_rules(),
                WorkbenchAction::ExportHandoffBundle => self.spawn_handoff_bundle_export(cap),
                WorkbenchAction::ExternalToolsChanged => {
                    self.prefs.external_tools =
                        futilewire_core::normalize_external_tools(&self.prefs.external_tools);
                    self.save_prefs();
                    self.workbench_ui.status_msg =
                        Some(("已保存外部工具配置（接口 C）".to_string(), false));
                }
                WorkbenchAction::RequestLaunchExternalTool {
                    tool_idx,
                    target_file,
                } => {
                    if let Some(tool) = self.prefs.external_tools.get(tool_idx) {
                        match futilewire_core::prepare_external_tool_launch(
                            tool,
                            self.last_handoff_dir.as_deref(),
                            target_file.as_deref(),
                        ) {
                            Ok(prepared) => {
                                self.pending_external_launch = Some(prepared);
                            }
                            Err(e) => {
                                self.workbench_ui.status_msg =
                                    Some((format!("无法准备外部工具启动：{e}"), true));
                            }
                        }
                    }
                }
            }
        }
    }

    fn handle_shortcuts(&mut self, ctx: &egui::Context) {
        if ctx.input_mut(|i| i.consume_key(egui::Modifiers::CTRL, egui::Key::F)) {
            self.active_tab = ActiveTab::Packets;
            self.focus_filter_next = true;
            return;
        }
        if self.active_tab != ActiveTab::Packets || self.visible_indices.is_empty() {
            return;
        }
        if ctx.egui_wants_keyboard_input() {
            return;
        }
        let step = if ctx.input(|i| i.key_pressed(egui::Key::ArrowDown)) {
            1isize
        } else if ctx.input(|i| i.key_pressed(egui::Key::ArrowUp)) {
            -1isize
        } else if ctx.input(|i| i.key_pressed(egui::Key::PageDown)) {
            15isize
        } else if ctx.input(|i| i.key_pressed(egui::Key::PageUp)) {
            -15isize
        } else {
            0
        };
        if step != 0 {
            let cur_pos = self
                .selected_frame_idx
                .and_then(|idx| self.visible_indices.iter().position(|&v| v == idx))
                .unwrap_or(0) as isize;
            let next_pos =
                (cur_pos + step).clamp(0, self.visible_indices.len() as isize - 1) as usize;
            let next_idx = self.visible_indices[next_pos];
            self.select_packet(next_idx);
        }
    }
}

impl eframe::App for FutilewireApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        self.drain_events(&ctx);
        self.handle_dropped_files(&ctx);
        self.handle_shortcuts(&ctx);

        if ctx.input(|i| i.viewport().close_requested()) && !self.allow_close {
            prune_missing_quarantine_files(&mut self.session_quarantine_files);
            if should_confirm_close(
                self.capture.is_some(),
                self.has_active_background_tasks(),
                !self.session_quarantine_files.is_empty(),
            ) {
                ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
                self.show_close_confirm = true;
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
                                let capture_gen = self.capture_gen;
                                let decode_gen = self.decode_gen;
                                self.decode_ui.running = true;
                                self.decode_ui.status_msg =
                                    Some(("正在后台解码...".to_string(), false));
                                let tx = self.tx.clone();
                                thread::spawn(move || {
                                    let (label, result) = if auto {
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
                                    let capture_gen = self.capture_gen;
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
                                        let results = decode_stream_segments_cancellable(
                                            &stream.segments,
                                            use_ops,
                                            &limits,
                                            Some(&cancel),
                                        );
                                        if cancel.load(Ordering::Relaxed) {
                                            return;
                                        }
                                        let _ = tx.send(WorkerEvent::DecodeStreamDone {
                                            capture_gen,
                                            decode_gen,
                                            stream_id: stream.stream_id,
                                            results,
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
                    let scanning = self.workbench_scanning_gen == Some(self.capture_gen);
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
                    let scanning = self.workbench_scanning_gen == Some(self.capture_gen);
                    if let Some(act) = show_intel_view(
                        ui,
                        &t,
                        &cap,
                        &self.intel_report,
                        &self.correlation_graph,
                        &mut self.graph_ui,
                        self.ioc_report.as_ref(),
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
                    let scanning = self.workbench_scanning_gen == Some(self.capture_gen);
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
                        sni_truncated: false,
                    };
                    let sl = self.storyline_report.as_ref().unwrap_or(&fallback);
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
                    let scanning = self.workbench_scanning_gen == Some(self.capture_gen);
                    let ja3_alerts = futilewire_core::Ja3AlertContext::from_reports(
                        &self.web_findings,
                        &self.webshell_findings,
                        &self.tunnel_findings,
                        Some(&self.intel_report),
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
                                let capture_gen = self.capture_gen;
                                self.tls_decrypt_gen = self.tls_decrypt_gen.wrapping_add(1);
                                let decrypt_gen = self.tls_decrypt_gen;
                                let src = cap.path.clone();
                                let evidence_src = self.evidence_capture_path(&cap).clone();
                                let extra_forbidden = (evidence_src != src).then_some(evidence_src);
                                let bridge = self.tshark.clone();
                                let pcapng_dsb = self.tls_summary.pcapng_dsb_count;
                                let tls_dsb = self.tls_summary.tls_dsb_count;
                                let tx = self.tx.clone();
                                self.tls_ui.decrypting = true;
                                self.tls_ui.status_msg =
                                    Some(("正在调用 tshark 进行 TLS 解密回灌...".to_string(), false));
                                thread::spawn(move || {
                                    let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(
                                        || {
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
                                        },
                                    ))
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
                ActiveTab::Lateral => {
                    let Some(cap) = self.capture.clone() else {
                        self.show_empty_state(ui);
                        return;
                    };
                    let t = self.tokens;
                    let scanning = self.workbench_scanning_gen == Some(self.capture_gen);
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
                                let capture_gen = self.capture_gen;
                                self.lateral_enrich_gen = self.lateral_enrich_gen.wrapping_add(1);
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
                                    let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(
                                        || bridge.enrich_lateral_metadata(&src, 500, Some(30)),
                                    ))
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
                ActiveTab::Wireless => {
                    let Some(cap) = self.capture.clone() else {
                        self.show_empty_state(ui);
                        return;
                    };
                    let t = self.tokens;
                    let scanning = self.workbench_scanning_gen == Some(self.capture_gen);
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
                                let capture_gen = self.capture_gen;
                                self.decrypt_gen = self.decrypt_gen.wrapping_add(1);
                                let decrypt_gen = self.decrypt_gen;
                                // Always decrypt from the original capture file so retrying with a
                                // different password after a previous decrypt-reopen still works.
                                let src = self.evidence_capture_path(&cap).clone();
                                let bridge = self.tshark.clone();
                                let tx = self.tx.clone();
                                self.wireless_ui.decrypting = true;
                                self.wireless_ui.status_msg =
                                    Some(("正在调用 tshark 解密并准备回灌分析...".to_string(), false));
                                thread::spawn(move || {
                                    let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                                        static DECRYPT_SEQ: std::sync::atomic::AtomicU64 =
                                            std::sync::atomic::AtomicU64::new(0);
                                        let ts_ns = std::time::SystemTime::now()
                                            .duration_since(std::time::UNIX_EPOCH)
                                            .unwrap_or_default()
                                            .as_nanos();
                                        let seq = DECRYPT_SEQ.fetch_add(1, Ordering::Relaxed);
                                        let dir = std::env::temp_dir().join(format!(
                                            "futilewire_wdec_{}_{}_{}",
                                            std::process::id(),
                                            ts_ns,
                                            seq
                                        ));
                                        struct TempDecryptDirGuard(Option<PathBuf>);
                                        impl Drop for TempDecryptDirGuard {
                                            fn drop(&mut self) {
                                                if let Some(ref d) = self.0
                                                    && let Ok(m) = std::fs::symlink_metadata(d)
                                                    && !m.file_type().is_symlink()
                                                    && m.file_type().is_dir()
                                                    && d.file_name()
                                                        .and_then(|n| n.to_str())
                                                        .is_some_and(|s| s.starts_with("futilewire_wdec_"))
                                                {
                                                    let _ = std::fs::remove_dir_all(d);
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
                                            db.create(&dir)
                                                .map_err(|e| format!("创建隔离目录失败：{e}"))?;
                                        }
                                        let mut dir_guard = TempDecryptDirGuard(Some(dir.clone()));
                                        let out_pcap = dir.join("decrypted.pcap");
                                        if let Err(e) =
                                            bridge.decrypt_wifi_to_pcap(&src, &out_pcap, &wpa_pwds)
                                        {
                                            return Err(e.to_string());
                                        }
                                        dir_guard.0 = None;
                                        Ok(out_pcap)
                                    }))
                                    .unwrap_or_else(|_| Err("解密后台线程发生内部异常".to_string()));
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
                                        let _ = Self::remove_ephemeral_decrypt_path(&orphan);
                                    }
                                });
                            }
                            WirelessAction::EnrichBluetoothTshark => {
                                let capture_gen = self.capture_gen;
                                self.bt_enrich_gen = self.bt_enrich_gen.wrapping_add(1);
                                let enrich_gen = self.bt_enrich_gen;
                                let src = cap.path.clone();
                                let bridge = self.tshark.clone();
                                let tx = self.tx.clone();
                                self.wireless_ui.enriching_bt = true;
                                self.wireless_ui.status_msg =
                                    Some(("正在执行 tshark 交叉统计...".to_string(), false));
                                thread::spawn(move || {
                                    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                                        const TSHARK_BT_LIMIT: usize = 2000;
                                        let mut out = BtEnrichOutcome {
                                            limit: TSHARK_BT_LIMIT,
                                            ..Default::default()
                                        };
                                        match bridge.extract_bt_att_rows_bounded(&src, TSHARK_BT_LIMIT) {
                                            Ok((att, trunc)) => {
                                                out.att_rows = att.len();
                                                out.att_truncated = trunc;
                                            }
                                            Err(TsharkError::FieldMissing(_)) => {
                                                out.att_missing = true;
                                            }
                                            Err(e) => return Err(e.to_string()),
                                        }
                                        match bridge.extract_bt_obex_rows_bounded(&src, TSHARK_BT_LIMIT) {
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
                                    }))
                                    .unwrap_or_else(|_| Err("tshark 统计后台线程发生内部异常".to_string()));
                                    let _ = tx.send(WorkerEvent::BtTsharkEnrichDone {
                                        capture_gen,
                                        enrich_gen,
                                        result,
                                    });
                                });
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
                    let scanning = self.workbench_scanning_gen == Some(self.capture_gen);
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
            }
        }
        self.cleanup_temp_decrypt_files(None);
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
    iov_report: &mut IovReport,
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
                *iov_report = report;
                *ui_dbc_path = dbc_path;
                *status_msg = Some((msg, false));
            } else {
                *iov_report = report;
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
    iov_report: &mut IovReport,
    incoming: IovReport,
) -> bool {
    if workbench_dbc_gen == dbc_applied_gen {
        *iov_report = incoming;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dbc_failure_does_not_block_workbench_iov_report_and_success_advances_gen() {
        let mut iov_report = IovReport::default();
        let mut ui_dbc_path = Some(PathBuf::from("old.dbc"));
        let mut selected_series = Some(0usize);
        let mut status_msg = None;
        let mut applied_gen = 0u64;

        // Pending workbench scan captured applied_gen = 0 before the DBC load attempt.
        let workbench_dbc_gen = applied_gen;
        // A failed LoadDbc rescan must preserve the error and leave applied_gen unchanged,
        // so the pending workbench scan can still populate the empty iov report.
        apply_dbc_rescan_ready(
            Err("加载 DBC 失败：bad dbc".to_string()),
            Some(PathBuf::from("bad.dbc")),
            &mut iov_report,
            &mut ui_dbc_path,
            &mut selected_series,
            &mut status_msg,
            &mut applied_gen,
        );
        assert_eq!(applied_gen, 0);
        assert_eq!(ui_dbc_path, Some(PathBuf::from("old.dbc")));
        assert_eq!(selected_series, Some(0));
        assert_eq!(
            status_msg,
            Some(("加载 DBC 失败：bad dbc".to_string(), true))
        );
        assert_eq!(iov_report.total_can_frames, 0);

        let fallback = IovReport {
            total_can_frames: 12,
            total_events: 3,
            ..Default::default()
        };
        assert!(apply_workbench_iov_report(
            workbench_dbc_gen,
            applied_gen,
            &mut iov_report,
            fallback
        ));
        assert_eq!(iov_report.total_can_frames, 12);
        assert_eq!(iov_report.total_events, 3);
        assert_eq!(
            status_msg,
            Some(("加载 DBC 失败：bad dbc".to_string(), true))
        );

        // Successful DBC load advances applied_gen and invalidates older scans.
        let loaded = IovReport {
            total_can_frames: 12,
            dbc_loaded: true,
            dbc_message_count: 1,
            dbc_signal_count: 1,
            ..Default::default()
        };
        apply_dbc_rescan_ready(
            Ok(loaded),
            Some(PathBuf::from("ok.dbc")),
            &mut iov_report,
            &mut ui_dbc_path,
            &mut selected_series,
            &mut status_msg,
            &mut applied_gen,
        );
        assert_eq!(applied_gen, 1);
        assert_eq!(ui_dbc_path, Some(PathBuf::from("ok.dbc")));
        assert!(iov_report.dbc_loaded);
        assert!(!apply_workbench_iov_report(
            workbench_dbc_gen,
            applied_gen,
            &mut iov_report,
            IovReport::default()
        ));
        assert!(iov_report.dbc_loaded);

        // ClearDbc success also advances applied_gen and resets DBC UI state.
        apply_dbc_rescan_ready(
            Ok(IovReport {
                total_can_frames: 12,
                ..Default::default()
            }),
            None,
            &mut iov_report,
            &mut ui_dbc_path,
            &mut selected_series,
            &mut status_msg,
            &mut applied_gen,
        );
        assert_eq!(applied_gen, 2);
        assert!(ui_dbc_path.is_none());
        assert!(selected_series.is_none());
        assert!(!iov_report.dbc_loaded);
        assert!(apply_workbench_iov_report(
            2,
            applied_gen,
            &mut iov_report,
            IovReport {
                total_can_frames: 99,
                ..Default::default()
            }
        ));
        assert_eq!(iov_report.total_can_frames, 99);
    }

    #[test]
    fn workbench_dbc_reload_failure_resets_ui_to_no_dbc_view() {
        let mut iov_report = IovReport::default();
        let mut ui_dbc_path = Some(PathBuf::from("old.dbc"));
        let mut selected_series = Some(2usize);
        let mut status_msg = Some(("reloading".to_string(), false));

        let workbench_dbc_gen = 0u64;
        let applied_gen = 0u64;
        let incoming = IovReport {
            total_can_frames: 12,
            total_events: 3,
            dbc_loaded: false,
            ..Default::default()
        };
        assert!(apply_workbench_iov_report(
            workbench_dbc_gen,
            applied_gen,
            &mut iov_report,
            incoming
        ));
        apply_workbench_dbc_reload_outcome(
            Some(Err("DBC 重载失败：bad dbc".to_string())),
            &iov_report,
            &mut ui_dbc_path,
            &mut selected_series,
            &mut status_msg,
        );
        assert!(!iov_report.dbc_loaded);
        assert_eq!(iov_report.total_can_frames, 12);
        assert_eq!(iov_report.total_events, 3);
        assert!(ui_dbc_path.is_none());
        assert!(selected_series.is_none());
        let (msg, is_err) = status_msg.as_ref().expect("status message");
        assert!(is_err);
        assert!(msg.contains("重载 DBC 失败"));
        assert!(msg.contains("bad dbc"));

        // Stale workbench scans (dbc_gen mismatch) must not mutate UI DBC state.
        let mut ui_dbc_path = Some(PathBuf::from("keep.dbc"));
        let mut selected_series = Some(1usize);
        let mut status_msg = Some(("keep".to_string(), false));
        let stale = IovReport {
            total_can_frames: 1,
            ..Default::default()
        };
        assert!(!apply_workbench_iov_report(0, 1, &mut iov_report, stale));
        assert_eq!(ui_dbc_path, Some(PathBuf::from("keep.dbc")));
        assert_eq!(selected_series, Some(1));
        assert_eq!(status_msg, Some(("keep".to_string(), false)));

        // Successful workbench DBC reload refreshes message/signal counts in status.
        let loaded = IovReport {
            dbc_loaded: true,
            dbc_message_count: 4,
            dbc_signal_count: 9,
            ..Default::default()
        };
        apply_workbench_dbc_reload_outcome(
            Some(Ok((4, 9))),
            &loaded,
            &mut ui_dbc_path,
            &mut selected_series,
            &mut status_msg,
        );
        assert!(ui_dbc_path.is_some());
        let (msg, is_err) = status_msg.as_ref().expect("status message");
        assert!(!is_err);
        assert!(msg.contains("消息 4"));
        assert!(msg.contains("信号 9"));
    }

    #[test]
    fn wireless_reset_clears_wpa_pwd_and_enrich_outcome_handles_missing_and_trunc() {
        let mut ui = WirelessUiState {
            wpa_pwd_input: "secret:ssid".to_string(),
            enriching_bt: true,
            ..Default::default()
        };
        ui.reset_for_new_capture(true, false);
        assert!(ui.wpa_pwd_input.is_empty());
        assert!(!ui.enriching_bt);

        let mut bt = BtReport::default();
        let all_missing = BtEnrichOutcome {
            att_missing: true,
            obex_missing: true,
            limit: 2000,
            ..Default::default()
        };
        apply_bt_enrich_outcome(&mut bt, &all_missing);
        assert!(!bt.tshark_enriched);

        let zero_ok = BtEnrichOutcome {
            limit: 2000,
            ..Default::default()
        };
        apply_bt_enrich_outcome(&mut bt, &zero_ok);
        assert!(!bt.tshark_enriched);

        let hit_trunc = BtEnrichOutcome {
            att_rows: 2000,
            att_truncated: true,
            limit: 2000,
            ..Default::default()
        };
        let msg = apply_bt_enrich_outcome(&mut bt, &hit_trunc);
        assert!(bt.tshark_enriched);
        assert!(msg.contains("上限"));

        assert_eq!(bytes_to_hex_fast(&[0x00, 0x0a, 0xff]), "000aff");
    }

    #[test]
    fn ics_iov_reset_switches_default_subtab_and_clears_dbc_state() {
        let mut ui = IcsIovUiState {
            sub_tab: crate::ics_iov_ui::IcsIovSubTab::Ics,
            ics_search: "modbus".to_string(),
            ics_proto_filter: Some(futilewire_core::IcsProtocol::ModbusTcp),
            iov_search: "can".to_string(),
            iov_proto_filter: Some(futilewire_core::IovProtocol::Can),
            selected_dbc_series: Some(3),
            dbc_path: Some(PathBuf::from("old.dbc")),
            dbc_loading: true,
            status_msg: Some(("loading".to_string(), true)),
            ics_cache: Default::default(),
            iov_cache: Default::default(),
        };
        ui.reset_for_new_capture(false, true);
        assert!(matches!(ui.sub_tab, crate::ics_iov_ui::IcsIovSubTab::Iov));
        assert!(ui.ics_search.is_empty());
        assert!(ui.iov_search.is_empty());
        assert!(ui.ics_proto_filter.is_none());
        assert!(ui.iov_proto_filter.is_none());
        assert!(ui.selected_dbc_series.is_none());
        assert!(ui.dbc_path.is_none());
        assert!(!ui.dbc_loading);
        assert!(ui.status_msg.is_none());

        ui.reset_for_new_capture(true, true);
        assert!(matches!(ui.sub_tab, crate::ics_iov_ui::IcsIovSubTab::Ics));

        ui.reset_for_new_capture(false, false);
        assert!(matches!(ui.sub_tab, crate::ics_iov_ui::IcsIovSubTab::Ics));

        ui.dbc_path = Some(PathBuf::from("stale.dbc"));
        ui.reset_for_new_capture(false, true);
        assert!(matches!(ui.sub_tab, crate::ics_iov_ui::IcsIovSubTab::Iov));
        assert!(ui.dbc_path.is_none());

        ui.reset_for_new_capture(true, false);
        assert!(matches!(ui.sub_tab, crate::ics_iov_ui::IcsIovSubTab::Ics));
    }

    #[test]
    fn lateral_ui_reset_clears_state() {
        let mut ui = LateralUiState {
            search: "alice".to_string(),
            enriching: true,
            status_msg: Some(("running".to_string(), false)),
            enrich_report: Some(LateralEnrichReport::default()),
        };
        ui.reset_for_new_capture();
        assert!(ui.search.is_empty());
        assert!(!ui.enriching);
        assert!(ui.status_msg.is_none());
        assert!(ui.enrich_report.is_none());
    }

    #[test]
    fn prefs_save_to_refuses_symlink_and_writes_atomically() {
        let dir =
            std::env::temp_dir().join(format!("futilewire_gui_prefs_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let target = dir.join("prefs.json");
        let prefs = UserPrefs::default();
        UserPrefs::save_to(&target, &prefs).expect("atomic save");
        assert!(target.is_file());
        let loaded: UserPrefs =
            serde_json::from_str(&std::fs::read_to_string(&target).unwrap()).unwrap();
        assert_eq!(loaded.theme, prefs.theme);
        // open_dir_safely must reject a regular file target instead of invoking explorer/xdg-open.
        assert!(crate::workbench::open_dir_safely(&target).is_err());
        let _ = std::fs::remove_dir_all(&dir);

        let mut ov = OverviewUiState::default();
        ov.reset_caches();
        assert!(ov.search.is_empty());

        let mut intel_ui = IntelUiState {
            stage_filter: Some(futilewire_core::StorylineStage::C2),
            storyline_search: "beacon".to_string(),
            export_status: Some(("exported".to_string(), false)),
            evidence_exporting: true,
            ..Default::default()
        };
        intel_ui.reset_for_new_capture();
        assert!(intel_ui.stage_filter.is_none());
        assert!(intel_ui.storyline_search.is_empty());
        assert!(intel_ui.export_status.is_none());
        assert!(!intel_ui.evidence_exporting);
    }

    #[test]
    fn close_confirm_guard_and_quarantine_cleanup_safety() {
        assert!(!should_confirm_close(false, false, false));
        assert!(should_confirm_close(true, false, false));
        assert!(should_confirm_close(false, true, false));
        assert!(should_confirm_close(false, false, true));

        let mut wb = WorkbenchState::default();
        wb.selected_artifact_idx = Some(3);
        wb.preview_hex_offset = 16384;
        wb.yara_scanning = true;
        wb.yara_status = Some(("done".to_string(), false));
        wb.yara_matches.insert(1, Vec::new());
        wb.bookmarks.push(Bookmark {
            frame_idx: Some(0),
            stream_id: Some(0),
            label: "bm".to_string(),
            note: "note".to_string(),
        });
        wb.reset_for_new_capture();
        assert!(wb.selected_artifact_idx.is_none());
        assert_eq!(wb.preview_hex_offset, 0);
        assert!(!wb.has_cached_image());
        assert!(!wb.yara_scanning);
        assert!(wb.yara_matches.is_empty());
        assert!(wb.bookmarks.is_empty());

        // Quarantine cleanup refuses outside paths, unmanaged filenames, and symlinks
        let base = std::env::temp_dir().join(format!("fw_qclean_m3_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let qdir = base.join("q");
        let outside_dir = base.join("outside");
        std::fs::create_dir_all(&qdir).unwrap();
        std::fs::create_dir_all(&outside_dir).unwrap();

        let managed_name = format!("{}.bin", "a".repeat(64));
        let managed = qdir.join(&managed_name);
        std::fs::write(&managed, b"quarantined").unwrap();
        let mut perms = std::fs::metadata(&managed).unwrap().permissions();
        perms.set_readonly(true);
        std::fs::set_permissions(&managed, perms).unwrap();

        let unmanaged = qdir.join("notes.txt");
        std::fs::write(&unmanaged, b"keep-me").unwrap();
        let outside = outside_dir.join(&managed_name);
        std::fs::write(&outside, b"user-export").unwrap();

        let mut set = HashSet::new();
        set.insert(managed.clone());
        set.insert(unmanaged.clone());
        set.insert(outside.clone());

        let (removed, skipped) = cleanup_session_quarantine_files(&set, &qdir);
        assert_eq!(removed, 1);
        assert_eq!(skipped, 2);
        assert!(!managed.exists());
        assert!(unmanaged.exists());
        assert!(outside.exists());

        // H-03 / N-04: Non-existent / non-canonicalizable root fails closed.
        let missing_root = base.join("does_not_exist");
        let mut missing_set = HashSet::new();
        missing_set.insert(missing_root.join(&managed_name));
        let (r_miss, s_miss) = cleanup_session_quarantine_files(&missing_set, &missing_root);
        assert_eq!(r_miss, 0);
        assert_eq!(s_miss, 1);

        // H-07: Symlink inside quarantine_root pointing outside must be skipped without deleting target.
        #[cfg(unix)]
        {
            let sym_name = format!("{}.bin", "b".repeat(64));
            let sym_path = qdir.join(&sym_name);
            let sym_target = outside_dir.join(&sym_name);
            std::fs::write(&sym_target, b"real-outside").unwrap();
            std::os::unix::fs::symlink(&sym_target, &sym_path).unwrap();
            let mut sym_set = HashSet::new();
            sym_set.insert(sym_path.clone());
            let (r_sym, s_sym) = cleanup_session_quarantine_files(&sym_set, &qdir);
            assert_eq!(r_sym, 0);
            assert_eq!(s_sym, 1);
            assert!(sym_target.exists());
        }

        // N-06: prune_missing_quarantine_files removes stale entries and retains existing ones.
        let mut prune_set = HashSet::new();
        prune_set.insert(managed); // already deleted
        prune_set.insert(unmanaged.clone()); // still exists
        prune_missing_quarantine_files(&mut prune_set);
        assert_eq!(prune_set.len(), 1);
        assert!(prune_set.contains(&unmanaged));

        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(feature = "yara")]
    #[test]
    fn format_yara_scan_error_deduplicates_and_truncates() {
        assert_eq!(
            format_yara_scan_error("YARA 扫描失败：超时"),
            "YARA 扫描失败：超时"
        );
        assert_eq!(
            format_yara_scan_error("参数错误：YARA 扫描失败：超时"),
            "YARA 扫描失败：超时"
        );
        assert_eq!(
            format_yara_scan_error("参数错误：YARA 规则编译失败：bad rule"),
            "YARA 扫描失败：YARA 规则编译失败：bad rule"
        );
        assert_eq!(
            format_yara_scan_error("YARA 扫描后台线程发生内部异常"),
            "YARA 扫描失败：YARA 扫描后台线程发生内部异常"
        );

        let long_detail = "x".repeat(250);
        let formatted = format_yara_scan_error(&format!("参数错误：YARA 扫描失败：{long_detail}"));
        let expected = format!("YARA 扫描失败：{}...", "x".repeat(240));
        assert_eq!(formatted, expected);

        let with_ctrl = "参数错误：YARA 扫描失败：bad\x1b[31mrule\nline";
        let sanitized = format_yara_scan_error(with_ctrl);
        assert!(sanitized.starts_with("YARA 扫描失败："));
        assert!(!sanitized.contains('\x1b'));
        assert!(!sanitized.contains('\n'));
    }
}
