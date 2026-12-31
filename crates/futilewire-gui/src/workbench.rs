use std::collections::{HashMap, HashSet};
use std::path::PathBuf;

use egui::{Color32, CornerRadius, Frame, Margin, RichText, ScrollArea, Stroke, Ui, vec2};
use egui_extras::{Column, TableBuilder};
use futilewire_core::{
    ArtifactRisk, ArtifactSource, CaptureIndex, ClueHit, ClueKind, ExternalToolConfig,
    ExtractedArtifact, HttpPathNode, HttpTransaction, IocMatchReport, MAX_CARVED_GLOBAL_BYTES,
    MAX_EXTERNAL_TOOLS, MAX_EXTRACTED_ARTIFACTS, MAX_PREVIEW_HEX_PAGE_BYTES,
    MAX_PREVIEW_IMAGE_BYTES, MAX_PREVIEW_IMAGE_DIM, MAX_PREVIEW_IMAGE_PIXELS,
    MAX_PREVIEW_TEXT_BYTES, MAX_PREVIEW_TEXT_LINES, NoiseDecision, NoiseSafetySignals,
    NoiseWhitelistConfig, PePreview, TextPreview, WebFinding, WebshellFinding, YaraMatch,
    carve_polyglot_children_with_budget, default_quarantine_dir, inspect_image_metadata,
    is_dangerous_extension, normalize_external_tools, parse_pe_sections, preview_hex_page,
    preview_text, sanitize_terminal_inline, web_audit::Severity, write_quarantined_artifact,
};

use crate::theme::ThemeTokens;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum WorkbenchSubTab {
    Artifacts,
    HttpTree,
    Clues,
    Bookmarks,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ArtifactFilter {
    All,
    HttpResp,
    Upload,
    Ftp,
    Smtp,
    Obex,
    Carved,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum PreviewMode {
    Text,
    Hex,
    Image,
    PeSections,
}

#[derive(Clone)]
pub struct Bookmark {
    pub frame_idx: Option<u32>,
    pub stream_id: Option<u32>,
    pub label: String,
    pub note: String,
}

pub enum WorkbenchAction {
    FollowStream(u32),
    JumpPacket(u32),
    ApplyFilter(String),
    RunRegexSearch(String),
    LoadDefaultClues,
    RescanArtifacts,
    CancelScan,
    CarvePolyglotChildren {
        children: Vec<ExtractedArtifact>,
    },
    QuarantinedFile(PathBuf),
    QuarantineCleaned,
    DecodeImagePreview {
        artifact_idx: usize,
        artifact_id: usize,
        sha256: String,
    },
    #[cfg(feature = "yara")]
    PickYaraRules,
    #[cfg(feature = "yara")]
    ClearYaraRules,
    #[cfg(feature = "yara")]
    RunYaraScan {
        custom_rules_path: Option<PathBuf>,
    },
    #[cfg(feature = "yara")]
    CancelYaraScan,
    NoiseWhitelistChanged,
    ImportNoiseRules,
    ImportIocRules,
    ClearIocRules,
    ExportHandoffBundle,
    ExternalToolsChanged,
    RequestLaunchExternalTool {
        tool_idx: usize,
        target_file: Option<PathBuf>,
    },
}

pub(crate) struct DecodedImagePayload {
    pub color_image: Option<egui::ColorImage>,
    pub meta_line: String,
    pub error: Option<String>,
}

struct CachedImagePreview {
    key: (usize, String),
    texture: Option<egui::TextureHandle>,
    meta_line: String,
    error: Option<String>,
    loading: bool,
}

type ArtifactCacheIdentity = (usize, usize, usize, usize, usize);

struct ArtifactSearchMeta {
    filename_lower: String,
    detected_mime_lower: String,
    declared_mime_lower: String,
    sha256_lower: String,
    ioc_hit: bool,
}

struct ArtifactMetaCache {
    identity: ArtifactCacheIdentity,
    metas: Vec<ArtifactSearchMeta>,
}

struct ArtifactFilterCache {
    identity: ArtifactCacheIdentity,
    search: String,
    filter: ArtifactFilter,
    risk_only: bool,
    visible: Vec<usize>,
}

struct HttpTreeCacheKey {
    path_ptr: usize,
    path_len: usize,
    txn_ptr: usize,
    txn_len: usize,
    web_ptr: usize,
    web_len: usize,
    shell_ptr: usize,
    shell_len: usize,
    artifacts_ptr: usize,
    artifacts_len: usize,
    streams_ptr: usize,
    streams_len: usize,
    hide_404: bool,
    fold_static: bool,
    http_search: String,
    whitelist: NoiseWhitelistConfig,
}

struct CachedHttpTreeRow {
    path_idx: usize,
    decision: NoiseDecision,
    has_safety_exemption: bool,
    filter_expr: String,
}

struct HttpTreeCache {
    key: HttpTreeCacheKey,
    rows: Vec<CachedHttpTreeRow>,
    suppressed_cnt: usize,
    exempt_cnt: usize,
}

pub struct WorkbenchState {
    pub sub_tab: WorkbenchSubTab,
    pub artifact_filter: ArtifactFilter,
    pub risk_only: bool,
    pub artifact_search: String,
    pub selected_artifact_idx: Option<usize>,
    pub preview_mode: PreviewMode,
    pub preview_hex_offset: usize,
    cached_image: Option<CachedImagePreview>,
    image_decode_inflight: Option<(usize, String)>,
    cached_text: Option<((usize, String), TextPreview)>,
    cached_hex: Option<((usize, String, usize), String)>,
    cached_pe: Option<((usize, String), Option<PePreview>)>,
    artifact_meta_cache: Option<ArtifactMetaCache>,
    artifact_filter_cache: Option<ArtifactFilterCache>,
    http_tree_cache: Option<HttpTreeCache>,
    selected_artifact_sha: Option<String>,
    last_artifacts_sig: Option<(usize, usize)>,
    yara_match_sha: HashMap<usize, String>,
    pub export_preserve_name: bool,
    pub confirm_clean_quarantine: Option<(usize, u64)>, // (managed_file_count, total_bytes)
    pub status_msg: Option<(String, bool)>,             // (message, is_error)

    #[cfg(feature = "yara")]
    pub yara_rule_path: Option<PathBuf>,
    pub yara_matches: HashMap<usize, Vec<YaraMatch>>,
    pub yara_scanning: bool,
    pub yara_status: Option<(String, bool)>,

    pub hide_404: bool,
    pub fold_static: bool,
    pub http_search: String,
    pub noise_editor_open: bool,
    pub noise_domains_input: String,
    pub noise_cidrs_input: String,
    pub noise_prefixes_input: String,
    pub noise_ja3_input: String,
    pub noise_inputs_synced: bool,

    pub clue_regex_input: String,
    pub clues_is_regex: bool,

    pub bookmarks: Vec<Bookmark>,

    pub handoff_exporting: bool,
    pub ext_tools_editor_open: bool,
    pub ext_tool_name_input: String,
    pub ext_tool_exe_input: String,
    pub ext_tool_args_input: String,
}

impl Default for WorkbenchState {
    fn default() -> Self {
        Self {
            sub_tab: WorkbenchSubTab::Artifacts,
            artifact_filter: ArtifactFilter::All,
            risk_only: false,
            artifact_search: String::new(),
            selected_artifact_idx: None,
            preview_mode: PreviewMode::Hex,
            preview_hex_offset: 0,
            cached_image: None,
            image_decode_inflight: None,
            cached_text: None,
            cached_hex: None,
            cached_pe: None,
            artifact_meta_cache: None,
            artifact_filter_cache: None,
            http_tree_cache: None,
            selected_artifact_sha: None,
            last_artifacts_sig: None,
            yara_match_sha: HashMap::new(),
            export_preserve_name: false,
            confirm_clean_quarantine: None,
            status_msg: None,
            #[cfg(feature = "yara")]
            yara_rule_path: None,
            yara_matches: HashMap::new(),
            yara_scanning: false,
            yara_status: None,
            hide_404: false,
            fold_static: false,
            http_search: String::new(),
            noise_editor_open: false,
            noise_domains_input: String::new(),
            noise_cidrs_input: String::new(),
            noise_prefixes_input: String::new(),
            noise_ja3_input: String::new(),
            noise_inputs_synced: false,
            clue_regex_input: String::new(),
            clues_is_regex: false,
            bookmarks: Vec::new(),
            handoff_exporting: false,
            ext_tools_editor_open: false,
            ext_tool_name_input: String::new(),
            ext_tool_exe_input: String::new(),
            ext_tool_args_input: String::new(),
        }
    }
}

impl WorkbenchState {
    /// Clear all per-capture selection, preview textures, bookmarks, and YARA state.
    pub fn reset_for_new_capture(&mut self) {
        self.selected_artifact_idx = None;
        self.selected_artifact_sha = None;
        self.preview_hex_offset = 0;
        self.cached_image = None;
        self.image_decode_inflight = None;
        self.cached_text = None;
        self.cached_hex = None;
        self.cached_pe = None;
        self.artifact_meta_cache = None;
        self.artifact_filter_cache = None;
        self.http_tree_cache = None;
        self.last_artifacts_sig = None;
        self.confirm_clean_quarantine = None;
        self.status_msg = None;
        self.yara_matches.clear();
        self.yara_match_sha.clear();
        self.yara_scanning = false;
        self.yara_status = None;
        self.bookmarks.clear();
    }

    #[cfg(test)]
    pub fn has_cached_image(&self) -> bool {
        self.cached_image.is_some()
    }

    pub(crate) fn apply_decoded_image(
        &mut self,
        ctx: &egui::Context,
        key: (usize, String),
        payload: DecodedImagePayload,
    ) {
        if self.image_decode_inflight.as_ref() == Some(&key) {
            self.image_decode_inflight = None;
        }
        if self.cached_image.as_ref().is_none_or(|c| c.key != key) {
            return;
        }
        let texture = payload.color_image.map(|color_img| {
            ctx.load_texture(
                format!("fw_artifact_img_{}", key.0),
                color_img,
                egui::TextureOptions::LINEAR,
            )
        });
        self.cached_image = Some(CachedImagePreview {
            key,
            texture,
            meta_line: payload.meta_line,
            error: payload.error,
            loading: false,
        });
    }

    fn clear_preview_cache(&mut self) {
        self.cached_image = None;
        self.cached_text = None;
        self.cached_hex = None;
        self.cached_pe = None;
        self.preview_hex_offset = 0;
    }

    fn reconcile_artifacts(&mut self, artifacts: &[ExtractedArtifact]) {
        let sig = (artifacts.as_ptr() as usize, artifacts.len());
        if self.last_artifacts_sig != Some(sig) {
            let had_previous = self.last_artifacts_sig.is_some();
            self.last_artifacts_sig = Some(sig);
            if had_previous {
                let old_matches = std::mem::take(&mut self.yara_matches);
                let old_sha = std::mem::take(&mut self.yara_match_sha);
                let mut remapped_matches = HashMap::new();
                let mut remapped_sha = HashMap::new();
                for (old_id, matches) in old_matches {
                    if let Some(sha) = old_sha.get(&old_id)
                        && let Some(art) = artifacts.iter().find(|a| &a.sha256 == sha)
                    {
                        remapped_matches.entry(art.id).or_insert(matches);
                        remapped_sha.insert(art.id, sha.clone());
                    }
                }
                self.yara_matches = remapped_matches;
                self.yara_match_sha = remapped_sha;
                self.artifact_meta_cache = None;
                self.artifact_filter_cache = None;
                self.http_tree_cache = None;
                self.clear_preview_cache();
            }
        }

        let selected_sha = self.selected_artifact_sha.clone();
        if let Some(idx) = self.selected_artifact_idx {
            let current_sha = artifacts.get(idx).map(|a| a.sha256.as_str());
            match (selected_sha.as_deref(), current_sha) {
                (Some(sha), Some(cur)) if sha == cur => {}
                (Some(sha), _) => {
                    if let Some(new_idx) = artifacts.iter().position(|a| a.sha256 == sha) {
                        self.selected_artifact_idx = Some(new_idx);
                    } else {
                        self.selected_artifact_idx = None;
                        self.selected_artifact_sha = None;
                    }
                    self.clear_preview_cache();
                }
                (None, Some(cur)) => {
                    self.selected_artifact_sha = Some(cur.to_string());
                }
                (None, None) => {
                    self.selected_artifact_idx = None;
                    self.clear_preview_cache();
                }
            }
        } else if self.selected_artifact_sha.take().is_some() {
            self.clear_preview_cache();
        }

        if !self.yara_matches.is_empty() {
            self.yara_match_sha
                .retain(|id, _| self.yara_matches.contains_key(id));
            let missing: Vec<usize> = self
                .yara_matches
                .keys()
                .copied()
                .filter(|id| !self.yara_match_sha.contains_key(id))
                .collect();
            for id in missing {
                if let Some(art) = artifacts.iter().find(|a| a.id == id) {
                    self.yara_match_sha.insert(id, art.sha256.clone());
                } else {
                    self.yara_matches.remove(&id);
                }
            }
        } else if !self.yara_match_sha.is_empty() {
            self.yara_match_sha.clear();
        }
    }

    fn ensure_artifact_caches(
        &mut self,
        artifacts: &[ExtractedArtifact],
        ioc_report: Option<&IocMatchReport>,
    ) {
        let (ioc_ptr, matched_ptr, matched_len) = match ioc_report {
            Some(report) => (
                report as *const IocMatchReport as usize,
                report.matched_artifact_sha256s.as_ptr() as usize,
                report.matched_artifact_sha256s.len(),
            ),
            None => (0, 0, 0),
        };
        let identity: ArtifactCacheIdentity = (
            artifacts.as_ptr() as usize,
            artifacts.len(),
            ioc_ptr,
            matched_ptr,
            matched_len,
        );
        if self
            .artifact_meta_cache
            .as_ref()
            .is_none_or(|cache| cache.identity != identity)
        {
            let matched: Option<HashSet<String>> = ioc_report.map(|report| {
                report
                    .matched_artifact_sha256s
                    .iter()
                    .map(|sha| sha.to_ascii_lowercase())
                    .collect()
            });
            let metas = artifacts
                .iter()
                .map(|a| {
                    let sha256_lower = a.sha256.to_ascii_lowercase();
                    let ioc_hit = !sha256_lower.is_empty()
                        && matched
                            .as_ref()
                            .is_some_and(|set| set.contains(&sha256_lower));
                    ArtifactSearchMeta {
                        filename_lower: a.filename.to_ascii_lowercase(),
                        detected_mime_lower: a.detected_mime.to_ascii_lowercase(),
                        declared_mime_lower: a.declared_mime.to_ascii_lowercase(),
                        sha256_lower,
                        ioc_hit,
                    }
                })
                .collect();
            self.artifact_meta_cache = Some(ArtifactMetaCache { identity, metas });
            self.artifact_filter_cache = None;
        }

        let filter_stale = match &self.artifact_filter_cache {
            Some(cache) => {
                cache.identity != identity
                    || cache.search != self.artifact_search
                    || cache.filter != self.artifact_filter
                    || cache.risk_only != self.risk_only
            }
            None => true,
        };
        if filter_stale {
            let needle = self.artifact_search.trim().to_ascii_lowercase();
            let visible = if let Some(meta_cache) = &self.artifact_meta_cache {
                artifacts
                    .iter()
                    .enumerate()
                    .filter_map(|(idx, a)| {
                        let meta = meta_cache.metas.get(idx)?;
                        let src_ok = match self.artifact_filter {
                            ArtifactFilter::All => true,
                            ArtifactFilter::HttpResp => a.source == ArtifactSource::HttpResponse,
                            ArtifactFilter::Upload => a.source == ArtifactSource::HttpUpload,
                            ArtifactFilter::Ftp => a.source == ArtifactSource::FtpData,
                            ArtifactFilter::Smtp => a.source == ArtifactSource::SmtpAttachment,
                            ArtifactFilter::Obex => a.source == ArtifactSource::BluetoothObex,
                            ArtifactFilter::Carved => a.source == ArtifactSource::CarvedPolyglot,
                        };
                        let risk_ok = !self.risk_only || !a.risks.is_empty() || meta.ioc_hit;
                        let text_ok = needle.is_empty()
                            || meta.filename_lower.contains(&needle)
                            || meta.detected_mime_lower.contains(&needle)
                            || meta.declared_mime_lower.contains(&needle)
                            || meta.sha256_lower.contains(&needle);
                        (src_ok && risk_ok && text_ok).then_some(idx)
                    })
                    .collect()
            } else {
                Vec::new()
            };
            self.artifact_filter_cache = Some(ArtifactFilterCache {
                identity,
                search: self.artifact_search.clone(),
                filter: self.artifact_filter,
                risk_only: self.risk_only,
                visible,
            });
        }
    }
}

pub(crate) fn is_quarantine_managed_file(name: &str) -> bool {
    if let Some(stem) = name.strip_suffix(".bin") {
        return stem.len() == 64 && stem.bytes().all(|b| b.is_ascii_hexdigit());
    }
    if let Some((prefix, _pid)) = name.split_once(".tmp.") {
        return prefix.len() == 64 && prefix.bytes().all(|b| b.is_ascii_hexdigit());
    }
    false
}

/// Validate the default quarantine directory for cleanup.
/// Returns `Ok(true)` for an existing real directory, `Ok(false)` when absent.
fn check_quarantine_dir(qdir: &std::path::Path) -> Result<bool, String> {
    futilewire_core::fs_safe::validate_ancestors_real_dirs(qdir, "隔离目录")
        .map_err(|e| format!("隔离目录校验失败：{e}"))?;
    match std::fs::symlink_metadata(qdir) {
        Ok(meta) => {
            if futilewire_core::fs_safe::is_symlink_or_reparse(&meta) || !meta.file_type().is_dir()
            {
                Err(format!(
                    "安全拒绝：隔离目录是符号链接、重解析点或非目录：{}",
                    sanitize_terminal_inline(&qdir.display().to_string())
                ))
            } else {
                Ok(true)
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(format!("读取隔离目录元数据失败：{err}")),
    }
}

fn escape_filter_string(input: &str) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                let code = c as u32;
                if code <= 0x7f {
                    let _ = write!(out, "\\x{code:02x}");
                } else {
                    let _ = write!(out, "\\u{code:04x}");
                }
            }
            c => out.push(c),
        }
    }
    out
}

pub(crate) fn decode_bounded_image(data: &[u8]) -> DecodedImagePayload {
    let Some(meta) = inspect_image_metadata(data) else {
        return DecodedImagePayload {
            color_image: None,
            meta_line: String::new(),
            error: Some("未识别为 PNG / JPEG / GIF / BMP / WebP 图片或头信息已损坏".to_string()),
        };
    };
    let meta_line = format!(
        "{} · {}×{} px · {}",
        meta.format,
        meta.width,
        meta.height,
        fmt_bytes(meta.byte_len)
    );
    if !meta.within_limits {
        return DecodedImagePayload {
            color_image: None,
            meta_line,
            error: meta.reject_reason,
        };
    }
    if data.len() > MAX_PREVIEW_IMAGE_BYTES {
        return DecodedImagePayload {
            color_image: None,
            meta_line,
            error: Some(format!("超过图片预览体积上限 {MAX_PREVIEW_IMAGE_BYTES} B")),
        };
    }
    let fmt = match meta.format.as_str() {
        "PNG" => image::ImageFormat::Png,
        "JPEG" => image::ImageFormat::Jpeg,
        "GIF" => image::ImageFormat::Gif,
        "BMP" => image::ImageFormat::Bmp,
        "WEBP" => image::ImageFormat::WebP,
        _ => {
            return DecodedImagePayload {
                color_image: None,
                meta_line,
                error: Some("不支持的图片格式".to_string()),
            };
        }
    };
    let mut reader = image::ImageReader::with_format(std::io::Cursor::new(data), fmt);
    let mut limits = image::Limits::default();
    limits.max_image_width = Some(MAX_PREVIEW_IMAGE_DIM);
    limits.max_image_height = Some(MAX_PREVIEW_IMAGE_DIM);
    let max_alloc = MAX_PREVIEW_IMAGE_PIXELS
        .saturating_mul(4)
        .saturating_add(1024 * 1024);
    limits.max_alloc = Some(max_alloc);
    reader.limits(limits);
    match reader.decode() {
        Ok(img) => {
            let rgba = img.to_rgba8();
            let w = rgba.width() as usize;
            let h = rgba.height() as usize;
            if w == 0 || h == 0 || (w as u64).saturating_mul(h as u64) > MAX_PREVIEW_IMAGE_PIXELS {
                return DecodedImagePayload {
                    color_image: None,
                    meta_line,
                    error: Some("解码后图片尺寸超出安全上限".to_string()),
                };
            }
            let color_img = egui::ColorImage::from_rgba_unmultiplied([w, h], rgba.as_raw());
            DecodedImagePayload {
                color_image: Some(color_img),
                meta_line,
                error: None,
            }
        }
        Err(e) => DecodedImagePayload {
            color_image: None,
            meta_line,
            error: Some(format!("图片安全解码失败：{e}")),
        },
    }
}

fn fmt_bytes(bytes: usize) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = 1024.0 * 1024.0;
    let b = bytes as f64;
    if b >= MB {
        format!("{:.2} MB", b / MB)
    } else if b >= KB {
        format!("{:.1} KB", b / KB)
    } else {
        format!("{bytes} B")
    }
}

fn source_label(src: ArtifactSource) -> &'static str {
    match src {
        ArtifactSource::HttpResponse => "HTTP响应",
        ArtifactSource::HttpUpload => "HTTP上传",
        ArtifactSource::FtpData => "FTP文件",
        ArtifactSource::SmtpAttachment => "SMTP附件",
        ArtifactSource::CarvedPolyglot => "夹带剥离",
        ArtifactSource::BluetoothObex => "蓝牙OBEX",
    }
}

fn risk_label(r: ArtifactRisk) -> &'static str {
    match r {
        ArtifactRisk::ExtMismatch => "假后缀",
        ArtifactRisk::PolyglotTail => "图种夹带",
        ArtifactRisk::EmbeddedMagic => "内嵌魔数",
        ArtifactRisk::Executable => "可执行",
        ArtifactRisk::HighEntropy => "高熵",
    }
}

fn card_frame(t: &ThemeTokens) -> Frame {
    Frame::new()
        .fill(t.bg_panel)
        .stroke(Stroke::new(1.0, t.border))
        .corner_radius(CornerRadius::same(8))
        .shadow(t.shadow_card)
        .inner_margin(Margin::symmetric(12, 10))
}

#[allow(clippy::too_many_arguments)]
pub fn show_workbench(
    ui: &mut Ui,
    t: &ThemeTokens,
    cap: &CaptureIndex,
    evidence_capture_path: &std::path::Path,
    artifacts: &[ExtractedArtifact],
    http_paths: &[HttpPathNode],
    http_txns: &[HttpTransaction],
    web_findings: &[WebFinding],
    webshell_findings: &[WebshellFinding],
    noise_whitelist: &mut NoiseWhitelistConfig,
    external_tools: &mut Vec<ExternalToolConfig>,
    ioc_report: Option<&IocMatchReport>,
    last_handoff_dir: Option<&std::path::Path>,
    handoff_redact: &mut bool,
    clues: &[ClueHit],
    scanning: bool,
    state: &mut WorkbenchState,
) -> Option<WorkbenchAction> {
    let mut action = None;

    // Sub-tab switcher header
    card_frame(t).show(ui, |ui| {
        ui.horizontal(|ui| {
            ui.selectable_value(
                &mut state.sub_tab,
                WorkbenchSubTab::Artifacts,
                format!("提取文件 ({})", artifacts.len()),
            );
            ui.selectable_value(
                &mut state.sub_tab,
                WorkbenchSubTab::HttpTree,
                format!("HTTP 路径树 ({})", http_paths.len()),
            );
            ui.selectable_value(
                &mut state.sub_tab,
                WorkbenchSubTab::Clues,
                format!("全局线索 ({})", clues.len()),
            );
            ui.selectable_value(
                &mut state.sub_tab,
                WorkbenchSubTab::Bookmarks,
                format!("书签与批注 ({})", state.bookmarks.len()),
            );

            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if scanning {
                    if ui.small_button("取消").clicked() {
                        action = Some(WorkbenchAction::CancelScan);
                    }
                    ui.label(RichText::new("分析中...").small().color(t.warn));
                    ui.spinner();
                } else if ui.small_button("重新扫描").clicked() {
                    action = Some(WorkbenchAction::RescanArtifacts);
                }
            });
        });

        if let Some((msg, is_err)) = state.status_msg.clone() {
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(msg)
                        .size(11.5)
                        .color(if is_err { t.err } else { t.ok }),
                );
                if ui.small_button("清除").clicked() {
                    state.status_msg = None;
                }
            });
        }
    });

    ui.add_space(8.0);

    match state.sub_tab {
        WorkbenchSubTab::Artifacts => {
            action = show_artifacts_tab(
                ui,
                t,
                cap,
                evidence_capture_path,
                artifacts,
                external_tools,
                ioc_report,
                last_handoff_dir,
                handoff_redact,
                state,
            )
            .or(action);
        }
        WorkbenchSubTab::HttpTree => {
            action = show_http_tree_tab(
                ui,
                t,
                cap,
                http_paths,
                http_txns,
                artifacts,
                web_findings,
                webshell_findings,
                noise_whitelist,
                state,
            )
            .or(action);
        }
        WorkbenchSubTab::Clues => {
            action = show_clues_tab(ui, t, cap, clues, state).or(action);
        }
        WorkbenchSubTab::Bookmarks => {
            action = show_bookmarks_tab(ui, t, cap, state).or(action);
        }
    }

    action
}

fn format_stream_ord(cap: &CaptureIndex, stream_id: u32) -> u32 {
    cap.proto_stream_ord_for(stream_id).unwrap_or(stream_id)
}

#[allow(clippy::too_many_arguments)]
fn show_artifacts_tab(
    ui: &mut Ui,
    t: &ThemeTokens,
    cap: &CaptureIndex,
    evidence_capture_path: &std::path::Path,
    artifacts: &[ExtractedArtifact],
    external_tools: &mut Vec<ExternalToolConfig>,
    ioc_report: Option<&IocMatchReport>,
    last_handoff_dir: Option<&std::path::Path>,
    handoff_redact: &mut bool,
    state: &mut WorkbenchState,
) -> Option<WorkbenchAction> {
    let capture_path = evidence_capture_path;
    let mut action = None;
    let mut image_request_emitted = false;
    state.reconcile_artifacts(artifacts);

    // Filter + export toolbar
    card_frame(t).show(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            for (val, label) in [
                (ArtifactFilter::All, "全部"),
                (ArtifactFilter::HttpResp, "HTTP响应"),
                (ArtifactFilter::Upload, "上传"),
                (ArtifactFilter::Ftp, "FTP"),
                (ArtifactFilter::Smtp, "SMTP"),
                (ArtifactFilter::Obex, "蓝牙OBEX"),
                (ArtifactFilter::Carved, "夹带剥离"),
            ] {
                ui.selectable_value(&mut state.artifact_filter, val, label);
            }
            ui.separator();
            ui.checkbox(&mut state.risk_only, "仅看有风险");
            ui.add(
                egui::TextEdit::singleline(&mut state.artifact_search)
                    .hint_text("搜文件名 / MIME / SHA...")
                    .desired_width(160.0),
            );

            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui
                    .add_enabled(
                        !artifacts.is_empty(),
                        egui::Button::new(RichText::new("全部导出...").size(12.0)),
                    )
                    .clicked()
                    && let Some(dir) = rfd::FileDialog::new().pick_folder()
                {
                    if futilewire_core::extract::try_is_inside_capture_tree(capture_path, &dir)
                        .unwrap_or(true)
                    {
                        state.status_msg = Some((
                            "安全拒绝：禁止将文件导出至原始抓包目录或其子目录内".to_string(),
                            true,
                        ));
                    } else {
                        let preserve = state.export_preserve_name;
                        let mut ok_cnt = 0usize;
                        let mut skipped_cnt = 0usize;
                        let mut err_cnt = 0usize;
                        let mut dangerous_cnt = 0usize;
                        for a in artifacts.iter() {
                            if a.truncated && a.data.is_empty() {
                                skipped_cnt += 1;
                                continue;
                            }
                            if preserve && is_dangerous_extension(&a.filename) {
                                dangerous_cnt += 1;
                            }
                            match futilewire_core::export_artifact_checked(
                                a,
                                &dir,
                                Some(capture_path),
                                preserve,
                            ) {
                                Ok(_) => ok_cnt += 1,
                                Err(_) => err_cnt += 1,
                            }
                        }
                        let skip_suffix = if skipped_cnt > 0 {
                            format!("，跳过 {skipped_cnt} 个预算未保留正文")
                        } else {
                            String::new()
                        };
                        let warn_suffix = if dangerous_cnt > 0 {
                            format!("（提醒：{dangerous_cnt} 个文件保留了潜在危险后缀）")
                        } else {
                            String::new()
                        };
                        state.status_msg = Some((
                            format!("批量导出完成：成功 {ok_cnt} 个{skip_suffix}，失败 {err_cnt} 个 → {}{warn_suffix}", dir.display()),
                            err_cnt > 0 || dangerous_cnt > 0,
                        ));
                    }
                }

                if let Some(sel) = state.selected_artifact_idx
                    && let Some(art) = artifacts.get(sel)
                    && ui
                        .add(
                            egui::Button::new(
                                RichText::new("导出选中文件...").color(t.primary_text).size(12.0),
                            )
                            .fill(t.primary)
                            .stroke(Stroke::NONE),
                        )
                        .clicked()
                    && let Some(dir) = rfd::FileDialog::new().pick_folder()
                {
                    if futilewire_core::extract::try_is_inside_capture_tree(capture_path, &dir)
                        .unwrap_or(true)
                    {
                        state.status_msg = Some((
                            "安全拒绝：禁止将文件导出至原始抓包目录或其子目录内".to_string(),
                            true,
                        ));
                    } else {
                        let preserve = state.export_preserve_name;
                        let dangerous = preserve && is_dangerous_extension(&art.filename);
                        match futilewire_core::export_artifact_checked(
                            art,
                            &dir,
                            Some(capture_path),
                            preserve,
                        ) {
                            Ok(path) => {
                                let warn = if dangerous {
                                    "（警告：已按用户选择保留潜在危险后缀）"
                                } else {
                                    ""
                                };
                                state.status_msg = Some((
                                    format!("已导出：{}{warn}", path.display()),
                                    dangerous,
                                ));
                            }
                            Err(e) => {
                                state.status_msg = Some((format!("导出失败：{e}"), true));
                            }
                        }
                    }
                }

                ui.checkbox(&mut state.export_preserve_name, "保留原名")
                    .on_hover_text("默认导出为 <sha256>.<安全后缀> 防止可执行/脚本落地；勾选后保留原始文件名（危险后缀会提醒）");

                ui.separator();
                #[cfg(feature = "yara")]
                {
                    if state.yara_scanning {
                        if ui.small_button("取消 YARA").clicked() {
                            action = Some(WorkbenchAction::CancelYaraScan);
                        }
                        ui.label(RichText::new("YARA 扫描中...").size(11.0).color(t.warn));
                        ui.spinner();
                    } else {
                        if ui
                            .add_enabled(!artifacts.is_empty(), egui::Button::new("YARA 扫描").small())
                            .clicked()
                        {
                            action = Some(WorkbenchAction::RunYaraScan {
                                custom_rules_path: state.yara_rule_path.clone(),
                            });
                        }
                        if ui.small_button("规则...").clicked() {
                            action = Some(WorkbenchAction::PickYaraRules);
                        }
                        if let Some(ref rp) = state.yara_rule_path {
                            let raw_name = rp
                                .file_name()
                                .and_then(|n| n.to_str())
                                .unwrap_or("rules.yar");
                            let name = sanitize_terminal_inline(raw_name);
                            ui.label(RichText::new(name).size(10.5).color(t.primary));
                            if ui.small_button("清规则").clicked() {
                                action = Some(WorkbenchAction::ClearYaraRules);
                            }
                        }
                    }
                }
                #[cfg(not(feature = "yara"))]
                {
                    ui.label(RichText::new("未启用 yara 特性").size(10.8).color(t.text_muted));
                }
                ui.separator();
                ui.checkbox(handoff_redact, "脱敏导出 (--redact)")
                    .on_hover_text("导出交接包时对 IP/域名/凭据/路径/规则文件名等敏感字段执行确定性脱敏");
                if ui
                    .add_enabled(
                        !state.handoff_exporting,
                        egui::Button::new("导出交接包 (接口 B)").small(),
                    )
                    .on_hover_text("原子导出安全命名 Artifact + handoff_manifest.json + SHA256SUMS.txt")
                    .clicked()
                {
                    action = Some(WorkbenchAction::ExportHandoffBundle);
                }
                if state.handoff_exporting {
                    ui.spinner();
                }
                if ioc_report.is_some() && ui.small_button("清 IOC").clicked() {
                    action = Some(WorkbenchAction::ClearIocRules);
                }
                if ui.small_button("导入 IOC (A)").clicked() {
                    action = Some(WorkbenchAction::ImportIocRules);
                }
                if ui.small_button("外部工具 (C)").clicked() {
                    state.ext_tools_editor_open = !state.ext_tools_editor_open;
                }
                if !external_tools.is_empty() {
                    let selected_quarantine = state
                        .selected_artifact_idx
                        .and_then(|i| artifacts.get(i))
                        .and_then(|art| {
                            let sha_low = art.sha256.to_ascii_lowercase();
                            if sha_low.len() != 64 || !sha_low.bytes().all(|b| b.is_ascii_hexdigit())
                            {
                                return None;
                            }
                            let cand = default_quarantine_dir().join(format!("{sha_low}.bin"));
                            let meta = std::fs::symlink_metadata(&cand).ok()?;
                            (meta.file_type().is_file()
                                && !futilewire_core::fs_safe::is_symlink_or_reparse(&meta))
                                .then_some(cand)
                        });
                    let target_file = selected_quarantine.or_else(|| {
                        last_handoff_dir.map(|d| d.join("handoff_manifest.json"))
                    });
                    let target_hint = match &target_file {
                        Some(p) => format!(
                            "需二次确认；使用独立参数数组执行，不拼接 Shell（{{path}}={}）",
                            sanitize_terminal_inline(&p.display().to_string())
                        ),
                        None => "需二次确认；使用独立参数数组执行，不拼接 Shell（未选隔离工件或交接包）"
                            .to_string(),
                    };
                    for (idx, tool) in external_tools.iter().enumerate() {
                        if ui
                            .small_button(format!("唤起: {}", sanitize_terminal_inline(&tool.name)))
                            .on_hover_text(&target_hint)
                            .clicked()
                        {
                            action = Some(WorkbenchAction::RequestLaunchExternalTool {
                                tool_idx: idx,
                                target_file: target_file.clone(),
                            });
                        }
                    }
                }
            });
        });
        if state.ext_tools_editor_open {
            ui.add_space(4.0);
            ui.separator();
            ui.label(
                RichText::new(
                    "可选外部工具配置（接口 C，默认留空；仅接受绝对路径，唤起前二次确认并使用参数数组）",
                )
                .size(10.8)
                .color(t.text_muted),
            );
            if let Some(hd) = last_handoff_dir {
                ui.label(
                    RichText::new(format!("当前交接目录：{}", hd.display()))
                        .size(10.5)
                        .color(t.text_secondary),
                );
            }
            let mut remove_idx = None;
            for (idx, tool) in external_tools.iter().enumerate() {
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new(format!(
                            "{} -> {} {:?}",
                            sanitize_terminal_inline(&tool.name),
                            sanitize_terminal_inline(&tool.exe_path),
                            tool.args_template
                        ))
                        .monospace()
                        .size(10.5),
                    );
                    if ui.small_button("删除").clicked() {
                        remove_idx = Some(idx);
                    }
                });
            }
            if let Some(idx) = remove_idx {
                external_tools.remove(idx);
                action = Some(WorkbenchAction::ExternalToolsChanged);
            }
            ui.horizontal_wrapped(|ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut state.ext_tool_name_input)
                        .hint_text("名称")
                        .desired_width(100.0),
                );
                ui.add(
                    egui::TextEdit::singleline(&mut state.ext_tool_exe_input)
                        .hint_text("绝对可执行路径")
                        .desired_width(220.0),
                );
                ui.add(
                    egui::TextEdit::singleline(&mut state.ext_tool_args_input)
                        .hint_text("参数（逗号分隔，支持 {handoff_dir} / {path}）")
                        .desired_width(240.0),
                );
                if ui
                    .add_enabled(
                        external_tools.len() < MAX_EXTERNAL_TOOLS,
                        egui::Button::new("添加").small(),
                    )
                    .clicked()
                {
                    let raw_args: Vec<String> = state
                        .ext_tool_args_input
                        .split(',')
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .collect();
                    let name_in = state.ext_tool_name_input.trim();
                    let exe_in = state.ext_tool_exe_input.trim();
                    if name_in.is_empty() || exe_in.is_empty() {
                        state.status_msg = Some((
                            "添加失败：名称与可执行路径不能为空".to_string(),
                            true,
                        ));
                    } else if !std::path::Path::new(exe_in).is_absolute() {
                        state.status_msg = Some((
                            "添加失败：外部工具路径必须是绝对路径".to_string(),
                            true,
                        ));
                    } else if name_in.chars().any(|c| c.is_control())
                        || exe_in.chars().any(|c| c.is_control())
                        || raw_args
                            .iter()
                            .any(|a| a.chars().any(|c| c.is_control()) || a.len() > futilewire_core::MAX_EXTERNAL_TOOL_STR_LEN)
                    {
                        state.status_msg = Some((
                            "添加失败：名称、路径或参数包含控制字符或超过长度上限".to_string(),
                            true,
                        ));
                    } else if raw_args.len() > futilewire_core::MAX_EXTERNAL_TOOL_ARGS {
                        state.status_msg = Some((
                            format!(
                                "添加失败：参数数量超过上限 {}",
                                futilewire_core::MAX_EXTERNAL_TOOL_ARGS
                            ),
                            true,
                        ));
                    } else {
                        let next = ExternalToolConfig {
                            name: name_in.to_string(),
                            exe_path: exe_in.to_string(),
                            args_template: raw_args,
                        };
                        let mut merged = external_tools.clone();
                        merged.push(next);
                        let normalized = normalize_external_tools(&merged);
                        if normalized.len() > external_tools.len() {
                            *external_tools = normalized;
                            state.ext_tool_name_input.clear();
                            state.ext_tool_exe_input.clear();
                            state.ext_tool_args_input.clear();
                            action = Some(WorkbenchAction::ExternalToolsChanged);
                        } else {
                            state.status_msg = Some((
                                "添加失败：外部工具配置未通过校验或已达数量上限".to_string(),
                                true,
                            ));
                        }
                    }
                }
            });
        }
        if let Some((ref msg, is_err)) = state.yara_status {
            ui.add_space(3.0);
            ui.label(
                RichText::new(msg)
                    .size(11.0)
                    .color(if is_err { t.err } else { t.ok }),
            );
        }
    });

    ui.add_space(8.0);

    state.ensure_artifact_caches(artifacts, ioc_report);
    let visible_len = state
        .artifact_filter_cache
        .as_ref()
        .map_or(0, |cache| cache.visible.len());

    if visible_len == 0 {
        card_frame(t).show(ui, |ui| {
            ui.label(
                RichText::new("当前筛选下没有提取到文件（支持自动提取 HTTP 响应/图片/上传、FTP 文件与 SMTP 附件）。")
                    .color(t.text_muted),
            );
        });
        return action;
    }

    let avail_h = ui.available_height();
    let table_h = (avail_h * 0.54).clamp(160.0, 420.0);

    card_frame(t).show(ui, |ui| {
        ui.set_height(table_h);
        TableBuilder::new(ui)
            .id_salt("artifacts_table")
            .striped(true)
            .resizable(true)
            .column(Column::initial(42.0).at_least(36.0))
            .column(Column::initial(74.0).at_least(58.0))
            .column(Column::initial(50.0).at_least(40.0))
            .column(Column::initial(190.0).at_least(110.0))
            .column(Column::initial(125.0).at_least(80.0))
            .column(Column::initial(125.0).at_least(80.0))
            .column(Column::initial(74.0).at_least(56.0))
            .column(Column::initial(52.0).at_least(40.0))
            .column(Column::remainder().at_least(140.0))
            .header(24.0, |mut h| {
                for name in [
                    "#",
                    "来源",
                    "流",
                    "文件名",
                    "声明类型",
                    "真实魔数",
                    "大小",
                    "熵",
                    "风险标记",
                ] {
                    h.col(|ui| {
                        ui.label(RichText::new(name).size(11.3).strong().color(t.text_muted));
                    });
                }
            })
            .body(|body| {
                body.rows(23.0, visible_len, |mut row| {
                    let Some(&real_idx) = state
                        .artifact_filter_cache
                        .as_ref()
                        .and_then(|cache| cache.visible.get(row.index()))
                    else {
                        return;
                    };
                    let a = &artifacts[real_idx];
                    let selected = state.selected_artifact_idx == Some(real_idx);
                    row.set_selected(selected);

                    let mut clicked = false;
                    row.col(|ui| {
                        clicked |= ui
                            .add(
                                egui::Label::new(
                                    RichText::new(a.id.to_string()).monospace().size(11.2),
                                )
                                .sense(egui::Sense::click()),
                            )
                            .clicked();
                    });
                    row.col(|ui| {
                        clicked |= ui
                            .add(
                                egui::Label::new(
                                    RichText::new(source_label(a.source))
                                        .size(11.2)
                                        .color(t.primary),
                                )
                                .sense(egui::Sense::click()),
                            )
                            .clicked();
                    });
                    row.col(|ui| {
                        let ord = format_stream_ord(cap, a.stream_id);
                        if ui
                            .link(RichText::new(format!("#{ord}")).monospace().size(11.2))
                            .clicked()
                        {
                            action = Some(WorkbenchAction::FollowStream(a.stream_id));
                        }
                    });
                    row.col(|ui| {
                        clicked |= ui
                            .add(
                                egui::Label::new(RichText::new(&a.filename).size(11.5))
                                    .truncate()
                                    .sense(egui::Sense::click()),
                            )
                            .clicked();
                    });
                    row.col(|ui| {
                        clicked |= ui
                            .add(
                                egui::Label::new(
                                    RichText::new(&a.declared_mime)
                                        .monospace()
                                        .size(10.8)
                                        .color(t.text_secondary),
                                )
                                .truncate()
                                .sense(egui::Sense::click()),
                            )
                            .clicked();
                    });
                    row.col(|ui| {
                        let mismatch = a.risks.contains(&ArtifactRisk::ExtMismatch);
                        clicked |= ui
                            .add(
                                egui::Label::new(
                                    RichText::new(if a.detected_mime.is_empty() {
                                        "未知"
                                    } else {
                                        &a.detected_mime
                                    })
                                    .monospace()
                                    .size(10.8)
                                    .color(if mismatch {
                                        t.err
                                    } else {
                                        t.ok
                                    }),
                                )
                                .truncate()
                                .sense(egui::Sense::click()),
                            )
                            .clicked();
                    });
                    row.col(|ui| {
                        let size_label = if a.truncated {
                            format!("{}*", fmt_bytes(a.size))
                        } else {
                            fmt_bytes(a.size)
                        };
                        clicked |= ui
                            .add(
                                egui::Label::new(
                                    RichText::new(size_label)
                                        .monospace()
                                        .size(11.2)
                                        .color(if a.truncated { t.warn } else { t.text_primary }),
                                )
                                .sense(egui::Sense::click()),
                            )
                            .clicked();
                    });
                    row.col(|ui| {
                        let ec = if a.entropy > 7.4 {
                            t.warn
                        } else {
                            t.text_secondary
                        };
                        clicked |= ui
                            .add(
                                egui::Label::new(
                                    RichText::new(format!("{:.2}", a.entropy))
                                        .monospace()
                                        .size(11.2)
                                        .color(ec),
                                )
                                .sense(egui::Sense::click()),
                            )
                            .clicked();
                    });
                    row.col(|ui| {
                        let ioc_hit = state
                            .artifact_meta_cache
                            .as_ref()
                            .and_then(|cache| cache.metas.get(real_idx))
                            .is_some_and(|meta| meta.ioc_hit);
                        if a.risks.is_empty() && !ioc_hit {
                            clicked |= ui
                                .add(
                                    egui::Label::new(
                                        RichText::new("正常").size(11.0).color(t.text_muted),
                                    )
                                    .sense(egui::Sense::click()),
                                )
                                .clicked();
                        } else {
                            ui.horizontal(|ui| {
                                ui.spacing_mut().item_spacing.x = 4.0;
                                if ioc_hit {
                                    Frame::new()
                                        .fill(Color32::from_rgba_unmultiplied(
                                            t.err.r(),
                                            t.err.g(),
                                            t.err.b(),
                                            36,
                                        ))
                                        .corner_radius(CornerRadius::same(4))
                                        .inner_margin(Margin::symmetric(5, 1))
                                        .show(ui, |ui| {
                                            ui.label(
                                                RichText::new("IOC命中")
                                                    .size(10.5)
                                                    .strong()
                                                    .color(t.err),
                                            );
                                        });
                                }
                                for r in &a.risks {
                                    let c = match r {
                                        ArtifactRisk::ExtMismatch | ArtifactRisk::Executable => {
                                            t.err
                                        }
                                        ArtifactRisk::PolyglotTail
                                        | ArtifactRisk::EmbeddedMagic => t.warn,
                                        ArtifactRisk::HighEntropy => t.primary,
                                    };
                                    Frame::new()
                                        .fill(Color32::from_rgba_unmultiplied(
                                            c.r(),
                                            c.g(),
                                            c.b(),
                                            28,
                                        ))
                                        .corner_radius(CornerRadius::same(4))
                                        .inner_margin(Margin::symmetric(5, 1))
                                        .show(ui, |ui| {
                                            ui.label(
                                                RichText::new(risk_label(*r))
                                                    .size(10.5)
                                                    .strong()
                                                    .color(c),
                                            );
                                        });
                                }
                            });
                        }
                    });
                    if clicked && state.selected_artifact_idx != Some(real_idx) {
                        state.selected_artifact_idx = Some(real_idx);
                        state.selected_artifact_sha = Some(a.sha256.clone());
                        state.clear_preview_cache();
                    }
                });
            });
    });

    ui.add_space(8.0);

    // Bottom artifact inspector & actions (borrow without cloning multi-MB `data` every frame!)
    if let Some(sel) = state.selected_artifact_idx
        && sel < artifacts.len()
    {
        let mut carve_clicked = false;
        let mut quarantine_clicked = false;
        let mut open_quarantine_clicked = false;
        let mut clean_quarantine_clicked = false;
        {
            let art = &artifacts[sel];
            card_frame(t).show(ui, |ui| {
                ui.vertical(|ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui.label(
                            RichText::new(&art.filename)
                                .strong()
                                .size(13.5)
                                .color(t.text_primary),
                        );
                        ui.label(
                            RichText::new(format!("({})", fmt_bytes(art.size)))
                                .size(12.0)
                                .color(t.text_muted),
                        );
                        if art.truncated {
                            ui.label(RichText::new("[已截断]").size(11.5).strong().color(t.warn));
                        }
                        let ord = format_stream_ord(cap, art.stream_id);
                        if ui.small_button(format!("追踪流 #{ord}")).clicked() {
                            action = Some(WorkbenchAction::FollowStream(art.stream_id));
                        }
                        if ui.small_button("写入只读隔离区").clicked() {
                            quarantine_clicked = true;
                        }
                        if ui.small_button("打开隔离区").clicked() {
                            open_quarantine_clicked = true;
                        }
                        if ui.small_button("清理隔离区").clicked() {
                            clean_quarantine_clicked = true;
                        }
                        if let Some((cnt, total_bytes)) = state.confirm_clean_quarantine {
                            ui.label(
                                RichText::new(format!(
                                    "确认清理 {cnt} 个隔离文件（{}）？",
                                    fmt_bytes(total_bytes as usize)
                                ))
                                .size(11.5)
                                .color(t.warn),
                            );
                            if ui.small_button("确认删除").clicked() {
                                let qdir = default_quarantine_dir();
                                let mut removed = 0usize;
                                let mut skipped = 0usize;
                                let mut failed = 0usize;
                                let mut first_error: Option<String> = None;
                                let mut dir_error: Option<String> = None;
                                match check_quarantine_dir(&qdir) {
                                    Err(err) => dir_error = Some(err),
                                    Ok(false) => {}
                                    Ok(true) => match std::fs::read_dir(&qdir) {
                                        Ok(entries) => {
                                            for entry in entries {
                                                let entry = match entry {
                                                    Ok(entry) => entry,
                                                    Err(err) => {
                                                        failed += 1;
                                                        if first_error.is_none() {
                                                            first_error = Some(format!(
                                                                "遍历隔离目录失败：{err}"
                                                            ));
                                                        }
                                                        continue;
                                                    }
                                                };
                                                let path = entry.path();
                                                let link_meta = match std::fs::symlink_metadata(&path)
                                                {
                                                    Ok(meta) => meta,
                                                    Err(err) => {
                                                        failed += 1;
                                                        if first_error.is_none() {
                                                            first_error = Some(format!(
                                                                "读取条目元数据失败：{err}"
                                                            ));
                                                        }
                                                        continue;
                                                    }
                                                };
                                                if futilewire_core::fs_safe::is_symlink_or_reparse(
                                                    &link_meta,
                                                ) || !link_meta.file_type().is_file()
                                                {
                                                    skipped += 1;
                                                    continue;
                                                }
                                                let managed = path
                                                    .file_name()
                                                    .and_then(|n| n.to_str())
                                                    .is_some_and(is_quarantine_managed_file);
                                                if !managed {
                                                    skipped += 1;
                                                    continue;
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
                                                        use std::os::unix::fs::{
                                                            MetadataExt as _,
                                                            PermissionsExt as _,
                                                        };
                                                        if let Ok(f) = std::fs::File::open(&path)
                                                            && let Ok(open_meta) = f.metadata()
                                                            && open_meta.dev() == link_meta.dev()
                                                            && open_meta.ino() == link_meta.ino()
                                                            && open_meta.nlink() == 1
                                                        {
                                                            perms.set_mode(0o600);
                                                            if let Err(err) = f.set_permissions(perms)
                                                            {
                                                                failed += 1;
                                                                if first_error.is_none() {
                                                                    first_error = Some(format!(
                                                                        "移除只读属性失败：{err}"
                                                                    ));
                                                                }
                                                                continue;
                                                            }
                                                        } else {
                                                            skipped += 1;
                                                            continue;
                                                        }
                                                    }
                                                    #[cfg(not(unix))]
                                                    {
                                                        #[allow(
                                                            clippy::permissions_set_readonly_false
                                                        )]
                                                        perms.set_readonly(false);
                                                        if let Err(err) =
                                                            std::fs::set_permissions(&path, perms)
                                                        {
                                                            failed += 1;
                                                            if first_error.is_none() {
                                                                first_error = Some(format!(
                                                                    "移除只读属性失败：{err}"
                                                                ));
                                                            }
                                                            continue;
                                                        }
                                                    }
                                                }
                                                match std::fs::remove_file(&path) {
                                                    Ok(()) => removed += 1,
                                                    Err(err) => {
                                                        failed += 1;
                                                        if first_error.is_none() {
                                                            first_error = Some(format!(
                                                                "删除文件失败：{err}"
                                                            ));
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                        Err(err)
                                            if err.kind() == std::io::ErrorKind::NotFound => {}
                                        Err(err) => {
                                            dir_error = Some(format!("读取隔离目录失败：{err}"));
                                        }
                                    },
                                }
                                state.confirm_clean_quarantine = None;
                                if removed > 0 {
                                    action = Some(WorkbenchAction::QuarantineCleaned);
                                }
                                let skip_note = if skipped > 0 {
                                    format!("，跳过 {skipped} 个非隔离区管理文件")
                                } else {
                                    String::new()
                                };
                                if let Some(err) = dir_error {
                                    state.status_msg =
                                        Some((format!("清理隔离区失败：{err}"), true));
                                } else if failed > 0 {
                                    let detail = first_error
                                        .map(|e| format!("（首个错误：{e}）"))
                                        .unwrap_or_default();
                                    state.status_msg = Some((
                                        format!(
                                            "清理隔离区部分失败：已删除 {removed} 个，失败 {failed} 个{skip_note}{detail}"
                                        ),
                                        true,
                                    ));
                                } else {
                                    state.status_msg = Some((
                                        format!(
                                            "已清理隔离区 {removed} 个文件{skip_note}（{}）",
                                            sanitize_terminal_inline(&qdir.display().to_string())
                                        ),
                                        false,
                                    ));
                                }
                            }
                            if ui.small_button("取消").clicked() {
                                state.confirm_clean_quarantine = None;
                            }
                        }
                        if (art.tail_offset.is_some()
                            || art.risks.contains(&ArtifactRisk::EmbeddedMagic))
                            && ui.small_button("剥离夹带子文件").clicked()
                        {
                            carve_clicked = true;
                        }
                    });

                    ui.add_space(3.0);
                    ui.label(
                        RichText::new(format!(
                            "SHA-256: {}   |   MD5: {}   |   香农熵: {:.3}",
                            art.sha256, art.md5, art.entropy
                        ))
                        .monospace()
                        .size(11.0)
                        .color(t.text_secondary),
                    );
                    if !art.notes.is_empty() {
                        ui.label(
                            RichText::new(art.notes.join(" · "))
                                .size(11.5)
                                .color(t.warn),
                        );
                    }
                    if let Some(matches) = state.yara_matches.get(&art.id)
                        && !matches.is_empty()
                    {
                        ui.horizontal_wrapped(|ui| {
                            ui.label(
                                RichText::new(format!("YARA 命中 ({}):", matches.len()))
                                    .size(11.2)
                                    .strong()
                                    .color(t.err),
                            );
                            for m in matches {
                                let rule = sanitize_terminal_inline(&m.rule);
                                let sev = m
                                    .severity
                                    .as_deref()
                                    .map(sanitize_terminal_inline)
                                    .unwrap_or_else(|| "info".to_string());
                                Frame::new()
                                    .fill(Color32::from_rgba_unmultiplied(
                                        t.err.r(),
                                        t.err.g(),
                                        t.err.b(),
                                        28,
                                    ))
                                    .corner_radius(CornerRadius::same(4))
                                    .inner_margin(Margin::symmetric(5, 1))
                                    .show(ui, |ui| {
                                        ui.label(
                                            RichText::new(format!("{rule} [{sev}]"))
                                                .size(10.5)
                                                .strong()
                                                .color(t.err),
                                        );
                                    });
                            }
                        });
                    }
                    ui.separator();
                    ui.horizontal(|ui| {
                        ui.selectable_value(&mut state.preview_mode, PreviewMode::Text, "文本");
                        ui.selectable_value(&mut state.preview_mode, PreviewMode::Hex, "Hex");
                        ui.selectable_value(&mut state.preview_mode, PreviewMode::Image, "图片");
                        ui.selectable_value(
                            &mut state.preview_mode,
                            PreviewMode::PeSections,
                            "PE 节熵",
                        );
                        if state.preview_mode == PreviewMode::Hex {
                            ui.separator();
                            let total = art.data.len();
                            let page = MAX_PREVIEW_HEX_PAGE_BYTES;
                            if ui
                                .add_enabled(
                                    state.preview_hex_offset > 0,
                                    egui::Button::new("上一页").small(),
                                )
                                .clicked()
                            {
                                state.preview_hex_offset =
                                    state.preview_hex_offset.saturating_sub(page);
                            }
                            if ui
                                .add_enabled(
                                    state.preview_hex_offset.saturating_add(page) < total,
                                    egui::Button::new("下一页").small(),
                                )
                                .clicked()
                            {
                                state.preview_hex_offset =
                                    state.preview_hex_offset.saturating_add(page);
                            }
                            let end = state.preview_hex_offset.saturating_add(page).min(total);
                            ui.label(
                                RichText::new(format!(
                                    "偏移 0x{:x}–0x{:x} / {} B",
                                    state.preview_hex_offset, end, total
                                ))
                                .monospace()
                                .size(10.8)
                                .color(t.text_muted),
                            );
                        }
                    });
                    ui.add_space(4.0);
                    let rem_h = ui.available_height().max(110.0);
                    ui.allocate_ui(vec2(ui.available_width(), rem_h), |ui| {
                        match state.preview_mode {
                            PreviewMode::Text => {
                                if !art.content_retained || art.data.is_empty() {
                                    ui.label(
                                        RichText::new("无可用内容字节可供文本预览")
                                            .color(t.text_muted),
                                    );
                                } else {
                                    let key = (art.id, art.sha256.clone());
                                    if state.cached_text.as_ref().is_none_or(|(k, _)| *k != key) {
                                        let pv = preview_text(
                                            &art.data,
                                            MAX_PREVIEW_TEXT_BYTES,
                                            MAX_PREVIEW_TEXT_LINES,
                                        );
                                        state.cached_text = Some((key, pv));
                                    }
                                    if let Some((_, pv)) = state.cached_text.as_ref() {
                                        if pv.truncated || pv.lossy_utf8 {
                                            let mut tags = Vec::new();
                                            if pv.truncated {
                                                tags.push(format!(
                                                    "已截断（展示 {}/{} B，上限 {} 行）",
                                                    pv.byte_len,
                                                    pv.total_bytes,
                                                    MAX_PREVIEW_TEXT_LINES
                                                ));
                                            }
                                            if pv.lossy_utf8 {
                                                tags.push(
                                                    "含非 UTF-8 字节（已替换展示）".to_string(),
                                                );
                                            }
                                            ui.label(
                                                RichText::new(tags.join(" · "))
                                                    .size(10.8)
                                                    .color(t.warn),
                                            );
                                        }
                                        ScrollArea::both()
                                            .id_salt("artifact_text_preview")
                                            .auto_shrink([false, false])
                                            .show(ui, |ui| {
                                                ui.add(
                                                    egui::Label::new(
                                                        RichText::new(&pv.text)
                                                            .monospace()
                                                            .size(11.3)
                                                            .color(t.text_primary),
                                                    )
                                                    .selectable(true)
                                                    .wrap_mode(egui::TextWrapMode::Extend),
                                                );
                                            });
                                    }
                                }
                            }
                            PreviewMode::Hex => {
                                let key =
                                    (art.id, art.sha256.clone(), state.preview_hex_offset);
                                if state.cached_hex.as_ref().is_none_or(|(k, _)| *k != key) {
                                    let page = preview_hex_page(
                                        &art.data,
                                        state.preview_hex_offset,
                                        MAX_PREVIEW_HEX_PAGE_BYTES,
                                    );
                                    let dumped = page.lines.join("\n");
                                    state.cached_hex = Some((key, dumped));
                                }
                                if let Some((_, dumped)) = state.cached_hex.as_ref() {
                                    if dumped.is_empty() {
                                        ui.label(
                                            RichText::new("该位置无原始字节载荷")
                                                .color(t.text_muted)
                                                .small(),
                                        );
                                    } else {
                                        ScrollArea::both()
                                            .id_salt("artifact_hex_preview")
                                            .auto_shrink([false, false])
                                            .show(ui, |ui| {
                                                ui.add(
                                                    egui::Label::new(
                                                        RichText::new(dumped)
                                                            .monospace()
                                                            .size(11.3)
                                                            .color(t.text_primary),
                                                    )
                                                    .selectable(true)
                                                    .wrap_mode(egui::TextWrapMode::Extend),
                                                );
                                            });
                                    }
                                }
                            }
                            PreviewMode::Image => {
                                let key = (art.id, art.sha256.clone());
                                let needs_request =
                                    state.cached_image.as_ref().is_none_or(|c| c.key != key);
                                if needs_request {
                                    if !art.content_retained || art.data.is_empty() {
                                        state.cached_image = Some(CachedImagePreview {
                                            key: key.clone(),
                                            texture: None,
                                            meta_line: String::new(),
                                            error: Some("无可用内容字节可供图片预览".to_string()),
                                            loading: false,
                                        });
                                    } else if state.image_decode_inflight.as_ref() == Some(&key) {
                                        state.cached_image = Some(CachedImagePreview {
                                            key: key.clone(),
                                            texture: None,
                                            meta_line: String::new(),
                                            error: None,
                                            loading: true,
                                        });
                                    } else if state.image_decode_inflight.is_none() {
                                        state.image_decode_inflight = Some(key.clone());
                                        state.cached_image = Some(CachedImagePreview {
                                            key: key.clone(),
                                            texture: None,
                                            meta_line: String::new(),
                                            error: None,
                                            loading: true,
                                        });
                                        action = Some(WorkbenchAction::DecodeImagePreview {
                                            artifact_idx: sel,
                                            artifact_id: art.id,
                                            sha256: art.sha256.clone(),
                                        });
                                        image_request_emitted = true;
                                    }
                                }
                                if state
                                    .cached_image
                                    .as_ref()
                                    .is_some_and(|cached| cached.key == key)
                                {
                                    if let Some(ref cached) = state.cached_image {
                                        if !cached.meta_line.is_empty() {
                                            ui.label(
                                                RichText::new(&cached.meta_line)
                                                    .size(11.0)
                                                    .color(t.text_secondary),
                                            );
                                        }
                                        if cached.loading {
                                            ui.horizontal(|ui| {
                                                ui.spinner();
                                                ui.label(
                                                    RichText::new("后台安全解码图片中...")
                                                        .size(11.2)
                                                        .color(t.text_muted),
                                                );
                                            });
                                        } else if let Some(ref err) = cached.error {
                                            ui.label(
                                                RichText::new(err).size(11.2).color(t.warn),
                                            );
                                        } else if let Some(ref tex) = cached.texture {
                                            ScrollArea::both()
                                                .id_salt("artifact_image_preview")
                                                .auto_shrink([false, false])
                                                .show(ui, |ui| {
                                                    let sz = tex.resolution_vec2();
                                                    let max_w = ui.available_width().max(120.0);
                                                    let scale = (max_w / sz.x.max(1.0)).min(1.0);
                                                    ui.image((tex.id(), sz * scale));
                                                });
                                        }
                                    }
                                } else if state.image_decode_inflight.is_some() {
                                    ui.horizontal(|ui| {
                                        ui.spinner();
                                        ui.label(
                                            RichText::new("等待上一张图片解码完成...")
                                                .size(11.2)
                                                .color(t.text_muted),
                                        );
                                    });
                                }
                            }
                            PreviewMode::PeSections => {
                                let key = (art.id, art.sha256.clone());
                                if state.cached_pe.as_ref().is_none_or(|(k, _)| *k != key) {
                                    let parsed = parse_pe_sections(&art.data);
                                    state.cached_pe = Some((key, parsed));
                                }
                                if let Some(pe) =
                                    state.cached_pe.as_ref().and_then(|(_, p)| p.as_ref())
                                {
                                    let kind = if pe.is_pe32_plus { "PE32+" } else { "PE32" };
                                    ui.label(
                                        RichText::new(format!(
                                            "{kind} · Machine=0x{:04x} · 节数={}{}",
                                            pe.machine,
                                            pe.sections.len(),
                                            if pe.sections_truncated {
                                                format!(" (声明 {})", pe.num_sections_declared)
                                            } else {
                                                String::new()
                                            }
                                        ))
                                        .monospace()
                                        .size(11.2)
                                        .color(t.text_secondary),
                                    );
                                    for w in &pe.warnings {
                                        ui.label(
                                            RichText::new(format!("警告：{w}"))
                                                .size(10.8)
                                                .color(t.warn),
                                        );
                                    }
                                    ScrollArea::vertical()
                                        .id_salt("artifact_pe_sections")
                                        .auto_shrink([false, false])
                                        .show(ui, |ui| {
                                            TableBuilder::new(ui)
                                                .id_salt("pe_sec_table")
                                                .striped(true)
                                                .column(Column::initial(90.0).at_least(64.0))
                                                .column(Column::initial(92.0).at_least(70.0))
                                                .column(Column::initial(92.0).at_least(70.0))
                                                .column(Column::initial(92.0).at_least(70.0))
                                                .column(Column::initial(96.0).at_least(76.0))
                                                .column(Column::remainder().at_least(90.0))
                                                .header(20.0, |mut h| {
                                                    for name in [
                                                        "节名",
                                                        "VirtualSize",
                                                        "RawOffset",
                                                        "RawSize",
                                                        "Characteristics",
                                                        "香农熵",
                                                    ] {
                                                        h.col(|ui| {
                                                            ui.label(
                                                                RichText::new(name)
                                                                    .size(10.8)
                                                                    .strong()
                                                                    .color(t.text_muted),
                                                            );
                                                        });
                                                    }
                                                })
                                                .body(|body| {
                                                    body.rows(
                                                        20.0,
                                                        pe.sections.len(),
                                                        |mut row| {
                                                            let s = &pe.sections[row.index()];
                                                            row.col(|ui| {
                                                                ui.label(
                                                                    RichText::new(&s.name)
                                                                        .monospace()
                                                                        .size(10.8),
                                                                );
                                                            });
                                                            row.col(|ui| {
                                                                ui.label(
                                                                    RichText::new(format!(
                                                                        "0x{:x}",
                                                                        s.virtual_size
                                                                    ))
                                                                    .monospace()
                                                                    .size(10.8),
                                                                );
                                                            });
                                                            row.col(|ui| {
                                                                ui.label(
                                                                    RichText::new(format!(
                                                                        "0x{:x}",
                                                                        s.raw_offset
                                                                    ))
                                                                    .monospace()
                                                                    .size(10.8),
                                                                );
                                                            });
                                                            row.col(|ui| {
                                                                ui.label(
                                                                    RichText::new(format!(
                                                                        "0x{:x}",
                                                                        s.raw_size
                                                                    ))
                                                                    .monospace()
                                                                    .size(10.8),
                                                                );
                                                            });
                                                            row.col(|ui| {
                                                                ui.label(
                                                                    RichText::new(format!(
                                                                        "0x{:08x}",
                                                                        s.characteristics
                                                                    ))
                                                                    .monospace()
                                                                    .size(10.8),
                                                                );
                                                            });
                                                            row.col(|ui| {
                                                                let color = if s.high_entropy {
                                                                    t.err
                                                                } else {
                                                                    t.ok
                                                                };
                                                                let suffix = if s.truncated {
                                                                    " (截断)"
                                                                } else if s.high_entropy {
                                                                    " (高熵)"
                                                                } else {
                                                                    ""
                                                                };
                                                                ui.label(
                                                                    RichText::new(format!(
                                                                        "{:.3}{suffix}",
                                                                        s.entropy
                                                                    ))
                                                                    .monospace()
                                                                    .size(10.8)
                                                                    .color(color),
                                                                );
                                                            });
                                                        },
                                                    );
                                                });
                                        });
                                } else {
                                    ui.label(
                                        RichText::new("非有效 PE32/PE32+ 可执行文件")
                                            .color(t.text_muted),
                                    );
                                }
                            }
                        }
                    });
                });
            });
        }

        if quarantine_clicked {
            let qdir = default_quarantine_dir();
            match write_quarantined_artifact(&artifacts[sel], capture_path, &qdir) {
                Ok(p) => {
                    state.status_msg =
                        Some((format!("已隔离落盘（只读 .bin）：{}", p.display()), false));
                    action = Some(WorkbenchAction::QuarantinedFile(p));
                }
                Err(e) => {
                    state.status_msg = Some((format!("隔离失败：{e}"), true));
                }
            }
        }
        if open_quarantine_clicked {
            let qdir = default_quarantine_dir();
            if let Err(msg) = open_dir_safely(&qdir) {
                state.status_msg = Some((msg, true));
            }
        }
        if clean_quarantine_clicked {
            let qdir = default_quarantine_dir();
            let mut count = 0usize;
            let mut bytes = 0u64;
            let mut scan_error: Option<String> = None;
            match check_quarantine_dir(&qdir) {
                Err(err) => scan_error = Some(err),
                Ok(false) => {}
                Ok(true) => match std::fs::read_dir(&qdir) {
                    Ok(entries) => {
                        for entry in entries {
                            let entry = match entry {
                                Ok(entry) => entry,
                                Err(err) => {
                                    scan_error = Some(format!("遍历隔离目录失败：{err}"));
                                    break;
                                }
                            };
                            let path = entry.path();
                            if let Ok(link_meta) = std::fs::symlink_metadata(&path)
                                && !futilewire_core::fs_safe::is_symlink_or_reparse(&link_meta)
                                && link_meta.file_type().is_file()
                                && path
                                    .file_name()
                                    .and_then(|n| n.to_str())
                                    .is_some_and(is_quarantine_managed_file)
                            {
                                count += 1;
                                bytes += link_meta.len();
                            }
                        }
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                    Err(err) => {
                        scan_error = Some(format!("读取隔离目录失败：{err}"));
                    }
                },
            }
            if let Some(err) = scan_error {
                state.confirm_clean_quarantine = None;
                state.status_msg = Some((format!("读取隔离区失败：{err}"), true));
            } else if count == 0 {
                state.confirm_clean_quarantine = None;
                state.status_msg = Some(("隔离区当前没有可清理的受管文件".to_string(), false));
            } else {
                state.confirm_clean_quarantine = Some((count, bytes));
            }
        }

        if carve_clicked {
            let mut existing_hashes: HashSet<String> =
                artifacts.iter().map(|a| a.sha256.clone()).collect();
            let used_carved_bytes: usize = artifacts
                .iter()
                .filter(|a| a.source == ArtifactSource::CarvedPolyglot)
                .map(|a| a.data.len())
                .fold(0usize, usize::saturating_add);
            let mut rem_bytes = MAX_CARVED_GLOBAL_BYTES.saturating_sub(used_carved_bytes);
            let mut rem_slots = MAX_EXTRACTED_ARTIFACTS.saturating_sub(artifacts.len());
            let next_base = artifacts.iter().map(|a| a.id).max().unwrap_or(0) + 1;
            let parent_name = artifacts[sel].filename.clone();
            let carved = carve_polyglot_children_with_budget(
                &artifacts[sel],
                next_base,
                &mut rem_bytes,
                &mut rem_slots,
            );
            let mut children = Vec::new();
            for mut child in carved {
                if existing_hashes.insert(child.sha256.clone()) {
                    child.id = next_base + children.len();
                    children.push(child);
                }
            }
            let added = children.len();
            state.status_msg = Some((
                if added > 0 {
                    format!("已从 {parent_name} 剥离出 {added} 个子工件（见「夹带剥离」筛选）")
                } else {
                    "未发现新的可剥离夹带子文件（或已存在）".to_string()
                },
                false,
            ));
            if added > 0 {
                action = Some(WorkbenchAction::CarvePolyglotChildren { children });
            }
        }
    }

    if image_request_emitted && !matches!(action, Some(WorkbenchAction::DecodeImagePreview { .. }))
    {
        state.image_decode_inflight = None;
    }

    action
}

fn sync_noise_inputs_from_config(state: &mut WorkbenchState, cfg: &NoiseWhitelistConfig) {
    state.noise_domains_input = cfg.domains.join(", ");
    state.noise_cidrs_input = cfg.cidrs.join(", ");
    state.noise_prefixes_input = cfg.url_prefixes.join(", ");
    state.noise_ja3_input = cfg.ja3.join(", ");
    state.noise_inputs_synced = true;
}

fn parse_rule_list(s: &str) -> Vec<String> {
    s.split([',', ';', '\n'])
        .map(|item| item.trim().to_string())
        .filter(|item| !item.is_empty())
        .collect()
}

#[allow(clippy::too_many_arguments)]
fn show_http_tree_tab(
    ui: &mut Ui,
    t: &ThemeTokens,
    cap: &CaptureIndex,
    http_paths: &[HttpPathNode],
    http_txns: &[HttpTransaction],
    artifacts: &[ExtractedArtifact],
    web_findings: &[WebFinding],
    webshell_findings: &[WebshellFinding],
    noise_whitelist: &mut NoiseWhitelistConfig,
    state: &mut WorkbenchState,
) -> Option<WorkbenchAction> {
    let mut action = None;
    if !state.noise_inputs_synced {
        sync_noise_inputs_from_config(state, noise_whitelist);
    }

    card_frame(t).show(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            ui.checkbox(&mut state.hide_404, "一键隐藏全 404 路径");
            ui.checkbox(
                &mut state.fold_static,
                "折叠正常静态资源（伪装异常自动豁免）",
            );
            ui.add(
                egui::TextEdit::singleline(&mut state.http_search)
                    .hint_text("筛选 Host / Path...")
                    .desired_width(200.0),
            );
            let wl_label = if noise_whitelist.is_empty() {
                "降噪白名单...".to_string()
            } else {
                format!("降噪白名单 ({})...", noise_whitelist.rule_count())
            };
            if ui.small_button(wl_label).clicked() {
                state.noise_editor_open = !state.noise_editor_open;
            }
            if ui.small_button("导入规则 JSON").clicked() {
                action = Some(WorkbenchAction::ImportNoiseRules);
            }
        });

        if state.noise_editor_open {
            ui.add_space(6.0);
            ui.separator();
            ui.label(
                RichText::new("自定义降噪白名单（命中魔数伪装 / 非 GET/HEAD/OPTIONS / 夹带 / 高危告警时强制豁免绝不隐藏）")
                    .size(10.8)
                    .color(t.text_muted),
            );
            egui::Grid::new("noise_wl_grid")
                .num_columns(2)
                .spacing([8.0, 4.0])
                .show(ui, |ui| {
                    ui.label(RichText::new("域名/后缀:").size(11.0));
                    ui.add(
                        egui::TextEdit::singleline(&mut state.noise_domains_input)
                            .hint_text("cdn.example.com, .static.test")
                            .desired_width(420.0),
                    );
                    ui.end_row();
                    ui.label(RichText::new("IP/CIDR:").size(11.0));
                    ui.add(
                        egui::TextEdit::singleline(&mut state.noise_cidrs_input)
                            .hint_text("10.0.0.0/8, 2001:db8::/32")
                            .desired_width(420.0),
                    );
                    ui.end_row();
                    ui.label(RichText::new("URL 前缀:").size(11.0));
                    ui.add(
                        egui::TextEdit::singleline(&mut state.noise_prefixes_input)
                            .hint_text("/static/, /assets/")
                            .desired_width(420.0),
                    );
                    ui.end_row();
                    ui.label(RichText::new("JA3 指纹:").size(11.0));
                    ui.add(
                        egui::TextEdit::singleline(&mut state.noise_ja3_input)
                            .hint_text("32位小写十六进制 JA3")
                            .desired_width(420.0),
                    );
                    ui.end_row();
                });
            ui.horizontal(|ui| {
                if ui.small_button("应用并保存").clicked() {
                    *noise_whitelist = NoiseWhitelistConfig {
                        domains: parse_rule_list(&state.noise_domains_input),
                        cidrs: parse_rule_list(&state.noise_cidrs_input),
                        url_prefixes: parse_rule_list(&state.noise_prefixes_input),
                        ja3: parse_rule_list(&state.noise_ja3_input),
                    }
                    .normalized();
                    sync_noise_inputs_from_config(state, noise_whitelist);
                    action = Some(WorkbenchAction::NoiseWhitelistChanged);
                }
                if ui.small_button("清空规则").clicked() {
                    *noise_whitelist = NoiseWhitelistConfig::default();
                    sync_noise_inputs_from_config(state, noise_whitelist);
                    action = Some(WorkbenchAction::NoiseWhitelistChanged);
                }
            });
        }
    });

    ui.add_space(6.0);

    let cache_fresh = state.http_tree_cache.as_ref().is_some_and(|cache| {
        let key = &cache.key;
        key.path_ptr == http_paths.as_ptr() as usize
            && key.path_len == http_paths.len()
            && key.txn_ptr == http_txns.as_ptr() as usize
            && key.txn_len == http_txns.len()
            && key.web_ptr == web_findings.as_ptr() as usize
            && key.web_len == web_findings.len()
            && key.shell_ptr == webshell_findings.as_ptr() as usize
            && key.shell_len == webshell_findings.len()
            && key.artifacts_ptr == artifacts.as_ptr() as usize
            && key.artifacts_len == artifacts.len()
            && key.streams_ptr == cap.streams.as_ptr() as usize
            && key.streams_len == cap.streams.len()
            && key.hide_404 == state.hide_404
            && key.fold_static == state.fold_static
            && key.http_search == state.http_search
            && key.whitelist == *noise_whitelist
    });

    if !cache_fresh {
        let hide_404 = state.hide_404;
        let fold_static = state.fold_static;
        let http_search = state.http_search.clone();

        // Index safety signals (suspicious methods, anomalous responses, alerts, polyglots) & IPs.
        #[derive(Default)]
        struct PathAggSignals {
            suspicious_method: Option<String>,
            anomalous_response: Option<String>,
            high_alert: Option<String>,
            polyglot_or_trailing: bool,
            spoof_reason: Option<String>,
            ips: Vec<std::net::IpAddr>,
        }

        let mut path_signals: HashMap<(&str, &str), PathAggSignals> = HashMap::new();
        for tx in http_txns {
            let entry = path_signals
                .entry((tx.host.as_str(), tx.path.as_str()))
                .or_default();
            let tx_sig = NoiseSafetySignals::from_http_txn(tx, None);
            if entry.suspicious_method.is_none() {
                entry.suspicious_method = tx_sig.suspicious_method;
            }
            if entry.anomalous_response.is_none() {
                entry.anomalous_response = tx_sig.anomalous_response;
            }
            if entry.ips.len() < 8
                && let Some(s) = cap.streams.get(tx.stream_id as usize)
            {
                if !entry.ips.contains(&s.src_ip) {
                    entry.ips.push(s.src_ip);
                }
                if !entry.ips.contains(&s.dst_ip) {
                    entry.ips.push(s.dst_ip);
                }
            }
        }

        let mut stream_high_alert: HashMap<(u32, &str), String> = HashMap::new();
        for f in web_findings {
            if matches!(f.severity, Severity::High | Severity::Critical) {
                stream_high_alert
                    .entry((f.stream_id, f.path.as_str()))
                    .or_insert_with(|| format!("{}: {}", f.category.label(), f.rule));
            }
        }
        for f in webshell_findings {
            stream_high_alert
                .entry((f.stream_id, f.path.as_str()))
                .or_insert_with(|| format!("Webshell ({})", f.family.label()));
        }

        let mut polyglot_streams: HashSet<u32> = HashSet::new();
        let mut spoof_streams: HashSet<u32> = HashSet::new();
        for a in artifacts {
            if a.risks
                .iter()
                .any(|r| matches!(r, ArtifactRisk::PolyglotTail | ArtifactRisk::EmbeddedMagic))
            {
                polyglot_streams.insert(a.stream_id);
            }
            if a.risks
                .iter()
                .any(|r| matches!(r, ArtifactRisk::ExtMismatch))
            {
                spoof_streams.insert(a.stream_id);
            }
        }

        for n in http_paths {
            let entry = path_signals
                .entry((n.host.as_str(), n.path.as_str()))
                .or_default();
            for &sid in &n.stream_ids {
                if entry.high_alert.is_none()
                    && let Some(a) = stream_high_alert.get(&(sid, n.path.as_str()))
                {
                    entry.high_alert = Some(a.clone());
                }
                if polyglot_streams.contains(&sid) {
                    entry.polyglot_or_trailing = true;
                }
                if entry.spoof_reason.is_none() && spoof_streams.contains(&sid) {
                    entry.spoof_reason = Some("提取产物存在魔数/扩展名不匹配".to_string());
                }
            }
        }

        let needle = http_search.trim().to_ascii_lowercase();
        let mut suppressed_cnt = 0usize;
        let mut exempt_cnt = 0usize;
        let mut rows: Vec<CachedHttpTreeRow> = Vec::new();
        for (path_idx, n) in http_paths.iter().enumerate() {
            let mut sig = NoiseSafetySignals::from_http_path_node(n);
            let ips = if let Some(agg) = path_signals.get(&(n.host.as_str(), n.path.as_str())) {
                if sig.suspicious_method.is_none() {
                    sig.suspicious_method = agg.suspicious_method.clone();
                }
                if sig.anomalous_response.is_none() {
                    sig.anomalous_response = agg.anomalous_response.clone();
                }
                if sig.high_severity_alert.is_none() {
                    sig.high_severity_alert = agg.high_alert.clone();
                }
                if agg.polyglot_or_trailing {
                    sig.polyglot_or_trailing = true;
                }
                if !sig.spoof_exempt && agg.spoof_reason.is_some() {
                    sig.spoof_exempt = true;
                    sig.spoof_reason = agg.spoof_reason.clone();
                }
                agg.ips.as_slice()
            } else {
                &[]
            };
            let has_safety_exemption = sig.exemption_reason().is_some();
            if hide_404 && n.all_404 && !has_safety_exemption {
                continue;
            }
            if fold_static && n.is_static && !has_safety_exemption {
                continue;
            }
            let decision = noise_whitelist.evaluate(
                (!n.host.is_empty()).then_some(n.host.as_str()),
                ips,
                (!n.path.is_empty()).then_some(n.path.as_str()),
                None,
                &sig,
            );
            match &decision {
                NoiseDecision::Suppress { .. } => {
                    suppressed_cnt += 1;
                    continue;
                }
                NoiseDecision::Exempt { .. } => {
                    exempt_cnt += 1;
                }
                NoiseDecision::Keep => {}
            }
            if !needle.is_empty()
                && !n.host.to_ascii_lowercase().contains(&needle)
                && !n.path.to_ascii_lowercase().contains(&needle)
            {
                continue;
            }
            rows.push(CachedHttpTreeRow {
                path_idx,
                decision,
                has_safety_exemption,
                filter_expr: format!(
                    "http.request.uri contains \"{}\"",
                    escape_filter_string(&n.path)
                ),
            });
        }
        // Always float spoofed, safety-flagged, and whitelist-exempt anomalies to the top.
        rows.sort_by_key(|row| {
            let n = &http_paths[row.path_idx];
            (
                !(n.spoof_exempt || row.decision.is_exempt() || row.has_safety_exemption),
                std::cmp::Reverse(n.count),
            )
        });

        state.http_tree_cache = Some(HttpTreeCache {
            key: HttpTreeCacheKey {
                path_ptr: http_paths.as_ptr() as usize,
                path_len: http_paths.len(),
                txn_ptr: http_txns.as_ptr() as usize,
                txn_len: http_txns.len(),
                web_ptr: web_findings.as_ptr() as usize,
                web_len: web_findings.len(),
                shell_ptr: webshell_findings.as_ptr() as usize,
                shell_len: webshell_findings.len(),
                artifacts_ptr: artifacts.as_ptr() as usize,
                artifacts_len: artifacts.len(),
                streams_ptr: cap.streams.as_ptr() as usize,
                streams_len: cap.streams.len(),
                hide_404,
                fold_static,
                http_search,
                whitelist: noise_whitelist.clone(),
            },
            rows,
            suppressed_cnt,
            exempt_cnt,
        });
    }

    let Some(cache) = state.http_tree_cache.as_ref() else {
        return action;
    };
    if cache.suppressed_cnt > 0 || cache.exempt_cnt > 0 {
        ui.label(
            RichText::new(format!(
                "降噪统计：已折叠 {} 条白名单路径 | 安全豁免置顶 {} 条",
                cache.suppressed_cnt, cache.exempt_cnt
            ))
            .size(11.0)
            .color(if cache.exempt_cnt > 0 {
                t.err
            } else {
                t.text_muted
            }),
        );
        ui.add_space(4.0);
    }

    card_frame(t).show(ui, |ui| {
        if cache.rows.is_empty() {
            ui.label(RichText::new("当前筛选下没有 HTTP 路径记录。").color(t.text_muted));
            return;
        }
        TableBuilder::new(ui)
            .id_salt("http_path_tree_table")
            .striped(true)
            .resizable(true)
            .column(Column::initial(96.0).at_least(72.0))
            .column(Column::initial(160.0).at_least(100.0))
            .column(Column::initial(260.0).at_least(140.0))
            .column(Column::initial(64.0).at_least(48.0))
            .column(Column::initial(140.0).at_least(90.0))
            .column(Column::remainder().at_least(140.0))
            .header(24.0, |mut h| {
                for name in ["分类", "Host", "路径", "请求数", "状态码分布", "说明 / 流"]
                {
                    h.col(|ui| {
                        ui.label(RichText::new(name).size(11.3).strong().color(t.text_muted));
                    });
                }
            })
            .body(|body| {
                body.rows(23.0, cache.rows.len(), |mut row| {
                    let Some(cached_row) = cache.rows.get(row.index()) else {
                        return;
                    };
                    let Some(n) = http_paths.get(cached_row.path_idx) else {
                        return;
                    };
                    let decision = &cached_row.decision;
                    row.col(|ui| {
                        let (lbl, color, tip) = match decision {
                            NoiseDecision::Exempt {
                                matched_rule,
                                reason,
                            } => (
                                "白名单豁免!",
                                t.err,
                                Some(format!("命中 {matched_rule}，因 {reason} 强制豁免")),
                            ),
                            _ if n.spoof_exempt => ("伪装异常!", t.err, None),
                            _ if n.all_404 => ("全 404", t.text_muted, None),
                            _ if n.is_static => ("静态资源", t.text_secondary, None),
                            _ => ("动态路径", t.ok, None),
                        };
                        let resp = ui.label(RichText::new(lbl).size(11.2).strong().color(color));
                        if let Some(tmsg) = tip {
                            resp.on_hover_text(tmsg);
                        }
                    });
                    row.col(|ui| {
                        ui.add(
                            egui::Label::new(RichText::new(&n.host).monospace().size(11.2))
                                .truncate(),
                        );
                    });
                    row.col(|ui| {
                        if ui
                            .link(
                                RichText::new(&n.path)
                                    .monospace()
                                    .size(11.3)
                                    .color(t.primary),
                            )
                            .on_hover_text("点击在包列表中过滤该路径")
                            .clicked()
                        {
                            action =
                                Some(WorkbenchAction::ApplyFilter(cached_row.filter_expr.clone()));
                        }
                    });
                    row.col(|ui| {
                        ui.label(RichText::new(n.count.to_string()).monospace().size(11.2));
                    });
                    row.col(|ui| {
                        let codes = n
                            .status_counts
                            .iter()
                            .map(|(code, cnt)| format!("{code}×{cnt}"))
                            .collect::<Vec<_>>()
                            .join(" ");
                        ui.add(
                            egui::Label::new(
                                RichText::new(codes)
                                    .monospace()
                                    .size(10.8)
                                    .color(t.text_secondary),
                            )
                            .truncate(),
                        );
                    });
                    row.col(|ui| {
                        ui.horizontal(|ui| {
                            if let Some(first_sid) = n.stream_ids.first() {
                                let ord = format_stream_ord(cap, *first_sid);
                                if ui.small_button(format!("流 #{ord}")).clicked() {
                                    action = Some(WorkbenchAction::FollowStream(*first_sid));
                                }
                            }
                            if !n.spoof_reasons.is_empty() {
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(n.spoof_reasons.join("；"))
                                            .size(10.8)
                                            .color(t.err),
                                    )
                                    .truncate(),
                                );
                            }
                        });
                    });
                });
            });
    });

    action
}

fn show_clues_tab(
    ui: &mut Ui,
    t: &ThemeTokens,
    cap: &CaptureIndex,
    clues: &[ClueHit],
    state: &mut WorkbenchState,
) -> Option<WorkbenchAction> {
    let mut action = None;

    card_frame(t).show(ui, |ui| {
        ui.horizontal(|ui| {
            if ui
                .button(RichText::new("默认线索（Flag/凭证/上传）").size(12.0))
                .clicked()
            {
                state.clues_is_regex = false;
                action = Some(WorkbenchAction::LoadDefaultClues);
            }
            ui.separator();
            let resp = ui.add(
                egui::TextEdit::singleline(&mut state.clue_regex_input)
                    .hint_text("自定义正则（跨 HTTP 解压正文 + 重组流），如 flag\\{[^}]+\\}")
                    .desired_width((ui.available_width() - 100.0).max(200.0))
                    .font(egui::TextStyle::Monospace),
            );
            let enter = resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            if (ui
                .add(
                    egui::Button::new(RichText::new("正则检索").color(t.primary_text).size(12.0))
                        .fill(t.primary)
                        .stroke(Stroke::NONE),
                )
                .clicked()
                || enter)
                && !state.clue_regex_input.trim().is_empty()
            {
                state.clues_is_regex = true;
                action = Some(WorkbenchAction::RunRegexSearch(
                    state.clue_regex_input.trim().to_string(),
                ));
            }
        });
    });

    ui.add_space(8.0);

    card_frame(t).show(ui, |ui| {
        if clues.is_empty() {
            ui.label(
                RichText::new("未命中线索。可点击「默认线索」扫描 Flag / 明文凭证 / 上传文件名，或输入正则检索。")
                    .color(t.text_muted),
            );
            return;
        }
        TableBuilder::new(ui)
            .id_salt("clues_table")
            .striped(true)
            .resizable(true)
            .column(Column::initial(84.0).at_least(68.0))
            .column(Column::initial(92.0).at_least(70.0))
            .column(Column::initial(80.0).at_least(62.0))
            .column(Column::initial(220.0).at_least(120.0))
            .column(Column::remainder().at_least(180.0))
            .header(24.0, |mut h| {
                for name in ["类型", "来源", "位置", "命中值", "上下文"] {
                    h.col(|ui| {
                        ui.label(RichText::new(name).size(11.3).strong().color(t.text_muted));
                    });
                }
            })
            .body(|body| {
                body.rows(23.0, clues.len(), |mut row| {
                    let c = &clues[row.index()];
                    row.col(|ui| {
                        let (lbl, color) = match c.kind {
                            ClueKind::Flag => ("Flag", t.err),
                            ClueKind::Credential => ("凭证", t.warn),
                            ClueKind::UploadFilename => ("上传文件", t.primary),
                            ClueKind::RegexHit => ("正则命中", t.ok),
                        };
                        ui.label(RichText::new(lbl).size(11.2).strong().color(color));
                    });
                    row.col(|ui| {
                        ui.add(egui::Label::new(RichText::new(&c.source).size(11.2).color(t.text_secondary)).truncate());
                    });
                    row.col(|ui| {
                        if let Some(sid) = c.stream_id {
                            let ord = format_stream_ord(cap, sid);
                            if ui.link(RichText::new(format!("流 #{ord}")).monospace().size(11.2)).clicked() {
                                action = Some(WorkbenchAction::FollowStream(sid));
                            }
                        } else if let Some(fno) = c.frame_number {
                            if ui.link(RichText::new(format!("包 #{fno}")).monospace().size(11.2)).clicked() {
                                action = Some(WorkbenchAction::JumpPacket(fno.saturating_sub(1)));
                            }
                        } else {
                            ui.label("—");
                        }
                    });
                    row.col(|ui| {
                        ui.add(egui::Label::new(RichText::new(&c.matched).monospace().size(11.2).color(t.text_primary)).truncate());
                    });
                    row.col(|ui| {
                        ui.add(egui::Label::new(RichText::new(&c.snippet).monospace().size(10.8).color(t.text_secondary)).truncate());
                    });
                });
            });
    });

    action
}

fn show_bookmarks_tab(
    ui: &mut Ui,
    t: &ThemeTokens,
    cap: &CaptureIndex,
    state: &mut WorkbenchState,
) -> Option<WorkbenchAction> {
    let mut action = None;
    let mut remove_idx = None;

    card_frame(t).show(ui, |ui| {
        if state.bookmarks.is_empty() {
            ui.label(
                RichText::new("暂无书签。在「包与会话」列表中右键任意数据包选择「添加书签」即可在此集中批注。")
                    .color(t.text_muted),
            );
            return;
        }
        for (i, bm) in state.bookmarks.iter_mut().enumerate() {
            ui.horizontal(|ui| {
                if let Some(fidx) = bm.frame_idx
                    && ui.link(RichText::new(format!("包 #{}", fidx + 1)).monospace().color(t.primary)).clicked() {
                        action = Some(WorkbenchAction::JumpPacket(fidx));
                    }
                if let Some(sid) = bm.stream_id {
                    let ord = format_stream_ord(cap, sid);
                    if ui.link(RichText::new(format!("流 #{ord}")).monospace().color(t.ok)).clicked() {
                        action = Some(WorkbenchAction::FollowStream(sid));
                    }
                }
                ui.label(RichText::new(&bm.label).size(12.0).color(t.text_primary));
                ui.add(
                    egui::TextEdit::singleline(&mut bm.note)
                        .hint_text("添加批注...")
                        .desired_width(240.0),
                );
                if ui.small_button("删除").clicked() {
                    remove_idx = Some(i);
                }
            });
            ui.separator();
        }
    });

    if let Some(i) = remove_idx {
        state.bookmarks.remove(i);
    }

    action
}

/// Safely open a quarantine directory using an absolute OS executable path
/// after verifying the target is a real directory (not a symlink).
pub(crate) fn open_dir_safely(dir: &std::path::Path) -> Result<(), String> {
    futilewire_core::fs_safe::validate_ancestors_real_dirs(dir, "隔离目录")
        .map_err(|e| e.to_string())?;
    match std::fs::symlink_metadata(dir) {
        Ok(meta) => {
            if futilewire_core::fs_safe::is_symlink_or_reparse(&meta) || !meta.file_type().is_dir()
            {
                return Err(format!(
                    "安全拒绝：隔离目录是符号链接、重解析点或非目录：{}",
                    dir.display()
                ));
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            #[cfg_attr(not(unix), allow(unused_mut))]
            let mut db = std::fs::DirBuilder::new();
            db.recursive(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt as _;
                db.mode(0o700);
            }
            db.create(dir)
                .map_err(|e| format!("创建隔离目录失败：{e}"))?;
        }
        Err(err) => return Err(format!("读取隔离目录元数据失败：{err}")),
    }

    #[cfg(windows)]
    {
        let sys_root = std::env::var_os("SystemRoot")
            .or_else(|| std::env::var_os("WINDIR"))
            .map(std::path::PathBuf::from)
            .ok_or_else(|| "无法定位系统目录 SystemRoot".to_string())?;
        let explorer = sys_root.join("explorer.exe");
        if !explorer.is_file() {
            return Err(format!("未找到系统文件管理器：{}", explorer.display()));
        }
        let mut cmd = std::process::Command::new(explorer);
        cmd.arg(dir);
        spawn_detached_process(&mut cmd).map_err(|e| format!("打开隔离目录失败：{e}"))?;
        Ok(())
    }
    #[cfg(target_os = "macos")]
    {
        let open_bin = std::path::Path::new("/usr/bin/open");
        if !open_bin.is_file() {
            return Err("未找到系统命令 /usr/bin/open".to_string());
        }
        let mut cmd = std::process::Command::new(open_bin);
        cmd.arg(dir);
        spawn_detached_process(&mut cmd).map_err(|e| format!("打开隔离目录失败：{e}"))?;
        Ok(())
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let opener = ["/usr/bin/xdg-open", "/bin/xdg-open"]
            .into_iter()
            .map(std::path::Path::new)
            .find(|p| p.is_file())
            .ok_or_else(|| "未找到系统命令 /usr/bin/xdg-open".to_string())?;
        let mut cmd = std::process::Command::new(opener);
        cmd.arg(dir);
        spawn_detached_process(&mut cmd).map_err(|e| format!("打开隔离目录失败：{e}"))?;
        Ok(())
    }
}

fn spawn_detached_process(cmd: &mut std::process::Command) -> std::io::Result<()> {
    use std::process::Stdio;
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let child = cmd.spawn()?;
    #[cfg(unix)]
    {
        let mut child = child;
        std::thread::spawn(move || {
            let _ = child.wait();
        });
    }
    #[cfg(not(unix))]
    {
        drop(child);
    }
    Ok(())
}
