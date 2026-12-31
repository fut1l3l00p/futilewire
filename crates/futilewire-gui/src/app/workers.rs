use super::*;

impl FutilewireApp {
    pub(super) fn cancel_decode_task(&mut self, clear_stream_previews: bool) {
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

    pub(super) fn cancel_scan_tasks(&mut self) {
        if let Some(flag) = self.scan_cancel.take() {
            flag.store(true, Ordering::Relaxed);
        }
        if let Some(flag) = self.clues_cancel.take() {
            flag.store(true, Ordering::Relaxed);
        }
        if let Some(flag) = self.webshell_rescan_cancel.take() {
            flag.store(true, Ordering::Relaxed);
        }
        self.scan_gen = self.scan_gen.wrapping_add(1);
        self.workbench_scanning_gen = None;
        self.clues_searching = false;
        self.clues_gen = self.clues_gen.wrapping_add(1);
        self.webshell_rescanning = false;
        self.webshell_rescan_gen = self.webshell_rescan_gen.wrapping_add(1);
        self.webshell_status_msg = None;
    }

    pub(super) fn cancel_workbench_tasks(&mut self) {
        self.cancel_scan_tasks();
        #[cfg(feature = "yara")]
        {
            if let Some(flag) = self.yara_cancel.take() {
                flag.store(true, Ordering::Relaxed);
            }
            self.yara_gen = self.yara_gen.wrapping_add(1);
        }
        self.workbench_ui.yara_scanning = false;
        if let Some(flag) = self.decrypt_cancel.take() {
            flag.store(true, Ordering::Relaxed);
        }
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
        self.filter_gen = self.filter_gen.wrapping_add(1);
        self.filter_running = false;
        if let Some(flag) = self.dbc_cancel.take() {
            flag.store(true, Ordering::Relaxed);
        }
        self.dbc_load_gen = self.dbc_load_gen.wrapping_add(1);
        self.ics_iov_ui.dbc_loading = false;
        self.storyline_gen = self.storyline_gen.wrapping_add(1);
        self.derive_gen = self.derive_gen.wrapping_add(1);
        self.tshark_tree_gen = self.tshark_tree_gen.wrapping_add(1);
        self.tshark_tree_loading = false;
    }

    pub(super) fn spawn_workbench_scan(&mut self) {
        if self.loading_path.is_some() {
            return;
        }
        let Some(cap) = self.capture.clone() else {
            return;
        };
        let capture_gen = self.active_capture_gen;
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
                let cap_ref: &CaptureIndex = &cap;
                let txns_ref: &[HttpTransaction] = txns.as_slice();
                let cancel_ref: &AtomicBool = cancel.as_ref();
                let scan_parts: Option<WorkbenchScanParts> = std::thread::scope(|scope| {
                    let web_handle = scope.spawn(|| -> Option<WebAnalysisScan> {
                        let (web_findings, sql_blinds) = if txns_ref.is_empty() {
                            (Vec::new(), Vec::new())
                        } else {
                            let wf = audit_http_transactions_cancellable(
                                txns_ref,
                                500,
                                Some(cancel_ref),
                            );
                            if cancel_ref.load(Ordering::Relaxed) {
                                return None;
                            }
                            let sb =
                                analyze_sql_blind_cancellable(cap_ref, txns_ref, Some(cancel_ref));
                            (wf, sb)
                        };
                        if cancel_ref.load(Ordering::Relaxed) {
                            return None;
                        }
                        let webshell_findings = if txns_ref.is_empty() {
                            Vec::new()
                        } else {
                            analyze_webshells_cancellable(
                                txns_ref,
                                &WebshellKeyConfig::default(),
                                Some(cancel_ref),
                            )
                        };
                        if cancel_ref.load(Ordering::Relaxed) {
                            return None;
                        }
                        let tunnel_findings =
                            analyze_proxy_tunnels_cancellable(cap_ref, txns_ref, Some(cancel_ref));
                        if cancel_ref.load(Ordering::Relaxed) {
                            return None;
                        }
                        Some((web_findings, sql_blinds, webshell_findings, tunnel_findings))
                    });
                    let net_handle = scope.spawn(|| -> Option<(
                        Vec<DnsCovertChannel>,
                        Vec<IcmpCovertResult>,
                        UsbHidResult,
                    )> {
                        let dns_coverts = if has_dns {
                            analyze_dns_covert_cancellable(cap_ref, Some(cancel_ref))
                        } else {
                            Vec::new()
                        };
                        if cancel_ref.load(Ordering::Relaxed) {
                            return None;
                        }
                        let icmp_coverts = if has_icmp {
                            analyze_icmp_covert_cancellable(cap_ref, Some(cancel_ref))
                        } else {
                            Vec::new()
                        };
                        if cancel_ref.load(Ordering::Relaxed) {
                            return None;
                        }
                        let usb_hid = if has_usb {
                            analyze_usb_hid_cancellable(cap_ref, Some(cancel_ref))
                        } else {
                            UsbHidResult::default()
                        };
                        if cancel_ref.load(Ordering::Relaxed) {
                            return None;
                        }
                        Some((dns_coverts, icmp_coverts, usb_hid))
                    });
                    let aux_handle = scope.spawn(|| -> Option<WorkbenchAuxParts> {
                        let mut wireless_errs: Vec<String> = Vec::new();
                        let wifi = if cap_ref.stats.has_wireless {
                            match analyze_wifi_cancellable(cap_ref, Some(cancel_ref)) {
                                Ok(w) => w,
                                Err(e) => {
                                    wireless_errs.push(format!("WiFi 分析异常：{e}"));
                                    WifiReport::default()
                                }
                            }
                        } else {
                            WifiReport::default()
                        };
                        if cancel_ref.load(Ordering::Relaxed) {
                            return None;
                        }
                        let bt = if cap_ref.stats.has_bluetooth {
                            match analyze_bluetooth_cancellable(cap_ref, Some(cancel_ref)) {
                                Ok(b) => b,
                                Err(e) => {
                                    wireless_errs.push(format!("蓝牙分析异常：{e}"));
                                    BtReport::default()
                                }
                            }
                        } else {
                            BtReport::default()
                        };
                        if cancel_ref.load(Ordering::Relaxed) {
                            return None;
                        }
                        let tls_summary =
                            analyze_tls_summary_cancellable(cap_ref, Some(cancel_ref));
                        if cancel_ref.load(Ordering::Relaxed) {
                            return None;
                        }
                        let auth_lateral =
                            analyze_auth_lateral(cap_ref, txns_ref, Some(cancel_ref));
                        if cancel_ref.load(Ordering::Relaxed) {
                            return None;
                        }
                        let lan_anomaly = analyze_lan_anomalies(cap_ref, Some(cancel_ref));
                        if cancel_ref.load(Ordering::Relaxed) {
                            return None;
                        }
                        let ws_report = analyze_websocket_cancellable(cap_ref, Some(cancel_ref));
                        if cancel_ref.load(Ordering::Relaxed) {
                            return None;
                        }
                        let mail_report = analyze_mail_cancellable(cap_ref, Some(cancel_ref));
                        if cancel_ref.load(Ordering::Relaxed) {
                            return None;
                        }
                        let dns_deep_report =
                            analyze_dns_deep_cancellable(cap_ref, txns_ref, Some(cancel_ref));
                        if cancel_ref.load(Ordering::Relaxed) {
                            return None;
                        }
                        let mut dbc_reload_outcome: Option<Result<(usize, usize), String>> = None;
                        let dbc_db = match dbc_path_for_scan.as_ref() {
                            Some(path) => match load_dbc_file(path) {
                                Ok(db) => {
                                    dbc_reload_outcome =
                                        Some(Ok((db.message_count, db.signal_count)));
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
                        let ics = match analyze_ics_cancellable(cap_ref, Some(cancel_ref)) {
                            Ok(report) => report,
                            Err(e) => {
                                let mut report = IcsReport::default();
                                report.notes.push(format!("工控分析失败：{e}"));
                                report
                            }
                        };
                        if cancel_ref.load(Ordering::Relaxed) {
                            return None;
                        }
                        let mut iov = match analyze_iov_cancellable(
                            cap_ref,
                            dbc_db.as_ref(),
                            Some(cancel_ref),
                        ) {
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
                        if cancel_ref.load(Ordering::Relaxed) {
                            return None;
                        }
                        let wireless_err =
                            (!wireless_errs.is_empty()).then(|| wireless_errs.join("；"));
                        Some(WorkbenchAuxParts {
                            wifi,
                            bt,
                            tls_summary,
                            auth_lateral,
                            lan_anomaly,
                            ws_report,
                            mail_report,
                            dns_deep_report,
                            dbc_reload_outcome,
                            ics,
                            iov,
                            wireless_err,
                        })
                    });
                    let (web_findings, sql_blinds, webshell_findings, tunnel_findings) =
                        web_handle.join().unwrap_or_else(|_| {
                            eprintln!("[futilewire] Web 分析线程异常终止");
                            None
                        })?;
                    if cancel_ref.load(Ordering::Relaxed) {
                        return None;
                    }
                    let (dns_coverts, icmp_coverts, usb_hid) =
                        net_handle.join().unwrap_or_else(|_| {
                            eprintln!("[futilewire] 网络隐写分析线程异常终止");
                            None
                        })?;
                    if cancel_ref.load(Ordering::Relaxed) {
                        return None;
                    }
                    let intel = analyze_intel_cancellable(
                        cap_ref,
                        txns_ref,
                        &web_findings,
                        &webshell_findings,
                        &tunnel_findings,
                        &sql_blinds,
                        &dns_coverts,
                        &icmp_coverts,
                        Some(cancel_ref),
                    );
                    if cancel_ref.load(Ordering::Relaxed) {
                        return None;
                    }
                    let aux = aux_handle.join().unwrap_or_else(|_| {
                        eprintln!("[futilewire] 辅助分析线程异常终止");
                        None
                    })?;
                    if cancel_ref.load(Ordering::Relaxed) {
                        return None;
                    }
                    Some(WorkbenchScanParts {
                        web_findings,
                        sql_blinds,
                        webshell_findings,
                        tunnel_findings,
                        dns_coverts,
                        icmp_coverts,
                        usb_hid,
                        intel,
                        aux,
                    })
                });
                let WorkbenchScanParts {
                    web_findings,
                    sql_blinds,
                    webshell_findings,
                    tunnel_findings,
                    dns_coverts,
                    icmp_coverts,
                    usb_hid,
                    intel,
                    aux,
                } = scan_parts?;
                let WorkbenchAuxParts {
                    wifi,
                    bt,
                    tls_summary,
                    auth_lateral,
                    lan_anomaly,
                    ws_report,
                    mail_report,
                    dns_deep_report,
                    dbc_reload_outcome,
                    ics,
                    iov,
                    wireless_err,
                } = aux;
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

    pub(super) fn spawn_dbc_rescan(&mut self, dbc_path: Option<PathBuf>, status: String) {
        if self.loading_path.is_some() {
            return;
        }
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
    pub(super) fn spawn_yara_scan(&mut self, custom_rules_path: Option<PathBuf>) {
        if self.loading_path.is_some() || self.workbench_ui.yara_scanning {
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
        let capture_gen = self.active_capture_gen;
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

    pub(super) fn spawn_webshell_rescan(
        &mut self,
        keys: Vec<String>,
        try_defaults: bool,
        key_file: Option<PathBuf>,
        extract_artifact_keys: bool,
    ) {
        if self.loading_path.is_some() {
            return;
        }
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
        let capture_gen = self.active_capture_gen;
        let txns = self.http_txns.clone();
        let web_findings = self.web_findings.clone();
        let tunnel_findings = self.tunnel_findings.clone();
        let sql_blinds = self.sql_blinds.clone();
        let dns_coverts = self.dns_coverts.clone();
        let icmp_coverts = self.icmp_coverts.clone();
        let artifacts = Arc::clone(&self.artifacts);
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
                Ok(Some((ws, Box::new(intel), kf_count, auto_count)))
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

    pub(super) fn spawn_regex_search(&mut self, pattern: String) {
        if self.loading_path.is_some() {
            return;
        }
        let Some(cap) = self.capture.clone() else {
            return;
        };
        if let Some(prev) = self.clues_cancel.take() {
            prev.store(true, Ordering::Relaxed);
        }
        let cancel = Arc::new(AtomicBool::new(false));
        self.clues_cancel = Some(cancel.clone());
        let capture_gen = self.active_capture_gen;
        self.clues_gen = self.clues_gen.wrapping_add(1);
        let clues_gen = self.clues_gen;
        let txns = self.http_txns.clone();
        let tx = self.tx.clone();
        self.clues_searching = true;
        thread::spawn(move || {
            let result = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                search_clues_cancellable(&cap, &txns, &pattern, 500, Some(&cancel))
                    .map_err(|e| e.to_string())
            })) {
                Ok(r) => r,
                Err(_) => Err("线索检索后台线程发生内部异常".to_string()),
            };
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

    pub(super) fn spawn_default_clues(&mut self) {
        if self.loading_path.is_some() {
            return;
        }
        let Some(cap) = self.capture.clone() else {
            return;
        };
        if let Some(prev) = self.clues_cancel.take() {
            prev.store(true, Ordering::Relaxed);
        }
        let cancel = Arc::new(AtomicBool::new(false));
        self.clues_cancel = Some(cancel.clone());
        let capture_gen = self.active_capture_gen;
        self.clues_gen = self.clues_gen.wrapping_add(1);
        let clues_gen = self.clues_gen;
        let txns = self.http_txns.clone();
        let tx = self.tx.clone();
        self.clues_searching = true;
        thread::spawn(move || {
            let result = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                find_default_clues_cancellable(&cap, &txns, 300, Some(&cancel))
            })) {
                Ok(hits) => Ok(hits),
                Err(_) => Err("默认线索检索后台线程发生内部异常".to_string()),
            };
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

    pub(super) fn redetect_tshark(&mut self) {
        if self.tshark_detecting {
            return;
        }
        self.tshark_detecting = true;
        let custom = self.prefs.tshark_path.clone();
        let timeout_secs = self.prefs.tshark_timeout_secs;
        let tx = self.tx.clone();
        thread::spawn(move || {
            let bridge = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                TsharkBridge::detect_with_timeout(custom.as_deref(), Some(timeout_secs))
            })) {
                Ok(bridge) => bridge,
                Err(_) => TsharkBridge::undetected(),
            };
            let _ = tx.send(WorkerEvent::TsharkDetected(bridge));
        });
    }

    pub(super) fn pick_and_open(&mut self) {
        if let Some(path) = rfd::FileDialog::new()
            .add_filter("抓包文件", &["pcap", "pcapng", "cap", "log", "btsnoop"])
            .add_filter("所有文件", &["*"])
            .pick_file()
        {
            self.open_capture(path);
        }
    }

    pub(super) fn remove_ephemeral_decrypt_path(
        path: &std::path::Path,
    ) -> Result<(), std::io::Error> {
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

    pub(super) fn unregister_temp_decrypt_dir(registry: &Mutex<Vec<PathBuf>>, path: &Path) {
        if let Some(dir) = path.parent()
            && let Ok(mut dirs) = registry.lock()
        {
            dirs.retain(|p| p != dir);
        }
    }

    pub(super) fn cleanup_temp_decrypt_files(&mut self, keep: Option<&PathBuf>) {
        let mut retained = Vec::new();
        let loading = self.loading_path.as_ref();
        for p in self.temp_decrypt_files.drain(..) {
            if keep == Some(&p) || loading == Some(&p) {
                retained.push(p);
                continue;
            }
            match Self::remove_ephemeral_decrypt_path(&p) {
                Ok(()) => {
                    Self::unregister_temp_decrypt_dir(&self.temp_decrypt_dirs, &p);
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                    Self::unregister_temp_decrypt_dir(&self.temp_decrypt_dirs, &p);
                }
                Err(_) => {
                    // Retain failed removals so subsequent transitions / Drop retry cleanup (DS3-15).
                    retained.push(p);
                }
            }
        }
        self.temp_decrypt_files = retained;
    }

    pub(super) fn evidence_capture_path<'a>(&'a self, cap: &'a CaptureIndex) -> &'a PathBuf {
        self.origin_capture_path.as_ref().unwrap_or(&cap.path)
    }

    pub(super) fn open_capture(&mut self, path: PathBuf) {
        self.open_capture_inner(path, false);
    }

    pub(super) fn open_capture_inner(&mut self, path: PathBuf, is_decrypted_reopen: bool) {
        // Defer updating `origin_capture_path` and deleting previous temp decrypt files
        // until the new index succeeds so a failed open keeps the current session intact.
        self.pending_external_launch = None;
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
        self.loading_capture_gen = self.loading_capture_gen.wrapping_add(1);
        let capture_gen = self.loading_capture_gen;
        self.filter_gen = self.filter_gen.wrapping_add(1);
        self.stream_gen = self.stream_gen.wrapping_add(1);
        self.stream_loading = false;
        self.filter_running = false;
        self.tshark_tree_loading = false;

        self.error_banner = None;
        self.loading_path = Some(path.clone());
        self.load_progress = IndexProgress::default();

        let tx = self.tx.clone();
        thread::spawn(move || {
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let config = ReassemblyConfig::default();
                let mut last_emit_packets = 0u64;
                let mut last_emit_at: Option<std::time::Instant> = None;
                index_capture_cancellable(&path, &config, Some(&index_cancel), |progress| {
                    let now = std::time::Instant::now();
                    let is_final = progress.bytes_read == progress.total_bytes;
                    let packet_delta = progress.packets_indexed.saturating_sub(last_emit_packets);
                    let time_due = last_emit_at.is_none_or(|at| {
                        now.duration_since(at) >= std::time::Duration::from_millis(100)
                    });
                    if is_final || packet_delta >= 20_000 || (time_due && packet_delta >= 256) {
                        last_emit_packets = progress.packets_indexed;
                        last_emit_at = Some(now);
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

    pub(super) fn handle_intel_action(&mut self, action: IntelAction, cap: &CaptureIndex) {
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
                let Some(sl) = self.storyline_report.clone() else {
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
                let in_capture_tree = {
                    let evidence_path = self.evidence_capture_path(cap);
                    let dest_dir = dest
                        .parent()
                        .filter(|d| !d.as_os_str().is_empty())
                        .unwrap_or_else(|| std::path::Path::new("."));
                    futilewire_core::extract::try_is_inside_capture_tree(evidence_path, dest_dir)
                        .unwrap_or(true)
                };
                if in_capture_tree {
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
                self.storyline_export_gen = self.storyline_export_gen.wrapping_add(1);
                let export_gen = self.storyline_export_gen;
                let tx = self.tx.clone();
                self.intel_ui.export_status =
                    Some((format!("正在后台导出攻击线：{}", dest.display()), false));
                thread::spawn(move || {
                    let result =
                        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                            let content = if is_json {
                                serde_json::to_string_pretty(&*sl).map_err(|e| e.to_string())?
                            } else {
                                render_storyline_markdown(&sl)
                            };
                            use std::io::Write as _;
                            let mut f = std::fs::OpenOptions::new()
                                .write(true)
                                .create_new(true)
                                .open(&dest)
                                .map_err(|e| {
                                    format!("排他创建失败（请指定不存在的新文件）：{e}")
                                })?;
                            f.write_all(content.as_bytes())
                                .map_err(|e| format!("写入失败：{e}"))
                        })) {
                            Ok(r) => r,
                            Err(_) => Err("攻击线导出后台线程发生内部异常".to_string()),
                        };
                    let _ = tx.send(WorkerEvent::StorylineExportDone {
                        export_gen,
                        dest,
                        result,
                    });
                });
            }
            IntelAction::ExportEvidenceBundle { redact } => {
                if self.intel_ui.evidence_exporting {
                    return;
                }
                let Some(sl) = self.storyline_report.clone() else {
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
                let capture_gen = self.active_capture_gen;
                self.evidence_export_gen = self.evidence_export_gen.wrapping_add(1);
                let export_gen = self.evidence_export_gen;
                self.intel_ui.evidence_exporting = true;
                self.intel_ui.export_status = Some(("正在生成离线证据包...".to_string(), false));

                let filter_expr =
                    (!self.applied_filter.is_empty()).then(|| self.applied_filter.clone());
                let matched_packets = ((!self.applied_filter.is_empty()
                    || self.time_window.is_some())
                    && !self.filter_running)
                    .then_some(self.visible_packets.len());
                let matched_frames: Option<HashSet<u32>> = ((!self.applied_filter.is_empty()
                    || self.time_window.is_some())
                    && !self.filter_running)
                    .then(|| {
                        self.visible_packets
                            .iter()
                            .map(|i| i.saturating_add(1))
                            .collect()
                    });
                let storyline = sl;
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
                    let result =
                        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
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
                            export_evidence_bundle(&input, &out_dir, &opts)
                                .map_err(|e| e.to_string())
                        })) {
                            Ok(r) => r,
                            Err(_) => Err("离线证据包导出后台线程发生内部异常".to_string()),
                        };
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

    pub(super) fn spawn_subpcap_export(&mut self) {
        if self.loading_path.is_some() || self.subpcap_exporting {
            return;
        }
        let Some(cap) = self.capture.clone() else {
            return;
        };
        if self.visible_packets.is_empty() {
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
        let capture_gen = self.active_capture_gen;
        self.subpcap_export_gen = self.subpcap_export_gen.wrapping_add(1);
        let export_gen = self.subpcap_export_gen;
        self.subpcap_exporting = true;
        self.subpcap_status = Some(("正在流式导出子抓包...".to_string(), false));
        let selected = self.visible_packets.to_vec();
        let tx = self.tx.clone();
        thread::spawn(move || {
            let result = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                export_subpcap_by_indices(
                    &cap,
                    &evidence_path,
                    &selected,
                    &dest,
                    None,
                    Some(&cancel),
                )
                .map_err(|e| e.to_string())
            })) {
                Ok(r) => r,
                Err(_) => Err("子抓包导出后台线程发生内部异常".to_string()),
            };
            let _ = tx.send(WorkerEvent::SubPcapExportDone {
                capture_gen,
                export_gen,
                result,
            });
        });
    }

    pub(super) fn request_tshark_tree(&mut self, frame_number: u32) {
        let Some(cap) = &self.capture else {
            return;
        };
        if !self.tshark.is_available() || self.tshark_tree_loading {
            return;
        }
        let capture_gen = self.active_capture_gen;
        self.tshark_tree_gen = self.tshark_tree_gen.wrapping_add(1);
        let tree_gen = self.tshark_tree_gen;
        self.tshark_tree_loading = true;
        self.tshark_tree_frame = Some(frame_number);
        let bridge = self.tshark.clone();
        let path = cap.path.clone();
        let tx = self.tx.clone();
        thread::spawn(move || {
            let result = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                bridge
                    .packet_detail_tree(&path, frame_number)
                    .map_err(|e| e.to_string())
            })) {
                Ok(r) => r,
                Err(_) => Err("tshark 协议树后台线程发生内部异常".to_string()),
            };
            let _ = tx.send(WorkerEvent::TsharkTreeDone {
                capture_gen,
                tree_gen,
                frame: frame_number,
                result,
            });
        });
    }

    pub(super) fn open_stream(&mut self, stream_id: u32) {
        if self.loading_path.is_some() {
            return;
        }
        let Some(cap) = self.capture.clone() else {
            return;
        };
        let capture_gen = self.active_capture_gen;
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
        self.stream_page = 0;
        let tx = self.tx.clone();
        thread::spawn(move || {
            let result = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                cap.follow_stream(stream_id, 4 * 1024 * 1024)
                    .map(|payload| {
                        // Precompute UTF-8 lossy previews off the UI thread (M-08, R-07).
                        const MAX_INLINE_TEXT_BYTES: usize = 256 * 1024;
                        let texts = payload
                            .segments
                            .iter()
                            .map(|seg| {
                                let shown = seg.data.len().min(MAX_INLINE_TEXT_BYTES);
                                let mut s =
                                    String::from_utf8_lossy(&seg.data[..shown]).into_owned();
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
                    .map_err(|e| e.to_string())
            })) {
                Ok(r) => r,
                Err(_) => Err("流重组后台线程发生内部异常".to_string()),
            };
            let _ = tx.send(WorkerEvent::StreamLoaded {
                capture_gen,
                stream_gen,
                result,
            });
        });
    }

    pub(super) fn recorrelate_ioc(&mut self) {
        if let Some(flag) = self.ioc_cancel.take() {
            flag.store(true, Ordering::Relaxed);
        }
        self.ioc_gen = self.ioc_gen.wrapping_add(1);
        let Some(rules) = self.ioc_rules.clone() else {
            self.ioc_report = None;
            if self.capture.is_some() {
                self.rebuild_storyline_from_state();
            }
            return;
        };
        let Some(cap) = self.capture.clone() else {
            return;
        };
        let cancel = Arc::new(AtomicBool::new(false));
        self.ioc_cancel = Some(cancel.clone());
        let ioc_gen = self.ioc_gen;
        let capture_gen = self.active_capture_gen;
        let txns = self.http_txns.clone();
        let artifacts = self.artifacts.clone();
        let tls = self.tls_summary.clone();
        let dns_deep = self.dns_deep_report.clone();
        let tx = self.tx.clone();
        let total = rules.total_rules();
        self.ioc_status = Some((format!("正在后台关联 {total} 条 IOC/规则..."), false));
        thread::spawn(move || {
            let result = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                futilewire_core::match_ioc_rules_cancellable(
                    rules.as_ref(),
                    cap.as_ref(),
                    txns.as_slice(),
                    artifacts.as_slice(),
                    tls.as_ref(),
                    Some(dns_deep.as_ref()),
                    Some(cancel.as_ref()),
                )
            })) {
                Ok(report) => Ok(report),
                Err(_) => Err("IOC 关联后台线程发生内部异常".to_string()),
            };
            if cancel.load(Ordering::Relaxed) {
                return;
            }
            let _ = tx.send(WorkerEvent::IocCorrelateDone {
                capture_gen,
                ioc_gen,
                result,
            });
        });
    }

    pub(super) fn import_ioc_rules_dialog(&mut self) {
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
        self.ioc_import_gen = self.ioc_import_gen.wrapping_add(1);
        let import_gen = self.ioc_import_gen;
        let loading_msg = "正在后台读取 IOC/规则文件...".to_string();
        self.ioc_status = Some((loading_msg.clone(), false));
        self.workbench_ui.status_msg = Some((loading_msg, false));
        let tx = self.tx.clone();
        thread::spawn(move || {
            let result = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                futilewire_core::load_ioc_rule_files(&paths).map_err(|e| e.to_string())
            })) {
                Ok(r) => r,
                Err(_) => Err("IOC/规则读取后台线程发生内部异常".to_string()),
            };
            let _ = tx.send(WorkerEvent::IocRulesLoaded { import_gen, result });
        });
    }

    pub(super) fn clear_ioc_rules(&mut self) {
        if let Some(flag) = self.ioc_cancel.take() {
            flag.store(true, Ordering::Relaxed);
        }
        self.ioc_gen = self.ioc_gen.wrapping_add(1);
        self.ioc_import_gen = self.ioc_import_gen.wrapping_add(1);
        self.ioc_rules = None;
        self.ioc_report = None;
        if self.capture.is_some() {
            self.rebuild_storyline_from_state();
        }
        self.ioc_status = Some(("已清除 IOC / 规则集".to_string(), false));
        self.workbench_ui.status_msg = Some(("已清除 IOC / 规则集".to_string(), false));
    }

    pub(super) fn spawn_handoff_bundle_export(&mut self, cap: Arc<CaptureIndex>) {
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
        let capture_gen = self.active_capture_gen;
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
            let result = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let input = futilewire_core::HandoffInput {
                    capture_path: &evidence_path,
                    index: &cap,
                    artifacts: &artifacts,
                    storyline: storyline.as_deref(),
                    ioc_report: ioc_report.as_deref(),
                    quarantine_dir: Some(&qdir),
                    redact,
                    generated_at: None,
                };
                futilewire_core::export_handoff_bundle_cancellable(&input, &out_dir, None)
                    .map_err(|e| e.to_string())
            })) {
                Ok(r) => r,
                Err(_) => Err("交接包导出后台线程发生内部异常".to_string()),
            };
            let _ = tx.send(WorkerEvent::HandoffBundleDone {
                capture_gen,
                export_gen,
                result,
            });
        });
    }
}
