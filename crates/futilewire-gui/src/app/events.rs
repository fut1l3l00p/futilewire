use super::*;

impl FutilewireApp {
    pub(super) fn rebuild_storyline_from_state(&mut self) {
        let Some(cap) = self.capture.clone() else {
            self.storyline_gen = self.storyline_gen.wrapping_add(1);
            self.storyline_report = None;
            return;
        };
        let capture_gen = self.active_capture_gen;
        self.storyline_gen = self.storyline_gen.wrapping_add(1);
        let storyline_gen = self.storyline_gen;
        let intel = self.intel_report.clone();
        let web_findings = self.web_findings.clone();
        let webshell_findings = self.webshell_findings.clone();
        let tunnel_findings = self.tunnel_findings.clone();
        let sql_blinds = self.sql_blinds.clone();
        let dns_coverts = self.dns_coverts.clone();
        let icmp_coverts = self.icmp_coverts.clone();
        let artifacts = self.artifacts.clone();
        let clues = self.clues.clone();
        let auth_lateral = self.auth_lateral_report.clone();
        let lan_anomaly = self.lan_anomaly_report.clone();
        let ics = self.ics_report.clone();
        let iov = self.iov_report.clone();
        let ioc_report = self.ioc_report.clone();
        let tx = self.tx.clone();
        thread::spawn(move || {
            let result = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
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
                extend_storyline_with_ics_iov(
                    &mut storyline,
                    &cap,
                    Some(ics.as_ref()),
                    Some(iov.as_ref()),
                );
                if let Some(ref report) = ioc_report {
                    futilewire_core::extend_storyline_with_ioc(&mut storyline, report);
                }
                storyline
            })) {
                Ok(storyline) => Ok(Box::new(storyline)),
                Err(_) => Err("攻击线构建后台线程发生内部异常".to_string()),
            };
            let _ = tx.send(WorkerEvent::StorylineReady {
                capture_gen,
                storyline_gen,
                result,
            });
        });
    }

    pub(super) fn set_time_window(&mut self, window: Option<TimeWindow>) {
        self.time_window = window;
        self.recompute_visible_indices();
    }

    pub(super) fn recompute_visible_indices(&mut self) {
        let Some(cap) = &self.capture else {
            self.visible_packets = PacketSet::All(0);
            return;
        };
        let packet_len = cap.packets.len();
        let tw = self.time_window;
        let matches_window = |idx: u32| -> bool {
            let i = idx as usize;
            if i >= packet_len {
                return false;
            }
            let Some(tw) = tw else {
                return true;
            };
            if !cap.packet_has_timestamp(i) {
                return false;
            }
            let abs_ts = cap.base_ts_us.saturating_add(cap.packets[i].ts_rel_us);
            tw.contains(abs_ts)
        };
        match (&self.filter_matched, tw) {
            (PacketSet::All(len), None) => {
                self.visible_packets = PacketSet::All((*len).min(packet_len));
            }
            (PacketSet::Filtered(_), None) => {
                self.visible_packets = self.filter_matched.clone();
            }
            (PacketSet::All(len), Some(_)) => {
                let mut visible = Vec::new();
                let count = (*len).min(packet_len);
                for idx in 0..count as u32 {
                    if matches_window(idx) {
                        visible.push(idx);
                    }
                }
                self.visible_packets = PacketSet::from_vec(visible);
            }
            (PacketSet::Filtered(indices), Some(_)) => {
                let mut visible = Vec::new();
                for &idx in indices.iter() {
                    if matches_window(idx) {
                        visible.push(idx);
                    }
                }
                self.visible_packets = PacketSet::from_vec(visible);
            }
        }
    }

    pub(super) fn rebuild_timeline_and_graph(&mut self) {
        let Some(cap) = self.capture.clone() else {
            self.derive_gen = self.derive_gen.wrapping_add(1);
            self.timeline_histogram = TimelineHistogram::default();
            self.correlation_graph = CorrelationGraph::default();
            return;
        };
        let capture_gen = self.active_capture_gen;
        self.derive_gen = self.derive_gen.wrapping_add(1);
        let derive_gen = self.derive_gen;
        let web_findings = self.web_findings.clone();
        let webshell_findings = self.webshell_findings.clone();
        let tunnel_findings = self.tunnel_findings.clone();
        let auth_lateral = self.auth_lateral_report.clone();
        let lan_anomaly = self.lan_anomaly_report.clone();
        let dns_deep = self.dns_deep_report.clone();
        let storyline_report = self.storyline_report.clone();
        let http_txns = self.http_txns.clone();
        let tls_summary = self.tls_summary.clone();
        let artifacts = self.artifacts.clone();
        let intel_report = self.intel_report.clone();
        let mail_report = self.mail_report.clone();
        let tx = self.tx.clone();
        thread::spawn(move || {
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let frame_ts = |frame_no: u32| -> Option<i64> {
                    let idx = frame_no.checked_sub(1)? as usize;
                    let rec = cap.packets.get(idx)?;
                    if !cap.packet_has_timestamp(idx) {
                        return None;
                    }
                    Some(cap.base_ts_us.saturating_add(rec.ts_rel_us))
                };

                let mut alerts: Vec<(i64, bool)> = Vec::new();
                for f in web_findings.iter() {
                    if let Some(fno) = f.frame_number
                        && let Some(ts) = frame_ts(fno)
                    {
                        alerts.push((
                            ts,
                            matches!(f.severity, Severity::High | Severity::Critical),
                        ));
                    }
                }
                for f in webshell_findings.iter() {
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
                for f in tunnel_findings.iter() {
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
                for ev in &auth_lateral.events {
                    if matches!(ev.outcome, futilewire_core::AuthOutcome::Failure)
                        && let Some(ts) = frame_ts(ev.frame_number)
                    {
                        alerts.push((ts, true));
                    }
                }
                for hint in &auth_lateral.lateral_hints {
                    if let Some(ts) = frame_ts(hint.first_frame) {
                        alerts.push((ts, true));
                    }
                }
                for a in &lan_anomaly.arp_anomalies {
                    if a.is_spoof_suspected
                        && let Some(ts) = frame_ts(a.first_frame)
                    {
                        alerts.push((ts, true));
                    }
                }
                if lan_anomaly.rogue_dhcp_suspected {
                    for d in &lan_anomaly.dhcp_servers {
                        if let Some(ts) = frame_ts(d.first_frame) {
                            alerts.push((ts, true));
                        }
                    }
                }
                for r in &lan_anomaly.icmp_redirects {
                    if let Some(ts) = frame_ts(r.first_frame) {
                        alerts.push((ts, false));
                    }
                }
                for nx in &dns_deep.nxdomain_bursts {
                    if let Some(ts) = frame_ts(nx.first_frame) {
                        alerts.push((ts, true));
                    }
                }
                for dga in &dns_deep.dga_candidates {
                    if let Some(ts) = frame_ts(dga.first_frame) {
                        alerts.push((ts, true));
                    }
                }
                for ff in &dns_deep.fast_flux_domains {
                    if let Some(ts) = frame_ts(ff.first_frame) {
                        alerts.push((ts, true));
                    }
                }
                for doh in &dns_deep.doh_dot_endpoints {
                    if let Some(ts) = frame_ts(doh.first_frame) {
                        alerts.push((ts, false));
                    }
                }
                if let Some(ref sl) = storyline_report {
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
                let timeline = build_timeline_histogram(&cap, &alerts, 80);

                let g_input = GraphBuildInput {
                    index: &cap,
                    http_txns: http_txns.as_slice(),
                    tls_summary: Some(tls_summary.as_ref()),
                    artifacts: artifacts.as_slice(),
                    web_findings: web_findings.as_slice(),
                    webshell_findings: webshell_findings.as_slice(),
                    tunnel_findings: tunnel_findings.as_slice(),
                    intel: Some(intel_report.as_ref()),
                    auth_lateral: Some(auth_lateral.as_ref()),
                    dns_deep: Some(dns_deep.as_ref()),
                    mail: Some(mail_report.as_ref()),
                };
                let graph = build_correlation_graph(&g_input);
                (timeline, graph)
            }));
            let result = match result {
                Ok(pair) => Ok(pair),
                Err(_) => Err("时间线/关系图构建后台线程发生内部异常".to_string()),
            };
            let _ = tx.send(WorkerEvent::TimelineGraphReady {
                capture_gen,
                derive_gen,
                result,
            });
        });
    }

    pub(super) fn apply_filter(&mut self) {
        if self.loading_path.is_some() {
            return;
        }
        let Some(cap) = self.capture.clone() else {
            return;
        };
        let expr = self.filter_input.trim().to_string();
        if let Some(flag) = self.filter_cancel.take() {
            flag.store(true, Ordering::Relaxed);
        }
        self.filter_gen = self.filter_gen.wrapping_add(1);
        let filter_gen = self.filter_gen;
        let capture_gen = self.active_capture_gen;
        self.filter_error = None;

        if expr.is_empty() {
            self.filter_running = false;
            self.filter_matched = PacketSet::All(cap.packets.len());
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
            let result = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                futilewire_core::filter::filter_packets_with_cancel(&cap, &expr, Some(&cancel))
            })) {
                Ok(r) => r,
                Err(_) => Err(FilterError::Io("过滤后台线程发生内部异常".to_string())),
            };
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

    pub(super) fn select_packet(&mut self, pkt_idx: u32) {
        let Some(cap) = &self.capture else {
            return;
        };
        if self.selected_frame_idx == Some(pkt_idx) && self.selected_detail.is_some() {
            return;
        }
        self.selected_frame_idx = Some(pkt_idx);
        self.scroll_to_selected = true;
        self.tshark_tree_frame = None;
        self.tshark_tree_text = None;
        // Keep `tshark_tree_loading` intact while an in-flight request is pending;
        // its completion clears the flag (even if no longer matching the selected frame).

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

    pub(super) fn drain_events(&mut self, ctx: &egui::Context) {
        while let Ok(ev) = self.rx.try_recv() {
            match ev {
                WorkerEvent::IndexProgress {
                    capture_gen,
                    progress,
                } => {
                    if capture_gen != self.loading_capture_gen {
                        continue;
                    }
                    self.load_progress = progress;
                    ctx.request_repaint();
                }
                WorkerEvent::IndexDone {
                    capture_gen,
                    result,
                } => {
                    if capture_gen != self.loading_capture_gen {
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
                            self.timeline_histogram = TimelineHistogram::default();
                            self.correlation_graph = CorrelationGraph::default();
                            let packet_len = index.packets.len();
                            self.filter_matched = PacketSet::All(packet_len);
                            self.visible_packets = PacketSet::All(packet_len);
                            let has_packets = !index.packets.is_empty();
                            self.selected_frame_idx = None;
                            self.scroll_to_selected = false;
                            self.selected_detail = None;
                            self.detail_error = None;
                            self.tshark_tree_frame = None;
                            self.tshark_tree_text = None;
                            self.tshark_tree_loading = false;
                            self.active_stream = None;
                            self.cached_stream_texts.clear();
                            self.stream_error = None;
                            self.stream_loading = false;
                            self.stream_page = 0;
                            self.filter_error = None;
                            self.applied_filter.clear();
                            self.filter_engine = FilterEngine::None;
                            self.http_txns = Arc::new(Vec::new());
                            self.http_paths.clear();
                            self.artifacts = Arc::new(Vec::new());
                            self.clues = Arc::new(Vec::new());
                            self.web_findings = Arc::new(Vec::new());
                            self.webshell_findings = Arc::new(Vec::new());
                            self.tunnel_findings = Arc::new(Vec::new());
                            self.sql_blinds = Arc::new(Vec::new());
                            self.dns_coverts = Arc::new(Vec::new());
                            self.icmp_coverts = Arc::new(Vec::new());
                            self.usb_hid = UsbHidResult::default();
                            self.intel_report = Arc::new(IntelReport::default());
                            self.storyline_report = None;
                            self.wifi_report = WifiReport::default();
                            self.bt_report = BtReport::default();
                            self.tls_summary = Arc::new(TlsSummary::default());
                            self.tls_ui.reset_for_new_capture();
                            self.auth_lateral_report = Arc::new(AuthLateralReport::default());
                            self.lan_anomaly_report = Arc::new(LanAnomalyReport::default());
                            self.ws_report = WsReport::default();
                            self.mail_report = Arc::new(MailReport::default());
                            self.dns_deep_report = Arc::new(DnsDeepReport::default());
                            self.lateral_ui.reset_for_new_capture();
                            self.wireless_ui.reset_for_new_capture(
                                index.stats.has_wireless,
                                index.stats.has_bluetooth,
                            );
                            if let Some(msg) = prev_wireless_msg {
                                self.wireless_ui.status_msg = Some(msg);
                            }
                            self.ics_report = Arc::new(IcsReport::default());
                            self.iov_report = Arc::new(IovReport::default());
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
                            self.active_capture_gen = self.loading_capture_gen;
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
                                Self::unregister_temp_decrypt_dir(
                                    &self.temp_decrypt_dirs,
                                    bad_path,
                                );
                            }
                            self.pending_origin_path = None;
                            self.pending_decrypted_reopen = false;
                            self.filter_running = false;
                            self.stream_loading = false;
                            self.tshark_tree_loading = false;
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
                    if capture_gen != self.active_capture_gen || scan_gen != self.scan_gen {
                        continue;
                    }
                    self.workbench_scanning_gen = None;
                    self.scan_cancel = None;
                    self.http_txns = Arc::new(txns);
                    self.http_paths = paths;
                    self.artifacts = Arc::new(artifacts);
                    self.web_findings = Arc::new(web_findings);
                    self.webshell_findings = Arc::new(webshell_findings);
                    self.tunnel_findings = Arc::new(tunnel_findings);
                    self.sql_blinds = Arc::new(sql_blinds);
                    self.dns_coverts = Arc::new(dns_coverts);
                    self.icmp_coverts = Arc::new(icmp_coverts);
                    self.usb_hid = *usb_hid;
                    self.intel_report = Arc::new(*intel);
                    self.wifi_report = *wifi;
                    self.bt_report = *bt;
                    self.ics_report = Arc::new(*ics);
                    if apply_workbench_iov_report(
                        dbc_gen,
                        self.dbc_applied_gen,
                        &mut self.iov_report,
                        *iov,
                    ) {
                        self.ics_iov_ui.iov_cache.clear();
                        apply_workbench_dbc_reload_outcome(
                            dbc_reload_outcome,
                            self.iov_report.as_ref(),
                            &mut self.ics_iov_ui.dbc_path,
                            &mut self.ics_iov_ui.selected_dbc_series,
                            &mut self.ics_iov_ui.status_msg,
                        );
                    }
                    self.tls_summary = Arc::new(*tls_summary);
                    self.auth_lateral_report = Arc::new(*auth_lateral);
                    self.lan_anomaly_report = Arc::new(*lan_anomaly);
                    let (ws_report, mail_report, dns_deep_report) = *m1_reports;
                    self.ws_report = ws_report;
                    self.mail_report = Arc::new(mail_report);
                    self.dns_deep_report = Arc::new(dns_deep_report);
                    if let Some((enrich_cap_gen, outcome)) = self.pending_bt_enrich.as_ref()
                        && *enrich_cap_gen == capture_gen
                    {
                        apply_bt_enrich_outcome(&mut self.bt_report, outcome);
                    }
                    if let Some(err) = wireless_err {
                        self.wireless_ui.status_msg = Some((err, true));
                    }
                    // Only commit scan clues if no newer user clues search ran in the meantime (N-04).
                    if clues_gen == self.clues_gen {
                        self.clues = Arc::new(clues);
                    }
                    self.analysis_ui.reset_caches();
                    self.recorrelate_ioc();
                    ctx.request_repaint();
                }
                WorkerEvent::TlsDecryptDone {
                    capture_gen,
                    decrypt_gen,
                    result,
                } => {
                    if decrypt_gen != self.tls_decrypt_gen || capture_gen != self.active_capture_gen
                    {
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
                    if enrich_gen != self.lateral_enrich_gen
                        || capture_gen != self.active_capture_gen
                    {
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
                    if decrypt_gen != self.decrypt_gen || capture_gen != self.active_capture_gen {
                        if let Ok(stale_path) = result
                            && self.loading_path.as_ref() != Some(&stale_path)
                        {
                            let _ = Self::remove_ephemeral_decrypt_path(&stale_path);
                            Self::unregister_temp_decrypt_dir(&self.temp_decrypt_dirs, &stale_path);
                        }
                        if decrypt_gen == self.decrypt_gen {
                            self.wireless_ui.decrypting = false;
                            self.decrypt_cancel = None;
                        }
                        continue;
                    }
                    self.wireless_ui.decrypting = false;
                    self.decrypt_cancel = None;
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
                    if enrich_gen != self.bt_enrich_gen || capture_gen != self.active_capture_gen {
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
                    if capture_gen != self.active_capture_gen || scan_gen != self.scan_gen {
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
                    if capture_gen != self.active_capture_gen
                        || rescan_gen != self.webshell_rescan_gen
                    {
                        continue;
                    }
                    self.webshell_rescanning = false;
                    self.webshell_rescan_cancel = None;
                    match result {
                        Ok((findings, intel, kf_count, auto_count)) => {
                            let n = findings.len();
                            self.webshell_findings = Arc::new(findings);
                            self.intel_report = Arc::new(*intel);
                            self.analysis_ui.selected_webshell_idx = None;
                            self.rebuild_storyline_from_state();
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
                    if capture_gen != self.active_capture_gen || clues_gen != self.clues_gen {
                        continue;
                    }
                    self.clues_searching = false;
                    self.clues_cancel = None;
                    match result {
                        Ok(hits) => {
                            self.clues = Arc::new(hits);
                            self.workbench_ui.status_msg = None;
                            self.rebuild_storyline_from_state();
                        }
                        Err(e) => {
                            self.workbench_ui.status_msg = Some((format!("检索失败：{e}"), true));
                        }
                    }
                    ctx.request_repaint();
                }
                WorkerEvent::StorylineReady {
                    capture_gen,
                    storyline_gen,
                    result,
                } => {
                    if capture_gen != self.active_capture_gen || storyline_gen != self.storyline_gen
                    {
                        continue;
                    }
                    match result {
                        Ok(storyline) => {
                            self.storyline_report = Some(Arc::new(*storyline));
                        }
                        Err(e) => {
                            self.error_banner = Some(format!("攻击线重建失败：{e}"));
                        }
                    }
                    self.rebuild_timeline_and_graph();
                    ctx.request_repaint();
                }
                WorkerEvent::TimelineGraphReady {
                    capture_gen,
                    derive_gen,
                    result,
                } => {
                    if capture_gen != self.active_capture_gen || derive_gen != self.derive_gen {
                        continue;
                    }
                    match result {
                        Ok((timeline, graph)) => {
                            self.timeline_histogram = timeline;
                            self.correlation_graph = graph;
                        }
                        Err(e) => {
                            self.error_banner = Some(format!("时间线/关系图构建失败：{e}"));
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
                    if capture_gen != self.active_capture_gen || filter_gen != self.filter_gen {
                        continue;
                    }
                    match result {
                        Ok(matched) => {
                            self.filter_running = false;
                            self.filter_cancel = None;
                            self.filter_matched = PacketSet::from_vec(matched);
                            self.recompute_visible_indices();
                            self.applied_filter = expr;
                            self.filter_engine = FilterEngine::RustCore;
                            self.filter_error = None;
                        }
                        Err(FilterError::NeedsTshark(field)) => {
                            if !self.tshark.is_available() {
                                self.filter_running = false;
                                self.filter_cancel = None;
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
                                    let res = match std::panic::catch_unwind(
                                        std::panic::AssertUnwindSafe(|| {
                                            bridge
                                                .filter_frame_numbers(&path, &expr)
                                                .map_err(|e| e.to_string())
                                        }),
                                    ) {
                                        Ok(r) => r,
                                        Err(_) => {
                                            Err("tshark 过滤后台线程发生内部异常".to_string())
                                        }
                                    };
                                    let _ = tx.send(WorkerEvent::TsharkFilterDone {
                                        capture_gen,
                                        filter_gen,
                                        expr,
                                        result: res,
                                    });
                                });
                            } else {
                                self.filter_running = false;
                                self.filter_cancel = None;
                            }
                        }
                        Err(err) => {
                            self.filter_running = false;
                            self.filter_cancel = None;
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
                    if capture_gen != self.active_capture_gen || filter_gen != self.filter_gen {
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
                            let matched: Vec<u32> = frames
                                .into_iter()
                                .filter_map(|f| f.checked_sub(1))
                                .filter(|&idx| idx < max_len)
                                .collect();
                            self.filter_matched = PacketSet::from_vec(matched);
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
                    tree_gen,
                    frame,
                    result,
                } => {
                    if capture_gen != self.active_capture_gen || tree_gen != self.tshark_tree_gen {
                        continue;
                    }
                    self.tshark_tree_loading = false;
                    if self.tshark_tree_frame == Some(frame) {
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
                    if capture_gen != self.active_capture_gen || stream_gen != self.stream_gen {
                        continue;
                    }
                    self.stream_loading = false;
                    match result {
                        Ok((payload, texts)) => {
                            self.active_stream = Some(payload);
                            self.cached_stream_texts = texts;
                            self.stream_error = None;
                            self.stream_page = 0;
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
                    if capture_gen != self.active_capture_gen || decode_gen != self.decode_gen {
                        continue;
                    }
                    self.decode_cancel = None;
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
                    result,
                } => {
                    if capture_gen != self.active_capture_gen || decode_gen != self.decode_gen {
                        continue;
                    }
                    self.decode_cancel = None;
                    if self
                        .active_stream
                        .as_ref()
                        .is_none_or(|s| s.stream_id != stream_id)
                    {
                        self.decode_ui.running = false;
                        continue;
                    }
                    match result {
                        Ok(results) => self.decode_ui.set_stream_results(stream_id, results),
                        Err(e) => {
                            self.decode_ui.running = false;
                            self.decode_ui.status_msg =
                                Some((format!("流批量解码失败：{e}"), true));
                        }
                    }
                    ctx.request_repaint();
                }
                WorkerEvent::SubPcapExportDone {
                    capture_gen,
                    export_gen,
                    result,
                } => {
                    if capture_gen != self.active_capture_gen
                        || export_gen != self.subpcap_export_gen
                    {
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
                    if capture_gen != self.active_capture_gen
                        || export_gen != self.evidence_export_gen
                    {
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
                    if capture_gen != self.active_capture_gen
                        || export_gen != self.handoff_export_gen
                    {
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
                    result,
                } => {
                    if capture_gen != self.active_capture_gen || ioc_gen != self.ioc_gen {
                        if ioc_gen == self.ioc_gen {
                            self.ioc_cancel = None;
                        }
                        continue;
                    }
                    self.ioc_cancel = None;
                    match result {
                        Ok(report) => {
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
                            self.ioc_report = Some(Arc::new(report));
                            self.rebuild_storyline_from_state();
                        }
                        Err(e) => {
                            let msg = format!("IOC/规则关联失败：{e}");
                            self.ioc_status = Some((msg.clone(), true));
                            self.workbench_ui.status_msg = Some((msg, true));
                            self.rebuild_storyline_from_state();
                        }
                    }
                    ctx.request_repaint();
                }
                WorkerEvent::IocRulesLoaded { import_gen, result } => {
                    if import_gen != self.ioc_import_gen {
                        continue;
                    }
                    match result {
                        Ok(rs) => {
                            let total = rs.total_rules();
                            self.ioc_rules = Some(Arc::new(rs));
                            if self.capture.is_some() {
                                let msg = format!("已导入 {total} 条 IOC/规则，正在后台关联...");
                                self.ioc_status = Some((msg.clone(), false));
                                self.workbench_ui.status_msg = Some((msg, false));
                                self.recorrelate_ioc();
                            } else {
                                let msg =
                                    format!("已导入 {total} 条 IOC/规则（打开抓包后自动关联）");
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
                    ctx.request_repaint();
                }
                WorkerEvent::StorylineExportDone {
                    export_gen,
                    dest,
                    result,
                } => {
                    if export_gen != self.storyline_export_gen {
                        continue;
                    }
                    match result {
                        Ok(()) => {
                            self.intel_ui.export_status =
                                Some((format!("已导出：{}", dest.display()), false));
                        }
                        Err(e) => {
                            self.intel_ui.export_status = Some((e, true));
                        }
                    }
                    ctx.request_repaint();
                }
                #[cfg(feature = "yara")]
                WorkerEvent::YaraScanDone {
                    capture_gen,
                    yara_gen,
                    result,
                } => {
                    if capture_gen != self.active_capture_gen || yara_gen != self.yara_gen {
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
                    if capture_gen != self.active_capture_gen || preview_gen != self.preview_gen {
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

    pub(super) fn handle_dropped_files(&mut self, ctx: &egui::Context) {
        let dropped = ctx.input(|i| i.raw.dropped_files.clone());
        if let Some(file) = dropped.into_iter().next() {
            let path = file.path().to_path_buf();
            if path.is_file() {
                self.open_capture(path);
            }
        }
    }

    pub(super) fn handle_shortcuts(&mut self, ctx: &egui::Context) {
        if ctx.input_mut(|i| i.consume_key(egui::Modifiers::CTRL, egui::Key::F)) {
            self.active_tab = ActiveTab::Packets;
            self.focus_filter_next = true;
            return;
        }
        if self.active_tab != ActiveTab::Packets || self.visible_packets.is_empty() {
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
                .and_then(|idx| self.visible_packets.index_of(idx))
                .unwrap_or(0) as isize;
            let next_pos =
                (cur_pos + step).clamp(0, self.visible_packets.len() as isize - 1) as usize;
            let Some(next_idx) = self.visible_packets.get(next_pos) else {
                return;
            };
            self.select_packet(next_idx);
        }
    }
}
