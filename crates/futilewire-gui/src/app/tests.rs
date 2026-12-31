use super::*;

#[test]
fn dbc_failure_does_not_block_workbench_iov_report_and_success_advances_gen() {
    let mut iov_report = Arc::new(IovReport::default());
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
    let mut iov_report = Arc::new(IovReport::default());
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
        iov_report.as_ref(),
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
        dbc_wave_cache: Default::default(),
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

    let mut intel_ui = IntelUiState::default();
    intel_ui.stage_filter = Some(futilewire_core::StorylineStage::C2);
    intel_ui.storyline_search = "beacon".to_string();
    intel_ui.export_status = Some(("exported".to_string(), false));
    intel_ui.evidence_exporting = true;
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
