//! Protocol parsers for automotive / IoV forensics:
//! ISO-TP, UDS, OBD-II, DoIP, SOME/IP(+SD) and SAE J1939.
//!
//! All parsers are pure functions over bounded byte buffers. They never touch
//! files or global state, and every dynamic table has an explicit hard limit.

use std::collections::HashMap;

use crate::model::{TransportProto, linktype};
use crate::web_audit::Severity;

use super::{
    IovProtocol, MAX_IOV_ISOTP_CHANNELS, MAX_IOV_ISOTP_PDU_BYTES, MAX_IOV_J1939_SESSIONS,
    MAX_IOV_TCP_STREAM_BYTES, PacketIovMatch,
};

/// One decoded event produced by a protocol parser before capture metadata
/// (frame number, stream id, endpoints) is attached by the analyzer.
#[derive(Clone, Debug)]
pub(crate) struct ParsedIovFrame {
    pub protocol: IovProtocol,
    pub operation: String,
    pub service_or_pgn: Option<u32>,
    pub detail: String,
    pub is_sensitive: bool,
    pub anomaly: Option<ParsedAnomaly>,
    pub sec_access_req: bool,
    pub sec_access_nrc: bool,
    pub doip_reject: bool,
    /// Offset of the message inside a reassembled TCP stream buffer.
    pub stream_offset: usize,
}

/// Result of scanning a concatenated IoT/automotive stream.
pub(crate) struct ParsedIovStream {
    pub frames: Vec<ParsedIovFrame>,
    pub truncated: bool,
}

const MAX_IOV_STREAM_MESSAGES: usize = 256;

impl ParsedIovFrame {
    pub(crate) fn new(
        protocol: IovProtocol,
        operation: impl Into<String>,
        service_or_pgn: Option<u32>,
        detail: impl Into<String>,
        is_sensitive: bool,
    ) -> Self {
        Self {
            protocol,
            operation: operation.into(),
            service_or_pgn,
            detail: detail.into(),
            is_sensitive,
            anomaly: None,
            sec_access_req: false,
            sec_access_nrc: false,
            doip_reject: false,
            stream_offset: 0,
        }
    }

    fn with_anomaly(mut self, anomaly: ParsedAnomaly) -> Self {
        self.anomaly = Some(anomaly);
        self
    }
}

/// Direct anomaly emitted by a single decoded frame or handshake step.
#[derive(Clone, Debug)]
pub(crate) struct ParsedAnomaly {
    pub severity: Severity,
    pub rule_id: &'static str,
    pub title: String,
    pub detail: String,
    pub attack_tactic: &'static str,
    pub attack_technique: &'static str,
}

fn anomaly(
    severity: Severity,
    rule_id: &'static str,
    title: impl Into<String>,
    detail: impl Into<String>,
    attack_tactic: &'static str,
    attack_technique: &'static str,
) -> ParsedAnomaly {
    ParsedAnomaly {
        severity,
        rule_id,
        title: title.into(),
        detail: detail.into(),
        attack_tactic,
        attack_technique,
    }
}

fn hex_preview(data: &[u8], max_bytes: usize) -> String {
    let n = data.len().min(max_bytes);
    let mut out = String::with_capacity(n * 3);
    for (i, b) in data[..n].iter().enumerate() {
        if i > 0 {
            out.push(' ');
        }
        out.push_str(&format!("{b:02X}"));
    }
    if data.len() > n {
        out.push_str(" ...");
    }
    out
}

// ---------------------------------------------------------------------------
// ISO-TP (ISO 15765-2)
// ---------------------------------------------------------------------------

/// Channel key: CAN identifier + addressing mode (11-bit vs 29-bit).
pub(crate) type IsoTpKey = (u32, bool);

/// Result of feeding one CAN frame into the ISO-TP reassembler.
pub(crate) enum IsoTpOutcome {
    /// A complete application PDU was reassembled.
    Complete(Vec<u8>),
    /// A flow-control frame was observed (must not be decoded as UDS).
    FlowControl,
    /// Frame consumed but no complete PDU yet / not ISO-TP.
    Pending,
}

struct IsoTpSession {
    buf: Vec<u8>,
    total_len: usize,
    expected_sn: u8,
    last_seen: u64,
}

/// Bounded multi-channel ISO-TP reassembler.
#[derive(Default)]
pub(crate) struct IsoTpReassembler {
    sessions: HashMap<IsoTpKey, IsoTpSession>,
    tick: u64,
}

impl IsoTpReassembler {
    fn next_tick(&mut self) -> u64 {
        self.tick = self.tick.saturating_add(1);
        self.tick
    }

    fn evict_oldest(&mut self) {
        if let Some(oldest) = self
            .sessions
            .iter()
            .min_by_key(|(_, session)| session.last_seen)
            .map(|(key, _)| *key)
        {
            self.sessions.remove(&oldest);
        }
    }

    pub(crate) fn push(&mut self, key: IsoTpKey, is_fd: bool, data: &[u8]) -> IsoTpOutcome {
        if data.is_empty() {
            return IsoTpOutcome::Pending;
        }
        let now = self.next_tick();
        let pci = data[0];
        match pci >> 4 {
            0 => {
                // Single Frame.
                let low = (pci & 0x0F) as usize;
                let (len, start) = if low == 0 && is_fd && data.len() >= 2 {
                    (data[1] as usize, 2usize)
                } else {
                    (low, 1usize)
                };
                let end = start.saturating_add(len);
                if len == 0 || end > data.len() {
                    self.sessions.remove(&key);
                    return IsoTpOutcome::Pending;
                }
                self.sessions.remove(&key);
                IsoTpOutcome::Complete(data[start..end].to_vec())
            }
            1 => {
                // First Frame.
                if data.len() < 2 {
                    return IsoTpOutcome::Pending;
                }
                let mut total_len = (((pci & 0x0F) as usize) << 8) | data[1] as usize;
                let mut start = 2usize;
                if total_len == 0 {
                    if data.len() < 6 {
                        return IsoTpOutcome::Pending;
                    }
                    let ext = u32::from_be_bytes([data[2], data[3], data[4], data[5]]) as usize;
                    total_len = ext;
                    start = 6;
                }
                if !(8..=MAX_IOV_ISOTP_PDU_BYTES).contains(&total_len) {
                    self.sessions.remove(&key);
                    return IsoTpOutcome::Pending;
                }
                let available = data.len().saturating_sub(start);
                if !self.sessions.contains_key(&key)
                    && self.sessions.len() >= MAX_IOV_ISOTP_CHANNELS
                {
                    // Evict the least recently updated incomplete session so a
                    // stale channel cannot permanently block new reassembly.
                    self.evict_oldest();
                }
                let mut buf = Vec::with_capacity(total_len.min(4096));
                if start < data.len() {
                    let take = total_len.min(available);
                    buf.extend_from_slice(&data[start..start + take]);
                }
                if buf.len() >= total_len {
                    self.sessions.remove(&key);
                    return IsoTpOutcome::Complete(buf);
                }
                self.sessions.insert(
                    key,
                    IsoTpSession {
                        buf,
                        total_len,
                        expected_sn: 1,
                        last_seen: now,
                    },
                );
                IsoTpOutcome::Pending
            }
            2 => {
                // Consecutive Frame.
                if data.len() < 2 {
                    return IsoTpOutcome::Pending;
                }
                let sn = pci & 0x0F;
                let Some(session) = self.sessions.get_mut(&key) else {
                    return IsoTpOutcome::Pending;
                };
                if sn != session.expected_sn {
                    self.sessions.remove(&key);
                    return IsoTpOutcome::Pending;
                }
                session.last_seen = now;
                let remaining = session.total_len.saturating_sub(session.buf.len());
                let take = remaining.min(data.len() - 1);
                session.buf.extend_from_slice(&data[1..1 + take]);
                if session.buf.len() >= session.total_len {
                    let Some(done) = self.sessions.remove(&key) else {
                        return IsoTpOutcome::Pending;
                    };
                    return IsoTpOutcome::Complete(done.buf);
                }
                session.expected_sn = if sn == 15 { 0 } else { sn + 1 };
                IsoTpOutcome::Pending
            }
            3 => {
                // Flow Control.
                if let Some(session) = self.sessions.get_mut(&key) {
                    session.last_seen = now;
                }
                IsoTpOutcome::FlowControl
            }
            _ => IsoTpOutcome::Pending,
        }
    }

    pub(crate) fn session_count(&self) -> usize {
        self.sessions.len()
    }
}

// ---------------------------------------------------------------------------
// OBD-II (SAE J1979)
// ---------------------------------------------------------------------------

fn obd_mode_name(mode: u8) -> &'static str {
    match mode {
        0x01 => "当前动力系统数据",
        0x02 => "冻结帧数据",
        0x03 => "已存储故障码",
        0x04 => "清除故障码/排放数据",
        0x05 => "氧传感器监测",
        0x06 => "车载监测结果",
        0x07 => "待定故障码",
        0x08 => "车载控制",
        0x09 => "车辆信息",
        0x0A => "永久故障码",
        _ => "未知模式",
    }
}

fn obd_pid_name(pid: u8) -> &'static str {
    match pid {
        0x00 => "支持 PID 0x01-0x20",
        0x01 => "排放相关故障码状态",
        0x03 => "燃油系统状态",
        0x04 => "发动机负荷",
        0x05 => "发动机冷却液温度",
        0x0B => "进气歧管压力",
        0x0C => "发动机转速",
        0x0D => "车速",
        0x0E => "点火提前角",
        0x0F => "进气温度",
        0x10 => "空气质量流量",
        0x11 => "节气门开度",
        0x1C => "OBD 标准",
        0x20 => "支持 PID 0x21-0x40",
        0x2F => "燃油液位",
        0x42 => "控制模块电压",
        0x49 => "油门踏板位置 D",
        0x5A => "油门踏板位置 E",
        _ => "未分类 PID",
    }
}

fn obd_dtc_code(hi: u8, lo: u8) -> String {
    let system = match hi >> 6 {
        0 => 'P',
        1 => 'C',
        2 => 'B',
        3 => 'U',
        _ => '?',
    };
    format!(
        "{system}{}{:X}{:X}{:X}",
        (hi >> 4) & 0x03,
        hi & 0x0F,
        lo >> 4,
        lo & 0x0F
    )
}

/// Parse an OBD-II request/response PDU. Only called for standard 11-bit
/// diagnostic IDs (`0x7DF` / `0x7E0..=0x7EF`).
pub(crate) fn parse_obd_pdu(pdu: &[u8]) -> Option<ParsedIovFrame> {
    let first = *pdu.first()?;
    if (0x01..=0x0A).contains(&first) {
        let mode = first;
        let pid = pdu.get(1).copied();
        let detail = match pid {
            Some(p) => format!(
                "Mode {:02X} ({}) 请求 PID 0x{p:02X} ({})",
                mode,
                obd_mode_name(mode),
                obd_pid_name(p)
            ),
            None => format!("Mode {:02X} ({}) 请求", mode, obd_mode_name(mode)),
        };
        return Some(ParsedIovFrame::new(
            IovProtocol::ObdIi,
            format!("OBD-II Mode {mode:02X} 请求"),
            Some(mode as u32),
            detail,
            false,
        ));
    }
    if !(0x41..=0x4A).contains(&first) {
        return None;
    }
    let mode = first - 0x40;
    if mode == 0x04 {
        return Some(ParsedIovFrame::new(
            IovProtocol::ObdIi,
            "OBD-II Mode 04 响应",
            Some(mode as u32),
            format!("Mode 04 ({}) 清除故障码确认", obd_mode_name(mode)),
            false,
        ));
    }
    if matches!(mode, 0x03 | 0x07 | 0x0A) {
        let count = pdu.get(1).copied().unwrap_or(0) as usize;
        let dtc_data = pdu.get(2..).unwrap_or(&[]);
        let codes: Vec<String> = dtc_data
            .as_chunks::<2>()
            .0
            .iter()
            .take(count.min(32))
            .map(|c| obd_dtc_code(c[0], c[1]))
            .collect();
        let detail = if codes.is_empty() {
            format!("Mode {mode:02X} ({}) DTC 数量 0", obd_mode_name(mode))
        } else {
            format!(
                "Mode {mode:02X} ({}) DTC 数量 {}: {}",
                obd_mode_name(mode),
                count,
                codes.join(", ")
            )
        };
        return Some(ParsedIovFrame::new(
            IovProtocol::ObdIi,
            format!("OBD-II Mode {mode:02X} 响应"),
            Some(mode as u32),
            detail,
            false,
        ));
    }
    let pid = *pdu.get(1)?;
    let data = pdu.get(2..).unwrap_or(&[]);
    let (operation, detail) = match (mode, pid) {
        (0x01, 0x05) => {
            let val = data
                .first()
                .map(|a| format!("冷却液温度 = {} ℃", *a as i32 - 40))
                .unwrap_or_else(|| "冷却液温度：数据不足".to_string());
            ("OBD-II Mode 01 响应", val)
        }
        (0x01, 0x0C) => {
            let val = if data.len() >= 2 {
                let rpm = (((data[0] as u16) << 8) | data[1] as u16) as f64 / 4.0;
                format!("发动机转速 = {rpm} RPM")
            } else {
                "发动机转速：数据不足".to_string()
            };
            ("OBD-II Mode 01 响应", val)
        }
        (0x01, 0x0D) => {
            let val = data
                .first()
                .map(|a| format!("车速 = {a} km/h"))
                .unwrap_or_else(|| "车速：数据不足".to_string());
            ("OBD-II Mode 01 响应", val)
        }
        (0x01, 0x11) => {
            let val = data
                .first()
                .map(|a| format!("节气门开度 = {:.1} %", *a as f64 * 100.0 / 255.0))
                .unwrap_or_else(|| "节气门开度：数据不足".to_string());
            ("OBD-II Mode 01 响应", val)
        }
        (0x09, 0x02) => {
            let vin: String = data
                .iter()
                .filter(|&&b| (0x20..=0x7E).contains(&b))
                .map(|&b| b as char)
                .take(17)
                .collect();
            let val = if vin.is_empty() {
                "VIN：数据不足".to_string()
            } else {
                format!("VIN = {vin}")
            };
            ("OBD-II Mode 09 VIN 响应", val)
        }
        _ => {
            let val = format!(
                "PID 0x{pid:02X} ({}) 数据: {}",
                obd_pid_name(pid),
                hex_preview(data, 16)
            );
            (
                if mode == 0x01 {
                    "OBD-II Mode 01 响应"
                } else {
                    "OBD-II 响应"
                },
                val,
            )
        }
    };
    let detail = format!("Mode {:02X} ({}) {detail}", mode, obd_mode_name(mode));
    Some(ParsedIovFrame::new(
        IovProtocol::ObdIi,
        operation,
        Some(mode as u32),
        detail,
        false,
    ))
}

// ---------------------------------------------------------------------------
// UDS (ISO 14229)
// ---------------------------------------------------------------------------

pub(crate) fn is_uds_request_sid(sid: u8) -> bool {
    matches!(
        sid,
        0x10 | 0x11
            | 0x14
            | 0x19
            | 0x22
            | 0x27
            | 0x28
            | 0x2E
            | 0x2F
            | 0x31
            | 0x34
            | 0x35
            | 0x36
            | 0x37
            | 0x38
            | 0x3D
            | 0x3E
    )
}

fn uds_sid_name(sid: u8) -> &'static str {
    match sid {
        0x10 => "DiagnosticSessionControl",
        0x11 => "ECUReset",
        0x14 => "ClearDiagnosticInformation",
        0x19 => "ReadDTCInformation",
        0x22 => "ReadDataByIdentifier",
        0x27 => "SecurityAccess",
        0x28 => "CommunicationControl",
        0x2E => "WriteDataByIdentifier",
        0x2F => "InputOutputControlByIdentifier",
        0x31 => "RoutineControl",
        0x34 => "RequestDownload",
        0x35 => "RequestUpload",
        0x36 => "TransferData",
        0x37 => "RequestTransferExit",
        0x38 => "RequestFileTransfer",
        0x3D => "WriteMemoryByAddress",
        0x3E => "TesterPresent",
        _ => "UnknownService",
    }
}

fn uds_session_name(sub: u8) -> &'static str {
    match sub {
        0x01 => "Default",
        0x02 => "Programming",
        0x03 => "Extended",
        _ => "Unknown",
    }
}

fn uds_nrc_name(nrc: u8) -> &'static str {
    match nrc {
        0x11 => "serviceNotSupported",
        0x12 => "subFunctionNotSupported",
        0x22 => "conditionsNotCorrect",
        0x31 => "requestOutOfRange",
        0x33 => "securityAccessDenied",
        0x35 => "invalidKey",
        0x36 => "exceededNumberOfAttempts",
        0x37 => "requiredTimeDelayNotExpired",
        _ => "unknownNrc",
    }
}

fn uds_u16_be(pdu: &[u8], off: usize) -> Option<u16> {
    let hi = *pdu.get(off)?;
    let lo = *pdu.get(off + 1)?;
    Some(u16::from_be_bytes([hi, lo]))
}

fn short_hex(data: &[u8]) -> String {
    if data.is_empty() {
        "-".to_string()
    } else {
        hex_preview(data, 16)
    }
}

/// Decode one complete UDS PDU (request, positive response or negative
/// response). Returns `None` for payloads that are not UDS services covered by
/// this module.
pub(crate) fn parse_uds_pdu(pdu: &[u8]) -> Option<ParsedIovFrame> {
    let sid = *pdu.first()?;
    if sid == 0x7F {
        let req_sid = *pdu.get(1)?;
        let nrc = *pdu.get(2)?;
        if !is_uds_request_sid(req_sid) {
            return None;
        }
        let op = format!(
            "NegativeResponse to {} (0x{req_sid:02X})",
            uds_sid_name(req_sid)
        );
        let detail = format!(
            "NRC 0x{nrc:02X} ({})，请求服务 0x{req_sid:02X} {}",
            uds_nrc_name(nrc),
            uds_sid_name(req_sid)
        );
        let mut frame =
            ParsedIovFrame::new(IovProtocol::Uds, op, Some(req_sid as u32), detail, true);
        if req_sid == 0x27 && matches!(nrc, 0x35..=0x37) {
            frame.sec_access_nrc = true;
        }
        return Some(frame);
    }

    let (base_sid, is_response) = if is_uds_request_sid(sid) {
        (sid, false)
    } else if sid >= 0x40 && is_uds_request_sid(sid - 0x40) {
        (sid - 0x40, true)
    } else {
        return None;
    };
    let name = uds_sid_name(base_sid);
    let sub = pdu.get(1).copied();

    if is_response {
        let operation = format!("{name} 肯定响应 (0x{sid:02X})");
        let mut detail = format!("服务 0x{base_sid:02X} 肯定响应");
        if let Some(s) = sub {
            detail.push_str(&format!("，响应字节 0x{s:02X}"));
        }
        if pdu.len() > 2 {
            detail.push_str(&format!(
                "，数据: {}",
                short_hex(&pdu[2..pdu.len().min(34)])
            ));
        }
        let sensitive = matches!(
            base_sid,
            0x10 | 0x11
                | 0x27
                | 0x28
                | 0x2E
                | 0x2F
                | 0x31
                | 0x34
                | 0x35
                | 0x36
                | 0x37
                | 0x38
                | 0x3D
        );
        return Some(ParsedIovFrame::new(
            IovProtocol::Uds,
            operation,
            Some(sid as u32),
            detail,
            sensitive,
        ));
    }

    // Requests.
    match base_sid {
        0x10 => {
            let s = sub.unwrap_or(0);
            let effective = s & 0x7F;
            let session = uds_session_name(effective);
            let operation = "DiagnosticSessionControl".to_string();
            let detail = format!("切换诊断会话 0x{s:02X} ({session})");
            let mut frame = ParsedIovFrame::new(
                IovProtocol::Uds,
                operation,
                Some(0x10),
                detail,
                effective == 0x02,
            );
            if effective == 0x02 {
                frame = frame.with_anomaly(anomaly(
                    Severity::Critical,
                    "IOV-UDS-FLASH",
                    "UDS 进入编程会话",
                    "检测到 DiagnosticSessionControl 0x10 0x02（Programming Session），疑似进入 ECU 刷写流程",
                    "Persistence",
                    "T0843",
                ));
            }
            Some(frame)
        }
        0x11 => {
            let s = sub.unwrap_or(0);
            let reset = match s {
                0x01 => "HardReset",
                0x02 => "KeyOffOnReset",
                0x03 => "SoftReset",
                _ => "UnknownReset",
            };
            let frame = ParsedIovFrame::new(
                IovProtocol::Uds,
                "ECUReset",
                Some(0x11),
                format!("请求 ECU 复位 0x{s:02X} ({reset})"),
                true,
            )
            .with_anomaly(anomaly(
                Severity::High,
                "IOV-UDS-CTRL",
                "UDS ECU 复位请求",
                format!("检测到 ECUReset (0x11) 请求，复位类型 0x{s:02X} ({reset})"),
                "Inhibit Response Function",
                "T0816",
            ));
            Some(frame)
        }
        0x14 => {
            let group = if pdu.len() >= 4 {
                u32::from_be_bytes([0, pdu[1], pdu[2], pdu[3]])
            } else {
                0
            };
            Some(ParsedIovFrame::new(
                IovProtocol::Uds,
                "ClearDiagnosticInformation",
                Some(0x14),
                format!("清除故障码组 0x{group:06X}"),
                true,
            ))
        }
        0x19 => {
            let s = sub.unwrap_or(0);
            Some(ParsedIovFrame::new(
                IovProtocol::Uds,
                "ReadDTCInformation",
                Some(0x19),
                format!(
                    "读取 DTC 子功能 0x{s:02X}，参数: {}",
                    short_hex(pdu.get(2..).unwrap_or(&[]))
                ),
                false,
            ))
        }
        0x22 => {
            let did = uds_u16_be(pdu, 1);
            let detail = match did {
                Some(d) => format!("读取数据标识符 DID 0x{d:04X}"),
                None => "读取数据标识符（缺少 DID）".to_string(),
            };
            Some(ParsedIovFrame::new(
                IovProtocol::Uds,
                "ReadDataByIdentifier",
                Some(0x22),
                detail,
                false,
            ))
        }
        0x27 => {
            let s = sub.unwrap_or(0);
            let effective = s & 0x7F;
            let (operation, kind) = if effective % 2 == 1 {
                ("SecurityAccess RequestSeed", "请求种子")
            } else {
                ("SecurityAccess SendKey", "发送密钥")
            };
            let mut frame = ParsedIovFrame::new(
                IovProtocol::Uds,
                operation,
                Some(0x27),
                format!(
                    "SecurityAccess 子功能 0x{s:02X}（{kind}），数据: {}",
                    short_hex(pdu.get(2..).unwrap_or(&[]))
                ),
                true,
            );
            frame.sec_access_req = true;
            Some(frame)
        }
        0x28 => {
            let s = sub.unwrap_or(0);
            let ctrl = match s {
                0x00 => "enableRxAndTx",
                0x01 => "disableRxAndTx",
                0x02 => "enableRxAndDisableTx",
                0x03 => "disableRxAndEnableTx",
                _ => "unknownControl",
            };
            let frame = ParsedIovFrame::new(
                IovProtocol::Uds,
                "CommunicationControl",
                Some(0x28),
                format!("通信控制子功能 0x{s:02X} ({ctrl})"),
                true,
            )
            .with_anomaly(anomaly(
                Severity::High,
                "IOV-UDS-CTRL",
                "UDS 通信控制请求",
                format!("检测到 CommunicationControl (0x28) 请求，子功能 0x{s:02X} ({ctrl})"),
                "Inhibit Response Function",
                "T0816",
            ));
            Some(frame)
        }
        0x2E => {
            let did = uds_u16_be(pdu, 1);
            let data = pdu.get(3..).unwrap_or(&[]);
            let detail = match did {
                Some(d) => format!(
                    "写入 DID 0x{d:04X}，数据长度 {} 字节: {}",
                    data.len(),
                    short_hex(data)
                ),
                None => format!(
                    "写入数据标识符（缺少 DID），数据: {}",
                    short_hex(pdu.get(1..).unwrap_or(&[]))
                ),
            };
            let frame = ParsedIovFrame::new(
                IovProtocol::Uds,
                "WriteDataByIdentifier",
                Some(0x2E),
                detail.clone(),
                true,
            )
            .with_anomaly(anomaly(
                Severity::High,
                "IOV-UDS-WRITE-DID",
                "UDS 写入 DID 数据",
                detail,
                "Impair Process Control",
                "T0836",
            ));
            Some(frame)
        }
        0x2F => {
            let did = uds_u16_be(pdu, 1);
            let ctrl = pdu.get(3).copied().unwrap_or(0);
            let detail = match did {
                Some(d) => format!("IO 控制 DID 0x{d:04X}，控制参数 0x{ctrl:02X}"),
                None => "IO 控制（缺少 DID）".to_string(),
            };
            let frame = ParsedIovFrame::new(
                IovProtocol::Uds,
                "InputOutputControlByIdentifier",
                Some(0x2F),
                detail.clone(),
                true,
            )
            .with_anomaly(anomaly(
                Severity::High,
                "IOV-UDS-IO-CONTROL",
                "UDS IO 控制请求",
                format!("检测到 InputOutputControlByIdentifier (0x2F)：{detail}"),
                "Impair Process Control",
                "T0855",
            ));
            Some(frame)
        }
        0x31 => {
            let s = sub.unwrap_or(0);
            let rid = uds_u16_be(pdu, 2);
            let ctrl = match s {
                0x01 => "startRoutine",
                0x02 => "stopRoutine",
                0x03 => "requestRoutineResults",
                _ => "unknownRoutineControl",
            };
            let detail = match rid {
                Some(r) => format!("例程控制 0x{s:02X} ({ctrl})，RoutineID 0x{r:04X}"),
                None => format!("例程控制 0x{s:02X} ({ctrl})，缺少 RoutineID"),
            };
            Some(ParsedIovFrame::new(
                IovProtocol::Uds,
                "RoutineControl",
                Some(0x31),
                detail,
                true,
            ))
        }
        0x34 => {
            let frame = ParsedIovFrame::new(
                IovProtocol::Uds,
                "RequestDownload",
                Some(0x34),
                format!(
                    "请求下载（刷写开始），参数: {}",
                    short_hex(pdu.get(1..).unwrap_or(&[]))
                ),
                true,
            )
            .with_anomaly(anomaly(
                Severity::Critical,
                "IOV-UDS-FLASH",
                "UDS 请求下载 (刷写开始)",
                "检测到 RequestDownload (0x34)，目标 ECU 可能开始接收固件数据",
                "Persistence",
                "T0843",
            ));
            Some(frame)
        }
        0x35 => Some(ParsedIovFrame::new(
            IovProtocol::Uds,
            "RequestUpload",
            Some(0x35),
            format!("请求上传，参数: {}", short_hex(pdu.get(1..).unwrap_or(&[]))),
            true,
        )),
        0x36 => {
            let seq = sub.unwrap_or(0);
            let frame = ParsedIovFrame::new(
                IovProtocol::Uds,
                "TransferData",
                Some(0x36),
                format!(
                    "传输刷写数据块 #{seq}，载荷 {} 字节: {}",
                    pdu.len().saturating_sub(2),
                    short_hex(pdu.get(2..).unwrap_or(&[]))
                ),
                true,
            )
            .with_anomaly(anomaly(
                Severity::Critical,
                "IOV-UDS-FLASH",
                "UDS 传输刷写数据",
                format!("检测到 TransferData (0x36)，块序号 0x{seq:02X}"),
                "Persistence",
                "T0843",
            ));
            Some(frame)
        }
        0x37 => Some(ParsedIovFrame::new(
            IovProtocol::Uds,
            "RequestTransferExit",
            Some(0x37),
            format!(
                "请求结束传输，参数: {}",
                short_hex(pdu.get(1..).unwrap_or(&[]))
            ),
            true,
        )),
        0x38 => {
            let detail = format!(
                "请求文件传输，参数: {}",
                short_hex(pdu.get(1..).unwrap_or(&[]))
            );
            let frame = ParsedIovFrame::new(
                IovProtocol::Uds,
                "RequestFileTransfer",
                Some(0x38),
                detail.clone(),
                true,
            )
            .with_anomaly(anomaly(
                Severity::High,
                "IOV-UDS-FILE-TRANSFER",
                "UDS 文件传输请求",
                format!("检测到 RequestFileTransfer (0x38)：{detail}"),
                "Persistence",
                "T0843",
            ));
            Some(frame)
        }
        0x3D => {
            let detail = format!("写入内存，参数: {}", short_hex(pdu.get(1..).unwrap_or(&[])));
            let frame = ParsedIovFrame::new(
                IovProtocol::Uds,
                "WriteMemoryByAddress",
                Some(0x3D),
                detail.clone(),
                true,
            )
            .with_anomaly(anomaly(
                Severity::High,
                "IOV-UDS-WRITE-MEMORY",
                "UDS 写入内存",
                format!("检测到 WriteMemoryByAddress (0x3D)：{detail}"),
                "Impair Process Control",
                "T0836",
            ));
            Some(frame)
        }
        0x3E => {
            let s = sub.unwrap_or(0);
            Some(ParsedIovFrame::new(
                IovProtocol::Uds,
                "TesterPresent",
                Some(0x3E),
                format!("TesterPresent 子功能 0x{s:02X}"),
                false,
            ))
        }
        _ => None,
    }
}

/// Decode a CAN ISO-TP PDU as either OBD-II (standard OBD IDs) or UDS.
pub(crate) fn parse_can_diagnostic_pdu(
    pdu: &[u8],
    can_id: u32,
    is_extended: bool,
) -> Option<ParsedIovFrame> {
    let is_obd_id = !is_extended && (can_id == 0x7DF || (0x7E0..=0x7EF).contains(&can_id));
    if is_obd_id && let Some(frame) = parse_obd_pdu(pdu) {
        return Some(frame);
    }
    if !super::is_diag_can_id(can_id, is_extended) {
        return None;
    }
    parse_uds_pdu(pdu)
}

// ---------------------------------------------------------------------------
// DoIP (ISO 13400)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug)]
pub(crate) struct DoipHeader {
    pub payload_type: u16,
    pub payload_len: usize,
}

/// Validate an 8-byte DoIP header and return its payload type / length.
pub(crate) fn parse_doip_header(data: &[u8]) -> Option<DoipHeader> {
    if data.len() < 8 {
        return None;
    }
    let version = data[0];
    if !matches!(version, 0x02 | 0x03 | 0xFF) {
        return None;
    }
    if data[1] != !version {
        return None;
    }
    let payload_type = u16::from_be_bytes([data[2], data[3]]);
    let payload_len = u32::from_be_bytes([data[4], data[5], data[6], data[7]]) as usize;
    if payload_len > MAX_IOV_TCP_STREAM_BYTES {
        return None;
    }
    Some(DoipHeader {
        payload_type,
        payload_len,
    })
}

fn doip_ack_name(code: u8) -> &'static str {
    match code {
        0x00 => "ACK",
        0x02 => "invalidSourceAddress",
        0x03 => "unknownTargetAddress",
        0x04 => "diagnosticMessageTooLarge",
        0x05 => "outOfMemory",
        0x06 => "targetUnreachable",
        0x07 => "unknownNetwork",
        0x08 => "protocolError",
        _ => "unknownCode",
    }
}

fn doip_nack_name(code: u8) -> &'static str {
    match code {
        0x02 => "Invalid source address",
        0x03 => "Unknown target address",
        0x04 => "Diagnostic message too large",
        0x05 => "Out of memory",
        0x06 => "Target unreachable",
        0x07 => "Unknown network",
        0x08 => "Protocol error",
        _ => "Unknown NACK code",
    }
}

fn parse_doip_payload(payload_type: u16, payload: &[u8]) -> Vec<ParsedIovFrame> {
    let mut out = Vec::new();
    let ptype = payload_type as u32;
    match payload_type {
        0x0001 => {
            out.push(ParsedIovFrame::new(
                IovProtocol::DoIp,
                "VehicleIdentificationRequest",
                Some(ptype),
                "DoIP 车辆识别请求",
                false,
            ));
        }
        0x0002 => {
            let eid = payload
                .get(..6)
                .map(|b| hex_preview(b, 6))
                .unwrap_or_default();
            out.push(ParsedIovFrame::new(
                IovProtocol::DoIp,
                "VehicleIdentificationRequestWithEID",
                Some(ptype),
                format!("DoIP 车辆识别请求（EID {eid}）"),
                false,
            ));
        }
        0x0003 => {
            let vin: String = payload
                .iter()
                .take(17)
                .filter(|&&b| (0x20..=0x7E).contains(&b))
                .map(|&b| b as char)
                .collect();
            out.push(ParsedIovFrame::new(
                IovProtocol::DoIp,
                "VehicleIdentificationRequestWithVIN",
                Some(ptype),
                format!("DoIP 车辆识别请求（VIN {vin}）"),
                false,
            ));
        }
        0x0004 => {
            let vin: String = payload
                .iter()
                .take(17)
                .filter(|&&b| (0x20..=0x7E).contains(&b))
                .map(|&b| b as char)
                .collect();
            let la = if payload.len() >= 19 {
                u16::from_be_bytes([payload[17], payload[18]])
            } else {
                0
            };
            out.push(ParsedIovFrame::new(
                IovProtocol::DoIp,
                "VehicleAnnouncement",
                Some(ptype),
                format!("DoIP 车辆声明 VIN={vin} LA=0x{la:04X}"),
                false,
            ));
        }
        0x0005 => {
            if payload.len() < 3 {
                return out;
            }
            let sa = u16::from_be_bytes([payload[0], payload[1]]);
            let act = payload[2];
            let act_name = match act {
                0x00 => "default",
                0x01 => "WWH-OBD",
                0x02 => "centralSecurity",
                0xE0 => "OEM-specific",
                _ => "unknown",
            };
            out.push(ParsedIovFrame::new(
                IovProtocol::DoIp,
                "RoutingActivationRequest",
                Some(ptype),
                format!("路由激活请求 SA=0x{sa:04X} 类型 0x{act:02X} ({act_name})"),
                false,
            ));
        }
        0x0006 => {
            if payload.len() < 5 {
                return out;
            }
            let tester = u16::from_be_bytes([payload[0], payload[1]]);
            let entity = u16::from_be_bytes([payload[2], payload[3]]);
            let code = payload[4];
            let (desc, is_reject) = match code {
                0x10 => ("routingSuccessfullyActivated", false),
                0x00 => ("unknownSourceAddress", true),
                0x01 => ("allSocketsRegisteredAndActive", true),
                0x02 => ("differentActivationType", true),
                0x03 => ("alreadyRegistered", true),
                0x04 => ("missingAuthentication", true),
                0x05 => ("rejectedConfirmation", true),
                0x06 => ("unsupportedRoutingActivationType", true),
                0x07 => ("encryptedConnectionRequired", true),
                _ => ("unknownResponseCode", code != 0x10),
            };
            let mut frame = ParsedIovFrame::new(
                IovProtocol::DoIp,
                "RoutingActivationResponse",
                Some(ptype),
                format!(
                    "路由激活响应 tester=0x{tester:04X} entity=0x{entity:04X} 响应码 0x{code:02X} ({desc})"
                ),
                false,
            );
            frame.doip_reject = is_reject;
            out.push(frame);
        }
        0x0007 => {
            out.push(ParsedIovFrame::new(
                IovProtocol::DoIp,
                "AliveCheckRequest",
                Some(ptype),
                "DoIP 存活检查请求",
                false,
            ));
        }
        0x0008 => {
            let sa = if payload.len() >= 2 {
                u16::from_be_bytes([payload[0], payload[1]])
            } else {
                0
            };
            out.push(ParsedIovFrame::new(
                IovProtocol::DoIp,
                "AliveCheckResponse",
                Some(ptype),
                format!("DoIP 存活检查响应 SA=0x{sa:04X}"),
                false,
            ));
        }
        0x8001 => {
            if payload.len() < 4 {
                return out;
            }
            let sa = u16::from_be_bytes([payload[0], payload[1]]);
            let ta = u16::from_be_bytes([payload[2], payload[3]]);
            let uds = &payload[4..];
            out.push(ParsedIovFrame::new(
                IovProtocol::DoIp,
                "DiagnosticMessage",
                Some(ptype),
                format!(
                    "DoIP 诊断消息 SA=0x{sa:04X} TA=0x{ta:04X} UDS: {}",
                    hex_preview(uds, 32)
                ),
                true,
            ));
            if let Some(uds_frame) = parse_uds_pdu(uds) {
                out.push(uds_frame);
            }
        }
        0x8002 => {
            let (sa, ta, code) = if payload.len() >= 5 {
                (
                    u16::from_be_bytes([payload[0], payload[1]]),
                    u16::from_be_bytes([payload[2], payload[3]]),
                    payload[4],
                )
            } else {
                (0, 0, 0)
            };
            out.push(ParsedIovFrame::new(
                IovProtocol::DoIp,
                "DiagnosticMessageAck",
                Some(ptype),
                format!(
                    "DoIP 诊断消息 ACK SA=0x{sa:04X} TA=0x{ta:04X} code=0x{code:02X} ({})",
                    doip_ack_name(code)
                ),
                false,
            ));
        }
        0x8003 => {
            if payload.len() < 5 {
                return out;
            }
            let sa = u16::from_be_bytes([payload[0], payload[1]]);
            let ta = u16::from_be_bytes([payload[2], payload[3]]);
            let code = payload[4];
            out.push(ParsedIovFrame::new(
                IovProtocol::DoIp,
                "DiagnosticMessageNack",
                Some(ptype),
                format!(
                    "DoIP 诊断消息 NACK SA=0x{sa:04X} TA=0x{ta:04X} code=0x{code:02X} ({})",
                    doip_nack_name(code)
                ),
                false,
            ));
        }
        _ => {}
    }
    out
}

/// Parse a DoIP TCP stream containing one or more concatenated DoIP messages.
pub(crate) fn parse_doip_stream_checked(data: &[u8]) -> ParsedIovStream {
    let mut out = Vec::new();
    let mut offset = 0usize;
    let mut count = 0usize;
    let mut truncated = false;
    while offset < data.len() {
        if count >= MAX_IOV_STREAM_MESSAGES {
            truncated = true;
            break;
        }
        let Some(hdr) = parse_doip_header(&data[offset..]) else {
            truncated = true;
            offset += 1;
            continue;
        };
        let total = 8usize.saturating_add(hdr.payload_len);
        let Some(end) = offset.checked_add(total) else {
            truncated = true;
            offset += 1;
            continue;
        };
        if end > data.len() {
            truncated = true;
            offset += 1;
            continue;
        }
        let payload = &data[offset + 8..end];
        let mut frames = parse_doip_payload(hdr.payload_type, payload);
        for frame in &mut frames {
            frame.stream_offset = offset;
        }
        out.extend(frames);
        offset = end;
        count += 1;
    }
    ParsedIovStream {
        frames: out,
        truncated,
    }
}

/// Parse a single DoIP UDP datagram (must contain exactly one message).
pub(crate) fn parse_doip_datagram(data: &[u8]) -> Vec<ParsedIovFrame> {
    let Some(hdr) = parse_doip_header(data) else {
        return Vec::new();
    };
    if 8usize.saturating_add(hdr.payload_len) != data.len() {
        return Vec::new();
    }
    parse_doip_payload(hdr.payload_type, &data[8..])
}

// ---------------------------------------------------------------------------
// SOME/IP + SOME/IP-SD
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug)]
struct SomeIpHeader {
    service_id: u16,
    method_id: u16,
    length: usize,
    client_id: u16,
    session_id: u16,
    msg_type: u8,
    return_code: u8,
}

impl SomeIpHeader {
    fn total_len(self) -> usize {
        8usize.saturating_add(self.length)
    }
}

/// Validate the fixed fields of a SOME/IP header without requiring the full
/// declared payload to be present in `data`.
fn parse_someip_header_fields(data: &[u8]) -> Option<SomeIpHeader> {
    if data.len() < 16 {
        return None;
    }
    let service_id = u16::from_be_bytes([data[0], data[1]]);
    let method_id = u16::from_be_bytes([data[2], data[3]]);
    let length = u32::from_be_bytes([data[4], data[5], data[6], data[7]]) as usize;
    if length < 8 {
        return None;
    }
    let total = 8usize.checked_add(length)?;
    if total > data.len() {
        return None;
    }
    let client_id = u16::from_be_bytes([data[8], data[9]]);
    let session_id = u16::from_be_bytes([data[10], data[11]]);
    let proto_ver = data[12];
    if proto_ver != 0x01 {
        return None;
    }
    let msg_type = data[14];
    if !matches!(
        msg_type,
        0x00 | 0x01 | 0x02 | 0x80 | 0x81 | 0x20 | 0x21 | 0x22 | 0xA0 | 0xA1
    ) {
        return None;
    }
    Some(SomeIpHeader {
        service_id,
        method_id,
        length,
        client_id,
        session_id,
        msg_type,
        return_code: data[15],
    })
}

/// Validate a SOME/IP header (`length` counts bytes after the length field).
fn parse_someip_header(data: &[u8]) -> Option<SomeIpHeader> {
    parse_someip_header_fields(data)
}

fn parse_someip_header_prefix(data: &[u8]) -> Option<SomeIpHeader> {
    if data.len() < 16 {
        return None;
    }
    let service_id = u16::from_be_bytes([data[0], data[1]]);
    let method_id = u16::from_be_bytes([data[2], data[3]]);
    let length = u32::from_be_bytes([data[4], data[5], data[6], data[7]]) as usize;
    if length < 8 {
        return None;
    }
    let total = 8usize.checked_add(length)?;
    if total > MAX_IOV_TCP_STREAM_BYTES {
        return None;
    }
    let client_id = u16::from_be_bytes([data[8], data[9]]);
    let session_id = u16::from_be_bytes([data[10], data[11]]);
    if data[12] != 0x01 {
        return None;
    }
    let msg_type = data[14];
    if !matches!(
        msg_type,
        0x00 | 0x01 | 0x02 | 0x80 | 0x81 | 0x20 | 0x21 | 0x22 | 0xA0 | 0xA1
    ) {
        return None;
    }
    Some(SomeIpHeader {
        service_id,
        method_id,
        length,
        client_id,
        session_id,
        msg_type,
        return_code: data[15],
    })
}

/// True when the leading 16 bytes look like a plausible SOME/IP header,
/// regardless of whether the stream currently holds the whole message.
pub(crate) fn someip_prefix_matches(data: &[u8]) -> bool {
    parse_someip_header_prefix(data).is_some()
}

fn is_someip_tp_message_type(msg_type: u8) -> bool {
    matches!(msg_type, 0x20 | 0x21 | 0x22 | 0xA0 | 0xA1)
}

fn someip_msg_type_name(msg_type: u8) -> &'static str {
    match msg_type {
        0x00 => "Request",
        0x01 => "RequestNoReturn",
        0x02 => "Notification",
        0x80 => "Response",
        0x81 => "Error",
        0x20 => "TP Request",
        0x21 => "TP RequestNoReturn",
        0x22 => "TP Notification",
        0xA0 => "TP Response",
        0xA1 => "TP Error",
        _ => "Unknown",
    }
}

fn parse_sd_entry_type_name(t: u8) -> &'static str {
    match t {
        0x00 => "FindService",
        0x01 => "OfferService",
        0x02 => "StopOfferService",
        0x06 => "SubscribeEventgroup",
        0x07 => "SubscribeEventgroupAck",
        _ => "UnknownEntry",
    }
}

fn parse_sd_options(options: &[u8]) -> Vec<String> {
    let mut endpoints = Vec::new();
    let mut offset = 0usize;
    let mut count = 0usize;
    while offset + 3 <= options.len() && count < 64 {
        let opt_len = u16::from_be_bytes([options[offset], options[offset + 1]]) as usize;
        let end = offset.saturating_add(3).saturating_add(opt_len);
        if end > options.len() {
            break;
        }
        let body = &options[offset + 2..end];
        let opt_type = body[0];
        if opt_type == 0x04 && body.len() >= 10 {
            let ip = format!("{}.{}.{}.{}", body[2], body[3], body[4], body[5]);
            let proto = body[7];
            let port = u16::from_be_bytes([body[8], body[9]]);
            let proto_name = match proto {
                0x06 => "TCP",
                0x11 => "UDP",
                _ => "proto",
            };
            endpoints.push(format!("{ip}:{port}/{proto_name}"));
        }
        offset = end;
        count += 1;
    }
    endpoints
}

fn parse_someip_sd(payload: &[u8]) -> Vec<ParsedIovFrame> {
    let mut out = Vec::new();
    if payload.len() < 8 {
        return out;
    }
    let flags = payload[0];
    let entries_len = u32::from_be_bytes([payload[4], payload[5], payload[6], payload[7]]) as usize;
    let entries_start = 8usize;
    if !entries_len.is_multiple_of(16) || entries_start.saturating_add(entries_len) > payload.len()
    {
        return out;
    }
    let entries_end = entries_start + entries_len;
    let mut entries = Vec::new();
    let mut pos = entries_start;
    let mut n_entries = 0usize;
    while pos + 16 <= entries_end && n_entries < 64 {
        let e = &payload[pos..pos + 16];
        let etype = e[0];
        let service_id = u16::from_be_bytes([e[4], e[5]]);
        let instance_id = u16::from_be_bytes([e[6], e[7]]);
        let major_ver = e[8];
        let ttl = ((e[9] as u32) << 16) | ((e[10] as u32) << 8) | e[11] as u32;
        let minor_ver = u32::from_be_bytes([e[12], e[13], e[14], e[15]]);
        entries.push((etype, service_id, instance_id, major_ver, ttl, minor_ver));
        pos += 16;
        n_entries += 1;
    }
    let options_section = &payload[entries_end..];
    if !options_section.is_empty() && options_section.len() < 4 {
        return out;
    }
    let options = if options_section.len() >= 4 {
        let opt_total = u32::from_be_bytes([
            options_section[0],
            options_section[1],
            options_section[2],
            options_section[3],
        ]) as usize;
        if options_section.len().saturating_sub(4) < opt_total {
            return out;
        }
        &options_section[4..4 + opt_total]
    } else {
        &[]
    };
    let endpoints = parse_sd_options(options);
    let endpoint_text = if endpoints.is_empty() {
        "无 IPv4 Endpoint".to_string()
    } else {
        endpoints.join(", ")
    };

    if entries.is_empty() {
        out.push(ParsedIovFrame::new(
            IovProtocol::SomeIpSd,
            "SOME/IP-SD",
            Some(0xFFFF),
            format!(
                "SD Flags=0x{flags:02X} EntriesLen={entries_len} 无条目，Endpoint: {endpoint_text}"
            ),
            false,
        ));
        return out;
    }
    for (etype, service_id, instance_id, major_ver, ttl, minor_ver) in entries {
        let op = parse_sd_entry_type_name(etype);
        let detail = format!(
            "SD {op} (type=0x{etype:02X}) Service=0x{service_id:04X} Instance=0x{instance_id:04X} Major={major_ver} Minor={minor_ver} TTL={ttl}s Flags=0x{flags:02X} Endpoint: {endpoint_text}"
        );
        out.push(ParsedIovFrame::new(
            IovProtocol::SomeIpSd,
            op,
            Some(service_id as u32),
            detail,
            false,
        ));
    }
    if out.len() > 64 {
        out.truncate(64);
    }
    out
}

fn parse_someip_message(hdr: SomeIpHeader, payload: &[u8]) -> Vec<ParsedIovFrame> {
    if is_someip_tp_message_type(hdr.msg_type) {
        return Vec::new();
    }
    if hdr.service_id == 0xFFFF && hdr.method_id == 0x8100 {
        return parse_someip_sd(payload);
    }
    let op = someip_msg_type_name(hdr.msg_type);
    let detail = format!(
        "SOME/IP {op} Service=0x{:04X} Method=0x{:04X} Client=0x{:04X} Session=0x{:04X} Return=0x{:02X} Payload({}B): {}",
        hdr.service_id,
        hdr.method_id,
        hdr.client_id,
        hdr.session_id,
        hdr.return_code,
        payload.len(),
        hex_preview(payload, 32)
    );
    vec![ParsedIovFrame::new(
        IovProtocol::SomeIp,
        op,
        Some(hdr.service_id as u32),
        detail,
        false,
    )]
}

/// Parse a SOME/IP(TCP) stream with an explicit truncation flag.
pub(crate) fn parse_someip_stream_checked(data: &[u8]) -> ParsedIovStream {
    let mut out = Vec::new();
    let mut offset = 0usize;
    let mut count = 0usize;
    let mut truncated = false;
    while offset < data.len() {
        if count >= MAX_IOV_STREAM_MESSAGES {
            truncated = true;
            break;
        }
        let Some(hdr) = parse_someip_header_prefix(&data[offset..]) else {
            truncated = true;
            offset += 1;
            continue;
        };
        let total = hdr.total_len();
        let Some(end) = offset.checked_add(total) else {
            truncated = true;
            offset += 1;
            continue;
        };
        if total == 0 || end > data.len() {
            truncated = true;
            offset += 1;
            continue;
        }
        if is_someip_tp_message_type(hdr.msg_type) {
            offset = end;
            count += 1;
            continue;
        }
        let payload = &data[offset + 16..end];
        let mut frames = parse_someip_message(hdr, payload);
        for frame in &mut frames {
            frame.stream_offset = offset;
        }
        out.extend(frames);
        offset = end;
        count += 1;
    }
    ParsedIovStream {
        frames: out,
        truncated,
    }
}

/// Allocation-free check of the strict SOME/IP heuristic for non-30490 ports:
/// the whole UDP payload / standalone segment must be exactly one valid
/// non-TP SOME/IP message with a zero return code.
pub(crate) fn someip_heuristic_matches(data: &[u8]) -> bool {
    let Some(hdr) = parse_someip_header(data) else {
        return false;
    };
    if hdr.total_len() != data.len() || hdr.service_id == 0x0000 {
        return false;
    }
    if hdr.length < 8 || hdr.return_code != 0 || is_someip_tp_message_type(hdr.msg_type) {
        return false;
    }
    true
}

/// Strict heuristic for SOME/IP on non-30490 ports: the whole UDP payload /
/// standalone segment must be exactly one valid SOME/IP message.
pub(crate) fn parse_someip_heuristic(data: &[u8]) -> Vec<ParsedIovFrame> {
    if !someip_heuristic_matches(data) {
        return Vec::new();
    }
    let Some(hdr) = parse_someip_header(data) else {
        return Vec::new();
    };
    let payload = &data[16..];
    parse_someip_message(hdr, payload)
}

// ---------------------------------------------------------------------------
// SAE J1939 (29-bit extended CAN)
// ---------------------------------------------------------------------------

const J1939_MAX_TP_BYTES: usize = 1785;
const J1939_PGN_TP_CM: u32 = 60416;
const J1939_PGN_TP_DT: u32 = 60160;

#[derive(Clone, Copy, Debug)]
pub(crate) struct J1939Header {
    pub priority: u8,
    pub pgn: u32,
    pub sa: u8,
    pub da: u8,
}

/// Parse a 29-bit J1939 identifier. Returns `None` for UDS physical/functional
/// diagnostic addressing (`PF == 0xDA || PF == 0xDB`).
pub(crate) fn parse_j1939_header(can_id: u32) -> Option<J1939Header> {
    if can_id > 0x1FFF_FFFF {
        return None;
    }
    let pf = ((can_id >> 16) & 0xFF) as u8;
    if pf == 0xDA || pf == 0xDB {
        return None;
    }
    let priority = ((can_id >> 26) & 0x07) as u8;
    let dp = (can_id >> 24) & 0x01;
    let ps = ((can_id >> 8) & 0xFF) as u8;
    let sa = (can_id & 0xFF) as u8;
    let pgn = if pf < 240 {
        (dp << 16) | ((pf as u32) << 8)
    } else {
        (dp << 16) | ((pf as u32) << 8) | ps as u32
    };
    let da = if pf < 240 { ps } else { 0xFF };
    Some(J1939Header {
        priority,
        pgn,
        sa,
        da,
    })
}

pub(crate) fn j1939_pgn_for_id(can_id: u32) -> Option<u32> {
    parse_j1939_header(can_id).map(|h| h.pgn)
}

fn j1939_pgn_name(pgn: u32) -> &'static str {
    match pgn {
        61444 => "EEC1 发动机控制器1",
        65262 => "ET1 发动机温度1",
        65260 => "VI 车辆识别码",
        65226 => "DM1 当前故障码",
        60928 => "Address Claimed 地址声明",
        65265 => "CCVS 巡航控制/车速",
        60416 => "TP.CM 传输连接管理",
        60160 => "TP.DT 数据传输",
        _ => "未知 PGN",
    }
}

fn j1939_extra_detail(pgn: u32, data: &[u8]) -> String {
    match pgn {
        61444 => {
            if data.len() >= 5 {
                let raw = u16::from_le_bytes([data[3], data[4]]);
                format!("，发动机转速={:.2} RPM", raw as f64 * 0.125)
            } else {
                String::new()
            }
        }
        65262 => {
            if let Some(&b) = data.first() {
                format!("，冷却液温度={} ℃", b as i32 - 40)
            } else {
                String::new()
            }
        }
        65265 => {
            if data.len() >= 3 {
                let raw = u16::from_le_bytes([data[1], data[2]]);
                format!("，车速={:.2} km/h", raw as f64 / 256.0)
            } else {
                String::new()
            }
        }
        65260 => {
            let vin: String = data
                .iter()
                .take(17)
                .filter(|&&b| (0x20..=0x7E).contains(&b))
                .map(|&b| b as char)
                .collect();
            if vin.is_empty() {
                String::new()
            } else {
                format!("，VIN={vin}")
            }
        }
        65226 => {
            if !data.is_empty() {
                format!("，DM1 故障数据={}", hex_preview(data, 8))
            } else {
                String::new()
            }
        }
        60928 => {
            if data.len() >= 8 {
                let name = u64::from_le_bytes([
                    data[0], data[1], data[2], data[3], data[4], data[5], data[6], data[7],
                ]);
                format!("，NAME=0x{name:016X}")
            } else {
                String::new()
            }
        }
        _ => String::new(),
    }
}

struct J1939Session {
    pgn: u32,
    buf: Vec<u8>,
    total_len: usize,
    total_packets: u8,
    next_seq: u8,
    last_seen: u64,
}

/// Bounded J1939 transport-protocol (TP.CM / TP.DT) reassembler and PGN
/// decoder. Sessions are keyed by `(source address, destination address)` and
/// retain the target PGN, matching TP.DT addressing semantics.
#[derive(Default)]
pub(crate) struct J1939Tracker {
    sessions: HashMap<(u8, u8), J1939Session>,
    tick: u64,
}

impl J1939Tracker {
    fn next_tick(&mut self) -> u64 {
        self.tick = self.tick.saturating_add(1);
        self.tick
    }

    fn evict_oldest(&mut self) {
        if let Some(oldest) = self
            .sessions
            .iter()
            .min_by_key(|(_, session)| session.last_seen)
            .map(|(key, _)| *key)
        {
            self.sessions.remove(&oldest);
        }
    }

    pub(crate) fn process_frame(&mut self, hdr: J1939Header, data: &[u8]) -> Vec<ParsedIovFrame> {
        if hdr.pgn == J1939_PGN_TP_CM {
            return self.process_tp_cm(hdr, data);
        }
        if hdr.pgn == J1939_PGN_TP_DT {
            return self.process_tp_dt(hdr, data);
        }
        let name = j1939_pgn_name(hdr.pgn);
        let detail = format!(
            "PGN={} ({}) Priority={} SA=0x{:02X} DA=0x{:02X} Data={}{}",
            hdr.pgn,
            name,
            hdr.priority,
            hdr.sa,
            hdr.da,
            short_hex(data),
            j1939_extra_detail(hdr.pgn, data)
        );
        vec![ParsedIovFrame::new(
            IovProtocol::J1939,
            name,
            Some(hdr.pgn),
            detail,
            false,
        )]
    }

    fn process_tp_cm(&mut self, hdr: J1939Header, data: &[u8]) -> Vec<ParsedIovFrame> {
        let now = self.next_tick();
        if data.len() < 8 {
            return vec![ParsedIovFrame::new(
                IovProtocol::J1939,
                "TP.CM",
                Some(J1939_PGN_TP_CM),
                format!("TP.CM 长度不足: {}", short_hex(data)),
                false,
            )];
        }
        let ctrl = data[0];
        let total_len = u16::from_le_bytes([data[1], data[2]]) as usize;
        let total_packets = data[3];
        let target_pgn = (data[5] as u32) | ((data[6] as u32) << 8) | ((data[7] as u32) << 16);
        let op = match ctrl {
            0x10 => "TP.CM RTS",
            0x11 => "TP.CM CTS",
            0x13 => "TP.CM EOM_ACK",
            0x20 => "TP.CM BAM",
            0x32 => "TP.CM ABORT",
            _ => "TP.CM",
        };
        let mut detail = format!(
            "{op} (0x{ctrl:02X}) SA=0x{:02X} DA=0x{:02X} 目标PGN={} ({}) 总长={} 包数={}",
            hdr.sa,
            hdr.da,
            target_pgn,
            j1939_pgn_name(target_pgn),
            total_len,
            total_packets
        );
        if matches!(ctrl, 0x10 | 0x20) {
            let expected_packets = total_len.div_ceil(7);
            if total_len == 0
                || total_len > J1939_MAX_TP_BYTES
                || total_packets == 0
                || usize::from(total_packets) != expected_packets
            {
                detail.push_str("，参数不一致，忽略");
            } else {
                let key = (hdr.sa, hdr.da);
                if !self.sessions.contains_key(&key)
                    && self.sessions.len() >= MAX_IOV_J1939_SESSIONS
                {
                    self.evict_oldest();
                }
                self.sessions.insert(
                    key,
                    J1939Session {
                        pgn: target_pgn,
                        buf: Vec::with_capacity(total_len),
                        total_len,
                        total_packets,
                        next_seq: 1,
                        last_seen: now,
                    },
                );
                detail.push_str("，已建立多包重组会话");
            }
        } else if ctrl == 0x32 {
            let key = (hdr.sa, hdr.da);
            if self.sessions.remove(&key).is_some() {
                detail.push_str("，已中止重组会话");
            }
        }
        vec![ParsedIovFrame::new(
            IovProtocol::J1939,
            op,
            Some(J1939_PGN_TP_CM),
            detail,
            false,
        )]
    }

    fn process_tp_dt(&mut self, hdr: J1939Header, data: &[u8]) -> Vec<ParsedIovFrame> {
        if data.is_empty() {
            return Vec::new();
        }
        let now = self.next_tick();
        let seq = data[0];
        let chunk = &data[1..];
        let mut out = Vec::new();
        let key = (hdr.sa, hdr.da);
        let mut completed: Option<(u32, Vec<u8>)> = None;
        let mut mismatch = false;
        let mut detail = format!(
            "TP.DT 序号={} SA=0x{:02X} DA=0x{:02X} 数据={}",
            seq,
            hdr.sa,
            hdr.da,
            short_hex(chunk)
        );
        if let Some(sess) = self.sessions.get_mut(&key) {
            sess.last_seen = now;
            if seq == sess.next_seq {
                if seq > sess.total_packets {
                    mismatch = true;
                    detail.push_str("，序号超出声明包数，丢弃会话");
                } else {
                    let room = sess.total_len.saturating_sub(sess.buf.len());
                    let take = room.min(chunk.len());
                    sess.buf.extend_from_slice(&chunk[..take]);
                    sess.next_seq = sess.next_seq.saturating_add(1);
                    if sess.buf.len() >= sess.total_len {
                        completed = Some((sess.pgn, sess.buf.clone()));
                    }
                    detail.push_str("，已拼接到目标 PGN ");
                    detail.push_str(&sess.pgn.to_string());
                }
            } else {
                mismatch = true;
                detail.push_str("，序号不匹配，丢弃会话");
            }
        } else {
            detail.push_str("，未找到匹配的 TP.CM 会话");
        }
        if mismatch {
            self.sessions.remove(&key);
        }
        out.push(ParsedIovFrame::new(
            IovProtocol::J1939,
            "TP.DT",
            Some(J1939_PGN_TP_DT),
            detail,
            false,
        ));
        if let Some((pgn, buf)) = completed {
            self.sessions.remove(&key);
            let name = j1939_pgn_name(pgn);
            let detail = format!(
                "重组完成 PGN={} ({}) 总长={} 数据={}{}",
                pgn,
                name,
                buf.len(),
                short_hex(&buf),
                j1939_extra_detail(pgn, &buf)
            );
            out.push(ParsedIovFrame::new(
                IovProtocol::J1939,
                name,
                Some(pgn),
                detail,
                false,
            ));
        }
        out
    }
}

// ---------------------------------------------------------------------------
// Single-packet probe (used by display filter engine)
// ---------------------------------------------------------------------------

pub(crate) fn is_common_non_someip_port(port: u16) -> bool {
    matches!(
        port,
        20 | 21
            | 22
            | 23
            | 25
            | 53
            | 80
            | 110
            | 143
            | 161
            | 162
            | 389
            | 443
            | 445
            | 502
            | 853
            | 993
            | 995
            | 102
            | 1433
            | 1883
            | 2404
            | 3306
            | 3389
            | 4840
            | 8000
            | 8080
            | 8443
            | 8883
            | 8888
            | 20000
            | 30490
            | 44818
            | 47808
    )
}

fn isotp_first_payload_byte(data: &[u8], is_fd: bool) -> Option<u8> {
    let pci = *data.first()?;
    match pci >> 4 {
        0 => {
            let low = (pci & 0x0F) as usize;
            if low == 0 && is_fd && data.len() >= 3 {
                data.get(2).copied()
            } else if low > 0 {
                data.get(1).copied()
            } else {
                None
            }
        }
        1 => {
            if data.len() < 2 {
                return None;
            }
            let len12 = (((pci & 0x0F) as usize) << 8) | data[1] as usize;
            let start = if len12 == 0 { 6 } else { 2 };
            data.get(start).copied()
        }
        _ => None,
    }
}

fn is_uds_sid(sid: u8) -> bool {
    sid == 0x7F || is_uds_request_sid(sid) || (sid >= 0x40 && is_uds_request_sid(sid - 0x40))
}

/// Lightweight probe of a single packet to classify automotive/IoV protocols.
pub fn probe_iov_packet(
    link_type: u16,
    raw: &[u8],
    transport: Option<TransportProto>,
    src_port: Option<u16>,
    dst_port: Option<u16>,
    l4_payload: &[u8],
) -> Option<PacketIovMatch> {
    if matches!(
        link_type,
        linktype::CAN_SOCKETCAN | linktype::LINUX_SLL | linktype::LINUX_SLL2
    ) {
        let parsed = crate::protocols::parse_packet(raw, link_type);
        if let Some(can) = parsed.can {
            let first = isotp_first_payload_byte(&can.data, can.is_fd);
            let is_obd_id =
                !can.is_extended && (can.can_id == 0x7DF || (0x7E0..=0x7EF).contains(&can.can_id));
            let is_obd = is_obd_id
                && first.is_some_and(|b| (0x01..=0x0A).contains(&b) || (0x41..=0x4A).contains(&b));
            let uds_sid = if super::is_diag_can_id(can.can_id, can.is_extended) {
                first.filter(|&b| is_uds_sid(b))
            } else {
                None
            };
            let j1939_pgn = if can.is_extended {
                j1939_pgn_for_id(can.can_id)
            } else {
                None
            };
            return Some(PacketIovMatch {
                is_can: true,
                can_id: Some(can.can_id),
                can_extended: can.is_extended,
                can_fd: can.is_fd,
                uds_sid,
                is_obd,
                doip_type: None,
                someip_service: None,
                j1939_pgn,
            });
        }
    }
    if l4_payload.is_empty() {
        return None;
    }
    let on_port = |p: u16| src_port == Some(p) || dst_port == Some(p);
    let is_ip_transport = matches!(
        transport,
        Some(TransportProto::Tcp) | Some(TransportProto::Udp)
    ) && (src_port.is_some() || dst_port.is_some());
    if !is_ip_transport {
        return None;
    }
    if let Some(hdr) = parse_doip_header(l4_payload) {
        let exact = 8usize.saturating_add(hdr.payload_len) == l4_payload.len();
        if on_port(13400) || exact {
            let mut found = PacketIovMatch {
                doip_type: Some(hdr.payload_type),
                ..Default::default()
            };
            if hdr.payload_type == 0x8001 {
                found.uds_sid = l4_payload.get(12).copied().filter(|&b| is_uds_sid(b));
            }
            return Some(found);
        }
    }
    if let Some(hdr) = parse_someip_header(l4_payload) {
        let on_sd_port = on_port(30490);
        let is_common_port = src_port.is_some_and(is_common_non_someip_port)
            || dst_port.is_some_and(is_common_non_someip_port);
        let strict_ok = !is_common_port
            && hdr.total_len() == l4_payload.len()
            && hdr.service_id != 0x0000
            && hdr.length >= 8;
        if on_sd_port || strict_ok {
            return Some(PacketIovMatch {
                someip_service: Some(hdr.service_id),
                ..Default::default()
            });
        }
    }
    None
}
