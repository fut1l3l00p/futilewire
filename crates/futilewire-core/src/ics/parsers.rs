//! Pure-function parsers for the seven supported ICS/OT protocols.

use crate::model::TransportProto;
use crate::web_audit::Severity;

use super::{IcsProtocol, PacketIcsMatch, protocol_for_tcp_ports, protocol_for_udp_ports};

/// One parsed protocol frame before stream/context attribution.
#[derive(Clone, Debug)]
pub(crate) struct ParsedIcsFrame {
    pub protocol: IcsProtocol,
    pub operation: String,
    pub function_code: Option<u16>,
    pub unit_or_addr: Option<String>,
    pub detail: String,
    pub is_control_or_write: bool,
    pub anomaly: Option<ParsedAnomaly>,
    /// Numeric unit/address hint used by packet probes and scan tracking.
    pub addr_u16: Option<u16>,
    /// Modbus-only metadata used for context anomaly detection.
    pub modbus_start_addr: Option<u16>,
    pub modbus_exception_resp: bool,
    /// Offset of the frame inside a reassembled TCP stream buffer.
    pub stream_offset: usize,
}

/// Result of scanning a concatenated protocol stream, carrying an explicit
/// truncation flag so callers can surface malformed/oversized frames.
pub(crate) struct ParsedIcsStream {
    pub frames: Vec<ParsedIcsFrame>,
    pub truncated: bool,
}

enum FrameStep {
    /// No frame header at this offset; advance by one byte.
    Skip,
    /// A frame header was recognized but its declared length is illegal or
    /// exceeds the available buffer; mark truncated and resync byte by byte.
    Truncated,
    /// A complete frame boundary was found.
    Frame {
        next: usize,
        frame: Option<Box<ParsedIcsFrame>>,
    },
}

const MAX_ICS_STREAM_FRAMES: usize = 4_096;

fn collect_stream(data: &[u8], mut step: impl FnMut(&[u8], usize) -> FrameStep) -> ParsedIcsStream {
    let mut frames = Vec::new();
    let mut truncated = false;
    let mut off = 0usize;
    while off < data.len() {
        if frames.len() >= MAX_ICS_STREAM_FRAMES {
            truncated = true;
            break;
        }
        match step(data, off) {
            FrameStep::Skip => off += 1,
            FrameStep::Truncated => {
                truncated = true;
                off += 1;
            }
            FrameStep::Frame { next, frame } => {
                if let Some(parsed) = frame {
                    let mut parsed = *parsed;
                    parsed.stream_offset = off;
                    frames.push(parsed);
                }
                off = next.max(off.saturating_add(1));
            }
        }
    }
    ParsedIcsStream { frames, truncated }
}

fn first_frame(
    data: &[u8],
    mut step: impl FnMut(&[u8], usize) -> FrameStep,
) -> Option<ParsedIcsFrame> {
    let mut off = 0usize;
    while off < data.len() {
        match step(data, off) {
            FrameStep::Skip | FrameStep::Truncated => off += 1,
            FrameStep::Frame { next, frame } => {
                if let Some(frame) = frame {
                    return Some(*frame);
                }
                off = next.max(off.saturating_add(1));
            }
        }
    }
    None
}

/// One direct anomaly emitted by a single frame.
#[derive(Clone, Debug)]
pub(crate) struct ParsedAnomaly {
    pub severity: Severity,
    pub rule_id: &'static str,
    pub title: String,
    pub detail: String,
    pub attack_tactic: &'static str,
    pub attack_technique: &'static str,
}

impl ParsedIcsFrame {
    fn new(
        protocol: IcsProtocol,
        operation: impl Into<String>,
        function_code: Option<u16>,
        unit_or_addr: Option<String>,
        detail: impl Into<String>,
        is_control_or_write: bool,
    ) -> Self {
        Self {
            protocol,
            operation: operation.into(),
            function_code,
            unit_or_addr,
            detail: detail.into(),
            is_control_or_write,
            anomaly: None,
            addr_u16: None,
            modbus_start_addr: None,
            modbus_exception_resp: false,
            stream_offset: 0,
        }
    }

    fn with_anomaly(mut self, anomaly: ParsedAnomaly) -> Self {
        self.anomaly = Some(anomaly);
        self
    }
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

fn be16(data: &[u8], off: usize) -> Option<u16> {
    let b = data.get(off..off.checked_add(2)?)?;
    Some(u16::from_be_bytes([b[0], b[1]]))
}

fn le16(data: &[u8], off: usize) -> Option<u16> {
    let b = data.get(off..off.checked_add(2)?)?;
    Some(u16::from_le_bytes([b[0], b[1]]))
}

fn le32(data: &[u8], off: usize) -> Option<u32> {
    let b = data.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn clean_text(bytes: &[u8], max_chars: usize) -> String {
    let text = String::from_utf8_lossy(bytes);
    let mut out = String::new();
    for ch in text.chars().take(max_chars) {
        if ch.is_control() {
            out.push(' ');
        } else {
            out.push(ch);
        }
    }
    out
}

const DNP3_CRC_TABLE: [u16; 256] = {
    let mut table = [0u16; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = i as u16;
        let mut bit = 0;
        while bit < 8 {
            if crc & 1 != 0 {
                crc = (crc >> 1) ^ 0xA6BC;
            } else {
                crc >>= 1;
            }
            bit += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
};

/// Standard DNP3 CRC-16: reflected polynomial `0xA6BC`, initial value `0`,
/// final XOR `0xFFFF`.
pub fn dnp3_crc16(data: &[u8]) -> u16 {
    let mut crc: u16 = 0;
    for &byte in data {
        let idx = ((crc ^ u16::from(byte)) & 0xFF) as usize;
        crc = (crc >> 8) ^ DNP3_CRC_TABLE[idx];
    }
    !crc
}

fn modbus_exception_label(code: u8) -> &'static str {
    match code {
        0x01 => "Illegal Function",
        0x02 => "Illegal Data Address",
        0x03 => "Illegal Data Value",
        0x04 => "Server Device Failure",
        0x05 => "Acknowledge",
        0x06 => "Server Device Busy",
        0x08 => "Memory Parity Error",
        0x0A => "Gateway Path Unavailable",
        0x0B => "Gateway Target Device Failed to Respond",
        _ => "Unknown",
    }
}

// ---------------------------------------------------------------------------
// Modbus TCP
// ---------------------------------------------------------------------------

/// Parse concatenated Modbus TCP frames with a guaranteed forward offset step.
///
/// This convenience wrapper assumes client-to-server (request) direction; use
/// [`parse_modbus_tcp_stream_dir`] when the traffic direction is known.
#[cfg(test)]
pub(crate) fn parse_modbus_tcp_stream(data: &[u8]) -> Vec<ParsedIcsFrame> {
    parse_modbus_tcp_stream_dir(data, true)
}

fn modbus_stream_step(data: &[u8], off: usize, is_request: bool) -> FrameStep {
    let Some(remaining) = data.len().checked_sub(off) else {
        return FrameStep::Skip;
    };
    if remaining < 4 {
        return FrameStep::Skip;
    }
    if data[off + 2] != 0 || data[off + 3] != 0 {
        return FrameStep::Skip;
    }
    if remaining < 7 {
        return FrameStep::Truncated;
    }
    let len = usize::from(be16(data, off + 4).unwrap_or(0));
    if !(2..=254).contains(&len) {
        return FrameStep::Truncated;
    }
    let frame_len = 6 + len;
    let Some(end) = off.checked_add(frame_len) else {
        return FrameStep::Truncated;
    };
    if end > data.len() {
        return FrameStep::Truncated;
    }
    let unit = data[off + 6];
    let pdu = &data[off + 7..end];
    FrameStep::Frame {
        next: end,
        frame: parse_modbus_pdu(unit, pdu, is_request).map(Box::new),
    }
}

/// Parse concatenated Modbus TCP frames with a truncation flag.
pub(crate) fn parse_modbus_tcp_stream_checked(data: &[u8], is_request: bool) -> ParsedIcsStream {
    collect_stream(data, |d, off| modbus_stream_step(d, off, is_request))
}

/// Parse concatenated Modbus TCP frames with an explicit request/response role.
#[cfg(test)]
pub(crate) fn parse_modbus_tcp_stream_dir(data: &[u8], is_request: bool) -> Vec<ParsedIcsFrame> {
    parse_modbus_tcp_stream_checked(data, is_request).frames
}

fn parse_modbus_pdu(unit: u8, pdu: &[u8], is_request: bool) -> Option<ParsedIcsFrame> {
    let fc = *pdu.first()?;
    let is_exception = fc & 0x80 != 0;
    let base_fc = fc & 0x7F;
    let known_fc = matches!(base_fc, 0x01..=0x06 | 0x0F | 0x10 | 0x16 | 0x17 | 0x2B);
    if !known_fc {
        return None;
    }
    if is_exception {
        if pdu.len() != 2 {
            return None;
        }
        let code = pdu[1];
        let mut frame = ParsedIcsFrame::new(
            IcsProtocol::ModbusTcp,
            format!("异常响应 FC=0x{base_fc:02X}"),
            Some(u16::from(base_fc)),
            Some(format!("unit={unit}")),
            format!(
                "Modbus 异常响应 FC=0x{base_fc:02X} 异常码=0x{code:02X} ({})",
                modbus_exception_label(code)
            ),
            false,
        );
        frame.addr_u16 = Some(u16::from(unit));
        frame.modbus_exception_resp = true;
        return Some(frame);
    }

    let base_operation = match base_fc {
        0x01 => "读线圈",
        0x02 => "读离散输入",
        0x03 => "读保持寄存器",
        0x04 => "读输入寄存器",
        0x05 => "写单个线圈",
        0x06 => "写单个寄存器",
        0x0F => "写多个线圈",
        0x10 => "写多个寄存器",
        0x16 => "掩码写寄存器",
        0x17 => "读/写多个寄存器",
        0x2B => "读设备标识",
        _ => return None,
    };
    let (start_addr, is_write) = if is_request {
        let min_pdu_len = match base_fc {
            0x01..=0x04 => 5,
            0x05 | 0x06 => 5,
            0x0F | 0x10 => 6,
            0x16 => 7,
            0x17 => 11,
            0x2B => 2,
            _ => return None,
        };
        if pdu.len() < min_pdu_len {
            return None;
        }
        let start_addr = match base_fc {
            0x17 => be16(pdu, 5),
            0x01..=0x06 | 0x0F | 0x10 | 0x16 => be16(pdu, 1),
            _ => None,
        };
        let is_write = matches!(base_fc, 0x05 | 0x06 | 0x0F | 0x10 | 0x16 | 0x17);
        (start_addr, is_write)
    } else {
        // Response PDUs follow the per-function reply layout.
        let min_pdu_len = match base_fc {
            0x01 | 0x02 | 0x03 | 0x04 | 0x17 => {
                let byte_count = usize::from(*pdu.get(1)?);
                2usize.checked_add(byte_count)?
            }
            0x05 | 0x06 | 0x0F | 0x10 => 5,
            0x16 => 7,
            0x2B => 2,
            _ => return None,
        };
        if pdu.len() < min_pdu_len {
            return None;
        }
        // Read responses carry a byte count and data, never a start address.
        let start_addr = match base_fc {
            0x05 | 0x06 | 0x0F | 0x10 | 0x16 => be16(pdu, 1),
            _ => None,
        };
        (start_addr, false)
    };
    let operation = if is_request {
        base_operation.to_string()
    } else {
        format!("{base_operation} 响应")
    };
    let unit_or_addr = match start_addr {
        Some(addr) => Some(format!("unit={unit} addr={addr}")),
        None => Some(format!("unit={unit}")),
    };
    let detail = match start_addr {
        Some(addr) => {
            format!("Modbus {operation} unit={unit} start_addr={addr} (FC=0x{base_fc:02X})")
        }
        None => format!("Modbus {operation} unit={unit} (FC=0x{base_fc:02X})"),
    };
    let mut frame = ParsedIcsFrame::new(
        IcsProtocol::ModbusTcp,
        operation,
        Some(u16::from(base_fc)),
        unit_or_addr,
        detail.clone(),
        is_write,
    );
    frame.addr_u16 = Some(u16::from(unit));
    // Only requests contribute to address-scan context tracking.
    frame.modbus_start_addr = if is_request { start_addr } else { None };
    if is_write {
        if unit == 0 {
            frame = frame.with_anomaly(anomaly(
                Severity::Critical,
                "ICS-MODBUS-BROADCAST-WRITE",
                "Modbus 广播写操作",
                format!("{detail}；目标为广播地址 unit=0"),
                "Impair Process Control",
                "T0855",
            ));
        } else {
            let technique = if matches!(base_fc, 0x05 | 0x0F) {
                "T0855"
            } else {
                "T0836"
            };
            frame = frame.with_anomaly(anomaly(
                Severity::High,
                "ICS-MODBUS-WRITE",
                "Modbus 写操作",
                detail,
                "Impair Process Control",
                technique,
            ));
        }
    }
    Some(frame)
}

// ---------------------------------------------------------------------------
// S7comm over TPKT/COTP
// ---------------------------------------------------------------------------

fn s7comm_stream_step(data: &[u8], off: usize) -> FrameStep {
    let Some(remaining) = data.len().checked_sub(off) else {
        return FrameStep::Skip;
    };
    if remaining < 2 {
        return FrameStep::Skip;
    }
    if data[off] != 0x03 || data[off + 1] != 0x00 {
        return FrameStep::Skip;
    }
    if remaining < 4 {
        return FrameStep::Truncated;
    }
    let tpkt_len = usize::from(be16(data, off + 2).unwrap_or(0));
    if tpkt_len < 7 {
        return FrameStep::Truncated;
    }
    let Some(end) = off.checked_add(tpkt_len) else {
        return FrameStep::Truncated;
    };
    if end > data.len() {
        return FrameStep::Truncated;
    }
    FrameStep::Frame {
        next: end,
        frame: parse_s7_tpkt(&data[off..end]).map(Box::new),
    }
}

/// Parse concatenated TPKT frames carrying S7comm over COTP DT.
pub(crate) fn parse_s7comm_stream_checked(data: &[u8]) -> ParsedIcsStream {
    collect_stream(data, s7comm_stream_step)
}

#[cfg(test)]
pub(crate) fn parse_s7comm_stream(data: &[u8]) -> Vec<ParsedIcsFrame> {
    parse_s7comm_stream_checked(data).frames
}

fn s7_userdata_group_name(group: u8) -> &'static str {
    match group {
        0x01 => "Programmer",
        0x02 => "Cyclic Data",
        0x03 => "Block Functions",
        0x04 => "CPU Functions/Read SZL",
        0x05 => "Security",
        0x07 => "Time Functions",
        _ => "Unknown",
    }
}

fn parse_s7_tpkt(frame: &[u8]) -> Option<ParsedIcsFrame> {
    if frame.len() < 7 || frame[0] != 0x03 || frame[1] != 0x00 {
        return None;
    }
    let cotp_len = usize::from(frame[4]);
    if frame.get(5).copied()? != 0xF0 {
        return None;
    }
    let s7_off = 4usize.checked_add(1)?.checked_add(cotp_len)?;
    if s7_off.checked_add(10)? > frame.len() || frame[s7_off] != 0x32 {
        return None;
    }
    let rosctr = frame[s7_off + 1];
    if !matches!(rosctr, 0x01 | 0x02 | 0x03 | 0x07) {
        return None;
    }
    let hdr_len = if matches!(rosctr, 0x01 | 0x07) {
        10
    } else {
        12
    };
    let param_off = s7_off.checked_add(hdr_len)?;
    if param_off > frame.len() {
        return None;
    }
    let pdu_ref = be16(frame, s7_off + 4).unwrap_or(0);
    let param_len = usize::from(be16(frame, s7_off + 6).unwrap_or(0));
    let data_len = usize::from(be16(frame, s7_off + 8).unwrap_or(0));
    let s7_end = param_off.checked_add(param_len)?.checked_add(data_len)?;
    if param_len == 0 || s7_end > frame.len() {
        return None;
    }
    let param = &frame[param_off..param_off + param_len];
    let is_request = matches!(rosctr, 0x01 | 0x07);

    let mut userdata_method: Option<u8> = None;
    let (operation, func_code, base_is_write, anomaly_rule) = if rosctr == 0x07 {
        // Standard Userdata parameter header:
        // [0x00, 0x01, 0x12, param_len, method, type_group, subfunction, ...]
        if param.len() >= 5 && param[0..3] == [0x00, 0x01, 0x12] && matches!(param[4], 0x11 | 0x12)
        {
            let method = param[4];
            userdata_method = Some(method);
            let group = param.get(5).copied().unwrap_or(0) & 0x0F;
            let sub = param.get(6).copied().unwrap_or(0);
            let group_name = s7_userdata_group_name(group);
            let operation = format!("Userdata {group_name} sub=0x{sub:02X}");
            let is_userdata_request = method == 0x11;
            (
                operation,
                Some(u16::from(group)),
                is_userdata_request && group == 0x03,
                None,
            )
        } else if param.len() >= 5 && param[0..3] == [0x00, 0x01, 0x12] {
            let method = param[4];
            userdata_method = Some(method);
            (
                format!("Userdata 未知方法 method=0x{method:02X}"),
                None,
                false,
                None,
            )
        } else if !param.is_empty() {
            ("Userdata 通用操作".to_string(), None, false, None)
        } else {
            return None;
        }
    } else {
        let func = param[0];
        let (operation, is_write, anomaly_rule) = match func {
            0x04 => ("Read Var", false, None),
            0x05 => ("Write Var", true, Some("write")),
            0x1A => ("Request Download (Block Download)", true, Some("download")),
            0x1B => ("Download Block", true, Some("download")),
            0x1C => ("Download Ended", true, Some("download")),
            0x1D => ("Start Upload", false, Some("upload")),
            0x1E => ("Upload", false, Some("upload")),
            0x1F => ("End Upload", false, None),
            0x28 => ("PLC Control", true, Some("control")),
            0x29 => ("PLC Stop", true, Some("stop")),
            0xF0 => ("Setup Communication", false, None),
            _ => return None,
        };
        (
            operation.to_string(),
            Some(u16::from(func)),
            is_write,
            anomaly_rule,
        )
    };
    let is_write = is_request && base_is_write;
    let method_suffix = userdata_method
        .map(|m| format!(" method=0x{m:02X}"))
        .unwrap_or_default();
    let detail = format!(
        "S7comm {operation} rosctr=0x{rosctr:02X}{method_suffix} pdu_ref={pdu_ref} param_len={param_len} data_len={data_len}"
    );
    let mut parsed = ParsedIcsFrame::new(
        IcsProtocol::S7comm,
        operation,
        func_code,
        Some(format!("pdu_ref={pdu_ref}")),
        detail.clone(),
        is_write,
    );
    parsed.addr_u16 = None;
    if is_request && let Some(rule) = anomaly_rule {
        parsed.anomaly = match rule {
            "stop" => Some(anomaly(
                Severity::Critical,
                "ICS-S7-PLC-STOP",
                "S7comm PLC Stop",
                detail,
                "Inhibit Response Function",
                "T0816",
            )),
            "download" => Some(anomaly(
                Severity::Critical,
                "ICS-S7-BLOCK-DOWNLOAD",
                "S7comm 块下载",
                detail,
                "Impair Process Control",
                "T0843",
            )),
            "control" => Some(anomaly(
                Severity::High,
                "ICS-S7-PLC-CONTROL",
                "S7comm PLC 控制",
                detail,
                "Impair Process Control",
                "T0855",
            )),
            "write" => Some(anomaly(
                Severity::High,
                "ICS-S7-WRITE-VAR",
                "S7comm 变量写入",
                detail,
                "Impair Process Control",
                "T0836",
            )),
            "upload" => Some(anomaly(
                Severity::Medium,
                "ICS-S7-UPLOAD",
                "S7comm 程序/块上传",
                detail,
                "Collection",
                "T0845",
            )),
            _ => None,
        };
    }
    Some(parsed)
}

// ---------------------------------------------------------------------------
// IEC 60870-5-104
// ---------------------------------------------------------------------------

fn iec104_stream_step(data: &[u8], off: usize) -> FrameStep {
    let Some(remaining) = data.len().checked_sub(off) else {
        return FrameStep::Skip;
    };
    if remaining == 0 || data[off] != 0x68 {
        return FrameStep::Skip;
    }
    if remaining < 2 {
        return FrameStep::Truncated;
    }
    let apdu_len = usize::from(data[off + 1]);
    if !(4..=253).contains(&apdu_len) {
        return FrameStep::Truncated;
    }
    let total = 2 + apdu_len;
    let Some(end) = off.checked_add(total) else {
        return FrameStep::Truncated;
    };
    if end > data.len() {
        return FrameStep::Truncated;
    }
    FrameStep::Frame {
        next: end,
        frame: parse_iec104_apdu(&data[off..end]).map(Box::new),
    }
}

/// Parse concatenated IEC-104 APDU frames.
pub(crate) fn parse_iec104_stream_checked(data: &[u8]) -> ParsedIcsStream {
    collect_stream(data, iec104_stream_step)
}

#[cfg(test)]
pub(crate) fn parse_iec104_stream(data: &[u8]) -> Vec<ParsedIcsFrame> {
    parse_iec104_stream_checked(data).frames
}

fn parse_iec104_apdu(frame: &[u8]) -> Option<ParsedIcsFrame> {
    if frame.len() < 6 || frame[0] != 0x68 {
        return None;
    }
    let ctrl = &frame[2..6];
    if ctrl[0] & 0x01 == 0 {
        // I-format APDU.
        let asdu = &frame[6..];
        if asdu.len() < 6 {
            return None;
        }
        let type_id = asdu[0];
        let vsq = asdu[1];
        let count = usize::from(vsq & 0x7F);
        if count == 0 {
            return None;
        }
        let sq = vsq & 0x80 != 0;
        let (has_ioa, object_bytes) = iec104_object_layout(type_id);
        let min_len = if has_ioa {
            if sq {
                6usize
                    .saturating_add(3)
                    .saturating_add(count.saturating_mul(object_bytes))
            } else {
                6usize.saturating_add(count.saturating_mul(3 + object_bytes))
            }
        } else {
            6usize.saturating_add(count.saturating_mul(object_bytes))
        };
        if asdu.len() < min_len {
            return None;
        }
        let cot_cause = asdu[2];
        let cot = cot_cause & 0x3F;
        let originator = asdu[3];
        let common_addr = le16(asdu, 4)?;
        let ioa = if has_ioa {
            Some(u32::from(asdu[6]) | (u32::from(asdu[7]) << 8) | (u32::from(asdu[8]) << 16))
        } else {
            None
        };
        let operation = iec104_type_name(type_id);
        let cot_is_activation = matches!(cot, 6 | 8);
        let is_write = cot_is_activation && matches!(type_id, 45..=51 | 58..=64 | 103 | 105);
        let unit_or_addr = match ioa {
            Some(ioa) => Some(format!("ca={common_addr} ioa={ioa}")),
            None => Some(format!("ca={common_addr}")),
        };
        let detail = match ioa {
            Some(ioa) => format!(
                "IEC-104 {operation} type={type_id} ca={common_addr} ioa={ioa} cot=0x{cot_cause:02X} originator={originator} objects={count}"
            ),
            None => format!(
                "IEC-104 {operation} type={type_id} ca={common_addr} cot=0x{cot_cause:02X} originator={originator} objects={count}"
            ),
        };
        let mut parsed = ParsedIcsFrame::new(
            IcsProtocol::Iec104,
            operation,
            Some(u16::from(type_id)),
            unit_or_addr,
            detail.clone(),
            is_write,
        );
        parsed.addr_u16 = Some(common_addr);
        parsed.anomaly = if type_id == 105 && cot_is_activation {
            Some(anomaly(
                Severity::Critical,
                "ICS-IEC104-RESET-PROCESS",
                "IEC-104 复位进程",
                detail,
                "Inhibit Response Function",
                "T0816",
            ))
        } else if matches!(type_id, 45..=51 | 58..=64) && cot_is_activation {
            Some(anomaly(
                Severity::High,
                "ICS-IEC104-CONTROL-COMMAND",
                "IEC-104 遥控/设定值命令",
                detail,
                "Impair Process Control",
                "T0855",
            ))
        } else if type_id == 103 && cot_is_activation {
            Some(anomaly(
                Severity::Low,
                "ICS-IEC104-CLOCK-SYNC",
                "IEC-104 时钟同步",
                detail,
                "Impair Process Control",
                "T0836",
            ))
        } else {
            None
        };
        return Some(parsed);
    }
    if ctrl[0] & 0x03 == 0x01 {
        // S-format APDU (monitoring acknowledgement), apdu_len must be 4.
        if frame[1] != 4 || ctrl[0] != 0x01 || ctrl[1] != 0x00 || (ctrl[2] & 0x01) != 0 {
            return None;
        }
        let rx_seq = le16(ctrl, 2).unwrap_or(0) >> 1;
        let operation = "S-Frame 监视确认";
        let detail = format!("IEC-104 {operation} rx_seq={rx_seq}");
        return Some(ParsedIcsFrame::new(
            IcsProtocol::Iec104,
            operation,
            None,
            None,
            detail,
            false,
        ));
    }
    if ctrl[0] & 0x03 == 0x03 {
        // U-format APDU.
        if frame[1] != 4 || ctrl[1] != 0x00 || ctrl[2] != 0x00 || ctrl[3] != 0x00 {
            return None;
        }
        let code = ctrl[0];
        let (operation, is_write, is_stop) = match code {
            0x07 => ("STARTDT act", false, false),
            0x0B => ("STARTDT con", false, false),
            0x13 => ("STOPDT act", true, true),
            0x23 => ("STOPDT con", false, false),
            0x43 => ("TESTFR act", false, false),
            0x83 => ("TESTFR con", false, false),
            _ => return None,
        };
        let detail = format!("IEC-104 U 帧 {operation} code=0x{code:02X}");
        let mut parsed = ParsedIcsFrame::new(
            IcsProtocol::Iec104,
            operation,
            None,
            None,
            detail.clone(),
            is_write,
        );
        if is_stop {
            parsed.anomaly = Some(anomaly(
                Severity::High,
                "ICS-IEC104-STOPDT",
                "IEC-104 停止数据传输",
                detail,
                "Inhibit Response Function",
                "T0816",
            ));
        }
        return Some(parsed);
    }
    None
}

/// Returns `(has_3_byte_ioa, minimum_information_object_bytes_excluding_ioa)`.
fn iec104_object_layout(type_id: u8) -> (bool, usize) {
    match type_id {
        // IEC 60870-5-104 system/clock command ASDUs all carry a 3-byte IOA (typically 0).
        70 | 100 | 101 | 105 => (true, 1),
        102 => (true, 0),
        103 => (true, 7),
        104 => (true, 2),
        107 => (true, 9),
        // Single-point / double-point / step / bitstring / measured values.
        1 | 3 => (true, 1),
        5 => (true, 2),
        7 => (true, 5),
        9 | 11 => (true, 3),
        13 | 15 => (true, 5),
        30 | 31 => (true, 8),
        34 | 35 => (true, 10),
        36 | 37 => (true, 12),
        // Commands and set-points (with and without CP56Time2a).
        45..=47 => (true, 1),
        48 | 49 => (true, 3),
        50 | 51 => (true, 5),
        58..=60 => (true, 8),
        61 | 62 => (true, 10),
        63 | 64 => (true, 12),
        _ => (true, 1),
    }
}

fn iec104_type_name(type_id: u8) -> &'static str {
    match type_id {
        1 => "M_SP_NA_1 单点遥信",
        3 => "M_DP_NA_1 双点遥信",
        5 => "M_ST_NA_1 步位置",
        7 => "M_BO_NA_1 32位比特串",
        9 => "M_ME_NA_1 归一化测量值",
        11 => "M_ME_NB_1 标度化测量值",
        13 => "M_ME_NC_1 短浮点测量值",
        15 => "M_IT_NA_1 累计量",
        30 => "M_SP_TB_1 带时标单点",
        31 => "M_DP_TB_1 带时标双点",
        34 => "M_ME_TD_1 带时标归一化值",
        35 => "M_ME_TE_1 带时标标度化值",
        36 => "M_ME_TF_1 带时标短浮点值",
        37 => "M_IT_TB_1 带时标累计量",
        45 => "C_SC_NA_1 单命令",
        46 => "C_DC_NA_1 双命令",
        47 => "C_RC_NA_1 升降命令",
        48 => "C_SE_NA_1 归一化设定值",
        49 => "C_SE_NB_1 标度化设定值",
        50 => "C_SE_NC_1 短浮点设定值",
        51 => "C_BO_NA_1 比特串命令",
        58 => "C_SC_TA_1 带时标单命令",
        59 => "C_DC_TA_1 带时标双命令",
        60 => "C_RC_TA_1 带时标升降命令",
        61 => "C_SE_TA_1 带时标归一化设定值",
        62 => "C_SE_TB_1 带时标标度化设定值",
        63 => "C_SE_TC_1 带时标短浮点设定值",
        64 => "C_BO_TA_1 带时标比特串命令",
        70 => "M_EI_NA_1 初始化结束",
        100 => "C_IC_NA_1 总召唤",
        101 => "C_CI_NA_1 电度召唤",
        102 => "C_RD_NA_1 读命令",
        103 => "C_CS_NA_1 时钟同步",
        104 => "C_TS_NA_1 测试命令",
        105 => "C_RP_NA_1 复位进程",
        107 => "C_TS_TA_1 带时标测试命令",
        _ => "未知 ASDU",
    }
}

// ---------------------------------------------------------------------------
// DNP3
// ---------------------------------------------------------------------------

fn extract_dnp3_payload(frame: &[u8], user_len: usize) -> Option<Vec<u8>> {
    let mut payload = Vec::with_capacity(user_len);
    let mut cursor = 10usize;
    let mut remaining = user_len;
    while remaining > 0 {
        let chunk_len = remaining.min(16);
        let end = cursor.checked_add(chunk_len)?.checked_add(2)?;
        if end > frame.len() {
            return None;
        }
        let block = &frame[cursor..cursor + chunk_len];
        let expected = le16(frame, cursor + chunk_len)?;
        if dnp3_crc16(block) != expected {
            return None;
        }
        payload.extend_from_slice(block);
        cursor = end;
        remaining -= chunk_len;
    }
    Some(payload)
}

fn dnp3_stream_step(data: &[u8], off: usize) -> FrameStep {
    let Some(remaining) = data.len().checked_sub(off) else {
        return FrameStep::Skip;
    };
    if remaining < 2 {
        return FrameStep::Skip;
    }
    if data[off] != 0x05 || data[off + 1] != 0x64 {
        return FrameStep::Skip;
    }
    if remaining < 10 {
        return FrameStep::Truncated;
    }
    // IEEE 1815 LEN includes Control(1) + Dest(2) + Src(2) plus user data.
    let link_len = usize::from(data[off + 2]);
    if link_len < 5 {
        return FrameStep::Truncated;
    }
    let user_len = link_len - 5;
    let header_crc = le16(data, off + 8).unwrap_or(0);
    if dnp3_crc16(&data[off..off + 8]) != header_crc {
        return FrameStep::Skip;
    }
    let blocks = user_len.div_ceil(16);
    let total = 10usize
        .saturating_add(user_len)
        .saturating_add(blocks.saturating_mul(2));
    let Some(end) = off.checked_add(total) else {
        return FrameStep::Truncated;
    };
    if end > data.len() {
        return FrameStep::Truncated;
    }
    let frame = &data[off..end];
    let Some(payload) = extract_dnp3_payload(frame, user_len) else {
        return FrameStep::Skip;
    };
    FrameStep::Frame {
        next: end,
        frame: parse_dnp3_payload(frame, &payload).map(Box::new),
    }
}

/// Parse concatenated DNP3 link frames, validating the header CRC and each
/// 16-byte data block CRC.
pub(crate) fn parse_dnp3_stream_checked(data: &[u8]) -> ParsedIcsStream {
    collect_stream(data, dnp3_stream_step)
}

#[cfg(test)]
pub(crate) fn parse_dnp3_stream(data: &[u8]) -> Vec<ParsedIcsFrame> {
    parse_dnp3_stream_checked(data).frames
}

fn parse_dnp3_payload(link_header: &[u8], payload: &[u8]) -> Option<ParsedIcsFrame> {
    if payload.len() < 3 {
        return None;
    }
    let transport = payload[0];
    let app_ctrl = payload[1];
    let func = payload[2];
    let dst = le16(link_header, 4).unwrap_or(0);
    let src = le16(link_header, 6).unwrap_or(0);
    let operation = match func {
        0x00 => "Confirm",
        0x01 => "Read",
        0x02 => "Write",
        0x03 => "Select",
        0x04 => "Operate",
        0x05 => "Direct Operate",
        0x06 => "Direct Operate No Ack",
        0x07 => "Immediate Freeze",
        0x08 => "Immediate Freeze No Ack",
        0x09 => "Freeze Clear",
        0x0A => "Freeze Clear No Ack",
        0x0B => "Freeze At Time",
        0x0C => "Freeze At Time No Ack",
        0x0D => "Cold Restart",
        0x0E => "Warm Restart",
        0x0F => "Initialize Data",
        0x10 => "Initialize Application",
        0x11 => "Start Application",
        0x12 => "Stop Application",
        0x13 => "Save Configuration",
        0x14 => "Enable Unsolicited",
        0x15 => "Disable Unsolicited",
        0x81 => "Response",
        0x82 => "Unsolicited Response",
        0x83 => "Authentication Response",
        _ => return None,
    };
    let object_hint = if matches!(func, 0x81..=0x83) {
        payload
            .get(5)
            .map(|group| format!(" group=obj{group}"))
            .unwrap_or_default()
    } else {
        payload
            .get(3)
            .map(|group| format!(" group=obj{group}"))
            .unwrap_or_default()
    };
    let detail = format!(
        "DNP3 {operation} (func={func}) src={src} dst={dst} transport=0x{transport:02X} app_ctrl=0x{app_ctrl:02X}{object_hint}"
    );
    let is_write = matches!(func, 0x02..=0x06 | 0x0D | 0x0E | 0x0F | 0x10 | 0x12);
    let mut parsed = ParsedIcsFrame::new(
        IcsProtocol::Dnp3,
        operation,
        Some(u16::from(func)),
        Some(format!("dst={dst} src={src}")),
        detail.clone(),
        is_write,
    );
    parsed.addr_u16 = Some(dst);
    parsed.anomaly = match func {
        0x0D | 0x0E | 0x12 => Some(anomaly(
            Severity::Critical,
            "ICS-DNP3-RESTART-STOP",
            "DNP3 重启/停止应用",
            detail,
            "Inhibit Response Function",
            "T0816",
        )),
        0x03..=0x06 => Some(anomaly(
            Severity::High,
            "ICS-DNP3-CROB",
            "DNP3 Select/Operate 控制命令",
            detail,
            "Impair Process Control",
            "T0855",
        )),
        0x02 => Some(anomaly(
            Severity::High,
            "ICS-DNP3-WRITE",
            "DNP3 写操作",
            detail,
            "Impair Process Control",
            "T0836",
        )),
        _ => None,
    };
    Some(parsed)
}

// ---------------------------------------------------------------------------
// EtherNet/IP + CIP
// ---------------------------------------------------------------------------

fn enip_stream_step(data: &[u8], off: usize) -> FrameStep {
    let Some(remaining) = data.len().checked_sub(off) else {
        return FrameStep::Skip;
    };
    if remaining < 2 {
        return FrameStep::Skip;
    }
    let command = le16(data, off).unwrap_or(0);
    if !matches!(
        command,
        0x0004 | 0x0063 | 0x0064 | 0x0065 | 0x0066 | 0x006F | 0x0070
    ) {
        return FrameStep::Skip;
    }
    if remaining < 24 {
        return FrameStep::Truncated;
    }
    let length = usize::from(le16(data, off + 2).unwrap_or(0));
    let total = 24usize.saturating_add(length);
    let Some(end) = off.checked_add(total) else {
        return FrameStep::Truncated;
    };
    if end > data.len() {
        return FrameStep::Truncated;
    }
    FrameStep::Frame {
        next: end,
        frame: parse_enip_frame(&data[off..end], command).map(Box::new),
    }
}

/// Parse concatenated EtherNet/IP encapsulation frames and extract CIP services.
pub(crate) fn parse_enip_stream_checked(data: &[u8]) -> ParsedIcsStream {
    collect_stream(data, enip_stream_step)
}

#[cfg(test)]
pub(crate) fn parse_enip_stream(data: &[u8]) -> Vec<ParsedIcsFrame> {
    parse_enip_stream_checked(data).frames
}

fn parse_enip_frame(frame: &[u8], command: u16) -> Option<ParsedIcsFrame> {
    if frame.len() < 24 {
        return None;
    }
    let session = le32(frame, 4).unwrap_or(0);
    let body = &frame[24..];
    if matches!(command, 0x0063..=0x0066) {
        let (operation, detail) = match command {
            0x0063 => (
                "ListIdentity",
                format!("EtherNet/IP ListIdentity session=0x{session:08X}"),
            ),
            0x0064 => (
                "ListInterfaces",
                format!("EtherNet/IP ListInterfaces session=0x{session:08X}"),
            ),
            0x0065 => {
                if body.len() < 4 {
                    return None;
                }
                let version = le16(body, 0)?;
                let options = le16(body, 2)?;
                (
                    "RegisterSession",
                    format!(
                        "EtherNet/IP RegisterSession session=0x{session:08X} version=0x{version:04X} options=0x{options:04X}"
                    ),
                )
            }
            0x0066 => (
                "UnregisterSession",
                format!("EtherNet/IP UnregisterSession session=0x{session:08X}"),
            ),
            _ => return None,
        };
        return Some(ParsedIcsFrame::new(
            IcsProtocol::EtherNetIp,
            operation,
            None,
            Some(format!("session=0x{session:08X}")),
            detail,
            false,
        ));
    }
    let mut cip: Option<&[u8]> = None;
    if matches!(command, 0x006F | 0x0070) {
        // Interface Handle (4B) + Timeout (2B) precede Item Count (2B).
        if body.len() < 8 {
            return None;
        }
        let item_count = usize::from(le16(body, 6).unwrap_or(0));
        if item_count > 16 {
            return None;
        }
        let mut cursor = 8usize;
        for _ in 0..item_count {
            if cursor.checked_add(4)? > body.len() {
                return None;
            }
            let type_id = le16(body, cursor)?;
            let item_len = usize::from(le16(body, cursor + 2)?);
            let data_start = cursor.checked_add(4)?;
            let data_end = data_start.checked_add(item_len)?;
            if data_end > body.len() {
                return None;
            }
            let item = &body[data_start..data_end];
            if type_id == 0x00B2 && cip.is_none() {
                cip = Some(item);
            } else if type_id == 0x00B1 && cip.is_none() {
                // Connected data item carries a 2-byte sequence count before CIP.
                if item.len() > 2 {
                    cip = Some(&item[2..]);
                }
            }
            cursor = data_end;
        }
        if cursor != body.len() {
            return None;
        }
    } else if command == 0x0004 {
        // ListServices has no CIP payload; only capture the event header.
        let parsed = ParsedIcsFrame::new(
            IcsProtocol::EtherNetIp,
            "ListServices",
            None,
            Some(format!("session=0x{session:08X}")),
            format!("EtherNet/IP ListServices session=0x{session:08X}"),
            false,
        );
        return Some(parsed);
    }
    let cip = cip?;
    if cip.len() < 2 {
        return None;
    }
    let service = cip[0];
    if service & 0x80 != 0 {
        return None;
    }
    let (operation, is_write) = match service {
        0x01 => ("Get Attributes All", false),
        0x02 => ("Set Attributes All", true),
        0x05 => ("Reset", true),
        0x06 => ("Start", true),
        0x07 => ("Stop", true),
        0x0E => ("Get Attribute Single", false),
        0x10 => ("Set Attribute Single", true),
        0x4C => ("Read Tag", false),
        0x4D => ("Write Tag", true),
        0x52 => ("Unconnected Send", false),
        _ => return None,
    };
    let path_words = cip.get(1).copied().unwrap_or(0) as usize;
    let path_bytes = path_words.saturating_mul(2);
    let detail = format!(
        "EtherNet/IP CIP {operation} service=0x{service:02X} session=0x{session:08X} path_words={path_words} path_bytes={path_bytes}"
    );
    let mut parsed = ParsedIcsFrame::new(
        IcsProtocol::EtherNetIp,
        operation,
        Some(u16::from(service)),
        Some(format!("session=0x{session:08X}")),
        detail.clone(),
        is_write,
    );
    parsed.anomaly = match service {
        0x05 | 0x07 => Some(anomaly(
            Severity::Critical,
            "ICS-ENIP-RESET-STOP",
            "EtherNet/IP 复位/停止设备",
            detail,
            "Inhibit Response Function",
            "T0816",
        )),
        0x02 | 0x10 => Some(anomaly(
            Severity::High,
            "ICS-ENIP-SETATTR",
            "EtherNet/IP 写属性",
            detail,
            "Impair Process Control",
            "T0836",
        )),
        0x4D => Some(anomaly(
            Severity::High,
            "ICS-ENIP-WRITETAG",
            "EtherNet/IP 写标签",
            detail,
            "Impair Process Control",
            "T0855",
        )),
        _ => None,
    };
    Some(parsed)
}

/// Parse a standard EtherNet/IP implicit I/O CPF frame (UDP 2222) without the
/// 24-byte encapsulation header.
pub(crate) fn parse_enip_implicit_io_stream(data: &[u8]) -> Vec<ParsedIcsFrame> {
    let Some(parsed) = parse_enip_implicit_io_frame(data) else {
        return Vec::new();
    };
    vec![parsed]
}

fn parse_enip_implicit_io_frame(data: &[u8]) -> Option<ParsedIcsFrame> {
    if data.len() < 2 {
        return None;
    }
    let item_count = usize::from(le16(data, 0)?);
    if !(1..=8).contains(&item_count) {
        return None;
    }
    let mut cursor = 2usize;
    let mut has_sequenced = false;
    let mut has_connected = false;
    let mut seq: Option<u32> = None;
    for _ in 0..item_count {
        if cursor.checked_add(4)? > data.len() {
            return None;
        }
        let type_id = le16(data, cursor)?;
        let item_len = usize::from(le16(data, cursor + 2)?);
        let data_start = cursor.checked_add(4)?;
        let data_end = data_start.checked_add(item_len)?;
        if data_end > data.len() {
            return None;
        }
        let item = &data[data_start..data_end];
        match type_id {
            0x8002 => {
                has_sequenced = true;
                if seq.is_none() && item.len() >= 4 {
                    seq = le32(item, 0);
                }
            }
            0x00B1 => {
                has_connected = true;
                if seq.is_none() && item.len() >= 2 {
                    seq = le16(item, 0).map(u32::from);
                }
            }
            _ => {}
        }
        cursor = data_end;
    }
    if cursor != data.len() || (!has_sequenced && !has_connected) {
        return None;
    }
    let detail = format!(
        "EtherNet/IP CIP 隐式 I/O item_count={item_count} sequenced={has_sequenced} connected={has_connected}{}",
        seq.map(|s| format!(" seq=0x{s:08X}")).unwrap_or_default()
    );
    Some(ParsedIcsFrame::new(
        IcsProtocol::EtherNetIp,
        "CIP 隐式 I/O",
        None,
        Some(format!("items={item_count}")),
        detail,
        false,
    ))
}

// ---------------------------------------------------------------------------
// BACnet/IP
// ---------------------------------------------------------------------------

fn bacnet_stream_step(data: &[u8], off: usize) -> FrameStep {
    let Some(remaining) = data.len().checked_sub(off) else {
        return FrameStep::Skip;
    };
    if remaining == 0 || data[off] != 0x81 {
        return FrameStep::Skip;
    }
    if remaining < 4 {
        return FrameStep::Truncated;
    }
    let bvlc_func = data[off + 1];
    if !matches!(bvlc_func, 0x0A | 0x0B | 0x04) {
        return FrameStep::Skip;
    }
    let total = usize::from(be16(data, off + 2).unwrap_or(0));
    if total < 4 {
        return FrameStep::Truncated;
    }
    let Some(end) = off.checked_add(total) else {
        return FrameStep::Truncated;
    };
    if end > data.len() {
        return FrameStep::Truncated;
    }
    FrameStep::Frame {
        next: end,
        frame: parse_bacnet_frame(&data[off..end], bvlc_func).map(Box::new),
    }
}

/// Parse BACnet/IP BVLC frames containing NPDU + APDU requests.
pub(crate) fn parse_bacnet_ip_stream_checked(data: &[u8]) -> ParsedIcsStream {
    collect_stream(data, bacnet_stream_step)
}

#[cfg(test)]
pub(crate) fn parse_bacnet_ip_stream(data: &[u8]) -> Vec<ParsedIcsFrame> {
    parse_bacnet_ip_stream_checked(data).frames
}

fn parse_bacnet_frame(frame: &[u8], bvlc_func: u8) -> Option<ParsedIcsFrame> {
    let mut npdu_off = 4usize;
    if bvlc_func == 0x04 {
        // Forwarded-NPDU includes 4-byte origin IPv4 address + 2-byte port (6B).
        npdu_off = npdu_off.checked_add(6)?;
    }
    let npdu = frame.get(npdu_off..)?;
    if npdu.len() < 2 || npdu[0] != 0x01 {
        return None;
    }
    let control = npdu[1];
    if control & 0x80 != 0 {
        // Network-layer message rather than a BACnet APDU.
        return None;
    }
    let mut pos = 2usize;
    if control & 0x20 != 0 {
        // DNET (2) + DLEN (1) + DADR (DLEN) + HopCount (1)
        let dlen = usize::from(*npdu.get(pos.checked_add(2)?)?);
        pos = pos.checked_add(3)?.checked_add(dlen)?.checked_add(1)?;
    }
    if control & 0x08 != 0 {
        // SNET (2) + SLEN (1) + SADR (SLEN)
        let slen = usize::from(*npdu.get(pos.checked_add(2)?)?);
        pos = pos.checked_add(3)?.checked_add(slen)?;
    }
    let apdu = npdu.get(pos..)?;
    if apdu.is_empty() {
        return None;
    }
    let pdu_type = apdu[0] & 0xF0;
    let (service, confirmed) = match pdu_type {
        0x00 => (*apdu.get(3)?, true),
        0x10 => (*apdu.get(1)?, false),
        _ => return None,
    };
    if !matches!(service, 0 | 8 | 12 | 14 | 15 | 16 | 17 | 20) {
        return None;
    }
    let operation = if confirmed {
        match service {
            0 => "AcknowledgeAlarm",
            8 => "AddListElement",
            12 => "ReadProperty",
            14 => "ReadMultiple",
            15 => "WriteProperty",
            16 => "WritePropertyMultiple",
            17 => "DeviceCommunicationControl",
            20 => "ReinitializeDevice",
            _ => "Unknown",
        }
    } else {
        match service {
            8 => "Who-Is",
            _ => "UnconfirmedRequest",
        }
    };
    let is_write = confirmed && matches!(service, 8 | 15 | 16 | 17 | 20);
    let detail = format!(
        "BACnet/IP {operation} service={service} confirmed={confirmed} bvlc_func=0x{bvlc_func:02X} npdu_ctrl=0x{control:02X}"
    );
    let mut parsed = ParsedIcsFrame::new(
        IcsProtocol::BacnetIp,
        operation,
        Some(u16::from(service)),
        None,
        detail.clone(),
        is_write,
    );
    if confirmed {
        parsed.anomaly = match service {
            20 => Some(anomaly(
                Severity::Critical,
                "ICS-BACNET-REINIT",
                "BACnet 重新初始化设备",
                detail,
                "Inhibit Response Function",
                "T0816",
            )),
            17 => Some(anomaly(
                Severity::Critical,
                "ICS-BACNET-DCC",
                "BACnet 设备通信控制",
                detail,
                "Inhibit Response Function",
                "T0814",
            )),
            15 | 16 => Some(anomaly(
                Severity::High,
                "ICS-BACNET-WRITE-PROPERTY",
                "BACnet 写属性",
                detail,
                "Impair Process Control",
                "T0836",
            )),
            _ => None,
        };
    }
    Some(parsed)
}

// ---------------------------------------------------------------------------
// OPC UA Binary
// ---------------------------------------------------------------------------

fn is_opcua_header(header: &[u8]) -> bool {
    if header.len() < 8 {
        return false;
    }
    let msg_type = &header[..3];
    let chunk = header[3];
    let known = matches!(
        msg_type,
        b"HEL" | b"ACK" | b"ERR" | b"RHE" | b"OPN" | b"CLO" | b"MSG"
    );
    if !known || !matches!(chunk, b'F' | b'C' | b'A') {
        return false;
    }
    matches!(le32(header, 4), Some(size) if size >= 8)
}

fn read_ua_string(body: &[u8], off: usize, max_chars: usize) -> Option<String> {
    let len = i32::from_le_bytes(body.get(off..off.checked_add(4)?)?.try_into().ok()?);
    if len < 0 {
        return None;
    }
    let len = len as usize;
    if len > 65_536 {
        return None;
    }
    let start = off.checked_add(4)?;
    let bytes = body.get(start..start.checked_add(len)?)?;
    let take = len.min(max_chars.saturating_mul(4));
    Some(clean_text(&bytes[..take], max_chars))
}

fn opcua_stream_step(data: &[u8], off: usize) -> FrameStep {
    let Some(remaining) = data.len().checked_sub(off) else {
        return FrameStep::Skip;
    };
    if remaining < 8 {
        // Only treat a short tail as truncation when it starts with a known
        // OPC UA message type prefix.
        if remaining >= 3
            && matches!(
                &data[off..off + 3],
                b"HEL" | b"ACK" | b"ERR" | b"RHE" | b"OPN" | b"CLO" | b"MSG"
            )
        {
            return FrameStep::Truncated;
        }
        return FrameStep::Skip;
    }
    if !is_opcua_header(&data[off..]) {
        return FrameStep::Skip;
    }
    let size = le32(data, off + 4).unwrap_or(0) as usize;
    if size < 8 {
        return FrameStep::Truncated;
    }
    let Some(end) = off.checked_add(size) else {
        return FrameStep::Truncated;
    };
    if end > data.len() {
        return FrameStep::Truncated;
    }
    FrameStep::Frame {
        next: end,
        frame: parse_opcua_frame(&data[off..end]).map(Box::new),
    }
}

/// Parse concatenated OPC UA Binary message chunks.
pub(crate) fn parse_opcua_stream_checked(data: &[u8]) -> ParsedIcsStream {
    collect_stream(data, opcua_stream_step)
}

#[cfg(test)]
pub(crate) fn parse_opcua_stream(data: &[u8]) -> Vec<ParsedIcsFrame> {
    parse_opcua_stream_checked(data).frames
}

fn parse_opcua_frame(frame: &[u8]) -> Option<ParsedIcsFrame> {
    if !is_opcua_header(frame) {
        return None;
    }
    let body = &frame[8..];
    let kind = &frame[..3];
    match kind {
        b"HEL" => {
            if body.len() < 24 {
                return None;
            }
            let endpoint = read_ua_string(body, 20, 256).unwrap_or_else(|| "<invalid>".to_string());
            let max_chunk = le32(body, 16).unwrap_or(0);
            let detail = format!("OPC UA HEL endpoint={endpoint} max_chunk={max_chunk}");
            Some(ParsedIcsFrame::new(
                IcsProtocol::OpcUa,
                "HEL Hello",
                None,
                Some(endpoint),
                detail,
                false,
            ))
        }
        b"OPN" => {
            if body.len() < 8 {
                return None;
            }
            let channel_id = le32(body, 0).unwrap_or(0);
            let policy =
                read_ua_string(body, 4, 256).unwrap_or_else(|| "<unavailable>".to_string());
            let detail = format!(
                "OPC UA OPN OpenSecureChannel channel=0x{channel_id:08X} security_policy={policy}"
            );
            let mut parsed = ParsedIcsFrame::new(
                IcsProtocol::OpcUa,
                "OPN OpenSecureChannel",
                None,
                Some(policy.clone()),
                detail.clone(),
                false,
            );
            if policy.contains("#None") {
                parsed = parsed.with_anomaly(anomaly(
                    Severity::High,
                    "ICS-OPCUA-SECURITY-NONE",
                    "OPC UA 使用 SecurityPolicy#None",
                    detail,
                    "Collection",
                    "T0842",
                ));
            }
            Some(parsed)
        }
        b"ERR" => {
            if body.len() < 8 {
                return None;
            }
            let code = le32(body, 0).unwrap_or(0);
            let reason =
                read_ua_string(body, 4, 200).unwrap_or_else(|| "<unavailable>".to_string());
            let detail = format!("OPC UA ERR code=0x{code:08X} reason={reason}");
            let parsed = ParsedIcsFrame::new(
                IcsProtocol::OpcUa,
                "ERR Error",
                None,
                None,
                detail.clone(),
                false,
            );
            Some(parsed.with_anomaly(anomaly(
                Severity::Low,
                "ICS-OPCUA-ERROR",
                "OPC UA 错误消息",
                detail,
                "Inhibit Response Function",
                "T0814",
            )))
        }
        b"ACK" => {
            if body.len() < 20 {
                return None;
            }
            Some(ParsedIcsFrame::new(
                IcsProtocol::OpcUa,
                "ACK Acknowledge",
                None,
                None,
                "OPC UA ACK 确认消息",
                false,
            ))
        }
        b"RHE" => {
            if body.len() < 8 {
                return None;
            }
            let server_uri = read_ua_string(body, 0, 256)?;
            let uri_len = i32::from_le_bytes(body[0..4].try_into().ok()?) as usize;
            let endpoint_off = 4usize.checked_add(uri_len)?;
            let endpoint_url = read_ua_string(body, endpoint_off, 256)?;
            let detail = format!(
                "OPC UA RHE ReverseHello server_uri={server_uri} endpoint_url={endpoint_url}"
            );
            Some(ParsedIcsFrame::new(
                IcsProtocol::OpcUa,
                "RHE ReverseHello",
                None,
                Some(endpoint_url),
                detail,
                false,
            ))
        }
        b"CLO" => {
            if body.len() < 4 {
                return None;
            }
            Some(ParsedIcsFrame::new(
                IcsProtocol::OpcUa,
                "CLO CloseSecureChannel",
                None,
                None,
                "OPC UA CLO 关闭安全通道",
                false,
            ))
        }
        b"MSG" => {
            if body.len() < 4 {
                return None;
            }
            let channel_id = le32(body, 0).unwrap_or(0);
            let chunk = frame[3] as char;
            let detail =
                format!("OPC UA MSG 安全通道消息 chunk={chunk} channel_id=0x{channel_id:08X}");
            Some(ParsedIcsFrame::new(
                IcsProtocol::OpcUa,
                "MSG 安全通道消息",
                None,
                Some(format!("channel=0x{channel_id:08X}")),
                detail,
                false,
            ))
        }
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Packet probe
// ---------------------------------------------------------------------------

fn first_protocol_frame(
    transport: TransportProto,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
    protocol: IcsProtocol,
    modbus_is_request: bool,
) -> Option<ParsedIcsFrame> {
    match (transport, protocol) {
        (TransportProto::Tcp, IcsProtocol::ModbusTcp) => {
            first_frame(payload, |d, o| modbus_stream_step(d, o, modbus_is_request))
        }
        (TransportProto::Tcp, IcsProtocol::S7comm) => first_frame(payload, s7comm_stream_step),
        (TransportProto::Tcp, IcsProtocol::Iec104) => first_frame(payload, iec104_stream_step),
        (TransportProto::Tcp, IcsProtocol::Dnp3) => first_frame(payload, dnp3_stream_step),
        (TransportProto::Tcp, IcsProtocol::EtherNetIp) => first_frame(payload, enip_stream_step),
        (TransportProto::Tcp, IcsProtocol::BacnetIp) => first_frame(payload, bacnet_stream_step),
        (TransportProto::Tcp, IcsProtocol::OpcUa) => first_frame(payload, opcua_stream_step),
        (TransportProto::Udp, IcsProtocol::Dnp3) => first_frame(payload, dnp3_stream_step),
        (TransportProto::Udp, IcsProtocol::EtherNetIp) => {
            if src_port == 2222 || dst_port == 2222 {
                parse_enip_implicit_io_frame(payload)
            } else {
                first_frame(payload, enip_stream_step)
            }
        }
        (TransportProto::Udp, IcsProtocol::BacnetIp) => first_frame(payload, bacnet_stream_step),
        _ => None,
    }
}

/// Lightweight single-packet probe used by metadata enrichment and tests.
pub fn probe_ics_packet(
    transport: TransportProto,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Option<PacketIcsMatch> {
    if payload.is_empty() {
        return None;
    }
    let protocol = match transport {
        TransportProto::Tcp => protocol_for_tcp_ports(src_port, dst_port)?,
        TransportProto::Udp => protocol_for_udp_ports(src_port, dst_port)?,
        _ => return None,
    };
    let modbus_is_request =
        protocol != IcsProtocol::ModbusTcp || !(src_port == 502 && dst_port != 502);
    let frame = first_protocol_frame(
        transport,
        src_port,
        dst_port,
        payload,
        protocol,
        modbus_is_request,
    )?;
    Some(PacketIcsMatch {
        protocol,
        func_code: frame.function_code,
        unit_or_addr: frame.addr_u16,
    })
}
