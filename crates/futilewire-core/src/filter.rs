//! Recursive-descent Wireshark-style display filter parser and evaluator.

use std::borrow::Cow;
use std::cell::{OnceCell, RefCell};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};

use regex::{Regex, RegexBuilder};

use crate::error::FilterError;
use crate::model::{
    CaptureIndex, NO_STREAM, PacketMeta, PacketRecord, StreamSummary, TransportProto, proto,
};
use crate::protocols::{self, ParsedPacket};

const MAX_RAW_CAPLEN: usize = 16 * 1024 * 1024;
const MAX_FILTER_EXPR_LEN: usize = 4096;
const MAX_FILTER_DEPTH: usize = 64;
const MAX_FILTER_NODES: usize = 256;
const MAX_FILTER_REGEX_SIZE: usize = 256 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FieldId {
    Frame,
    FrameNumber,
    FrameLen,
    FrameCapLen,
    FrameTimeRelative,
    Ip,
    IpAddr,
    IpSrc,
    IpDst,
    Ipv6,
    Ipv6Addr,
    Ipv6Src,
    Ipv6Dst,
    IpLen,
    IpProto,
    IpTtl,
    Tcp,
    TcpPort,
    TcpSrcPort,
    TcpDstPort,
    TcpStream,
    TcpLen,
    TcpFlags,
    TcpFlagsSyn,
    TcpFlagsAck,
    TcpFlagsFin,
    TcpFlagsRst,
    TcpFlagsPush,
    TcpFlagsUrg,
    TcpFlagsEce,
    TcpFlagsCwr,
    Udp,
    UdpPort,
    UdpSrcPort,
    UdpDstPort,
    UdpStream,
    UdpLength,
    Icmp,
    Arp,
    Http,
    HttpRequestMethod,
    HttpRequestUri,
    HttpRequestFullUri,
    HttpResponseCode,
    HttpHost,
    Dns,
    DnsQryName,
    Tls,
    TlsSni,
    TlsAlpn,
    TlsJa3,
    TlsJa3s,
    Ftp,
    Smtp,
    Wlan,
    Bthci,
    Modbus,
    ModbusFunc,
    ModbusUnit,
    S7comm,
    S7commFunc,
    Iec104,
    Iec104Type,
    Dnp3,
    Dnp3Func,
    Enip,
    CipService,
    Bacnet,
    BacnetService,
    Opcua,
    Can,
    CanId,
    CanExtended,
    CanFd,
    Uds,
    UdsSid,
    Obd,
    Doip,
    DoipType,
    Someip,
    SomeipService,
    J1939,
    J1939Pgn,
}

fn is_known_bare_tshark_proto(name: &str) -> bool {
    matches!(
        name,
        "ssh"
            | "smb"
            | "smb2"
            | "http2"
            | "http3"
            | "quic"
            | "ntp"
            | "dhcp"
            | "bootp"
            | "ldap"
            | "kerberos"
            | "krb5"
            | "mysql"
            | "pgsql"
            | "rdp"
            | "icmpv6"
            | "igmp"
            | "rip"
            | "bgp"
            | "ospf"
            | "sctp"
            | "sip"
            | "rtp"
            | "rtsp"
            | "imap"
            | "pop"
            | "telnet"
            | "snmp"
            | "syslog"
            | "nbns"
            | "llmnr"
            | "mdns"
            | "ssdp"
            | "coap"
            | "mqtt"
            | "amqp"
            | "websocket"
            | "grpc"
            | "protobuf"
            | "redis"
            | "mongo"
            | "mongodb"
            | "git"
            | "tftp"
            | "nfs"
            | "irc"
            | "xmpp"
            | "stun"
            | "turn"
            | "dtls"
            | "esp"
            | "ah"
            | "gre"
            | "vxlan"
            | "mpls"
            | "vlan"
            | "stp"
            | "lldp"
            | "cdp"
            | "eapol"
            | "wlan"
            | "btatt"
            | "btl2cap"
            | "bthci"
            | "obex"
            | "rfcomm"
            | "usb"
            | "usbhid"
            | "modbus"
            | "dnp3"
            | "bacnet"
            | "s7comm"
            | "eth"
            | "ip"
            | "ipv6"
            | "frame"
    )
}

fn resolve_field(name: &str) -> Result<FieldId, FilterError> {
    let id = match name {
        "frame" => FieldId::Frame,
        "frame.number" => FieldId::FrameNumber,
        "frame.len" => FieldId::FrameLen,
        "frame.cap_len" => FieldId::FrameCapLen,
        "frame.time_relative" => FieldId::FrameTimeRelative,
        "ip" => FieldId::Ip,
        "ip.addr" => FieldId::IpAddr,
        "ip.src" => FieldId::IpSrc,
        "ip.dst" => FieldId::IpDst,
        "ipv6" => FieldId::Ipv6,
        "ipv6.addr" => FieldId::Ipv6Addr,
        "ipv6.src" => FieldId::Ipv6Src,
        "ipv6.dst" => FieldId::Ipv6Dst,
        "ip.len" => FieldId::IpLen,
        "ip.proto" => FieldId::IpProto,
        "ip.ttl" => FieldId::IpTtl,
        "tcp" => FieldId::Tcp,
        "tcp.port" => FieldId::TcpPort,
        "tcp.srcport" => FieldId::TcpSrcPort,
        "tcp.dstport" => FieldId::TcpDstPort,
        "tcp.stream" => FieldId::TcpStream,
        "tcp.len" => FieldId::TcpLen,
        "tcp.flags" => FieldId::TcpFlags,
        "tcp.flags.syn" => FieldId::TcpFlagsSyn,
        "tcp.flags.ack" => FieldId::TcpFlagsAck,
        "tcp.flags.fin" => FieldId::TcpFlagsFin,
        "tcp.flags.rst" | "tcp.flags.reset" => FieldId::TcpFlagsRst,
        "tcp.flags.push" | "tcp.flags.psh" => FieldId::TcpFlagsPush,
        "tcp.flags.urg" => FieldId::TcpFlagsUrg,
        "tcp.flags.ece" => FieldId::TcpFlagsEce,
        "tcp.flags.cwr" => FieldId::TcpFlagsCwr,
        "udp" => FieldId::Udp,
        "udp.port" => FieldId::UdpPort,
        "udp.srcport" => FieldId::UdpSrcPort,
        "udp.dstport" => FieldId::UdpDstPort,
        "udp.stream" => FieldId::UdpStream,
        "udp.length" | "udp.len" => FieldId::UdpLength,
        "icmp" => FieldId::Icmp,
        "arp" => FieldId::Arp,
        "http" => FieldId::Http,
        "http.request.method" => FieldId::HttpRequestMethod,
        "http.request.uri" => FieldId::HttpRequestUri,
        "http.request.full_uri" => FieldId::HttpRequestFullUri,
        "http.response.code" => FieldId::HttpResponseCode,
        "http.host" => FieldId::HttpHost,
        "dns" => FieldId::Dns,
        "dns.qry.name" => FieldId::DnsQryName,
        "tls" => FieldId::Tls,
        "tls.handshake.extensions_server_name" => FieldId::TlsSni,
        "tls.alpn" => FieldId::TlsAlpn,
        "tls.ja3" => FieldId::TlsJa3,
        "tls.ja3s" => FieldId::TlsJa3s,
        "ftp" => FieldId::Ftp,
        "smtp" => FieldId::Smtp,
        "wlan" => FieldId::Wlan,
        "bthci" | "bluetooth" => FieldId::Bthci,
        "modbus" => FieldId::Modbus,
        "modbus.func" | "modbus.func_code" => FieldId::ModbusFunc,
        "modbus.unit" | "modbus.unit_id" => FieldId::ModbusUnit,
        "s7comm" => FieldId::S7comm,
        "s7comm.func" | "s7comm.param.func" => FieldId::S7commFunc,
        "iec104" => FieldId::Iec104,
        "iec104.type" | "iec104asdu.typeid" => FieldId::Iec104Type,
        "dnp3" => FieldId::Dnp3,
        "dnp3.func" | "dnp3.al.func" => FieldId::Dnp3Func,
        "enip" | "cip" => FieldId::Enip,
        "cip.service" => FieldId::CipService,
        "bacnet" => FieldId::Bacnet,
        "bacnet.service" | "bacapp.confirmed_service" => FieldId::BacnetService,
        "opcua" => FieldId::Opcua,
        "can" => FieldId::Can,
        "can.id" => FieldId::CanId,
        "can.extended" | "can.flags.ext" => FieldId::CanExtended,
        "can.fd" | "can.flags.fd" => FieldId::CanFd,
        "uds" => FieldId::Uds,
        "uds.sid" => FieldId::UdsSid,
        "obd" => FieldId::Obd,
        "doip" => FieldId::Doip,
        "doip.type" => FieldId::DoipType,
        "someip" => FieldId::Someip,
        "someip.service" => FieldId::SomeipService,
        "j1939" => FieldId::J1939,
        "j1939.pgn" => FieldId::J1939Pgn,
        _ => {
            if !name.is_empty()
                && (name.contains('.') || is_known_bare_tshark_proto(&name.to_ascii_lowercase()))
                && name
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
            {
                return Err(FilterError::NeedsTshark(name.to_string()));
            }
            return Err(FilterError::UnknownField(name.to_string()));
        }
    };
    Ok(id)
}

#[derive(Clone, Debug, PartialEq)]
enum Token {
    LParen,
    RParen,
    LBrace,
    RBrace,
    Comma,
    Eq,
    Ne,
    Gt,
    Ge,
    Lt,
    Le,
    And,
    Or,
    Not,
    Contains,
    Matches,
    In,
    Word(String),
    Quoted(String),
}

fn tokenize(input: &str) -> Result<Vec<Token>, FilterError> {
    let chars: Vec<char> = input.chars().collect();
    let mut i = 0usize;
    let mut tokens = Vec::new();
    while i < chars.len() {
        let ch = chars[i];
        if ch.is_whitespace() {
            i += 1;
            continue;
        }
        match ch {
            '(' => {
                tokens.push(Token::LParen);
                i += 1;
            }
            ')' => {
                tokens.push(Token::RParen);
                i += 1;
            }
            '{' => {
                tokens.push(Token::LBrace);
                i += 1;
            }
            '}' => {
                tokens.push(Token::RBrace);
                i += 1;
            }
            ',' => {
                tokens.push(Token::Comma);
                i += 1;
            }
            '~' => {
                tokens.push(Token::Matches);
                i += 1;
            }
            '=' => {
                if chars.get(i + 1) == Some(&'=') {
                    tokens.push(Token::Eq);
                    i += 2;
                } else {
                    return Err(FilterError::Syntax(
                        "单独的 '=' 不受支持，请使用 '=='".to_string(),
                    ));
                }
            }
            '!' => {
                if chars.get(i + 1) == Some(&'=') {
                    tokens.push(Token::Ne);
                    i += 2;
                } else {
                    tokens.push(Token::Not);
                    i += 1;
                }
            }
            '>' => {
                if chars.get(i + 1) == Some(&'=') {
                    tokens.push(Token::Ge);
                    i += 2;
                } else {
                    tokens.push(Token::Gt);
                    i += 1;
                }
            }
            '<' => {
                if chars.get(i + 1) == Some(&'=') {
                    tokens.push(Token::Le);
                    i += 2;
                } else {
                    tokens.push(Token::Lt);
                    i += 1;
                }
            }
            '&' => {
                if chars.get(i + 1) == Some(&'&') {
                    tokens.push(Token::And);
                    i += 2;
                } else {
                    return Err(FilterError::Syntax("使用 '&&' 或 'and'".to_string()));
                }
            }
            '|' => {
                if chars.get(i + 1) == Some(&'|') {
                    tokens.push(Token::Or);
                    i += 2;
                } else {
                    return Err(FilterError::Syntax("使用 '||' 或 'or'".to_string()));
                }
            }
            '"' | '\'' => {
                let quote = ch;
                i += 1;
                let mut s = String::new();
                let mut closed = false;
                while i < chars.len() {
                    let c = chars[i];
                    if c == quote {
                        i += 1;
                        closed = true;
                        break;
                    }
                    if c == '\\' && i + 1 < chars.len() {
                        i += 1;
                        let esc = chars[i];
                        match esc {
                            'n' => s.push('\n'),
                            'r' => s.push('\r'),
                            't' => s.push('\t'),
                            '"' => s.push('"'),
                            '\'' => s.push('\''),
                            '\\' => s.push('\\'),
                            other => {
                                s.push('\\');
                                s.push(other);
                            }
                        }
                        i += 1;
                    } else {
                        s.push(c);
                        i += 1;
                    }
                }
                if !closed {
                    return Err(FilterError::Syntax("字符串缺少结束引号".to_string()));
                }
                tokens.push(Token::Quoted(s));
            }
            _ => {
                let start = i;
                while i < chars.len() {
                    let c = chars[i];
                    if c.is_whitespace()
                        || matches!(
                            c,
                            '(' | ')'
                                | '{'
                                | '}'
                                | ','
                                | '"'
                                | '\''
                                | '!'
                                | '='
                                | '<'
                                | '>'
                                | '&'
                                | '|'
                                | '~'
                        )
                    {
                        break;
                    }
                    i += 1;
                }
                if i == start {
                    return Err(FilterError::Syntax(format!("无法识别的字符 '{ch}'")));
                }
                let word: String = chars[start..i].iter().collect();
                let token = match word.to_ascii_lowercase().as_str() {
                    "and" => Token::And,
                    "or" => Token::Or,
                    "not" => Token::Not,
                    "contains" => Token::Contains,
                    "matches" => Token::Matches,
                    "in" => Token::In,
                    _ => Token::Word(word),
                };
                tokens.push(token);
            }
        }
    }
    Ok(tokens)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CmpOp {
    Eq,
    Ne,
    Gt,
    Ge,
    Lt,
    Le,
}

#[derive(Clone, Debug)]
struct Lit {
    raw: String,
    #[allow(dead_code)]
    lower: String,
    num: Option<i128>,
    float: Option<f64>,
    ip: Option<IpAddr>,
    cidr: Option<(IpAddr, u8)>,
}

impl Lit {
    fn compile(raw: String) -> Self {
        let lower = raw.to_ascii_lowercase();
        let trimmed = raw.trim();
        let num = parse_num_literal(trimmed);
        let float = trimmed.parse::<f64>().ok();
        let ip = trimmed.parse::<IpAddr>().ok();
        let cidr = trimmed.split_once('/').and_then(|(net_str, prefix_str)| {
            let net = net_str.trim().parse::<IpAddr>().ok()?;
            let prefix = prefix_str.trim().parse::<u8>().ok()?;
            if (net.is_ipv4() && prefix > 32) || (net.is_ipv6() && prefix > 128) {
                return None;
            }
            Some((net, prefix))
        });
        Self {
            raw,
            lower,
            num,
            float,
            ip,
            cidr,
        }
    }
}

#[derive(Clone, Debug)]
enum Expr {
    Or(Box<Expr>, Box<Expr>),
    And(Box<Expr>, Box<Expr>),
    Not(Box<Expr>),
    Has(FieldId),
    Compare { field: FieldId, op: CmpOp, lit: Lit },
    Contains { field: FieldId, needle: String },
    Matches { field: FieldId, regex: Regex },
    In { field: FieldId, literals: Vec<Lit> },
}

struct Parser {
    tokens: Vec<Token>,
    pos: usize,
    depth: usize,
    nodes: usize,
}

impl Parser {
    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.pos)
    }

    fn next(&mut self) -> Option<Token> {
        let tok = self.tokens.get(self.pos).cloned();
        if tok.is_some() {
            self.pos += 1;
        }
        tok
    }

    fn bump_node(&mut self) -> Result<(), FilterError> {
        if self.nodes >= MAX_FILTER_NODES {
            return Err(FilterError::Syntax(format!(
                "过滤表达式节点数超过上限 {MAX_FILTER_NODES}"
            )));
        }
        self.nodes += 1;
        Ok(())
    }

    fn parse_or(&mut self) -> Result<Expr, FilterError> {
        let mut left = self.parse_and()?;
        while matches!(self.peek(), Some(Token::Or)) {
            self.pos += 1;
            let right = self.parse_and()?;
            self.bump_node()?;
            left = Expr::Or(Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn parse_and(&mut self) -> Result<Expr, FilterError> {
        let mut left = self.parse_not()?;
        while matches!(self.peek(), Some(Token::And)) {
            self.pos += 1;
            let right = self.parse_not()?;
            self.bump_node()?;
            left = Expr::And(Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn enter_depth(&mut self) -> Result<(), FilterError> {
        if self.depth >= MAX_FILTER_DEPTH {
            return Err(FilterError::Syntax(format!(
                "过滤表达式嵌套深度超过上限 {MAX_FILTER_DEPTH}"
            )));
        }
        self.depth += 1;
        Ok(())
    }

    fn parse_not(&mut self) -> Result<Expr, FilterError> {
        if matches!(self.peek(), Some(Token::Not)) {
            self.pos += 1;
            self.enter_depth()?;
            let inner = self.parse_not();
            self.depth -= 1;
            let inner = inner?;
            self.bump_node()?;
            return Ok(Expr::Not(Box::new(inner)));
        }
        self.parse_primary()
    }

    fn parse_primary(&mut self) -> Result<Expr, FilterError> {
        match self.next() {
            Some(Token::LParen) => {
                self.enter_depth()?;
                let inner = self.parse_or();
                self.depth -= 1;
                let inner = inner?;
                match self.next() {
                    Some(Token::RParen) => Ok(inner),
                    _ => Err(FilterError::Syntax("缺少右括号 ')'".to_string())),
                }
            }
            Some(Token::Word(name)) => {
                let expr = self.parse_predicate(name)?;
                self.bump_node()?;
                Ok(expr)
            }
            Some(other) => Err(FilterError::Syntax(format!("意外的标记：{other:?}"))),
            None => Err(FilterError::Syntax("表达式不完整".to_string())),
        }
    }

    fn parse_literal(&mut self) -> Result<(String, bool), FilterError> {
        match self.next() {
            Some(Token::Quoted(s)) => Ok((s, true)),
            Some(Token::Word(w)) => Ok((w, false)),
            Some(other) => Err(FilterError::Syntax(format!("此处需要值，得到：{other:?}"))),
            None => Err(FilterError::Syntax("缺少比较值".to_string())),
        }
    }

    fn parse_predicate(&mut self, name: String) -> Result<Expr, FilterError> {
        let field = resolve_field(&name)?;
        let op = match self.peek() {
            Some(Token::Eq) => Some(CmpOp::Eq),
            Some(Token::Ne) => Some(CmpOp::Ne),
            Some(Token::Gt) => Some(CmpOp::Gt),
            Some(Token::Ge) => Some(CmpOp::Ge),
            Some(Token::Lt) => Some(CmpOp::Lt),
            Some(Token::Le) => Some(CmpOp::Le),
            Some(Token::Word(word)) => match word.to_ascii_lowercase().as_str() {
                "eq" => Some(CmpOp::Eq),
                "ne" => Some(CmpOp::Ne),
                "gt" => Some(CmpOp::Gt),
                "ge" => Some(CmpOp::Ge),
                "lt" => Some(CmpOp::Lt),
                "le" => Some(CmpOp::Le),
                _ => None,
            },
            _ => None,
        };
        if let Some(op) = op {
            self.pos += 1;
            let (literal, _) = self.parse_literal()?;
            return Ok(Expr::Compare {
                field,
                op,
                lit: Lit::compile(literal),
            });
        }
        match self.peek() {
            Some(Token::Contains) => {
                self.pos += 1;
                let (needle, _) = self.parse_literal()?;
                Ok(Expr::Contains { field, needle })
            }
            Some(Token::Matches) => {
                self.pos += 1;
                let (pattern, _) = self.parse_literal()?;
                let regex = RegexBuilder::new(&pattern)
                    .size_limit(MAX_FILTER_REGEX_SIZE)
                    .dfa_size_limit(MAX_FILTER_REGEX_SIZE)
                    .build()
                    .map_err(|e| {
                        FilterError::Syntax(format!(
                            "无效或超限正则表达式（编译体积上限 {MAX_FILTER_REGEX_SIZE} 字节）：{e}"
                        ))
                    })?;
                Ok(Expr::Matches { field, regex })
            }
            Some(Token::In) => {
                self.pos += 1;
                match self.next() {
                    Some(Token::LBrace) => {}
                    _ => return Err(FilterError::Syntax("'in' 后需要 '{'".to_string())),
                }
                let mut literals = Vec::new();
                loop {
                    match self.peek() {
                        Some(Token::RBrace) => {
                            self.pos += 1;
                            break;
                        }
                        None => return Err(FilterError::Syntax("缺少 '}'".to_string())),
                        _ => {
                            let (raw, _) = self.parse_literal()?;
                            literals.push(Lit::compile(raw));
                            match self.peek() {
                                Some(Token::Comma) => {
                                    self.pos += 1;
                                }
                                Some(Token::RBrace) => {
                                    self.pos += 1;
                                    break;
                                }
                                _ => {
                                    return Err(FilterError::Syntax(
                                        "集合元素之间需要 ',' 或 '}'".to_string(),
                                    ));
                                }
                            }
                        }
                    }
                }
                Ok(Expr::In { field, literals })
            }
            _ => Ok(Expr::Has(field)),
        }
    }
}

fn parse_filter(expr: &str) -> Result<Expr, FilterError> {
    if expr.len() > MAX_FILTER_EXPR_LEN {
        return Err(FilterError::Syntax(format!(
            "过滤表达式长度超过上限 {MAX_FILTER_EXPR_LEN} 字节"
        )));
    }
    let tokens = tokenize(expr)?;
    if tokens.is_empty() {
        return Err(FilterError::Syntax("空表达式".to_string()));
    }
    let mut parser = Parser {
        tokens,
        pos: 0,
        depth: 0,
        nodes: 0,
    };
    let ast = parser.parse_or()?;
    if parser.pos != parser.tokens.len() {
        return Err(FilterError::Syntax(format!(
            "表达式末尾存在多余标记：{:?}",
            parser.tokens[parser.pos]
        )));
    }
    Ok(ast)
}

#[derive(Clone, Debug, PartialEq)]
enum Scalar<'a> {
    Num(i128),
    Float(f64),
    Str(Cow<'a, str>),
    Ip(IpAddr),
}

impl Scalar<'_> {
    fn display_string(&self) -> Cow<'_, str> {
        match self {
            Self::Num(n) => Cow::Owned(n.to_string()),
            Self::Float(v) => Cow::Owned(format!("{v:.6}")),
            Self::Str(s) => Cow::Borrowed(s.as_ref()),
            Self::Ip(ip) => Cow::Owned(ip.to_string()),
        }
    }
}

struct FieldValues<'a> {
    first: Option<Scalar<'a>>,
    second: Option<Scalar<'a>>,
}

impl<'a> FieldValues<'a> {
    fn none() -> Self {
        Self {
            first: None,
            second: None,
        }
    }

    fn one(value: Scalar<'a>) -> Self {
        Self {
            first: Some(value),
            second: None,
        }
    }

    fn two(first: Scalar<'a>, second: Scalar<'a>) -> Self {
        Self {
            first: Some(first),
            second: Some(second),
        }
    }

    fn iter(&self) -> impl Iterator<Item = &Scalar<'a>> {
        self.first.iter().chain(self.second.iter())
    }

    fn first(&self) -> Option<&Scalar<'a>> {
        self.first.as_ref()
    }

    fn is_empty(&self) -> bool {
        self.first.is_none()
    }
}

fn presence<'a>(matched: bool) -> FieldValues<'a> {
    if matched {
        FieldValues::one(Scalar::Num(1))
    } else {
        FieldValues::none()
    }
}

fn num_value<'a>(value: Option<i128>) -> FieldValues<'a> {
    value
        .map(|v| FieldValues::one(Scalar::Num(v)))
        .unwrap_or_else(FieldValues::none)
}

fn str_value<'a>(value: Option<&'a str>) -> FieldValues<'a> {
    value
        .map(|v| FieldValues::one(Scalar::Str(Cow::Borrowed(v))))
        .unwrap_or_else(FieldValues::none)
}

struct RawPacket {
    bytes: Vec<u8>,
    parsed: ParsedPacket,
}

struct LazyPacket<'a> {
    index: &'a CaptureIndex,
    packet_idx: usize,
    record: &'a PacketRecord,
    file: &'a RefCell<Option<std::fs::File>>,
    error: &'a RefCell<Option<FilterError>>,
    raw: OnceCell<Option<RawPacket>>,
    cancel: Option<&'a AtomicBool>,
}

impl<'a> LazyPacket<'a> {
    fn try_load(&self) -> Result<Option<RawPacket>, FilterError> {
        if filter_cancelled(self.cancel) {
            return Err(FilterError::Io("过滤已取消".to_string()));
        }
        if self.record.caplen as usize > MAX_RAW_CAPLEN {
            return Ok(None);
        }
        let mut file_slot = self.file.borrow_mut();
        if file_slot.is_none() {
            let opened = self.index.open_verified_capture_file().map_err(|err| {
                FilterError::Io(format!(
                    "无法打开抓包文件 {}：{err}",
                    self.index.path.display()
                ))
            })?;
            *file_slot = Some(opened);
        }
        let Some(file) = file_slot.as_mut() else {
            return Err(FilterError::Io(format!(
                "无法打开抓包文件 {}",
                self.index.path.display()
            )));
        };
        if filter_cancelled(self.cancel) {
            return Err(FilterError::Io("过滤已取消".to_string()));
        }
        let raw = self
            .index
            .read_packet_bytes_from(file, self.packet_idx)
            .map_err(|err| FilterError::Io(format!("读取抓包数据失败：{err}")))?;
        if filter_cancelled(self.cancel) {
            return Err(FilterError::Io("过滤已取消".to_string()));
        }
        let normalized = self
            .index
            .normalize_btsnoop_bytes(self.packet_idx, self.record, &raw);
        let parsed = protocols::parse_packet(normalized.as_ref(), self.record.link_type);
        let bytes = match normalized {
            std::borrow::Cow::Borrowed(_) => raw,
            std::borrow::Cow::Owned(bytes) => bytes,
        };
        Ok(Some(RawPacket { bytes, parsed }))
    }

    fn load(&self) -> Option<&RawPacket> {
        if let Some(cached) = self.raw.get() {
            return cached.as_ref();
        }
        let loaded = match self.try_load() {
            Ok(value) => value,
            Err(err) => {
                let mut slot = self.error.borrow_mut();
                if slot.is_none() {
                    *slot = Some(err);
                }
                None
            }
        };
        let _ = self.raw.set(loaded);
        self.raw.get().and_then(|value| value.as_ref())
    }

    fn parsed(&self) -> Option<&ParsedPacket> {
        self.load().map(|raw| &raw.parsed)
    }

    fn bytes(&self) -> Option<&[u8]> {
        self.load().map(|raw| raw.bytes.as_slice())
    }

    fn parsed_if_loaded(&self) -> Option<&ParsedPacket> {
        self.raw.get()?.as_ref().map(|raw| &raw.parsed)
    }
}

struct PacketCtx<'a> {
    record: &'a PacketRecord,
    packet: &'a LazyPacket<'a>,
    meta: Option<&'a PacketMeta>,
    meta_dropped: bool,
    index: usize,
    endpoints: Option<(IpAddr, IpAddr)>,
    stream: Option<&'a StreamSummary>,
    is_b2a: bool,
    has_ts: bool,
    tcp_flags_fast: Option<u8>,
    tcp_stream_ord: &'a HashMap<u32, u32>,
    udp_stream_ord: &'a HashMap<u32, u32>,
    ics_probe: OnceCell<Option<crate::ics::PacketIcsMatch>>,
    iov_probe: OnceCell<Option<crate::iov::PacketIovMatch>>,
}

impl<'a> PacketCtx<'a> {
    fn parsed(&self) -> Option<&ParsedPacket> {
        self.packet.parsed()
    }

    fn parsed_if_loaded(&self) -> Option<&ParsedPacket> {
        self.packet.parsed_if_loaded()
    }

    fn raw_bytes(&self) -> Option<&[u8]> {
        self.packet.bytes()
    }

    fn flags(&self) -> u16 {
        self.record.proto_flags | self.parsed_if_loaded().map_or(0, |p| p.proto_flags)
    }

    fn tcp_len(&self) -> u32 {
        self.parsed().map_or(0, |p| p.l4_payload_len as u32)
    }

    fn udp_length(&self) -> u32 {
        layer_field_number(self.parsed(), "UDP", "udp.length").unwrap_or(0)
    }

    fn layer_number(&self, layer: &str, field: &str) -> Option<u32> {
        layer_field_number(self.parsed(), layer, field)
    }

    fn endpoints(&self) -> Option<(IpAddr, IpAddr)> {
        if let Some(ep) = self.endpoints {
            return Some(ep);
        }
        if self.record.caplen == 0
            && !self
                .packet
                .index
                .reassembled_frags
                .contains_key(&(self.index as u32))
        {
            return None;
        }
        // Non-stream or one-way packets may have no indexed stream endpoints;
        // load and parse on demand instead of silently missing IP filters.
        let parsed = self.parsed()?;
        Some((parsed.src_ip?, parsed.dst_ip?))
    }

    fn src_ip(&self) -> Option<IpAddr> {
        self.endpoints().map(|(src, _)| src)
    }

    fn dst_ip(&self) -> Option<IpAddr> {
        self.endpoints().map(|(_, dst)| dst)
    }

    fn src_port(&self) -> Option<u16> {
        if let Some(stream) = self.stream {
            Some(if self.is_b2a {
                stream.dst_port
            } else {
                stream.src_port
            })
        } else {
            if self.record.caplen == 0
                && !self
                    .packet
                    .index
                    .reassembled_frags
                    .contains_key(&(self.index as u32))
            {
                return None;
            }
            self.parsed().and_then(|p| p.src_port)
        }
    }

    fn dst_port(&self) -> Option<u16> {
        if let Some(stream) = self.stream {
            Some(if self.is_b2a {
                stream.src_port
            } else {
                stream.dst_port
            })
        } else {
            if self.record.caplen == 0
                && !self
                    .packet
                    .index
                    .reassembled_frags
                    .contains_key(&(self.index as u32))
            {
                return None;
            }
            self.parsed().and_then(|p| p.dst_port)
        }
    }

    fn meta_or_loaded<'b>(
        &'b self,
        meta: impl Fn(&'b PacketMeta) -> Option<&'b str>,
        parsed: impl Fn(&'b ParsedPacket) -> Option<&'b str>,
    ) -> Option<&'b str> {
        if let Some(value) = self.parsed_if_loaded().and_then(&parsed) {
            return Some(value);
        }
        if let Some(value) = self.meta.and_then(meta) {
            return Some(value);
        }
        if self.meta_dropped {
            return self.parsed().and_then(parsed);
        }
        None
    }

    fn http_method(&self) -> Option<&str> {
        self.meta_or_loaded(|m| m.http_method.as_deref(), |p| p.http_method.as_deref())
    }

    fn http_uri(&self) -> Option<&str> {
        self.meta_or_loaded(|m| m.http_uri.as_deref(), |p| p.http_uri.as_deref())
    }

    fn http_host(&self) -> Option<&str> {
        self.meta_or_loaded(|m| m.http_host.as_deref(), |p| p.http_host.as_deref())
    }

    fn http_full_uri(&self) -> Option<Cow<'_, str>> {
        let uri = self.http_uri()?;
        if uri.starts_with("http://") || uri.starts_with("https://") {
            return Some(Cow::Borrowed(uri));
        }
        match self.http_host() {
            Some(host) if !host.is_empty() => {
                let sep = if uri.starts_with('/') { "" } else { "/" };
                Some(Cow::Owned(format!("http://{host}{sep}{uri}")))
            }
            _ => Some(Cow::Borrowed(uri)),
        }
    }

    fn http_status(&self) -> Option<u16> {
        if let Some(v) = self.parsed_if_loaded().and_then(|p| p.http_status) {
            return Some(v);
        }
        if let Some(v) = self.meta.and_then(|m| m.http_status) {
            return Some(v);
        }
        if self.meta_dropped {
            return self.parsed().and_then(|p| p.http_status);
        }
        None
    }

    fn dns_qname(&self) -> Option<&str> {
        self.meta_or_loaded(|m| m.dns_qname.as_deref(), |p| p.dns_qname.as_deref())
    }

    fn tls_sni(&self) -> Option<&str> {
        self.meta_or_loaded(|m| m.tls_sni.as_deref(), |p| p.tls_sni.as_deref())
    }

    fn tls_alpn(&self) -> Option<&str> {
        self.meta_or_loaded(|m| m.tls_alpn.as_deref(), |p| p.tls_alpn.as_deref())
    }

    fn tls_ja3(&self) -> Option<&str> {
        self.meta_or_loaded(|m| m.tls_ja3.as_deref(), |p| p.tls_ja3.as_deref())
    }

    fn tls_ja3s(&self) -> Option<&str> {
        self.meta_or_loaded(|m| m.tls_ja3s.as_deref(), |p| p.tls_ja3s.as_deref())
    }

    fn tcp_flags(&self) -> Option<u8> {
        if self.flags() & proto::TCP != 0 {
            self.tcp_flags_fast
                .or_else(|| self.parsed_if_loaded().map(|p| p.tcp_flags))
                .or_else(|| self.meta.map(|m| m.tcp_flags))
                .or_else(|| self.parsed().map(|p| p.tcp_flags))
        } else {
            None
        }
    }

    fn ics_match(&self) -> Option<&crate::ics::PacketIcsMatch> {
        self.ics_probe
            .get_or_init(|| {
                let parsed = self.parsed()?;
                let bytes = self.raw_bytes()?;
                let src_port = parsed.src_port;
                let dst_port = parsed.dst_port;
                if src_port.is_none() && dst_port.is_none() {
                    return None;
                }
                crate::ics::probe_ics_packet(
                    parsed.transport?,
                    src_port.unwrap_or(0),
                    dst_port.unwrap_or(0),
                    parsed.l4_payload(bytes),
                )
            })
            .as_ref()
    }

    fn iov_match(&self) -> Option<&crate::iov::PacketIovMatch> {
        self.iov_probe
            .get_or_init(|| {
                let parsed = self.parsed()?;
                let bytes = self.raw_bytes()?;
                crate::iov::probe_iov_packet(
                    self.record.link_type,
                    bytes,
                    parsed.transport,
                    parsed.src_port,
                    parsed.dst_port,
                    parsed.l4_payload(bytes),
                )
            })
            .as_ref()
    }
}

fn ics_presence<'a>(ctx: &'a PacketCtx<'_>, protocol: crate::ics::IcsProtocol) -> FieldValues<'a> {
    presence(ctx.ics_match().is_some_and(|m| m.protocol == protocol))
}

fn ics_number<'a>(
    ctx: &'a PacketCtx<'_>,
    protocol: crate::ics::IcsProtocol,
    pick: impl FnOnce(&crate::ics::PacketIcsMatch) -> Option<u16>,
) -> FieldValues<'a> {
    num_value(
        ctx.ics_match()
            .filter(|m| m.protocol == protocol)
            .and_then(pick)
            .map(|v| v as i128),
    )
}

fn iov_presence<'a>(
    ctx: &'a PacketCtx<'_>,
    predicate: impl FnOnce(&crate::iov::PacketIovMatch) -> bool,
) -> FieldValues<'a> {
    presence(ctx.iov_match().is_some_and(predicate))
}

fn iov_number<'a>(
    ctx: &'a PacketCtx<'_>,
    pick: impl FnOnce(&crate::iov::PacketIovMatch) -> Option<u32>,
) -> FieldValues<'a> {
    num_value(ctx.iov_match().and_then(pick).map(|v| v as i128))
}

fn layer_field_number(
    parsed: Option<&ParsedPacket>,
    layer_name: &str,
    field_name: &str,
) -> Option<u32> {
    let parsed = parsed?;
    let layer = parsed.layers.iter().find(|l| l.name == layer_name)?;
    let (_, value) = layer.fields.iter().find(|(k, _)| k == field_name)?;
    value.trim().parse::<u32>().ok()
}

fn flag_bit_value<'a>(ctx: &PacketCtx<'_>, mask: u8) -> FieldValues<'a> {
    num_value(ctx.tcp_flags().map(|f| (f & mask != 0) as i128))
}

fn field_values<'b>(field: FieldId, ctx: &'b PacketCtx<'_>) -> FieldValues<'b> {
    let flags = ctx.flags();
    match field {
        FieldId::Frame => FieldValues::one(Scalar::Num(1)),
        FieldId::FrameNumber => FieldValues::one(Scalar::Num(ctx.index as i128 + 1)),
        FieldId::FrameLen => FieldValues::one(Scalar::Num(ctx.record.origlen as i128)),
        FieldId::FrameCapLen => FieldValues::one(Scalar::Num(ctx.record.caplen as i128)),
        FieldId::FrameTimeRelative => {
            if ctx.has_ts {
                FieldValues::one(Scalar::Float(ctx.record.ts_rel_us as f64 / 1_000_000.0))
            } else {
                FieldValues::none()
            }
        }
        FieldId::Ip => presence(flags & proto::IPV4 != 0),
        FieldId::Ipv6 => presence(flags & proto::IPV6 != 0),
        FieldId::IpAddr => match (ctx.src_ip(), ctx.dst_ip()) {
            (Some(IpAddr::V4(s)), Some(IpAddr::V4(d))) => {
                let src = IpAddr::V4(s);
                if s == d {
                    FieldValues::one(Scalar::Ip(src))
                } else {
                    FieldValues::two(Scalar::Ip(src), Scalar::Ip(IpAddr::V4(d)))
                }
            }
            (Some(IpAddr::V4(s)), _) => FieldValues::one(Scalar::Ip(IpAddr::V4(s))),
            _ => FieldValues::none(),
        },
        FieldId::IpSrc => match ctx.src_ip() {
            Some(IpAddr::V4(s)) => FieldValues::one(Scalar::Ip(IpAddr::V4(s))),
            _ => FieldValues::none(),
        },
        FieldId::IpDst => match ctx.dst_ip() {
            Some(IpAddr::V4(d)) => FieldValues::one(Scalar::Ip(IpAddr::V4(d))),
            _ => FieldValues::none(),
        },
        FieldId::Ipv6Addr => match (ctx.src_ip(), ctx.dst_ip()) {
            (Some(IpAddr::V6(s)), Some(IpAddr::V6(d))) => {
                let src = IpAddr::V6(s);
                if s == d {
                    FieldValues::one(Scalar::Ip(src))
                } else {
                    FieldValues::two(Scalar::Ip(src), Scalar::Ip(IpAddr::V6(d)))
                }
            }
            (Some(IpAddr::V6(s)), _) => FieldValues::one(Scalar::Ip(IpAddr::V6(s))),
            (_, Some(IpAddr::V6(d))) => FieldValues::one(Scalar::Ip(IpAddr::V6(d))),
            _ => FieldValues::none(),
        },
        FieldId::Ipv6Src => match ctx.src_ip() {
            Some(IpAddr::V6(s)) => FieldValues::one(Scalar::Ip(IpAddr::V6(s))),
            _ => FieldValues::none(),
        },
        FieldId::Ipv6Dst => match ctx.dst_ip() {
            Some(IpAddr::V6(d)) => FieldValues::one(Scalar::Ip(IpAddr::V6(d))),
            _ => FieldValues::none(),
        },
        FieldId::IpLen => num_value(ctx.layer_number("IPv4", "ip.len").map(|v| v as i128)),
        FieldId::IpProto => num_value(ctx.layer_number("IPv4", "ip.proto").map(|v| v as i128)),
        FieldId::IpTtl => num_value(ctx.layer_number("IPv4", "ip.ttl").map(|v| v as i128)),
        FieldId::Tcp => presence(flags & proto::TCP != 0),
        FieldId::TcpPort => {
            if flags & proto::TCP != 0 {
                let src_port = ctx.src_port();
                let dst_port = ctx.dst_port();
                match (src_port, dst_port) {
                    (Some(s), Some(d)) if s != d => {
                        FieldValues::two(Scalar::Num(s as i128), Scalar::Num(d as i128))
                    }
                    (Some(s), _) => FieldValues::one(Scalar::Num(s as i128)),
                    (None, Some(d)) => FieldValues::one(Scalar::Num(d as i128)),
                    _ => FieldValues::none(),
                }
            } else {
                FieldValues::none()
            }
        }
        FieldId::TcpSrcPort => {
            if flags & proto::TCP != 0 {
                num_value(ctx.src_port().map(|p| p as i128))
            } else {
                FieldValues::none()
            }
        }
        FieldId::TcpDstPort => {
            if flags & proto::TCP != 0 {
                num_value(ctx.dst_port().map(|p| p as i128))
            } else {
                FieldValues::none()
            }
        }
        FieldId::TcpStream => {
            if flags & proto::TCP != 0 && ctx.record.stream_id != NO_STREAM {
                let id = ctx
                    .tcp_stream_ord
                    .get(&ctx.record.stream_id)
                    .copied()
                    .unwrap_or(ctx.record.stream_id);
                FieldValues::one(Scalar::Num(id as i128))
            } else {
                FieldValues::none()
            }
        }
        FieldId::TcpLen => {
            if flags & proto::TCP != 0 {
                FieldValues::one(Scalar::Num(ctx.tcp_len() as i128))
            } else {
                FieldValues::none()
            }
        }
        FieldId::TcpFlags => num_value(ctx.tcp_flags().map(|f| f as i128)),
        FieldId::TcpFlagsSyn => flag_bit_value(ctx, 0x02),
        FieldId::TcpFlagsAck => flag_bit_value(ctx, 0x10),
        FieldId::TcpFlagsFin => flag_bit_value(ctx, 0x01),
        FieldId::TcpFlagsRst => flag_bit_value(ctx, 0x04),
        FieldId::TcpFlagsPush => flag_bit_value(ctx, 0x08),
        FieldId::TcpFlagsUrg => flag_bit_value(ctx, 0x20),
        FieldId::TcpFlagsEce => flag_bit_value(ctx, 0x40),
        FieldId::TcpFlagsCwr => flag_bit_value(ctx, 0x80),
        FieldId::Udp => presence(flags & proto::UDP != 0),
        FieldId::UdpPort => {
            if flags & proto::UDP != 0 {
                let src_port = ctx.src_port();
                let dst_port = ctx.dst_port();
                match (src_port, dst_port) {
                    (Some(s), Some(d)) if s != d => {
                        FieldValues::two(Scalar::Num(s as i128), Scalar::Num(d as i128))
                    }
                    (Some(s), _) => FieldValues::one(Scalar::Num(s as i128)),
                    (None, Some(d)) => FieldValues::one(Scalar::Num(d as i128)),
                    _ => FieldValues::none(),
                }
            } else {
                FieldValues::none()
            }
        }
        FieldId::UdpSrcPort => {
            if flags & proto::UDP != 0 {
                num_value(ctx.src_port().map(|p| p as i128))
            } else {
                FieldValues::none()
            }
        }
        FieldId::UdpDstPort => {
            if flags & proto::UDP != 0 {
                num_value(ctx.dst_port().map(|p| p as i128))
            } else {
                FieldValues::none()
            }
        }
        FieldId::UdpStream => {
            if flags & proto::UDP != 0 && ctx.record.stream_id != NO_STREAM {
                let id = ctx
                    .udp_stream_ord
                    .get(&ctx.record.stream_id)
                    .copied()
                    .unwrap_or(ctx.record.stream_id);
                FieldValues::one(Scalar::Num(id as i128))
            } else {
                FieldValues::none()
            }
        }
        FieldId::UdpLength => {
            if flags & proto::UDP != 0 {
                FieldValues::one(Scalar::Num(ctx.udp_length() as i128))
            } else {
                FieldValues::none()
            }
        }
        FieldId::Icmp => presence(flags & proto::ICMP != 0),
        FieldId::Arp => presence(flags & proto::ARP != 0),
        FieldId::Http => presence(flags & proto::HTTP != 0),
        FieldId::HttpRequestMethod => str_value(ctx.http_method()),
        FieldId::HttpRequestUri => str_value(ctx.http_uri()),
        FieldId::HttpRequestFullUri => ctx
            .http_full_uri()
            .map(|s| FieldValues::one(Scalar::Str(s)))
            .unwrap_or_else(FieldValues::none),
        FieldId::HttpResponseCode => num_value(ctx.http_status().map(|c| c as i128)),
        FieldId::HttpHost => str_value(ctx.http_host()),
        FieldId::Dns => presence(flags & proto::DNS != 0),
        FieldId::DnsQryName => str_value(ctx.dns_qname()),
        FieldId::Tls => presence(flags & proto::TLS != 0),
        FieldId::TlsSni => str_value(ctx.tls_sni()),
        FieldId::TlsAlpn => str_value(ctx.tls_alpn()),
        FieldId::TlsJa3 => str_value(ctx.tls_ja3()),
        FieldId::TlsJa3s => str_value(ctx.tls_ja3s()),
        FieldId::Ftp => presence(flags & proto::FTP != 0),
        FieldId::Smtp => presence(flags & proto::SMTP != 0),
        FieldId::Wlan => presence(flags & proto::WIRELESS_80211 != 0),
        FieldId::Bthci => presence(flags & proto::BLUETOOTH != 0),
        FieldId::Modbus => ics_presence(ctx, crate::ics::IcsProtocol::ModbusTcp),
        FieldId::ModbusFunc => ics_number(ctx, crate::ics::IcsProtocol::ModbusTcp, |m| m.func_code),
        FieldId::ModbusUnit => {
            ics_number(ctx, crate::ics::IcsProtocol::ModbusTcp, |m| m.unit_or_addr)
        }
        FieldId::S7comm => ics_presence(ctx, crate::ics::IcsProtocol::S7comm),
        FieldId::S7commFunc => ics_number(ctx, crate::ics::IcsProtocol::S7comm, |m| m.func_code),
        FieldId::Iec104 => ics_presence(ctx, crate::ics::IcsProtocol::Iec104),
        FieldId::Iec104Type => ics_number(ctx, crate::ics::IcsProtocol::Iec104, |m| m.func_code),
        FieldId::Dnp3 => ics_presence(ctx, crate::ics::IcsProtocol::Dnp3),
        FieldId::Dnp3Func => ics_number(ctx, crate::ics::IcsProtocol::Dnp3, |m| m.func_code),
        FieldId::Enip => ics_presence(ctx, crate::ics::IcsProtocol::EtherNetIp),
        FieldId::CipService => {
            ics_number(ctx, crate::ics::IcsProtocol::EtherNetIp, |m| m.func_code)
        }
        FieldId::Bacnet => ics_presence(ctx, crate::ics::IcsProtocol::BacnetIp),
        FieldId::BacnetService => {
            ics_number(ctx, crate::ics::IcsProtocol::BacnetIp, |m| m.func_code)
        }
        FieldId::Opcua => ics_presence(ctx, crate::ics::IcsProtocol::OpcUa),
        FieldId::Can => iov_presence(ctx, |m| m.is_can),
        FieldId::CanId => iov_number(ctx, |m| if m.is_can { m.can_id } else { None }),
        FieldId::CanExtended => iov_number(ctx, |m| m.is_can.then_some(u32::from(m.can_extended))),
        FieldId::CanFd => iov_number(ctx, |m| m.is_can.then_some(u32::from(m.can_fd))),
        FieldId::Uds => iov_presence(ctx, |m| m.uds_sid.is_some()),
        FieldId::UdsSid => iov_number(ctx, |m| m.uds_sid.map(u32::from)),
        FieldId::Obd => iov_presence(ctx, |m| m.is_obd),
        FieldId::Doip => iov_presence(ctx, |m| m.doip_type.is_some()),
        FieldId::DoipType => iov_number(ctx, |m| m.doip_type.map(u32::from)),
        FieldId::Someip => iov_presence(ctx, |m| m.someip_service.is_some()),
        FieldId::SomeipService => iov_number(ctx, |m| m.someip_service.map(u32::from)),
        FieldId::J1939 => iov_presence(ctx, |m| m.j1939_pgn.is_some()),
        FieldId::J1939Pgn => iov_number(ctx, |m| m.j1939_pgn),
    }
}

fn parse_num_literal(literal: &str) -> Option<i128> {
    let s = literal.trim();
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        return i128::from_str_radix(hex, 16).ok();
    }
    if s.eq_ignore_ascii_case("true") {
        return Some(1);
    }
    if s.eq_ignore_ascii_case("false") {
        return Some(0);
    }
    s.parse::<i128>().ok()
}

fn compare_num(a: i128, b: i128, op: CmpOp) -> bool {
    match op {
        CmpOp::Eq => a == b,
        CmpOp::Ne => a != b,
        CmpOp::Gt => a > b,
        CmpOp::Ge => a >= b,
        CmpOp::Lt => a < b,
        CmpOp::Le => a <= b,
    }
}

fn compare_str(a: &str, b: &str, op: CmpOp) -> bool {
    match op {
        CmpOp::Eq => a == b,
        CmpOp::Ne => a != b,
        CmpOp::Gt => a > b,
        CmpOp::Ge => a >= b,
        CmpOp::Lt => a < b,
        CmpOp::Le => a <= b,
    }
}

fn compare_f64(a: f64, b: f64, op: CmpOp) -> bool {
    match op {
        CmpOp::Eq => a == b,
        CmpOp::Ne => a != b,
        CmpOp::Gt => a > b,
        CmpOp::Ge => a >= b,
        CmpOp::Lt => a < b,
        CmpOp::Le => a <= b,
    }
}

fn is_ip_field(field: FieldId) -> bool {
    matches!(
        field,
        FieldId::IpAddr
            | FieldId::IpSrc
            | FieldId::IpDst
            | FieldId::Ipv6Addr
            | FieldId::Ipv6Src
            | FieldId::Ipv6Dst
    )
}

fn ip_in_cidr(ip: IpAddr, net: IpAddr, prefix: u8) -> bool {
    match (ip, net) {
        (IpAddr::V4(ip), IpAddr::V4(net)) => {
            if prefix > 32 {
                return false;
            }
            let mask = if prefix == 0 {
                0u32
            } else {
                u32::MAX << (32 - prefix)
            };
            (u32::from(ip) & mask) == (u32::from(net) & mask)
        }
        (IpAddr::V6(ip), IpAddr::V6(net)) => {
            if prefix > 128 {
                return false;
            }
            let mask = if prefix == 0 {
                0u128
            } else {
                u128::MAX << (128 - prefix)
            };
            (u128::from(ip) & mask) == (u128::from(net) & mask)
        }
        _ => false,
    }
}

fn compare_ip_lit(lhs: &str, lit: &Lit, op: CmpOp) -> Option<bool> {
    let ip: IpAddr = lhs.trim().parse().ok()?;
    if let Some((net, prefix)) = lit.cidr {
        let inside = ip_in_cidr(ip, net, prefix);
        return Some(match op {
            CmpOp::Eq => inside,
            CmpOp::Ne => !inside,
            CmpOp::Gt | CmpOp::Ge | CmpOp::Lt | CmpOp::Le => false,
        });
    }
    let lit_ip = lit.ip?;
    match op {
        CmpOp::Eq => Some(ip.to_canonical() == lit_ip.to_canonical()),
        CmpOp::Ne => Some(ip.to_canonical() != lit_ip.to_canonical()),
        CmpOp::Gt | CmpOp::Ge | CmpOp::Lt | CmpOp::Le => None,
    }
}

fn compare_ip_addr_lit(ip: IpAddr, lit: &Lit, op: CmpOp) -> bool {
    if let Some((net, prefix)) = lit.cidr {
        let inside = ip_in_cidr(ip, net, prefix);
        return match op {
            CmpOp::Eq => inside,
            CmpOp::Ne => !inside,
            CmpOp::Gt | CmpOp::Ge | CmpOp::Lt | CmpOp::Le => false,
        };
    }
    if let Some(lit_ip) = lit.ip {
        match op {
            CmpOp::Eq => return ip.to_canonical() == lit_ip.to_canonical(),
            CmpOp::Ne => return ip.to_canonical() != lit_ip.to_canonical(),
            CmpOp::Gt | CmpOp::Ge | CmpOp::Lt | CmpOp::Le => {}
        }
    }
    let rendered = ip.to_string();
    compare_str(&rendered, lit.raw.as_str(), op)
}

fn compare_scalar_lit(lhs: &Scalar<'_>, lit: &Lit, op: CmpOp) -> bool {
    match lhs {
        Scalar::Num(a) => lit.num.is_some_and(|b| compare_num(*a, b, op)),
        Scalar::Float(a) => lit.float.is_some_and(|b| compare_f64(*a, b, op)),
        Scalar::Str(s) => compare_str(s.as_ref(), lit.raw.as_str(), op),
        Scalar::Ip(ip) => compare_ip_addr_lit(*ip, lit, op),
    }
}

fn compare_value_lit(field: FieldId, value: &Scalar<'_>, lit: &Lit, op: CmpOp) -> bool {
    if is_ip_field(field)
        && let Scalar::Str(lhs) = value
        && let Some(matched) = compare_ip_lit(lhs, lit, op)
    {
        return matched;
    }
    compare_scalar_lit(value, lit, op)
}

fn eval(expr: &Expr, ctx: &PacketCtx<'_>) -> bool {
    match expr {
        Expr::Or(a, b) => eval(a, ctx) || eval(b, ctx),
        Expr::And(a, b) => eval(a, ctx) && eval(b, ctx),
        Expr::Not(a) => !eval(a, ctx),
        Expr::Has(field) => {
            let values = field_values(*field, ctx);
            if matches!(
                field,
                FieldId::TcpFlagsSyn
                    | FieldId::TcpFlagsAck
                    | FieldId::TcpFlagsFin
                    | FieldId::TcpFlagsRst
                    | FieldId::TcpFlagsPush
                    | FieldId::TcpFlagsUrg
                    | FieldId::TcpFlagsEce
                    | FieldId::TcpFlagsCwr
                    | FieldId::CanExtended
                    | FieldId::CanFd
            ) {
                matches!(values.first(), Some(Scalar::Num(n)) if *n != 0)
            } else {
                !values.is_empty()
            }
        }
        Expr::Compare { field, op, lit } => {
            let values = field_values(*field, ctx);
            if values.is_empty() {
                return false;
            }
            match op {
                CmpOp::Ne => values
                    .iter()
                    .all(|value| compare_value_lit(*field, value, lit, *op)),
                _ => values
                    .iter()
                    .any(|value| compare_value_lit(*field, value, lit, *op)),
            }
        }
        Expr::Contains { field, needle } => {
            let values = field_values(*field, ctx);
            values
                .iter()
                .any(|v| v.display_string().contains(needle.as_str()))
        }
        Expr::Matches { field, regex } => {
            let values = field_values(*field, ctx);
            values
                .iter()
                .any(|v| regex.is_match(v.display_string().as_ref()))
        }
        Expr::In { field, literals } => {
            let values = field_values(*field, ctx);
            if values.is_empty() {
                return false;
            }
            for value in values.iter() {
                for lit in literals {
                    if compare_value_lit(*field, value, lit, CmpOp::Eq) {
                        return true;
                    }
                }
            }
            false
        }
    }
}

fn filter_cancelled(cancel: Option<&AtomicBool>) -> bool {
    cancel.is_some_and(|c| c.load(Ordering::Relaxed))
}

const FILTER_CANCELED_MSG: &str = "过滤已取消";

fn filter_packets_inner(
    index: &CaptureIndex,
    expr: &str,
    cancel: Option<&AtomicBool>,
) -> Result<Vec<u32>, FilterError> {
    if filter_cancelled(cancel) {
        return Err(FilterError::Io(FILTER_CANCELED_MSG.to_string()));
    }
    let trimmed = expr.trim();
    if trimmed.is_empty() {
        return Ok((0..index.packets.len() as u32).collect());
    }
    let ast = parse_filter(trimmed)?;

    let mut tcp_stream_ord = HashMap::new();
    let mut udp_stream_ord = HashMap::new();
    let mut next_tcp_stream = 0u32;
    let mut next_udp_stream = 0u32;
    for (ord, stream) in index.streams.iter().enumerate() {
        if ord & 1023 == 0 && filter_cancelled(cancel) {
            return Err(FilterError::Io(FILTER_CANCELED_MSG.to_string()));
        }
        match stream.proto {
            TransportProto::Tcp => {
                tcp_stream_ord.insert(stream.id, next_tcp_stream);
                next_tcp_stream = next_tcp_stream.saturating_add(1);
            }
            TransportProto::Udp => {
                udp_stream_ord.insert(stream.id, next_udp_stream);
                next_udp_stream = next_udp_stream.saturating_add(1);
            }
            _ => {}
        }
    }

    let file_slot: RefCell<Option<std::fs::File>> = RefCell::new(None);
    let mut out = Vec::new();

    for (i, record) in index.packets.iter().enumerate() {
        if i & 1023 == 0 && filter_cancelled(cancel) {
            return Err(FilterError::Io(FILTER_CANCELED_MSG.to_string()));
        }
        let meta = index.meta.get(&(i as u32));
        let endpoints = index.packet_endpoints_with_fallback(i);
        let stream = if record.stream_id != NO_STREAM {
            index.streams.get(record.stream_id as usize)
        } else {
            None
        };
        let error_slot: RefCell<Option<FilterError>> = RefCell::new(None);
        let matched = {
            let lazy = LazyPacket {
                index,
                packet_idx: i,
                record,
                file: &file_slot,
                error: &error_slot,
                raw: OnceCell::new(),
                cancel,
            };
            let ctx = PacketCtx {
                record,
                packet: &lazy,
                meta,
                meta_dropped: index.stats.meta_dropped > 0,
                index: i,
                endpoints,
                stream,
                is_b2a: index.packet_is_b2a_fast(i),
                has_ts: index.packet_has_timestamp(i),
                tcp_flags_fast: index.packet_tcp_flags_fast(i),
                tcp_stream_ord: &tcp_stream_ord,
                udp_stream_ord: &udp_stream_ord,
                ics_probe: OnceCell::new(),
                iov_probe: OnceCell::new(),
            };
            eval(&ast, &ctx)
        };
        if let Some(err) = error_slot.into_inner() {
            return Err(err);
        }
        if matched {
            out.push(i as u32);
        }
    }
    if filter_cancelled(cancel) {
        return Err(FilterError::Io(FILTER_CANCELED_MSG.to_string()));
    }
    Ok(out)
}

/// Evaluate a display-filter expression and return matching 0-based packet indices.
pub fn filter_packets(index: &CaptureIndex, expr: &str) -> Result<Vec<u32>, FilterError> {
    filter_packets_inner(index, expr, None)
}

/// Evaluate a display-filter expression with cancellation support, preserving [`FilterError`].
pub fn filter_packets_with_cancel(
    index: &CaptureIndex,
    expr: &str,
    cancel: Option<&AtomicBool>,
) -> Result<Vec<u32>, FilterError> {
    filter_packets_inner(index, expr, cancel)
}

/// Cancellable variant of [`filter_packets`] returning 0-based `usize` indices.
/// Cancellation is checked every 1024 packets, during stream setup, and before
/// on-demand raw packet reads.
pub fn filter_packets_cancellable(
    index: &CaptureIndex,
    expr: &str,
    cancel: Option<&AtomicBool>,
) -> Result<Vec<usize>, String> {
    match filter_packets_inner(index, expr, cancel) {
        Ok(v) => Ok(v.into_iter().map(|i| i as usize).collect()),
        Err(FilterError::Io(msg)) if msg == FILTER_CANCELED_MSG => {
            Err(FILTER_CANCELED_MSG.to_string())
        }
        Err(err) => Err(err.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parser_rejects_deep_nesting_and_oversized_expressions() {
        let idx = empty_index();
        let nested = format!("{}tcp{}", "(".repeat(200), ")".repeat(200));
        assert!(matches!(
            filter_packets(&idx, &nested).unwrap_err(),
            FilterError::Syntax(_)
        ));
        let many_nots = format!("{}tcp", "not ".repeat(200));
        assert!(matches!(
            filter_packets(&idx, &many_nots).unwrap_err(),
            FilterError::Syntax(_)
        ));
        let too_long = format!("{}tcp", "not ".repeat(1500));
        assert!(matches!(
            filter_packets(&idx, &too_long).unwrap_err(),
            FilterError::Syntax(_)
        ));
        assert_eq!(filter_packets(&idx, "!tcp").unwrap(), Vec::<u32>::new());
    }

    #[test]
    fn parser_handles_precedence_and_parens() {
        let ast = parse_filter("tcp && (tcp.port == 80 || tcp.port == 443)").unwrap();
        match ast {
            Expr::And(_, right) => assert!(matches!(*right, Expr::Or(_, _))),
            _ => panic!("precedence parse mismatch"),
        }
        let ast2 = parse_filter("!udp && tcp.port in {80, 443}").unwrap();
        assert!(matches!(ast2, Expr::And(_, _)));
    }

    #[test]
    fn parser_reports_needs_tshark_for_unknown_dotted_fields() {
        for field in ["smb2.filename", "btatt.handle", "mysql.query"] {
            let err = filter_packets(&empty_index(), &format!("{field} == \"x\"")).unwrap_err();
            assert_eq!(err, FilterError::NeedsTshark(field.to_string()));
        }
    }

    #[test]
    fn parser_reports_unknown_bare_field_and_syntax_errors() {
        let idx = empty_index();
        assert_eq!(
            filter_packets(&idx, "foobar == 1").unwrap_err(),
            FilterError::UnknownField("foobar".to_string())
        );
        for name in ["ssh", "smb2", "quic"] {
            assert_eq!(
                filter_packets(&idx, name).unwrap_err(),
                FilterError::NeedsTshark(name.to_string())
            );
        }
        assert_eq!(
            filter_packets(&idx, "fo$bar == 1").unwrap_err(),
            FilterError::UnknownField("fo$bar".to_string())
        );
        assert!(matches!(
            filter_packets(&idx, "tcp && ").unwrap_err(),
            FilterError::Syntax(_)
        ));
        assert!(matches!(
            filter_packets(&idx, "tcp.port == ").unwrap_err(),
            FilterError::Syntax(_)
        ));
        assert!(matches!(
            filter_packets(&idx, "tcp.port matches \"[\" ").unwrap_err(),
            FilterError::Syntax(_)
        ));
    }

    #[test]
    fn empty_expression_returns_all_indices() {
        let idx = empty_index();
        assert_eq!(filter_packets(&idx, "").unwrap(), Vec::<u32>::new());
        assert_eq!(filter_packets(&idx, "   ").unwrap(), Vec::<u32>::new());
    }

    fn empty_index() -> CaptureIndex {
        CaptureIndex {
            path: std::path::PathBuf::from("does-not-exist.pcap"),
            format: crate::model::CaptureFormat::Pcap,
            base_ts_us: 0,
            packets: Vec::new(),
            dir_b2a: Vec::new(),
            streams: Vec::new(),
            meta: std::collections::HashMap::new(),
            secrets: Vec::new(),
            stats: Default::default(),
            stream_packets: Vec::new(),
            ts_missing: Vec::new(),
            reassembled_frags: std::collections::HashMap::new(),
            non_stream_endpoints: std::collections::HashMap::new(),
            tcp_flags_per_pkt: Vec::new(),
            btsnoop_datalink: 0,
            btsnoop_flags: Vec::new(),
            max_global_bytes: 512 * 1024 * 1024,
            capture_identity: None,
        }
    }

    #[test]
    fn wlan_and_bthci_filters_match_proto_flags_without_file_io() {
        let mut index = empty_index();
        index.packets = vec![
            PacketRecord {
                file_offset: 0,
                ts_rel_us: 0,
                caplen: 0,
                origlen: 0,
                stream_id: NO_STREAM,
                proto_flags: proto::WIRELESS_80211,
                link_type: 105,
            },
            PacketRecord {
                file_offset: 0,
                ts_rel_us: 1,
                caplen: 0,
                origlen: 0,
                stream_id: NO_STREAM,
                proto_flags: proto::BLUETOOTH,
                link_type: 187,
            },
            PacketRecord {
                file_offset: 0,
                ts_rel_us: 2,
                caplen: 0,
                origlen: 0,
                stream_id: NO_STREAM,
                proto_flags: proto::TCP,
                link_type: 1,
            },
        ];
        index.dir_b2a = vec![0u8; 1];
        index.ts_missing = vec![0u8; 1];
        // The path does not exist: pure-Rust evaluation must not open it.
        assert_eq!(filter_packets(&index, "wlan").unwrap(), vec![0]);
        assert_eq!(filter_packets(&index, "bthci").unwrap(), vec![1]);
        assert_eq!(filter_packets(&index, "bluetooth").unwrap(), vec![1]);
        assert_eq!(filter_packets(&index, "wlan || bthci").unwrap(), vec![0, 1]);
        assert_eq!(filter_packets(&index, "wlan == 1").unwrap(), vec![0]);
        assert_eq!(filter_packets(&index, "tcp").unwrap(), vec![2]);
    }

    #[test]
    fn bare_ip_ipv6_frame_and_eth_fallback_work() {
        let mut index = empty_index();
        index.packets = vec![
            PacketRecord {
                file_offset: 0,
                ts_rel_us: 0,
                caplen: 0,
                origlen: 0,
                stream_id: NO_STREAM,
                proto_flags: proto::IPV4 | proto::TCP,
                link_type: 1,
            },
            PacketRecord {
                file_offset: 0,
                ts_rel_us: 1,
                caplen: 0,
                origlen: 0,
                stream_id: NO_STREAM,
                proto_flags: proto::IPV6 | proto::UDP,
                link_type: 1,
            },
            PacketRecord {
                file_offset: 0,
                ts_rel_us: 2,
                caplen: 0,
                origlen: 0,
                stream_id: NO_STREAM,
                proto_flags: proto::ARP,
                link_type: 1,
            },
        ];
        index.dir_b2a = vec![0u8; 1];
        index.ts_missing = vec![0u8; 1];
        assert_eq!(filter_packets(&index, "ip").unwrap(), vec![0]);
        assert_eq!(filter_packets(&index, "ipv6").unwrap(), vec![1]);
        assert_eq!(filter_packets(&index, "frame").unwrap(), vec![0, 1, 2]);
        assert!(matches!(
            filter_packets(&index, "eth"),
            Err(FilterError::NeedsTshark(_))
        ));
    }

    #[test]
    fn http_host_does_not_bleed_to_response_and_cidr_only_applies_to_ip_fields() {
        let mut index = empty_index();
        index.packets = vec![
            PacketRecord {
                file_offset: 0,
                ts_rel_us: 0,
                caplen: 0,
                origlen: 0,
                stream_id: 0,
                proto_flags: proto::IPV4 | proto::TCP | proto::HTTP,
                link_type: 1,
            },
            PacketRecord {
                file_offset: 0,
                ts_rel_us: 1,
                caplen: 0,
                origlen: 0,
                stream_id: 0,
                proto_flags: proto::IPV4 | proto::TCP | proto::HTTP,
                link_type: 1,
            },
            PacketRecord {
                file_offset: 0,
                ts_rel_us: 2,
                caplen: 0,
                origlen: 0,
                stream_id: NO_STREAM,
                proto_flags: proto::IPV4 | proto::UDP | proto::DNS,
                link_type: 1,
            },
        ];
        index.streams.push(StreamSummary {
            id: 0,
            proto_stream_ord: 0,
            proto: TransportProto::Tcp,
            src_ip: IpAddr::V4(std::net::Ipv4Addr::new(10, 1, 2, 3)),
            dst_ip: IpAddr::V4(std::net::Ipv4Addr::new(93, 184, 216, 34)),
            src_port: 50000,
            dst_port: 80,
            packet_count: 2,
            bytes_a2b: 100,
            bytes_b2a: 100,
            first_pkt: 0,
            last_pkt: 1,
            truncated: false,
            app_proto: Some("HTTP".to_string()),
        });
        index.meta.insert(
            0,
            PacketMeta {
                summary: "GET / HTTP/1.1".to_string(),
                http_method: Some("GET".to_string()),
                http_host: Some("example.com".to_string()),
                ..Default::default()
            },
        );
        index.meta.insert(
            1,
            PacketMeta {
                summary: "HTTP/1.1 200 OK".to_string(),
                http_status: Some(200),
                ..Default::default()
            },
        );
        index.meta.insert(
            2,
            PacketMeta {
                summary: "DNS query".to_string(),
                dns_qname: Some("10.1.2.3".to_string()),
                ..Default::default()
            },
        );
        index.dir_b2a = vec![0u8; 1];
        index.ts_missing = vec![0u8; 1];

        assert_eq!(
            filter_packets(&index, r#"http.host == "example.com""#).unwrap(),
            vec![0]
        );
        assert_eq!(
            filter_packets(&index, r#"dns.qry.name == "10.0.0.0/8""#).unwrap(),
            Vec::<u32>::new()
        );
        assert_eq!(
            filter_packets(&index, r#"ip.addr == "10.0.0.0/8""#).unwrap(),
            vec![0, 1]
        );
    }

    #[test]
    fn filters_tls_ja3_and_ja3s_fields() {
        let mut index = empty_index();
        index.packets = vec![
            PacketRecord {
                file_offset: 0,
                ts_rel_us: 0,
                caplen: 100,
                origlen: 100,
                stream_id: 0,
                proto_flags: proto::IPV4 | proto::TCP | proto::TLS,
                link_type: 1,
            },
            PacketRecord {
                file_offset: 100,
                ts_rel_us: 1000,
                caplen: 100,
                origlen: 100,
                stream_id: 0,
                proto_flags: proto::IPV4 | proto::TCP | proto::TLS,
                link_type: 1,
            },
        ];
        index.dir_b2a = vec![0u8; 1];
        index.ts_missing = vec![0u8; 1];
        index.meta.insert(
            0,
            PacketMeta {
                summary: "TLS ClientHello".to_string(),
                tls_ja3: Some("0123456789abcdef0123456789abcdef".to_string()),
                ..Default::default()
            },
        );
        index.meta.insert(
            1,
            PacketMeta {
                summary: "TLS ServerHello".to_string(),
                tls_ja3s: Some("fedcba9876543210fedcba9876543210".to_string()),
                ..Default::default()
            },
        );
        assert_eq!(
            filter_packets(&index, r#"tls.ja3 == "0123456789abcdef0123456789abcdef""#).unwrap(),
            vec![0]
        );
        assert_eq!(
            filter_packets(&index, r#"tls.ja3s == "fedcba9876543210fedcba9876543210""#).unwrap(),
            vec![1]
        );
        assert_eq!(filter_packets(&index, "tls.ja3").unwrap(), vec![0]);
        assert_eq!(filter_packets(&index, "tls.ja3s").unwrap(), vec![1]);
    }

    #[test]
    fn filters_tls_ja3_and_ja3s_via_raw_fallback_when_meta_dropped() {
        use std::sync::atomic::{AtomicU64, Ordering};
        static SEQ: AtomicU64 = AtomicU64::new(0);

        let build_tls_frame = |tls_payload: &[u8], sport: u16, dport: u16| -> Vec<u8> {
            let tcp_len = 20 + tls_payload.len();
            let ip_len = 20 + tcp_len;
            let mut pkt = Vec::with_capacity(14 + ip_len);
            // Ethernet
            pkt.extend_from_slice(&[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 0x08, 0x00]);
            // IPv4
            pkt.extend_from_slice(&[0x45, 0x00]);
            pkt.extend_from_slice(&(ip_len as u16).to_be_bytes());
            pkt.extend_from_slice(&[0, 1, 0, 0, 64, 6, 0, 0]);
            pkt.extend_from_slice(&[10, 0, 0, 1, 10, 0, 0, 2]);
            // TCP
            pkt.extend_from_slice(&sport.to_be_bytes());
            pkt.extend_from_slice(&dport.to_be_bytes());
            pkt.extend_from_slice(&[0; 8]);
            pkt.extend_from_slice(&[0x50, 0x18, 0x20, 0x00, 0, 0, 0, 0]);
            pkt.extend_from_slice(tls_payload);
            pkt
        };

        // Minimal ClientHello
        let ch_body = {
            let mut b = vec![0x03, 0x03];
            b.extend_from_slice(&[0x11; 32]);
            b.push(0); // session_id_len
            b.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // cipher
            b.extend_from_slice(&[0x01, 0x00]); // compression
            b.extend_from_slice(&[0x00, 0x00]); // empty extensions
            b
        };
        let mut ch_rec = vec![0x16, 0x03, 0x03];
        ch_rec.extend_from_slice(&((ch_body.len() + 4) as u16).to_be_bytes());
        ch_rec.push(0x01);
        ch_rec.extend_from_slice(&[0, 0, ch_body.len() as u8]);
        ch_rec.extend_from_slice(&ch_body);

        // Minimal ServerHello
        let sh_body = {
            let mut b = vec![0x03, 0x03];
            b.extend_from_slice(&[0x22; 32]);
            b.push(0); // session_id_len
            b.extend_from_slice(&[0x13, 0x01]); // cipher
            b.push(0x00); // compression
            b.extend_from_slice(&[0x00, 0x00]); // empty extensions
            b
        };
        let mut sh_rec = vec![0x16, 0x03, 0x03];
        sh_rec.extend_from_slice(&((sh_body.len() + 4) as u16).to_be_bytes());
        sh_rec.push(0x02);
        sh_rec.extend_from_slice(&[0, 0, sh_body.len() as u8]);
        sh_rec.extend_from_slice(&sh_body);

        let f0 = build_tls_frame(&ch_rec, 50000, 443);
        let f1 = build_tls_frame(&sh_rec, 443, 50000);

        let mut pcap = Vec::new();
        pcap.extend_from_slice(&0xa1b2_c3d4u32.to_le_bytes());
        pcap.extend_from_slice(&2u16.to_le_bytes());
        pcap.extend_from_slice(&4u16.to_le_bytes());
        pcap.extend_from_slice(&0u32.to_le_bytes());
        pcap.extend_from_slice(&0u32.to_le_bytes());
        pcap.extend_from_slice(&65535u32.to_le_bytes());
        pcap.extend_from_slice(&1u32.to_le_bytes());
        for (sec, f) in [(1u32, &f0), (2u32, &f1)] {
            pcap.extend_from_slice(&sec.to_le_bytes());
            pcap.extend_from_slice(&0u32.to_le_bytes());
            pcap.extend_from_slice(&(f.len() as u32).to_le_bytes());
            pcap.extend_from_slice(&(f.len() as u32).to_le_bytes());
            pcap.extend_from_slice(f);
        }

        let path = std::env::temp_dir().join(format!(
            "futilewire_ja3_fallback_{}_{}.pcap",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        struct Cleanup(std::path::PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = std::fs::remove_file(&self.0);
            }
        }
        let _cleanup = Cleanup(path.clone());
        std::fs::write(&path, &pcap).expect("write temp pcap");

        let mut index =
            crate::reader::index_capture(&path, &crate::model::ReassemblyConfig::default(), |_| {})
                .expect("index temp pcap");
        let expected_ja3 = index.meta.get(&0).and_then(|m| m.tls_ja3.clone()).unwrap();
        let expected_ja3s = index.meta.get(&1).and_then(|m| m.tls_ja3s.clone()).unwrap();

        // Simulate metadata eviction so filter_packets must take the raw-packet fallback path.
        index.meta.clear();
        index.stats.meta_dropped = 2;

        assert_eq!(
            filter_packets(&index, &format!("tls.ja3 == \"{expected_ja3}\"")).unwrap(),
            vec![0]
        );
        assert_eq!(
            filter_packets(&index, &format!("tls.ja3s == \"{expected_ja3s}\"")).unwrap(),
            vec![1]
        );
    }

    fn test_write_pcap(name: &str, network: u32, packets: &[Vec<u8>]) -> std::path::PathBuf {
        use std::sync::atomic::{AtomicU64, Ordering};
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join("futilewire_filter_ics_iov_tests");
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join(format!(
            "{}_{}_{}.pcap",
            name,
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let mut data = Vec::new();
        data.extend_from_slice(&0xa1b2_c3d4u32.to_le_bytes());
        data.extend_from_slice(&2u16.to_le_bytes());
        data.extend_from_slice(&4u16.to_le_bytes());
        data.extend_from_slice(&0i32.to_le_bytes());
        data.extend_from_slice(&0u32.to_le_bytes());
        data.extend_from_slice(&65535u32.to_le_bytes());
        data.extend_from_slice(&network.to_le_bytes());
        for (i, pkt) in packets.iter().enumerate() {
            let sec = 1_700_000_000u32 + i as u32;
            data.extend_from_slice(&sec.to_le_bytes());
            data.extend_from_slice(&(i as u32 * 1000).to_le_bytes());
            data.extend_from_slice(&(pkt.len() as u32).to_le_bytes());
            data.extend_from_slice(&(pkt.len() as u32).to_le_bytes());
            data.extend_from_slice(pkt);
        }
        std::fs::write(&path, data).expect("write synthetic pcap");
        path
    }

    struct TestFileCleanup(std::path::PathBuf);
    impl Drop for TestFileCleanup {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    fn test_ipv4_packet(proto_num: u8, src: [u8; 4], dst: [u8; 4], l4: &[u8]) -> Vec<u8> {
        let mut p = Vec::with_capacity(14 + 20 + l4.len());
        p.extend_from_slice(&[0x02, 0, 0, 0, 0, 2]);
        p.extend_from_slice(&[0x02, 0, 0, 0, 0, 1]);
        p.extend_from_slice(&0x0800u16.to_be_bytes());
        p.push(0x45);
        p.push(0x00);
        p.extend_from_slice(&((20 + l4.len()) as u16).to_be_bytes());
        p.extend_from_slice(&0x0001u16.to_be_bytes());
        p.extend_from_slice(&0x4000u16.to_be_bytes());
        p.push(64);
        p.push(proto_num);
        p.extend_from_slice(&0u16.to_be_bytes());
        p.extend_from_slice(&src);
        p.extend_from_slice(&dst);
        p.extend_from_slice(l4);
        p
    }

    fn test_tcp_packet(
        src: [u8; 4],
        dst: [u8; 4],
        sport: u16,
        dport: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut tcp = Vec::with_capacity(20 + payload.len());
        tcp.extend_from_slice(&sport.to_be_bytes());
        tcp.extend_from_slice(&dport.to_be_bytes());
        tcp.extend_from_slice(&1000u32.to_be_bytes());
        tcp.extend_from_slice(&0u32.to_be_bytes());
        tcp.push(0x50);
        tcp.push(0x18);
        tcp.extend_from_slice(&0xffffu16.to_be_bytes());
        tcp.extend_from_slice(&0u16.to_be_bytes());
        tcp.extend_from_slice(&0u16.to_be_bytes());
        tcp.extend_from_slice(payload);
        test_ipv4_packet(6, src, dst, &tcp)
    }

    fn test_udp_packet(
        src: [u8; 4],
        dst: [u8; 4],
        sport: u16,
        dport: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut udp = Vec::with_capacity(8 + payload.len());
        udp.extend_from_slice(&sport.to_be_bytes());
        udp.extend_from_slice(&dport.to_be_bytes());
        udp.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        udp.extend_from_slice(&0u16.to_be_bytes());
        udp.extend_from_slice(payload);
        test_ipv4_packet(17, src, dst, &udp)
    }

    fn test_modbus_frame(tid: u16, unit: u8, pdu: &[u8]) -> Vec<u8> {
        let len = (1 + pdu.len()) as u16;
        let mut f = Vec::with_capacity(6 + len as usize);
        f.extend_from_slice(&tid.to_be_bytes());
        f.extend_from_slice(&0u16.to_be_bytes());
        f.extend_from_slice(&len.to_be_bytes());
        f.push(unit);
        f.extend_from_slice(pdu);
        f
    }

    fn test_s7_frame(func: u8) -> Vec<u8> {
        let rosctr = 0x01u8;
        let tpkt_len = 4 + 3 + 10 + 1;
        let mut f = Vec::new();
        f.extend_from_slice(&[0x03, 0x00]);
        f.extend_from_slice(&(tpkt_len as u16).to_be_bytes());
        f.extend_from_slice(&[0x02, 0xF0, 0x80]);
        f.push(0x32);
        f.push(rosctr);
        f.extend_from_slice(&0u16.to_be_bytes());
        f.extend_from_slice(&1u16.to_be_bytes());
        f.extend_from_slice(&1u16.to_be_bytes());
        f.extend_from_slice(&0u16.to_be_bytes());
        f.push(func);
        f
    }

    fn test_opcua_hel() -> Vec<u8> {
        let mut f = Vec::new();
        f.extend_from_slice(b"HELF");
        f.extend_from_slice(&32u32.to_le_bytes());
        f.extend_from_slice(&[0u8; 24]);
        f
    }

    fn test_iec104_iframe(type_id: u8) -> Vec<u8> {
        let mut asdu = vec![type_id, 0x01, 0x06, 0x00];
        asdu.extend_from_slice(&1u16.to_le_bytes());
        asdu.extend_from_slice(&[0u8, 0, 0, 0x01]);
        let mut f = vec![0x68, (4 + asdu.len()) as u8, 0x02, 0x00, 0x02, 0x00];
        f.extend_from_slice(&asdu);
        f
    }

    fn test_dnp3_frame(func: u8) -> Vec<u8> {
        let user = [0xC0u8, 0xC0, func, 0x3C, 0x01];
        let mut f = Vec::new();
        f.extend_from_slice(&[0x05, 0x64, (user.len() + 5) as u8, 0xC4]);
        f.extend_from_slice(&10u16.to_le_bytes());
        f.extend_from_slice(&1u16.to_le_bytes());
        let header_crc = crate::ics::dnp3_crc16(&f[..8]);
        f.extend_from_slice(&header_crc.to_le_bytes());
        for chunk in user.chunks(16) {
            f.extend_from_slice(chunk);
            let crc = crate::ics::dnp3_crc16(chunk);
            f.extend_from_slice(&crc.to_le_bytes());
        }
        f
    }

    fn test_enip_frame(service: u8) -> Vec<u8> {
        let cip = [service, 0x00, 0x20, 0x01, 0x24, 0x01];
        let mut cpf = Vec::new();
        cpf.extend_from_slice(&2u16.to_le_bytes());
        cpf.extend_from_slice(&0u16.to_le_bytes());
        cpf.extend_from_slice(&0u16.to_le_bytes());
        cpf.extend_from_slice(&0x00B2u16.to_le_bytes());
        cpf.extend_from_slice(&(cip.len() as u16).to_le_bytes());
        cpf.extend_from_slice(&cip);
        let mut f = Vec::new();
        f.extend_from_slice(&0x006Fu16.to_le_bytes());
        f.extend_from_slice(&((cpf.len() + 6) as u16).to_le_bytes());
        f.extend_from_slice(&0x1122_3344u32.to_le_bytes());
        f.extend_from_slice(&0u32.to_le_bytes());
        f.extend_from_slice(&[0u8; 8]);
        f.extend_from_slice(&0u32.to_le_bytes());
        f.extend_from_slice(&[0u8; 6]);
        f.extend_from_slice(&cpf);
        f
    }

    fn test_bacnet_frame(service: u8) -> Vec<u8> {
        let npdu = [0x01u8, 0x04, 0x00, 0x05, 0x01, service];
        let total = 4 + npdu.len();
        let mut f = vec![0x81, 0x0A];
        f.extend_from_slice(&(total as u16).to_be_bytes());
        f.extend_from_slice(&npdu);
        f
    }

    #[test]
    fn filters_ics_fields_match_modbus_s7comm_opcua() {
        let modbus_read = test_modbus_frame(1, 2, &[0x03, 0x00, 0x00, 0x00, 0x01]);
        let modbus_write = test_modbus_frame(2, 1, &[0x06, 0x00, 0x0A, 0x12, 0x34]);
        let packets = vec![
            test_tcp_packet([10, 0, 0, 1], [10, 0, 0, 2], 40000, 502, &modbus_write),
            test_tcp_packet([10, 0, 0, 1], [10, 0, 0, 2], 40001, 502, &modbus_read),
            test_tcp_packet(
                [10, 0, 0, 1],
                [10, 0, 0, 3],
                40002,
                102,
                &test_s7_frame(0x05),
            ),
            test_tcp_packet([10, 0, 0, 1], [10, 0, 0, 4], 40003, 4840, &test_opcua_hel()),
        ];
        let path = test_write_pcap("ics", 1, &packets);
        let _cleanup = TestFileCleanup(path.clone());
        let index =
            crate::reader::index_capture(&path, &crate::model::ReassemblyConfig::default(), |_| {})
                .expect("index synthetic ICS pcap");

        assert_eq!(filter_packets(&index, "modbus").unwrap(), vec![0, 1]);
        assert_eq!(
            filter_packets(&index, "modbus && modbus.func == 6").unwrap(),
            vec![0]
        );
        assert_eq!(filter_packets(&index, "modbus.unit == 1").unwrap(), vec![0]);
        assert_eq!(filter_packets(&index, "s7comm").unwrap(), vec![2]);
        assert_eq!(filter_packets(&index, "s7comm.func == 5").unwrap(), vec![2]);
        assert_eq!(filter_packets(&index, "opcua").unwrap(), vec![3]);
        assert_eq!(
            filter_packets(&index, "cip || bacnet || iec104 || dnp3").unwrap(),
            Vec::<u32>::new()
        );
    }

    #[test]
    fn filters_all_ics_protocols_and_wireshark_aliases() {
        let modbus = test_modbus_frame(1, 1, &[0x06, 0x00, 0x0A, 0x12, 0x34]);
        let packets = vec![
            test_tcp_packet([10, 0, 0, 1], [10, 0, 0, 2], 40100, 502, &modbus),
            test_tcp_packet(
                [10, 0, 0, 1],
                [10, 0, 0, 3],
                40101,
                102,
                &test_s7_frame(0x05),
            ),
            test_tcp_packet(
                [10, 0, 0, 1],
                [10, 0, 0, 4],
                40102,
                2404,
                &test_iec104_iframe(45),
            ),
            test_udp_packet(
                [10, 0, 0, 1],
                [10, 0, 0, 5],
                40103,
                20000,
                &test_dnp3_frame(1),
            ),
            test_tcp_packet(
                [10, 0, 0, 1],
                [10, 0, 0, 6],
                40104,
                44818,
                &test_enip_frame(0x0E),
            ),
            test_udp_packet(
                [10, 0, 0, 1],
                [10, 0, 0, 7],
                40105,
                47808,
                &test_bacnet_frame(12),
            ),
            test_tcp_packet([10, 0, 0, 1], [10, 0, 0, 8], 40106, 4840, &test_opcua_hel()),
        ];
        let path = test_write_pcap("ics_all", 1, &packets);
        let _cleanup = TestFileCleanup(path.clone());
        let index =
            crate::reader::index_capture(&path, &crate::model::ReassemblyConfig::default(), |_| {})
                .expect("index synthetic all-ICS pcap");

        assert_eq!(filter_packets(&index, "modbus").unwrap(), vec![0]);
        assert_eq!(
            filter_packets(&index, "modbus && modbus.func_code == 6").unwrap(),
            vec![0]
        );
        assert_eq!(
            filter_packets(&index, "modbus.unit_id == 1").unwrap(),
            vec![0]
        );
        assert_eq!(filter_packets(&index, "s7comm").unwrap(), vec![1]);
        assert_eq!(
            filter_packets(&index, "s7comm.param.func == 5").unwrap(),
            vec![1]
        );
        assert_eq!(filter_packets(&index, "iec104").unwrap(), vec![2]);
        assert_eq!(
            filter_packets(&index, "iec104.type == 45").unwrap(),
            vec![2]
        );
        assert_eq!(
            filter_packets(&index, "iec104asdu.typeid == 45").unwrap(),
            vec![2]
        );
        assert_eq!(filter_packets(&index, "dnp3").unwrap(), vec![3]);
        assert_eq!(filter_packets(&index, "dnp3.func == 1").unwrap(), vec![3]);
        assert_eq!(
            filter_packets(&index, "dnp3.al.func == 1").unwrap(),
            vec![3]
        );
        assert_eq!(filter_packets(&index, "cip").unwrap(), vec![4]);
        assert_eq!(
            filter_packets(&index, "cip.service == 0x0e").unwrap(),
            vec![4]
        );
        assert_eq!(filter_packets(&index, "bacnet").unwrap(), vec![5]);
        assert_eq!(
            filter_packets(&index, "bacnet.service == 12").unwrap(),
            vec![5]
        );
        assert_eq!(
            filter_packets(&index, "bacapp.confirmed_service == 12").unwrap(),
            vec![5]
        );
        assert_eq!(filter_packets(&index, "opcua").unwrap(), vec![6]);
    }

    #[test]
    fn filters_iov_fields_match_can_uds_j1939_doip_someip() {
        fn socketcan_raw(raw_id: u32, dlc: u8, flags: u8, data: &[u8]) -> Vec<u8> {
            let mut v = Vec::with_capacity(8 + data.len());
            v.extend_from_slice(&raw_id.to_be_bytes());
            v.push(dlc);
            v.push(flags);
            v.push(0);
            v.push(0);
            v.extend_from_slice(data);
            v
        }
        fn can_std(id: u16, data: &[u8]) -> Vec<u8> {
            socketcan_raw(id as u32, data.len() as u8, 0, data)
        }
        fn can_fd(id: u16, data: &[u8]) -> Vec<u8> {
            socketcan_raw(id as u32, data.len() as u8, 0x05, data)
        }
        fn can_ext(id: u32, data: &[u8]) -> Vec<u8> {
            socketcan_raw(0x8000_0000 | id, data.len() as u8, 0, data)
        }

        let can_packets = vec![
            can_std(0x7E0, &[0x02, 0x27, 0x01, 0, 0, 0, 0, 0]),
            can_std(0x7DF, &[0x02, 0x01, 0x0D, 0, 0, 0, 0, 0]),
            can_fd(0x200, &[0u8; 12]),
            can_ext(0x0CF0_0400, &[0, 0, 0, 0x40, 0x1F, 0, 0, 0]),
        ];
        let can_path = test_write_pcap(
            "iov_can",
            u32::from(crate::model::linktype::CAN_SOCKETCAN),
            &can_packets,
        );
        let _can_cleanup = TestFileCleanup(can_path.clone());
        let can_index = crate::reader::index_capture(
            &can_path,
            &crate::model::ReassemblyConfig::default(),
            |_| {},
        )
        .expect("index synthetic CAN pcap");

        assert_eq!(filter_packets(&can_index, "can").unwrap(), vec![0, 1, 2, 3]);
        assert_eq!(
            filter_packets(&can_index, "can && can.id == 0x7e0").unwrap(),
            vec![0]
        );
        assert_eq!(
            filter_packets(&can_index, "can.id == 2016").unwrap(),
            vec![0]
        );
        assert_eq!(filter_packets(&can_index, "can.extended").unwrap(), vec![3]);
        assert_eq!(
            filter_packets(&can_index, "can.extended == 1").unwrap(),
            vec![3]
        );
        assert_eq!(
            filter_packets(&can_index, "can.extended == 0").unwrap(),
            vec![0, 1, 2]
        );
        assert_eq!(filter_packets(&can_index, "can.fd == 1").unwrap(), vec![2]);
        assert_eq!(
            filter_packets(&can_index, "can.fd == true").unwrap(),
            vec![2]
        );
        assert_eq!(
            filter_packets(&can_index, "can.flags.ext == 1").unwrap(),
            vec![3]
        );
        assert_eq!(
            filter_packets(&can_index, "can.flags.fd == 1").unwrap(),
            vec![2]
        );
        assert_eq!(
            filter_packets(&can_index, "can.fd == 0").unwrap(),
            vec![0, 1, 3]
        );
        assert_eq!(
            filter_packets(&can_index, "can.id == 0x0cf00400").unwrap(),
            vec![3]
        );
        assert_eq!(
            filter_packets(&can_index, "can.id == 0x0cf00400 && can.extended == 0").unwrap(),
            Vec::<u32>::new()
        );
        assert_eq!(filter_packets(&can_index, "uds").unwrap(), vec![0]);
        assert_eq!(
            filter_packets(&can_index, "uds.sid == 0x27").unwrap(),
            vec![0]
        );
        assert_eq!(
            filter_packets(&can_index, "uds.sid == 39").unwrap(),
            vec![0]
        );
        assert_eq!(filter_packets(&can_index, "obd").unwrap(), vec![1]);
        assert_eq!(filter_packets(&can_index, "j1939").unwrap(), vec![3]);
        assert_eq!(
            filter_packets(&can_index, "j1939.pgn == 61444").unwrap(),
            vec![3]
        );

        let doip = {
            let mut v = Vec::new();
            v.push(0x02);
            v.push(0xFD);
            v.extend_from_slice(&0x8001u16.to_be_bytes());
            v.extend_from_slice(&4u32.to_be_bytes());
            v.extend_from_slice(&[0x0E, 0x00, 0x0E, 0x01]);
            v
        };
        let someip = {
            let mut v = Vec::new();
            v.extend_from_slice(&0xFFFFu16.to_be_bytes());
            v.extend_from_slice(&0x8100u16.to_be_bytes());
            v.extend_from_slice(&8u32.to_be_bytes());
            v.extend_from_slice(&0u16.to_be_bytes());
            v.extend_from_slice(&1u16.to_be_bytes());
            v.push(0x01);
            v.push(0x01);
            v.push(0x02);
            v.push(0x00);
            v
        };
        let eth_packets = vec![
            test_udp_packet([10, 0, 0, 1], [10, 0, 0, 2], 40000, 13400, &doip),
            test_udp_packet([10, 0, 0, 1], [10, 0, 0, 2], 40001, 30490, &someip),
        ];
        let eth_path = test_write_pcap("iov_eth", 1, &eth_packets);
        let _eth_cleanup = TestFileCleanup(eth_path.clone());
        let eth_index = crate::reader::index_capture(
            &eth_path,
            &crate::model::ReassemblyConfig::default(),
            |_| {},
        )
        .expect("index synthetic DoIP/SOMEIP pcap");

        assert_eq!(filter_packets(&eth_index, "doip").unwrap(), vec![0]);
        assert_eq!(
            filter_packets(&eth_index, "doip.type == 0x8001").unwrap(),
            vec![0]
        );
        assert_eq!(filter_packets(&eth_index, "someip").unwrap(), vec![1]);
        assert_eq!(
            filter_packets(&eth_index, "someip.service == 0xffff").unwrap(),
            vec![1]
        );
    }
}
