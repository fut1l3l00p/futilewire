//! Recursive-descent Wireshark-style display filter parser and evaluator.

use std::collections::HashMap;
use std::io::{Read, Seek, SeekFrom};
use std::net::IpAddr;

use regex::Regex;

use crate::error::FilterError;
use crate::model::{
    CaptureIndex, NO_STREAM, PacketMeta, PacketRecord, StreamSummary, TransportProto, proto,
};
use crate::protocols::{self, ParsedPacket};

const MAX_RAW_CAPLEN: usize = 16 * 1024 * 1024;

fn field_needs_raw(field: FieldId) -> bool {
    matches!(
        field,
        FieldId::IpLen | FieldId::IpProto | FieldId::IpTtl | FieldId::TcpLen | FieldId::UdpLength
    )
}

/// Fields whose values cannot be answered from sparse [`PacketMeta`] and
/// therefore always need the on-disk packet bytes, even when metadata exists.
fn field_needs_raw_always(field: FieldId) -> bool {
    matches!(
        field,
        FieldId::IpLen | FieldId::IpProto | FieldId::IpTtl | FieldId::TcpLen | FieldId::UdpLength
    )
}

fn ast_needs_raw(expr: &Expr) -> bool {
    match expr {
        Expr::Or(a, b) | Expr::And(a, b) => ast_needs_raw(a) || ast_needs_raw(b),
        Expr::Not(a) => ast_needs_raw(a),
        Expr::Has(field)
        | Expr::Compare { field, .. }
        | Expr::Contains { field, .. }
        | Expr::Matches { field, .. }
        | Expr::In { field, .. } => field_needs_raw(*field),
    }
}

fn ast_needs_raw_always(expr: &Expr) -> bool {
    match expr {
        Expr::Or(a, b) | Expr::And(a, b) => ast_needs_raw_always(a) || ast_needs_raw_always(b),
        Expr::Not(a) => ast_needs_raw_always(a),
        Expr::Has(field)
        | Expr::Compare { field, .. }
        | Expr::Contains { field, .. }
        | Expr::Matches { field, .. }
        | Expr::In { field, .. } => field_needs_raw_always(*field),
    }
}

fn ast_uses_http_host(expr: &Expr) -> bool {
    match expr {
        Expr::Or(a, b) | Expr::And(a, b) => ast_uses_http_host(a) || ast_uses_http_host(b),
        Expr::Not(a) => ast_uses_http_host(a),
        Expr::Has(field)
        | Expr::Compare { field, .. }
        | Expr::Contains { field, .. }
        | Expr::Matches { field, .. }
        | Expr::In { field, .. } => {
            matches!(field, FieldId::HttpHost | FieldId::HttpRequestFullUri)
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FieldId {
    FrameNumber,
    FrameLen,
    FrameCapLen,
    FrameTimeRelative,
    IpAddr,
    IpSrc,
    IpDst,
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
    Ftp,
    Smtp,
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
    )
}

fn resolve_field(name: &str) -> Result<FieldId, FilterError> {
    let id = match name {
        "frame.number" => FieldId::FrameNumber,
        "frame.len" => FieldId::FrameLen,
        "frame.cap_len" => FieldId::FrameCapLen,
        "frame.time_relative" => FieldId::FrameTimeRelative,
        "ip.addr" => FieldId::IpAddr,
        "ip.src" => FieldId::IpSrc,
        "ip.dst" => FieldId::IpDst,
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
        "ftp" => FieldId::Ftp,
        "smtp" => FieldId::Smtp,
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
enum Expr {
    Or(Box<Expr>, Box<Expr>),
    And(Box<Expr>, Box<Expr>),
    Not(Box<Expr>),
    Has(FieldId),
    Compare {
        field: FieldId,
        op: CmpOp,
        literal: String,
        quoted: bool,
    },
    Contains {
        field: FieldId,
        needle: String,
    },
    Matches {
        field: FieldId,
        regex: Regex,
    },
    In {
        field: FieldId,
        literals: Vec<(String, bool)>,
    },
}

struct Parser {
    tokens: Vec<Token>,
    pos: usize,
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

    fn parse_or(&mut self) -> Result<Expr, FilterError> {
        let mut left = self.parse_and()?;
        while matches!(self.peek(), Some(Token::Or)) {
            self.pos += 1;
            let right = self.parse_and()?;
            left = Expr::Or(Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn parse_and(&mut self) -> Result<Expr, FilterError> {
        let mut left = self.parse_not()?;
        while matches!(self.peek(), Some(Token::And)) {
            self.pos += 1;
            let right = self.parse_not()?;
            left = Expr::And(Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn parse_not(&mut self) -> Result<Expr, FilterError> {
        if matches!(self.peek(), Some(Token::Not)) {
            self.pos += 1;
            let inner = self.parse_not()?;
            return Ok(Expr::Not(Box::new(inner)));
        }
        self.parse_primary()
    }

    fn parse_primary(&mut self) -> Result<Expr, FilterError> {
        match self.next() {
            Some(Token::LParen) => {
                let inner = self.parse_or()?;
                match self.next() {
                    Some(Token::RParen) => Ok(inner),
                    _ => Err(FilterError::Syntax("缺少右括号 ')'".to_string())),
                }
            }
            Some(Token::Word(name)) => self.parse_predicate(name),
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
            let (literal, quoted) = self.parse_literal()?;
            return Ok(Expr::Compare {
                field,
                op,
                literal,
                quoted,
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
                let regex = Regex::new(&pattern)
                    .map_err(|e| FilterError::Syntax(format!("无效正则表达式：{e}")))?;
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
                            let lit = self.parse_literal()?;
                            literals.push(lit);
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
    let tokens = tokenize(expr)?;
    if tokens.is_empty() {
        return Err(FilterError::Syntax("空表达式".to_string()));
    }
    let mut parser = Parser { tokens, pos: 0 };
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
enum Scalar {
    Num(i128),
    Float(f64),
    Str(String),
}

impl Scalar {
    fn as_string(&self) -> String {
        match self {
            Self::Num(n) => n.to_string(),
            Self::Float(v) => format!("{v:.6}"),
            Self::Str(s) => s.clone(),
        }
    }
}

struct PacketCtx<'a> {
    record: &'a PacketRecord,
    parsed: Option<&'a ParsedPacket>,
    meta: Option<&'a PacketMeta>,
    index: usize,
    endpoints: Option<(IpAddr, IpAddr)>,
    stream: Option<&'a StreamSummary>,
    is_b2a: bool,
    has_ts: bool,
    tcp_flags_fast: Option<u8>,
    stream_http_hosts: Option<&'a HashMap<u32, String>>,
    tcp_stream_ord: &'a HashMap<u32, u32>,
    udp_stream_ord: &'a HashMap<u32, u32>,
}

impl<'a> PacketCtx<'a> {
    fn flags(&self) -> u16 {
        self.record.proto_flags | self.parsed.map_or(0, |p| p.proto_flags)
    }

    fn tcp_len(&self) -> u32 {
        self.parsed.map_or(0, |p| p.l4_payload_len as u32)
    }

    fn udp_length(&self) -> u32 {
        layer_field_number(self.parsed, "UDP", "udp.length").unwrap_or(0)
    }

    fn layer_number(&self, layer: &str, field: &str) -> Option<u32> {
        layer_field_number(self.parsed, layer, field)
    }

    fn src_ip(&self) -> Option<IpAddr> {
        self.endpoints.map(|(src, _)| src)
    }

    fn dst_ip(&self) -> Option<IpAddr> {
        self.endpoints.map(|(_, dst)| dst)
    }

    fn src_port(&self) -> Option<u16> {
        if let Some(stream) = self.stream {
            Some(if self.is_b2a {
                stream.dst_port
            } else {
                stream.src_port
            })
        } else {
            self.parsed.and_then(|p| p.src_port)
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
            self.parsed.and_then(|p| p.dst_port)
        }
    }

    fn http_method(&self) -> Option<&str> {
        self.parsed
            .and_then(|p| p.http_method.as_deref())
            .or_else(|| self.meta.and_then(|m| m.http_method.as_deref()))
    }

    fn http_uri(&self) -> Option<&str> {
        self.parsed
            .and_then(|p| p.http_uri.as_deref())
            .or_else(|| self.meta.and_then(|m| m.http_uri.as_deref()))
    }

    fn http_host(&self) -> Option<&str> {
        self.parsed
            .and_then(|p| p.http_host.as_deref())
            .or_else(|| self.meta.and_then(|m| m.http_host.as_deref()))
            .or_else(|| {
                if self.record.stream_id == NO_STREAM {
                    None
                } else {
                    self.stream_http_hosts
                        .and_then(|hosts| hosts.get(&self.record.stream_id))
                        .map(String::as_str)
                }
            })
    }

    fn http_full_uri(&self) -> Option<String> {
        let uri = self.http_uri()?;
        if uri.starts_with("http://") || uri.starts_with("https://") {
            return Some(uri.to_string());
        }
        match self.http_host() {
            Some(host) if !host.is_empty() => {
                let sep = if uri.starts_with('/') { "" } else { "/" };
                Some(format!("http://{host}{sep}{uri}"))
            }
            _ => Some(uri.to_string()),
        }
    }

    fn http_status(&self) -> Option<u16> {
        self.parsed
            .and_then(|p| p.http_status)
            .or_else(|| self.meta.and_then(|m| m.http_status))
    }

    fn dns_qname(&self) -> Option<&str> {
        self.parsed
            .and_then(|p| p.dns_qname.as_deref())
            .or_else(|| self.meta.and_then(|m| m.dns_qname.as_deref()))
    }

    fn tls_sni(&self) -> Option<&str> {
        self.parsed
            .and_then(|p| p.tls_sni.as_deref())
            .or_else(|| self.meta.and_then(|m| m.tls_sni.as_deref()))
    }

    fn tls_alpn(&self) -> Option<&str> {
        self.parsed
            .and_then(|p| p.tls_alpn.as_deref())
            .or_else(|| self.meta.and_then(|m| m.tls_alpn.as_deref()))
    }

    fn tcp_flags(&self) -> Option<u8> {
        if self.flags() & proto::TCP != 0 {
            self.tcp_flags_fast
                .or_else(|| self.parsed.map(|p| p.tcp_flags))
                .or_else(|| self.meta.map(|m| m.tcp_flags))
        } else {
            None
        }
    }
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

fn field_values(field: FieldId, ctx: &PacketCtx<'_>) -> Vec<Scalar> {
    let flags = ctx.flags();
    match field {
        FieldId::FrameNumber => vec![Scalar::Num(ctx.index as i128 + 1)],
        FieldId::FrameLen => vec![Scalar::Num(ctx.record.origlen as i128)],
        FieldId::FrameCapLen => vec![Scalar::Num(ctx.record.caplen as i128)],
        FieldId::FrameTimeRelative => {
            if ctx.has_ts {
                vec![Scalar::Float(ctx.record.ts_rel_us as f64 / 1_000_000.0)]
            } else {
                Vec::new()
            }
        }
        FieldId::IpAddr => {
            let mut out = Vec::new();
            if let (Some(IpAddr::V4(s)), Some(IpAddr::V4(d))) = (ctx.src_ip(), ctx.dst_ip()) {
                out.push(Scalar::Str(s.to_string()));
                if d != s {
                    out.push(Scalar::Str(d.to_string()));
                }
            } else if let Some(IpAddr::V4(s)) = ctx.src_ip() {
                out.push(Scalar::Str(s.to_string()));
            }
            out
        }
        FieldId::IpSrc => match ctx.src_ip() {
            Some(IpAddr::V4(s)) => vec![Scalar::Str(s.to_string())],
            _ => Vec::new(),
        },
        FieldId::IpDst => match ctx.dst_ip() {
            Some(IpAddr::V4(d)) => vec![Scalar::Str(d.to_string())],
            _ => Vec::new(),
        },
        FieldId::Ipv6Addr => {
            let mut out = Vec::new();
            if let (Some(IpAddr::V6(s)), Some(IpAddr::V6(d))) = (ctx.src_ip(), ctx.dst_ip()) {
                out.push(Scalar::Str(s.to_string()));
                if d != s {
                    out.push(Scalar::Str(d.to_string()));
                }
            }
            out
        }
        FieldId::Ipv6Src => match ctx.src_ip() {
            Some(IpAddr::V6(s)) => vec![Scalar::Str(s.to_string())],
            _ => Vec::new(),
        },
        FieldId::Ipv6Dst => match ctx.dst_ip() {
            Some(IpAddr::V6(d)) => vec![Scalar::Str(d.to_string())],
            _ => Vec::new(),
        },
        FieldId::IpLen => ctx
            .layer_number("IPv4", "ip.len")
            .map(|v| vec![Scalar::Num(v as i128)])
            .unwrap_or_default(),
        FieldId::IpProto => ctx
            .layer_number("IPv4", "ip.proto")
            .map(|v| vec![Scalar::Num(v as i128)])
            .unwrap_or_default(),
        FieldId::IpTtl => ctx
            .layer_number("IPv4", "ip.ttl")
            .map(|v| vec![Scalar::Num(v as i128)])
            .unwrap_or_default(),
        FieldId::Tcp => {
            if flags & proto::TCP != 0 {
                vec![Scalar::Num(1)]
            } else {
                Vec::new()
            }
        }
        FieldId::TcpPort => {
            if flags & proto::TCP != 0 {
                let mut out = Vec::new();
                let src_port = ctx.src_port();
                if let Some(p) = src_port {
                    out.push(Scalar::Num(p as i128));
                }
                if let Some(p) = ctx.dst_port()
                    && src_port != Some(p)
                {
                    out.push(Scalar::Num(p as i128));
                }
                out
            } else {
                Vec::new()
            }
        }
        FieldId::TcpSrcPort => {
            if flags & proto::TCP != 0 {
                ctx.src_port()
                    .map(|p| vec![Scalar::Num(p as i128)])
                    .unwrap_or_default()
            } else {
                Vec::new()
            }
        }
        FieldId::TcpDstPort => {
            if flags & proto::TCP != 0 {
                ctx.dst_port()
                    .map(|p| vec![Scalar::Num(p as i128)])
                    .unwrap_or_default()
            } else {
                Vec::new()
            }
        }
        FieldId::TcpStream => {
            if flags & proto::TCP != 0 && ctx.record.stream_id != NO_STREAM {
                let id = ctx
                    .tcp_stream_ord
                    .get(&ctx.record.stream_id)
                    .copied()
                    .unwrap_or(ctx.record.stream_id);
                vec![Scalar::Num(id as i128)]
            } else {
                Vec::new()
            }
        }
        FieldId::TcpLen => {
            if flags & proto::TCP != 0 {
                vec![Scalar::Num(ctx.tcp_len() as i128)]
            } else {
                Vec::new()
            }
        }
        FieldId::TcpFlags => ctx
            .tcp_flags()
            .map(|f| vec![Scalar::Num(f as i128)])
            .unwrap_or_default(),
        FieldId::TcpFlagsSyn => ctx
            .tcp_flags()
            .map(|f| vec![Scalar::Num((f & 0x02 != 0) as i128)])
            .unwrap_or_default(),
        FieldId::TcpFlagsAck => ctx
            .tcp_flags()
            .map(|f| vec![Scalar::Num((f & 0x10 != 0) as i128)])
            .unwrap_or_default(),
        FieldId::TcpFlagsFin => ctx
            .tcp_flags()
            .map(|f| vec![Scalar::Num((f & 0x01 != 0) as i128)])
            .unwrap_or_default(),
        FieldId::TcpFlagsRst => ctx
            .tcp_flags()
            .map(|f| vec![Scalar::Num((f & 0x04 != 0) as i128)])
            .unwrap_or_default(),
        FieldId::TcpFlagsPush => ctx
            .tcp_flags()
            .map(|f| vec![Scalar::Num((f & 0x08 != 0) as i128)])
            .unwrap_or_default(),
        FieldId::TcpFlagsUrg => ctx
            .tcp_flags()
            .map(|f| vec![Scalar::Num((f & 0x20 != 0) as i128)])
            .unwrap_or_default(),
        FieldId::TcpFlagsEce => ctx
            .tcp_flags()
            .map(|f| vec![Scalar::Num((f & 0x40 != 0) as i128)])
            .unwrap_or_default(),
        FieldId::TcpFlagsCwr => ctx
            .tcp_flags()
            .map(|f| vec![Scalar::Num((f & 0x80 != 0) as i128)])
            .unwrap_or_default(),
        FieldId::Udp => {
            if flags & proto::UDP != 0 {
                vec![Scalar::Num(1)]
            } else {
                Vec::new()
            }
        }
        FieldId::UdpPort => {
            if flags & proto::UDP != 0 {
                let mut out = Vec::new();
                let src_port = ctx.src_port();
                if let Some(p) = src_port {
                    out.push(Scalar::Num(p as i128));
                }
                if let Some(p) = ctx.dst_port()
                    && src_port != Some(p)
                {
                    out.push(Scalar::Num(p as i128));
                }
                out
            } else {
                Vec::new()
            }
        }
        FieldId::UdpSrcPort => {
            if flags & proto::UDP != 0 {
                ctx.src_port()
                    .map(|p| vec![Scalar::Num(p as i128)])
                    .unwrap_or_default()
            } else {
                Vec::new()
            }
        }
        FieldId::UdpDstPort => {
            if flags & proto::UDP != 0 {
                ctx.dst_port()
                    .map(|p| vec![Scalar::Num(p as i128)])
                    .unwrap_or_default()
            } else {
                Vec::new()
            }
        }
        FieldId::UdpStream => {
            if flags & proto::UDP != 0 && ctx.record.stream_id != NO_STREAM {
                let id = ctx
                    .udp_stream_ord
                    .get(&ctx.record.stream_id)
                    .copied()
                    .unwrap_or(ctx.record.stream_id);
                vec![Scalar::Num(id as i128)]
            } else {
                Vec::new()
            }
        }
        FieldId::UdpLength => {
            if flags & proto::UDP != 0 {
                vec![Scalar::Num(ctx.udp_length() as i128)]
            } else {
                Vec::new()
            }
        }
        FieldId::Icmp => {
            if flags & proto::ICMP != 0 {
                vec![Scalar::Num(1)]
            } else {
                Vec::new()
            }
        }
        FieldId::Arp => {
            if flags & proto::ARP != 0 {
                vec![Scalar::Num(1)]
            } else {
                Vec::new()
            }
        }
        FieldId::Http => {
            if flags & proto::HTTP != 0 {
                vec![Scalar::Num(1)]
            } else {
                Vec::new()
            }
        }
        FieldId::HttpRequestMethod => ctx
            .http_method()
            .map(|s| vec![Scalar::Str(s.to_string())])
            .unwrap_or_default(),
        FieldId::HttpRequestUri => ctx
            .http_uri()
            .map(|s| vec![Scalar::Str(s.to_string())])
            .unwrap_or_default(),
        FieldId::HttpRequestFullUri => ctx
            .http_full_uri()
            .map(|s| vec![Scalar::Str(s)])
            .unwrap_or_default(),
        FieldId::HttpResponseCode => ctx
            .http_status()
            .map(|c| vec![Scalar::Num(c as i128)])
            .unwrap_or_default(),
        FieldId::HttpHost => ctx
            .http_host()
            .map(|s| vec![Scalar::Str(s.to_string())])
            .unwrap_or_default(),
        FieldId::Dns => {
            if flags & proto::DNS != 0 {
                vec![Scalar::Num(1)]
            } else {
                Vec::new()
            }
        }
        FieldId::DnsQryName => ctx
            .dns_qname()
            .map(|s| vec![Scalar::Str(s.to_string())])
            .unwrap_or_default(),
        FieldId::Tls => {
            if flags & proto::TLS != 0 {
                vec![Scalar::Num(1)]
            } else {
                Vec::new()
            }
        }
        FieldId::TlsSni => ctx
            .tls_sni()
            .map(|s| vec![Scalar::Str(s.to_string())])
            .unwrap_or_default(),
        FieldId::TlsAlpn => ctx
            .tls_alpn()
            .map(|s| vec![Scalar::Str(s.to_string())])
            .unwrap_or_default(),
        FieldId::Ftp => {
            if flags & proto::FTP != 0 {
                vec![Scalar::Num(1)]
            } else {
                Vec::new()
            }
        }
        FieldId::Smtp => {
            if flags & proto::SMTP != 0 {
                vec![Scalar::Num(1)]
            } else {
                Vec::new()
            }
        }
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

fn coerced_rhs(lhs: &Scalar, literal: &str, quoted: bool) -> Option<Scalar> {
    match lhs {
        Scalar::Num(_) => parse_num_literal(literal).map(Scalar::Num),
        Scalar::Float(_) => literal.trim().parse::<f64>().ok().map(Scalar::Float),
        Scalar::Str(_) => {
            let _ = quoted;
            Some(Scalar::Str(literal.to_string()))
        }
    }
}

fn parse_ipv4_cidr(literal: &str) -> Option<(u32, u32)> {
    let (ip_str, prefix_str) = literal.trim().split_once('/')?;
    let ip: std::net::Ipv4Addr = ip_str.trim().parse().ok()?;
    let prefix: u32 = prefix_str.trim().parse().ok()?;
    if prefix > 32 {
        return None;
    }
    let mask = if prefix == 0 {
        0u32
    } else {
        u32::MAX << (32 - prefix)
    };
    Some((u32::from(ip) & mask, mask))
}

fn compare_scalar(lhs: &Scalar, rhs: &Scalar, op: CmpOp) -> bool {
    match (lhs, rhs) {
        (Scalar::Num(a), Scalar::Num(b)) => match op {
            CmpOp::Eq => a == b,
            CmpOp::Ne => a != b,
            CmpOp::Gt => a > b,
            CmpOp::Ge => a >= b,
            CmpOp::Lt => a < b,
            CmpOp::Le => a <= b,
        },
        (Scalar::Float(a), Scalar::Float(b)) => match op {
            CmpOp::Eq => a == b,
            CmpOp::Ne => a != b,
            CmpOp::Gt => a > b,
            CmpOp::Ge => a >= b,
            CmpOp::Lt => a < b,
            CmpOp::Le => a <= b,
        },
        (Scalar::Float(a), Scalar::Num(b)) => compare_f64(*a, *b as f64, op),
        (Scalar::Num(a), Scalar::Float(b)) => compare_f64(*a as f64, *b, op),
        (Scalar::Str(a), Scalar::Str(b)) => {
            if matches!(op, CmpOp::Eq | CmpOp::Ne)
                && let Some((net, mask)) = parse_ipv4_cidr(b)
                && let Ok(ip) = a.parse::<std::net::Ipv4Addr>()
            {
                let in_net = (u32::from(ip) & mask) == net;
                return if op == CmpOp::Eq { in_net } else { !in_net };
            }
            match op {
                CmpOp::Eq => a == b,
                CmpOp::Ne => a != b,
                CmpOp::Gt => a > b,
                CmpOp::Ge => a >= b,
                CmpOp::Lt => a < b,
                CmpOp::Le => a <= b,
            }
        }
        _ => false,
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

fn compare_ip_cidr(lhs: &str, literal: &str, op: CmpOp) -> Option<bool> {
    let ip: IpAddr = lhs.trim().parse().ok()?;
    let (net_str, prefix_str) = literal.trim().split_once('/')?;
    let net: IpAddr = net_str.parse().ok()?;
    let prefix: u8 = prefix_str.parse().ok()?;
    if (net.is_ipv4() && prefix > 32) || (net.is_ipv6() && prefix > 128) {
        return None;
    }
    let inside = ip_in_cidr(ip, net, prefix);
    Some(match op {
        CmpOp::Eq => inside,
        CmpOp::Ne => !inside,
        CmpOp::Gt | CmpOp::Ge | CmpOp::Lt | CmpOp::Le => false,
    })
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
            ) {
                values
                    .first()
                    .is_some_and(|v| matches!(v, Scalar::Num(n) if *n != 0))
            } else {
                !values.is_empty()
            }
        }
        Expr::Compare {
            field,
            op,
            literal,
            quoted,
        } => {
            let values = field_values(*field, ctx);
            if values.is_empty() {
                return false;
            }
            let mut results = Vec::with_capacity(values.len());
            for value in &values {
                if is_ip_field(*field)
                    && let Scalar::Str(lhs) = value
                    && let Some(matched) = compare_ip_cidr(lhs, literal, *op)
                {
                    results.push(matched);
                    continue;
                }
                let Some(rhs) = coerced_rhs(value, literal, *quoted) else {
                    results.push(false);
                    continue;
                };
                results.push(compare_scalar(value, &rhs, *op));
            }
            if *op == CmpOp::Ne {
                results.iter().all(|v| *v)
            } else {
                results.iter().any(|v| *v)
            }
        }
        Expr::Contains { field, needle } => {
            let values = field_values(*field, ctx);
            values
                .iter()
                .any(|v| v.as_string().contains(needle.as_str()))
        }
        Expr::Matches { field, regex } => {
            let values = field_values(*field, ctx);
            values.iter().any(|v| regex.is_match(&v.as_string()))
        }
        Expr::In { field, literals } => {
            let values = field_values(*field, ctx);
            if values.is_empty() {
                return false;
            }
            for value in &values {
                for (literal, quoted) in literals {
                    if is_ip_field(*field)
                        && let Scalar::Str(lhs) = value
                        && let Some(matched) = compare_ip_cidr(lhs, literal, CmpOp::Eq)
                    {
                        if matched {
                            return true;
                        }
                        continue;
                    }
                    let Some(rhs) = coerced_rhs(value, literal, *quoted) else {
                        continue;
                    };
                    if compare_scalar(value, &rhs, CmpOp::Eq) {
                        return true;
                    }
                }
            }
            false
        }
    }
}

/// Evaluate a display-filter expression and return matching 0-based packet indices.
pub fn filter_packets(index: &CaptureIndex, expr: &str) -> Result<Vec<u32>, FilterError> {
    let trimmed = expr.trim();
    if trimmed.is_empty() {
        return Ok((0..index.packets.len() as u32).collect());
    }
    let ast = parse_filter(trimmed)?;
    let needs_raw = ast_needs_raw(&ast);
    let needs_raw_always = ast_needs_raw_always(&ast);

    let stream_http_hosts = if ast_uses_http_host(&ast) {
        let mut hosts = HashMap::new();
        for (pkt_idx, meta) in &index.meta {
            if let Some(host) = &meta.http_host
                && let Some(rec) = index.packets.get(*pkt_idx as usize)
                && rec.stream_id != NO_STREAM
            {
                hosts.entry(rec.stream_id).or_insert_with(|| host.clone());
            }
        }
        Some(hosts)
    } else {
        None
    };

    let mut tcp_stream_ord = HashMap::new();
    let mut udp_stream_ord = HashMap::new();
    let mut next_tcp_stream = 0u32;
    let mut next_udp_stream = 0u32;
    for stream in &index.streams {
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

    let mut file: Option<std::fs::File> = None;
    let mut out = Vec::new();
    let mut raw = Vec::new();

    for (i, record) in index.packets.iter().enumerate() {
        let meta = index.meta.get(&(i as u32));
        let mut parsed_storage: Option<ParsedPacket> = None;
        let parse_needed = needs_raw
            && record.caplen as usize <= MAX_RAW_CAPLEN
            && (meta.is_none() || needs_raw_always);
        if parse_needed {
            if file.is_none() {
                file = Some(std::fs::File::open(&index.path).map_err(|err| {
                    FilterError::Io(format!("无法打开抓包文件 {}：{err}", index.path.display()))
                })?);
            }
            let f = file.as_mut().expect("capture file opened above");
            f.seek(SeekFrom::Start(record.file_offset))
                .map_err(|err| FilterError::Io(format!("定位抓包数据失败：{err}")))?;
            raw.resize(record.caplen as usize, 0);
            f.read_exact(&mut raw)
                .map_err(|err| FilterError::Io(format!("读取抓包数据失败：{err}")))?;
            parsed_storage = Some(protocols::parse_packet(&raw, record.link_type));
        }
        let parsed = parsed_storage.as_ref();
        let mut endpoints = index.packet_endpoints_with_fallback(i);
        if endpoints.is_none()
            && let Some(p) = parsed
            && let (Some(src), Some(dst)) = (p.src_ip, p.dst_ip)
        {
            endpoints = Some((src, dst));
        }
        let stream = if record.stream_id != NO_STREAM {
            index.streams.get(record.stream_id as usize)
        } else {
            None
        };
        let ctx = PacketCtx {
            record,
            parsed,
            meta,
            index: i,
            endpoints,
            stream,
            is_b2a: index.packet_is_b2a_fast(i),
            has_ts: index.packet_has_timestamp(i),
            tcp_flags_fast: index.packet_tcp_flags_fast(i),
            stream_http_hosts: stream_http_hosts.as_ref(),
            tcp_stream_ord: &tcp_stream_ord,
            udp_stream_ord: &udp_stream_ord,
        };
        if eval(&ast, &ctx) {
            out.push(i as u32);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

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
            max_global_bytes: 512 * 1024 * 1024,
        }
    }
}
