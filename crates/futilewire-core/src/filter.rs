//! Recursive-descent Wireshark-style display filter parser and evaluator.

use std::io::{Read, Seek, SeekFrom};
use std::net::IpAddr;

use regex::Regex;

use crate::error::FilterError;
use crate::model::{
    CaptureIndex, NO_STREAM, PacketMeta, PacketRecord, StreamSummary, proto,
};
use crate::protocols::{self, ParsedPacket};

const MAX_RAW_CAPLEN: usize = 16 * 1024 * 1024;

fn field_needs_raw(field: FieldId) -> bool {
    matches!(
        field,
        FieldId::TcpFlags
            | FieldId::TcpFlagsSyn
            | FieldId::TcpFlagsAck
            | FieldId::TcpFlagsFin
            | FieldId::TcpFlagsRst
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FieldId {
    FrameNumber,
    FrameLen,
    FrameTimeRelative,
    IpAddr,
    IpSrc,
    IpDst,
    Ipv6Addr,
    Ipv6Src,
    Ipv6Dst,
    Tcp,
    TcpPort,
    TcpSrcPort,
    TcpDstPort,
    TcpStream,
    TcpFlags,
    TcpFlagsSyn,
    TcpFlagsAck,
    TcpFlagsFin,
    TcpFlagsRst,
    Udp,
    UdpPort,
    UdpSrcPort,
    UdpDstPort,
    UdpStream,
    Icmp,
    Arp,
    Http,
    HttpRequestMethod,
    HttpRequestUri,
    HttpResponseCode,
    HttpHost,
    Dns,
    DnsQryName,
    Tls,
    TlsSni,
    Ftp,
    Smtp,
}

fn resolve_field(name: &str) -> Result<FieldId, FilterError> {
    let id = match name {
        "frame.number" => FieldId::FrameNumber,
        "frame.len" => FieldId::FrameLen,
        "frame.time_relative" => FieldId::FrameTimeRelative,
        "ip.addr" => FieldId::IpAddr,
        "ip.src" => FieldId::IpSrc,
        "ip.dst" => FieldId::IpDst,
        "ipv6.addr" => FieldId::Ipv6Addr,
        "ipv6.src" => FieldId::Ipv6Src,
        "ipv6.dst" => FieldId::Ipv6Dst,
        "tcp" => FieldId::Tcp,
        "tcp.port" => FieldId::TcpPort,
        "tcp.srcport" => FieldId::TcpSrcPort,
        "tcp.dstport" => FieldId::TcpDstPort,
        "tcp.stream" => FieldId::TcpStream,
        "tcp.flags" => FieldId::TcpFlags,
        "tcp.flags.syn" => FieldId::TcpFlagsSyn,
        "tcp.flags.ack" => FieldId::TcpFlagsAck,
        "tcp.flags.fin" => FieldId::TcpFlagsFin,
        "tcp.flags.rst" => FieldId::TcpFlagsRst,
        "udp" => FieldId::Udp,
        "udp.port" => FieldId::UdpPort,
        "udp.srcport" => FieldId::UdpSrcPort,
        "udp.dstport" => FieldId::UdpDstPort,
        "udp.stream" => FieldId::UdpStream,
        "icmp" => FieldId::Icmp,
        "arp" => FieldId::Arp,
        "http" => FieldId::Http,
        "http.request.method" => FieldId::HttpRequestMethod,
        "http.request.uri" => FieldId::HttpRequestUri,
        "http.response.code" => FieldId::HttpResponseCode,
        "http.host" => FieldId::HttpHost,
        "dns" => FieldId::Dns,
        "dns.qry.name" => FieldId::DnsQryName,
        "tls" => FieldId::Tls,
        "tls.handshake.extensions_server_name" => FieldId::TlsSni,
        "ftp" => FieldId::Ftp,
        "smtp" => FieldId::Smtp,
        _ => {
            if !name.is_empty()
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
            '=' => {
                if chars.get(i + 1) == Some(&'=') {
                    tokens.push(Token::Eq);
                    i += 2;
                } else {
                    return Err(FilterError::Syntax("单独的 '=' 不受支持，请使用 '=='".to_string()));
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
                            '(' | ')' | '{' | '}' | ',' | '"' | '\'' | '!' | '=' | '<' | '>' | '&' | '|'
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
            Some(other) => Err(FilterError::Syntax(format!(
                "此处需要值，得到：{other:?}"
            ))),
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
}

impl<'a> PacketCtx<'a> {
    fn flags(&self) -> u16 {
        self.record.proto_flags | self.parsed.map_or(0, |p| p.proto_flags)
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

    fn tcp_flags(&self) -> Option<u8> {
        if self.flags() & proto::TCP != 0 {
            if let Some(p) = self.parsed {
                Some(p.tcp_flags)
            } else {
                self.meta.map(|m| m.tcp_flags)
            }
        } else {
            None
        }
    }
}

fn field_values(field: FieldId, ctx: &PacketCtx<'_>) -> Vec<Scalar> {
    let flags = ctx.flags();
    match field {
        FieldId::FrameNumber => vec![Scalar::Num(ctx.index as i128 + 1)],
        FieldId::FrameLen => vec![Scalar::Num(ctx.record.origlen as i128)],
        FieldId::FrameTimeRelative => {
            vec![Scalar::Float(ctx.record.ts_rel_us as f64 / 1_000_000.0)]
        }
        FieldId::IpAddr => {
            let mut out = Vec::new();
            if let (Some(IpAddr::V4(s)), Some(IpAddr::V4(d))) =
                (ctx.src_ip(), ctx.dst_ip())
            {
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
            if let (Some(IpAddr::V6(s)), Some(IpAddr::V6(d))) =
                (ctx.src_ip(), ctx.dst_ip())
            {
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
                if let Some(p) = ctx.dst_port() {
                    if src_port != Some(p) {
                        out.push(Scalar::Num(p as i128));
                    }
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
                vec![Scalar::Num(ctx.record.stream_id as i128)]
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
                if let Some(p) = ctx.dst_port() {
                    if src_port != Some(p) {
                        out.push(Scalar::Num(p as i128));
                    }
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
                vec![Scalar::Num(ctx.record.stream_id as i128)]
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
        (Scalar::Float(a), Scalar::Num(b)) => compare_f64(*a as f64, *b as f64, op),
        (Scalar::Num(a), Scalar::Float(b)) => compare_f64(*a as f64, *b, op),
        (Scalar::Str(a), Scalar::Str(b)) => match op {
            CmpOp::Eq => a == b,
            CmpOp::Ne => a != b,
            CmpOp::Gt => a > b,
            CmpOp::Ge => a >= b,
            CmpOp::Lt => a < b,
            CmpOp::Le => a <= b,
        },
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

    let mut file: Option<std::fs::File> = None;
    let mut out = Vec::new();
    let mut raw = Vec::new();

    for (i, record) in index.packets.iter().enumerate() {
        let meta = index.meta.get(&(i as u32));
        let mut parsed_storage: Option<ParsedPacket> = None;
        if needs_raw && meta.is_none() && (record.proto_flags & proto::TCP != 0) {
            if record.caplen as usize <= MAX_RAW_CAPLEN {
                if file.is_none() {
                    file = std::fs::File::open(&index.path).ok();
                }
                raw.clear();
                if let Some(f) = file.as_mut() {
                    if f.seek(SeekFrom::Start(record.file_offset)).is_ok() {
                        raw.resize(record.caplen as usize, 0);
                        if f.read_exact(&mut raw).is_err() {
                            raw.clear();
                        }
                    }
                }
                parsed_storage = Some(protocols::parse_packet(&raw, record.link_type));
            }
        }
        let parsed = parsed_storage.as_ref();
        let mut endpoints = index.packet_endpoints_with_fallback(i);
        if endpoints.is_none() {
            if let Some(p) = parsed {
                if let (Some(src), Some(dst)) = (p.src_ip, p.dst_ip) {
                    endpoints = Some((src, dst));
                }
            }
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
            let err = filter_packets(
                &empty_index(),
                &format!("{field} == \"x\""),
            )
            .unwrap_err();
            assert_eq!(err, FilterError::NeedsTshark(field.to_string()));
        }
    }

    #[test]
    fn parser_reports_unknown_bare_field_and_syntax_errors() {
        let idx = empty_index();
        assert_eq!(
            filter_packets(&idx, "foobar == 1").unwrap_err(),
            FilterError::NeedsTshark("foobar".to_string())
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
            max_global_bytes: 512 * 1024 * 1024,
        }
    }
}
