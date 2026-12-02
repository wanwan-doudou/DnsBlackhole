use std::{
    fmt::Write as _,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

use crate::config::{AppConfig, BlockingMode};
use serde::{Deserialize, Serialize};

use super::{rewrites::RewriteTarget, rules::DnsRewriteAction};

pub(crate) const DNS_HEADER_LEN: usize = 12;
pub(crate) const MAX_DNS_PACKET_SIZE: usize = u16::MAX as usize;
const MAX_UDP_DNS_PAYLOAD: usize = 65_507;
const MAX_LOGGED_RESPONSE_ANSWERS: usize = 8;
const MAX_LOGGED_RESPONSE_VALUE_CHARS: usize = 320;
const REWRITE_RESPONSE_TTL: u32 = 300;
const BLOCKING_SOA_MNAME: &[u8] = b"\x0cdnsblackhole\x07invalid\x00";
const BLOCKING_SOA_RNAME_PREFIX: &[u8] = b"\x0ahostmaster";
pub(crate) const TYPE_A: u16 = 1;
pub(crate) const TYPE_NS: u16 = 2;
pub(crate) const TYPE_CNAME: u16 = 5;
pub(crate) const TYPE_SOA: u16 = 6;
pub(crate) const TYPE_AAAA: u16 = 28;
const TYPE_PTR: u16 = 12;
const TYPE_MX: u16 = 15;
const TYPE_TXT: u16 = 16;
const TYPE_SRV: u16 = 33;
pub(crate) const TYPE_OPT: u16 = 41;
const EDNS_OPTION_TCP_KEEPALIVE: u16 = 11;
const EDNS_OPTION_PADDING: u16 = 12;
const TYPE_SVCB: u16 = 64;
const TYPE_HTTPS: u16 = 65;
pub(crate) const TYPE_ANY: u16 = 255;
pub(crate) const RCODE_NOERROR: u8 = 0;
pub(crate) const RCODE_SERVFAIL: u8 = 2;
pub(crate) const RCODE_REFUSED: u8 = 5;
pub(crate) const RCODE_NXDOMAIN: u8 = 3;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct DnsResponseAnswer {
    pub(crate) record_type: u16,
    pub(crate) value: String,
    pub(crate) ttl: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct DnsResponseSummary {
    pub(crate) code: u8,
    pub(crate) answer_count: u16,
    pub(crate) answers: Vec<DnsResponseAnswer>,
    pub(crate) truncated: bool,
}

pub(crate) struct Question {
    pub(crate) domain: String,
    pub(crate) qtype: u16,
    pub(crate) qclass: u16,
    pub(crate) question_end: usize,
}

pub(crate) struct ParsedQuery {
    pub(crate) question: Question,
    pub(crate) recursion_desired: bool,
    pub(crate) authentic_data: bool,
    pub(crate) checking_disabled: bool,
    pub(crate) dnssec_ok: bool,
    pub(crate) edns_udp_size: Option<u16>,
    pub(crate) cache_safe: bool,
}

/// 解析客户端请求报文。
///
/// 返回的 `Err` 一律是"客户端请求不合规"的拒绝理由（含委托给 `parse_question` 的部分），
/// 不代表本机出故障，调用方应按安全事件记录，不要写进 `DnsStats::last_error`。
pub(crate) fn parse_query(packet: &[u8]) -> Result<ParsedQuery, String> {
    if packet.len() < DNS_HEADER_LEN {
        return Err("DNS 请求长度不足".into());
    }

    let flags = read_u16(packet, 2).ok_or("DNS flags 读取失败")?;
    if flags & 0x8000 != 0 {
        return Err("DNS 请求的 QR 标志无效".into());
    }
    if flags & 0x7800 != 0 {
        // 带上 opcode 编号才看得出是谁：5=UPDATE（Windows 动态 DNS 注册常发）、4=NOTIFY。
        return Err(format!(
            "暂不支持非标准 DNS opcode {}",
            (flags >> 11) & 0x0f
        ));
    }
    if flags & 0x0040 != 0 {
        return Err("DNS 请求设置了保留标志位".into());
    }

    let question = parse_question(packet)?;
    let answer_count = read_u16(packet, 6).unwrap_or(0);
    let authority_count = read_u16(packet, 8).unwrap_or(0);
    let additional_count = read_u16(packet, 10).unwrap_or(0);
    let mut offset = question.question_end;
    let mut cache_safe = answer_count == 0 && authority_count == 0;

    for _ in 0..answer_count.saturating_add(authority_count) {
        let record = read_dns_record(packet, offset).ok_or("DNS 请求资源记录格式无效")?;
        offset = record.next_offset;
    }

    let mut edns_udp_size = None;
    let mut dnssec_ok = false;
    for _ in 0..additional_count {
        let owner_is_root = packet.get(offset).is_some_and(|value| *value == 0);
        let record = read_dns_record(packet, offset).ok_or("DNS 请求附加记录格式无效")?;
        if record.record_type == TYPE_OPT && edns_udp_size.is_none() && owner_is_root {
            edns_udp_size = Some(record.record_class.max(512));
            dnssec_ok = record.ttl & 0x0000_8000 != 0;
            if record.ttl & 0xffff_7fff != 0
                || !edns_options_are_cache_safe(packet, record.data_offset, record.data_len)
            {
                // ECS 等会改变应答内容的选项不参与缓存或重复请求合并；
                // Cookie 还要求客户端校验响应，不能用无 Cookie 的缓存响应代替。
                cache_safe = false;
            }
        } else {
            cache_safe = false;
        }
        offset = record.next_offset;
    }

    if offset != packet.len() {
        return Err("DNS 请求包含未解析的尾部数据".into());
    }

    Ok(ParsedQuery {
        question,
        recursion_desired: flags & 0x0100 != 0,
        authentic_data: flags & 0x0020 != 0,
        checking_disabled: flags & 0x0010 != 0,
        dnssec_ok,
        edns_udp_size,
        cache_safe,
    })
}

pub(crate) fn parse_question(packet: &[u8]) -> Result<Question, String> {
    if packet.len() < DNS_HEADER_LEN {
        return Err("DNS 请求长度不足".into());
    }

    let question_count = read_u16(packet, 4).unwrap_or(0);
    if question_count != 1 {
        return Err("DNS 请求必须且只能包含 1 个 question".into());
    }

    let mut offset = DNS_HEADER_LEN;
    let mut domain = String::with_capacity(packet.len().saturating_sub(DNS_HEADER_LEN).min(253));

    loop {
        if offset >= packet.len() {
            return Err("DNS 域名解析越界".into());
        }

        let label_len = packet[offset] as usize;
        offset += 1;

        if label_len == 0 {
            break;
        }

        // RFC 1035：长度字节高两位为 11 表示压缩指针，01/10 是保留值。
        // 压缩判定必须排在长度判定前面，否则指针会先被当成超长 label，报错文案会指错方向。
        if label_len & 0b1100_0000 == 0b1100_0000 {
            return Err("暂不支持压缩格式的 DNS question".into());
        }

        if label_len > 63 {
            return Err("DNS label 长度超过 63 字节".into());
        }

        if offset + label_len > packet.len() {
            return Err("DNS label 长度越界".into());
        }

        if !domain.is_empty() {
            domain.push('.');
        }
        push_ascii_lowercase(&mut domain, &packet[offset..offset + label_len])?;
        offset += label_len;
    }

    if offset + 4 > packet.len() {
        return Err("DNS question 缺少类型或类别".into());
    }

    let qtype = read_u16(packet, offset).ok_or("DNS qtype 读取失败")?;
    let qclass = read_u16(packet, offset + 2).ok_or("DNS qclass 读取失败")?;
    let question_end = offset + 4;

    Ok(Question {
        domain,
        qtype,
        qclass,
        question_end,
    })
}

fn push_ascii_lowercase(target: &mut String, bytes: &[u8]) -> Result<(), String> {
    if !bytes.is_ascii() {
        return Err("DNS label 必须使用 ASCII/Punycode 编码".into());
    }
    for byte in bytes {
        target.push(char::from(byte.to_ascii_lowercase()));
    }
    Ok(())
}

pub(crate) fn build_error_response(query: &[u8], rcode: u8) -> Option<Vec<u8>> {
    let question = parse_question(query).ok()?;
    let mut response = Vec::with_capacity(question.question_end);

    response.extend_from_slice(query.get(0..2)?);
    response.push(0x80 | (query[2] & 0x01));
    response.push(0x80 | (rcode & 0x0f));
    write_u16(&mut response, 1);
    write_u16(&mut response, 0);
    write_u16(&mut response, 0);
    write_u16(&mut response, 0);
    response.extend_from_slice(query.get(DNS_HEADER_LEN..question.question_end)?);

    Some(response)
}

/// 拦截响应策略，由配置编译而来，可随过滤状态热替换。
#[derive(Clone)]
pub(crate) struct BlockingPolicy {
    mode: BlockingMode,
    ttl: u32,
    custom_ipv4: Option<Ipv4Addr>,
    custom_ipv6: Option<Ipv6Addr>,
}

impl Default for BlockingPolicy {
    fn default() -> Self {
        Self {
            mode: BlockingMode::NullIp,
            ttl: 60,
            custom_ipv4: None,
            custom_ipv6: None,
        }
    }
}

impl BlockingPolicy {
    pub(crate) fn from_config(config: &AppConfig) -> Self {
        Self {
            mode: config.blocking_mode.clone(),
            ttl: config.blocking_response_ttl,
            custom_ipv4: config.blocking_custom_ipv4.trim().parse().ok(),
            custom_ipv6: config.blocking_custom_ipv6.trim().parse().ok(),
        }
    }
}

pub(crate) fn build_block_response(
    query: &[u8],
    question: &Question,
    policy: &BlockingPolicy,
) -> Vec<u8> {
    match policy.mode {
        BlockingMode::NullIp => build_ip_response(
            query,
            question,
            RCODE_NOERROR,
            Some(Ipv4Addr::UNSPECIFIED),
            Some(Ipv6Addr::UNSPECIFIED),
            policy.ttl,
        ),
        BlockingMode::CustomIp => build_ip_response(
            query,
            question,
            RCODE_NOERROR,
            policy.custom_ipv4,
            policy.custom_ipv6,
            policy.ttl,
        ),
        BlockingMode::Nxdomain => build_nxdomain_response(query, question, policy.ttl),
        BlockingMode::Refused => build_ip_response(query, question, RCODE_REFUSED, None, None, 0),
    }
}

fn build_nxdomain_response(query: &[u8], question: &Question, ttl: u32) -> Vec<u8> {
    // SOA 让客户端按 RFC 2308 负缓存拦截结果，避免在短时间内重复查询同一域名。
    let mut response = Vec::with_capacity(question.question_end + 80);
    response.extend_from_slice(&query[0..2]);
    response.push(0x80 | (query[2] & 0x01));
    response.push(0x80 | RCODE_NXDOMAIN);
    write_u16(&mut response, 1);
    write_u16(&mut response, 0);
    write_u16(&mut response, 1);
    write_u16(&mut response, 0);
    response.extend_from_slice(&query[DNS_HEADER_LEN..question.question_end]);

    // authority owner 和 RNAME 后缀都复用 question，避免重复编码任意长度的查询域名。
    response.extend_from_slice(&[0xC0, 0x0C]);
    write_u16(&mut response, TYPE_SOA);
    write_u16(&mut response, question.qclass);
    response.extend_from_slice(&ttl.to_be_bytes());
    let data_len =
        BLOCKING_SOA_MNAME.len() + BLOCKING_SOA_RNAME_PREFIX.len() + 2 + 5 * size_of::<u32>();
    write_u16(&mut response, data_len as u16);
    response.extend_from_slice(BLOCKING_SOA_MNAME);
    response.extend_from_slice(BLOCKING_SOA_RNAME_PREFIX);
    response.extend_from_slice(&[0xC0, 0x0C]);
    response.extend_from_slice(&1_u32.to_be_bytes());
    response.extend_from_slice(&1800_u32.to_be_bytes());
    response.extend_from_slice(&900_u32.to_be_bytes());
    response.extend_from_slice(&604800_u32.to_be_bytes());
    response.extend_from_slice(&ttl.to_be_bytes());
    response
}

pub(crate) fn build_rewrite_response(
    query: &[u8],
    question: &Question,
    target: &RewriteTarget,
) -> Vec<u8> {
    build_ip_response(
        query,
        question,
        RCODE_NOERROR,
        target.ipv4,
        target.ipv6,
        REWRITE_RESPONSE_TTL,
    )
}

pub(crate) fn build_cname_response(query: &[u8], question: &Question, target: &str) -> Vec<u8> {
    let Some(encoded_target) = encode_dns_name(target) else {
        return build_ip_response(query, question, RCODE_SERVFAIL, None, None, 0);
    };

    let mut response = Vec::with_capacity(question.question_end + encoded_target.len() + 16);
    response.extend_from_slice(&query[0..2]);
    response.push(0x80 | (query[2] & 0x01));
    response.push(0x80 | RCODE_NOERROR);
    write_u16(&mut response, 1);
    write_u16(&mut response, 1);
    write_u16(&mut response, 0);
    write_u16(&mut response, 0);
    response.extend_from_slice(&query[DNS_HEADER_LEN..question.question_end]);
    response.extend_from_slice(&[0xC0, 0x0C]);
    write_u16(&mut response, TYPE_CNAME);
    write_u16(&mut response, question.qclass);
    response.extend_from_slice(&REWRITE_RESPONSE_TTL.to_be_bytes());
    write_u16(&mut response, encoded_target.len() as u16);
    response.extend_from_slice(&encoded_target);
    response
}

/// 按 `$dnsrewrite` 规则构造应答。查询类型与重写记录类型不一致时返回空 NOERROR，
/// 与 AdGuard 的行为保持一致（例如对 TXT 重写发起 A 查询）。
pub(crate) fn build_dnsrewrite_response(
    query: &[u8],
    question: &Question,
    action: &DnsRewriteAction,
    policy: &BlockingPolicy,
) -> Vec<u8> {
    let blocking_ttl = policy.ttl;
    match action {
        DnsRewriteAction::Multiple(actions) => {
            let mut response = build_ip_response(query, question, 0, None, None, 0);
            let mut count = 0_u16;
            for action in actions.iter() {
                let part = build_dnsrewrite_response(query, question, action, policy);
                if part[3] & 0x0f != 0 {
                    return part;
                }
                let answers = read_u16(&part, 6).unwrap_or(0);
                if answers == 0 {
                    continue;
                }
                let records = &part[question.question_end..];
                if response.len() + records.len() > MAX_DNS_PACKET_SIZE {
                    return build_ip_response(query, question, RCODE_SERVFAIL, None, None, 0);
                }
                let Some(next) = count.checked_add(answers) else {
                    return build_ip_response(query, question, RCODE_SERVFAIL, None, None, 0);
                };
                count = next;
                response.extend_from_slice(records);
            }
            response[6..8].copy_from_slice(&count.to_be_bytes());
            response
        }
        DnsRewriteAction::RCode(RCODE_NXDOMAIN) => {
            build_nxdomain_response(query, question, blocking_ttl)
        }
        DnsRewriteAction::RCode(rcode) => build_ip_response(query, question, *rcode, None, None, 0),
        DnsRewriteAction::Address(IpAddr::V4(addr)) if question.qtype == TYPE_ANY => {
            build_record_response(query, question, TYPE_A, &addr.octets())
        }
        DnsRewriteAction::Address(IpAddr::V6(addr)) if question.qtype == TYPE_ANY => {
            build_record_response(query, question, TYPE_AAAA, &addr.octets())
        }
        DnsRewriteAction::Address(IpAddr::V4(addr)) => build_ip_response(
            query,
            question,
            RCODE_NOERROR,
            Some(*addr),
            None,
            REWRITE_RESPONSE_TTL,
        ),
        DnsRewriteAction::Address(IpAddr::V6(addr)) => build_ip_response(
            query,
            question,
            RCODE_NOERROR,
            None,
            Some(*addr),
            REWRITE_RESPONSE_TTL,
        ),
        DnsRewriteAction::Cname(target) => build_cname_response(query, question, target),
        DnsRewriteAction::Record { rtype, value } => {
            if question.qtype != *rtype && question.qtype != TYPE_ANY {
                return build_ip_response(query, question, 0, None, None, 0);
            }
            match encode_rewrite_rdata(*rtype, value, question.qtype) {
                Some(rdata) => build_record_response(query, question, *rtype, &rdata),
                // 无法编码的配置返回 SERVFAIL，避免将错误伪装为不存在记录。
                None => build_ip_response(query, question, RCODE_SERVFAIL, None, None, 0),
            }
        }
    }
}

/// 把域名编码成 DNS 线格式的 label 序列。
pub(crate) fn encode_dns_name(name: &str) -> Option<Vec<u8>> {
    if name == "." {
        return Some(vec![0]);
    }
    let name = name.trim_end_matches('.');
    if name.is_empty() || name.len() > 253 {
        return None;
    }
    let mut encoded = Vec::with_capacity(name.len() + 2);
    for label in name.split('.') {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        encoded.push(label.len() as u8);
        encoded.extend_from_slice(label.as_bytes());
    }
    encoded.push(0);
    Some(encoded)
}

pub(crate) fn encode_rewrite_rdata(rtype: u16, value: &str, qtype: u16) -> Option<Vec<u8>> {
    if qtype != rtype && qtype != TYPE_ANY {
        return None;
    }
    match rtype {
        TYPE_TXT => {
            // TXT rdata 是若干 character-string，每段最长 255 字节。
            let bytes = value.as_bytes();
            if bytes.len() + bytes.len().div_ceil(255) > usize::from(u16::MAX) {
                return None;
            }
            let mut rdata = Vec::with_capacity(bytes.len() + bytes.len() / 255 + 1);
            for chunk in bytes.chunks(255) {
                rdata.push(chunk.len() as u8);
                rdata.extend_from_slice(chunk);
            }
            Some(rdata)
        }
        TYPE_PTR => encode_dns_name(value),
        TYPE_MX => {
            let (preference, exchange) = value.split_once(char::is_whitespace)?;
            let preference = preference.trim().parse::<u16>().ok()?;
            let mut rdata = preference.to_be_bytes().to_vec();
            rdata.extend_from_slice(&encode_dns_name(exchange.trim())?);
            Some(rdata)
        }
        TYPE_SRV => {
            let mut parts = value.split_whitespace();
            let priority = parts.next()?.parse::<u16>().ok()?;
            let weight = parts.next()?.parse::<u16>().ok()?;
            let port = parts.next()?.parse::<u16>().ok()?;
            let target = parts.next()?;
            if parts.next().is_some() {
                return None;
            }
            let mut rdata = Vec::with_capacity(target.len() + 8);
            rdata.extend_from_slice(&priority.to_be_bytes());
            rdata.extend_from_slice(&weight.to_be_bytes());
            rdata.extend_from_slice(&port.to_be_bytes());
            rdata.extend_from_slice(&encode_dns_name(target)?);
            Some(rdata)
        }
        _ => None,
    }
}

fn build_record_response(query: &[u8], question: &Question, rtype: u16, rdata: &[u8]) -> Vec<u8> {
    if rdata.len() > usize::from(u16::MAX)
        || question.question_end + 12 + rdata.len() > MAX_DNS_PACKET_SIZE
    {
        return build_ip_response(query, question, RCODE_SERVFAIL, None, None, 0);
    }
    let mut response = Vec::with_capacity(question.question_end + rdata.len() + 16);
    response.extend_from_slice(&query[0..2]);
    response.push(0x80 | (query[2] & 0x01));
    response.push(0x80 | RCODE_NOERROR);
    write_u16(&mut response, 1);
    write_u16(&mut response, 1);
    write_u16(&mut response, 0);
    write_u16(&mut response, 0);
    response.extend_from_slice(&query[DNS_HEADER_LEN..question.question_end]);
    response.extend_from_slice(&[0xC0, 0x0C]);
    write_u16(&mut response, rtype);
    write_u16(&mut response, question.qclass);
    response.extend_from_slice(&REWRITE_RESPONSE_TTL.to_be_bytes());
    write_u16(&mut response, rdata.len() as u16);
    response.extend_from_slice(rdata);
    response
}

fn build_ip_response(
    query: &[u8],
    question: &Question,
    rcode: u8,
    ipv4: Option<Ipv4Addr>,
    ipv6: Option<Ipv6Addr>,
    ttl: u32,
) -> Vec<u8> {
    let answer_ip = if rcode == RCODE_NOERROR {
        match question.qtype {
            TYPE_A => ipv4.map(|addr| addr.octets().to_vec()),
            TYPE_AAAA => ipv6.map(|addr| addr.octets().to_vec()),
            _ => None,
        }
    } else {
        None
    };
    let answer_count = if answer_ip.is_some() { 1_u16 } else { 0_u16 };
    let mut response = Vec::with_capacity(question.question_end + 32);

    response.extend_from_slice(&query[0..2]);
    response.push(0x80 | (query[2] & 0x01));
    response.push(0x80 | (rcode & 0x0f));
    write_u16(&mut response, 1);
    write_u16(&mut response, answer_count);
    write_u16(&mut response, 0);
    write_u16(&mut response, 0);
    response.extend_from_slice(&query[DNS_HEADER_LEN..question.question_end]);

    if let Some(ip_bytes) = answer_ip {
        response.extend_from_slice(&[0xC0, 0x0C]);
        write_u16(&mut response, question.qtype);
        write_u16(&mut response, question.qclass);
        response.extend_from_slice(&ttl.to_be_bytes());
        write_u16(&mut response, ip_bytes.len() as u16);
        response.extend_from_slice(&ip_bytes);
    }

    response
}

pub(crate) fn validate_response_for_query(query: &[u8], response: &[u8]) -> Result<(), String> {
    if query.len() < DNS_HEADER_LEN || response.len() < DNS_HEADER_LEN {
        return Err("DNS 响应长度不足".into());
    }
    if query[0..2] != response[0..2] {
        return Err("DNS 响应 transaction ID 与请求不匹配".into());
    }
    if response[2] & 0x80 == 0 {
        return Err("上游返回的 DNS 包不是响应".into());
    }

    let query_question = parse_question(query)?;
    let response_question = parse_question(response)?;
    if query_question.domain != response_question.domain
        || query_question.qtype != response_question.qtype
        || query_question.qclass != response_question.qclass
    {
        return Err("DNS 响应 question 与请求不匹配".into());
    }

    Ok(())
}

pub(crate) fn response_is_truncated(packet: &[u8]) -> bool {
    packet.get(2).is_some_and(|flags| flags & 0b0000_0010 != 0)
}

pub(crate) fn summarize_response(packet: &[u8]) -> Option<DnsResponseSummary> {
    if packet.len() < DNS_HEADER_LEN || packet[2] & 0x80 == 0 {
        return None;
    }

    let question_count = read_u16(packet, 4)?;
    let answer_count = read_u16(packet, 6)?;
    let mut offset = DNS_HEADER_LEN;
    for _ in 0..question_count {
        offset = skip_dns_name(packet, offset)?.checked_add(4)?;
        if offset > packet.len() {
            return None;
        }
    }

    let mut answers =
        Vec::with_capacity(usize::from(answer_count).min(MAX_LOGGED_RESPONSE_ANSWERS));
    for _ in 0..answer_count.min(MAX_LOGGED_RESPONSE_ANSWERS as u16) {
        let record = read_dns_record(packet, offset)?;
        answers.push(DnsResponseAnswer {
            record_type: record.record_type,
            value: limit_response_value(format_response_record_value(packet, &record)),
            ttl: record.ttl,
        });
        offset = record.next_offset;
    }

    Some(DnsResponseSummary {
        code: packet[3] & 0x0f,
        answer_count,
        answers,
        truncated: response_is_truncated(packet),
    })
}

fn format_response_record_value(packet: &[u8], record: &DnsRecordHeader) -> String {
    let data = &packet[record.data_offset..record.next_offset];
    match (record.record_type, data.len()) {
        (TYPE_A, 4) => Ipv4Addr::new(data[0], data[1], data[2], data[3]).to_string(),
        (TYPE_AAAA, 16) => {
            let mut octets = [0_u8; 16];
            octets.copy_from_slice(data);
            Ipv6Addr::from(octets).to_string()
        }
        (2 | 5 | 12, _) => decode_dns_name(packet, record.data_offset)
            .map(|(name, _)| display_dns_name(name))
            .unwrap_or_else(|| format_hex_value(data)),
        (15, _) if data.len() >= 3 => {
            let preference = read_u16(packet, record.data_offset).unwrap_or_default();
            let exchange = decode_dns_name(packet, record.data_offset + 2)
                .map(|(name, _)| display_dns_name(name))
                .unwrap_or_else(|| format_hex_value(&data[2..]));
            format!("{preference} {exchange}")
        }
        (16, _) => format_txt_value(data),
        (33, _) if data.len() >= 7 => {
            let priority = read_u16(packet, record.data_offset).unwrap_or_default();
            let weight = read_u16(packet, record.data_offset + 2).unwrap_or_default();
            let port = read_u16(packet, record.data_offset + 4).unwrap_or_default();
            let target = decode_dns_name(packet, record.data_offset + 6)
                .map(|(name, _)| display_dns_name(name))
                .unwrap_or_else(|| format_hex_value(&data[6..]));
            format!("{priority} {weight} {port} {target}")
        }
        (TYPE_SVCB | TYPE_HTTPS, _) => {
            use hickory_net::proto::{
                rr::{RData, RecordType},
                serialize::binary::{BinDecoder, Restrict},
            };
            RData::read(
                &mut BinDecoder::new(data),
                RecordType::from(record.record_type),
                Restrict::new(data.len() as u16),
            )
            .map(|record| record.to_string())
            .unwrap_or_else(|_| format_hex_value(data))
        }
        (TYPE_SOA, _) => format_soa_value(packet, record).unwrap_or_else(|| format_hex_value(data)),
        (257, _) if data.len() >= 2 => format_caa_value(data),
        _ => format_hex_value(data),
    }
}

fn format_soa_value(packet: &[u8], record: &DnsRecordHeader) -> Option<String> {
    let (primary, after_primary) = decode_dns_name(packet, record.data_offset)?;
    let (responsible, after_responsible) = decode_dns_name(packet, after_primary)?;
    if after_responsible.checked_add(20)? > record.next_offset {
        return None;
    }

    let serial = read_u32(packet, after_responsible)?;
    let refresh = read_u32(packet, after_responsible + 4)?;
    let retry = read_u32(packet, after_responsible + 8)?;
    let expire = read_u32(packet, after_responsible + 12)?;
    let minimum = read_u32(packet, after_responsible + 16)?;
    Some(format!(
        "{} {} {serial} {refresh} {retry} {expire} {minimum}",
        display_dns_name(primary),
        display_dns_name(responsible)
    ))
}

fn format_txt_value(data: &[u8]) -> String {
    let mut offset = 0;
    let mut values = Vec::new();
    while offset < data.len() {
        let length = usize::from(data[offset]);
        offset += 1;
        let Some(end) = offset.checked_add(length) else {
            return format_hex_value(data);
        };
        let Some(value) = data.get(offset..end) else {
            return format_hex_value(data);
        };
        values.push(format!("{:?}", String::from_utf8_lossy(value)));
        offset = end;
    }
    values.join(" ")
}

fn format_caa_value(data: &[u8]) -> String {
    let tag_length = usize::from(data[1]);
    let Some(tag_end) = 2_usize.checked_add(tag_length) else {
        return format_hex_value(data);
    };
    let Some(tag) = data.get(2..tag_end) else {
        return format_hex_value(data);
    };
    let value = data.get(tag_end..).unwrap_or_default();
    format!(
        "{} {} {:?}",
        data[0],
        String::from_utf8_lossy(tag),
        String::from_utf8_lossy(value)
    )
}

fn decode_dns_name(packet: &[u8], offset: usize) -> Option<(String, usize)> {
    let mut cursor = offset;
    let mut next_offset = None;
    let mut labels = Vec::new();

    for _ in 0..=packet.len() {
        let length = usize::from(*packet.get(cursor)?);
        if length == 0 {
            return Some((labels.join("."), next_offset.unwrap_or(cursor + 1)));
        }
        if length & 0b1100_0000 == 0b1100_0000 {
            let next = usize::from(*packet.get(cursor + 1)?);
            let pointer = ((length & 0b0011_1111) << 8) | next;
            next_offset.get_or_insert(cursor + 2);
            cursor = pointer;
            continue;
        }
        if length & 0b1100_0000 != 0 {
            return None;
        }

        let label_start = cursor.checked_add(1)?;
        let label_end = label_start.checked_add(length)?;
        let label = packet.get(label_start..label_end)?;
        labels.push(String::from_utf8_lossy(label).into_owned());
        cursor = label_end;
    }

    None
}

fn display_dns_name(name: String) -> String {
    if name.is_empty() { ".".into() } else { name }
}

fn format_hex_value(data: &[u8]) -> String {
    const MAX_HEX_BYTES: usize = 48;

    let mut value = String::with_capacity(data.len().min(MAX_HEX_BYTES) * 2);
    for byte in data.iter().take(MAX_HEX_BYTES) {
        let _ = write!(value, "{byte:02X}");
    }
    if data.len() > MAX_HEX_BYTES {
        let _ = write!(value, "…（另有 {} 字节）", data.len() - MAX_HEX_BYTES);
    }
    value
}

fn limit_response_value(value: String) -> String {
    if value.chars().count() <= MAX_LOGGED_RESPONSE_VALUE_CHARS {
        return value;
    }

    let mut limited = value
        .chars()
        .take(MAX_LOGGED_RESPONSE_VALUE_CHARS - 1)
        .collect::<String>();
    limited.push('…');
    limited
}

pub(crate) fn extract_response_ips(packet: &[u8]) -> Vec<IpAddr> {
    if packet.len() < DNS_HEADER_LEN {
        return Vec::new();
    }

    let question_count = read_u16(packet, 4).unwrap_or(0);
    let answer_count = read_u16(packet, 6).unwrap_or(0);
    let mut offset = DNS_HEADER_LEN;

    for _ in 0..question_count {
        let Some(next_offset) = skip_dns_name(packet, offset) else {
            return Vec::new();
        };
        offset = next_offset.saturating_add(4);
        if offset > packet.len() {
            return Vec::new();
        }
    }

    let mut ips = Vec::new();
    for _ in 0..answer_count {
        let Some(next_offset) = skip_dns_name(packet, offset) else {
            break;
        };
        offset = next_offset;
        if offset + 10 > packet.len() {
            break;
        }

        let record_type = read_u16(packet, offset).unwrap_or_default();
        let record_class = read_u16(packet, offset + 2).unwrap_or_default();
        let data_len = read_u16(packet, offset + 8).unwrap_or_default() as usize;
        let data_offset = offset + 10;
        let data_end = data_offset.saturating_add(data_len);
        if data_end > packet.len() {
            break;
        }

        if record_class == 1 && record_type == TYPE_A && data_len == 4 {
            ips.push(IpAddr::V4(Ipv4Addr::new(
                packet[data_offset],
                packet[data_offset + 1],
                packet[data_offset + 2],
                packet[data_offset + 3],
            )));
        }

        if record_class == 1 && record_type == TYPE_AAAA && data_len == 16 {
            let mut octets = [0_u8; 16];
            octets.copy_from_slice(&packet[data_offset..data_end]);
            ips.push(IpAddr::V6(Ipv6Addr::from(octets)));
        }

        offset = data_end;
    }

    ips
}

#[derive(Default)]
pub(crate) struct ResponseSecurityData {
    pub(crate) addresses: Vec<IpAddr>,
    pub(crate) cname_targets: Vec<String>,
}

/// 读取响应各 section 中会影响客户端后续连接目标的记录。
/// malformed 响应返回 None，由上游校验和缓存策略继续按原路径处理。
pub(crate) fn response_security_data(packet: &[u8]) -> Option<ResponseSecurityData> {
    if packet.len() < DNS_HEADER_LEN || packet[2] & 0x80 == 0 {
        return None;
    }

    let question_count = read_u16(packet, 4)?;
    let record_count = usize::from(read_u16(packet, 6)?)
        .saturating_add(usize::from(read_u16(packet, 8)?))
        .saturating_add(usize::from(read_u16(packet, 10)?));
    let mut offset = DNS_HEADER_LEN;
    for _ in 0..question_count {
        offset = skip_dns_name(packet, offset)?.checked_add(4)?;
        if offset > packet.len() {
            return None;
        }
    }

    let mut result = ResponseSecurityData::default();
    for _ in 0..record_count {
        let record = read_dns_record(packet, offset)?;
        if record.record_class == 1 {
            match (record.record_type, record.data_len) {
                (TYPE_A, 4) => result.addresses.push(IpAddr::V4(Ipv4Addr::new(
                    packet[record.data_offset],
                    packet[record.data_offset + 1],
                    packet[record.data_offset + 2],
                    packet[record.data_offset + 3],
                ))),
                (TYPE_AAAA, 16) => {
                    let mut octets = [0_u8; 16];
                    octets.copy_from_slice(&packet[record.data_offset..record.next_offset]);
                    result.addresses.push(IpAddr::V6(Ipv6Addr::from(octets)));
                }
                (TYPE_CNAME, _) => {
                    let (target, next_offset) = decode_dns_name(packet, record.data_offset)?;
                    if next_offset != record.next_offset {
                        return None;
                    }
                    let target = target.trim_end_matches('.').to_ascii_lowercase();
                    if !target.is_empty() {
                        result.cname_targets.push(target);
                    }
                }
                (TYPE_SVCB | TYPE_HTTPS, _) => {
                    append_svcb_ip_hints(packet, &record, &mut result.addresses)?;
                }
                _ => {}
            }
        }
        offset = record.next_offset;
    }
    Some(result)
}

fn append_svcb_ip_hints(
    packet: &[u8],
    record: &DnsRecordHeader,
    addresses: &mut Vec<IpAddr>,
) -> Option<()> {
    let target_offset = record.data_offset.checked_add(2)?;
    let (_, mut offset) = decode_dns_name(packet, target_offset)?;
    if offset > record.next_offset {
        return None;
    }

    while offset < record.next_offset {
        let key = read_u16(packet, offset)?;
        let length = usize::from(read_u16(packet, offset.checked_add(2)?)?);
        let value_offset = offset.checked_add(4)?;
        let value_end = value_offset.checked_add(length)?;
        if value_end > record.next_offset {
            return None;
        }
        let value = packet.get(value_offset..value_end)?;
        match key {
            4 if value.len() % 4 == 0 => {
                for octets in value.as_chunks::<4>().0 {
                    addresses.push(IpAddr::V4(Ipv4Addr::from(*octets)));
                }
            }
            6 if value.len() % 16 == 0 => {
                for octets in value.as_chunks::<16>().0 {
                    addresses.push(IpAddr::V6(Ipv6Addr::from(*octets)));
                }
            }
            _ => {}
        }
        offset = value_end;
    }
    Some(())
}

pub(crate) fn response_cache_ttl(packet: &[u8]) -> Option<u32> {
    if packet.len() < DNS_HEADER_LEN {
        return None;
    }

    let rcode = packet[3] & 0x0f;
    let question_count = read_u16(packet, 4)?;
    if question_count != 1 {
        return None;
    }
    let answer_count = read_u16(packet, 6)?;
    let authority_count = read_u16(packet, 8)?;
    let additional_count = read_u16(packet, 10)?;

    let mut offset = DNS_HEADER_LEN;
    for _ in 0..question_count {
        let next_offset = skip_dns_name(packet, offset)?;
        if next_offset + 4 > packet.len() {
            return None;
        }
        offset = next_offset;
    }
    let question_type = read_u16(packet, offset)?;
    offset = offset.checked_add(4)?;
    if offset > packet.len() {
        return None;
    }

    let mut min_ttl = None;
    let mut has_answer = false;
    let mut has_ip_answer = false;
    for _ in 0..answer_count {
        let record = read_dns_record(packet, offset)?;
        if record.record_type != TYPE_OPT {
            has_answer = true;
            min_ttl = Some(min_ttl.map_or(record.ttl, |current: u32| current.min(record.ttl)));
        }
        if record.record_class == 1 && matches!(record.record_type, TYPE_A | TYPE_AAAA) {
            has_ip_answer = true;
        }
        offset = record.next_offset;
    }

    let mut has_soa_authority = false;
    let mut has_ns_authority = false;
    for _ in 0..authority_count {
        let record = read_dns_record(packet, offset)?;
        if record.record_type != TYPE_OPT {
            min_ttl = Some(min_ttl.map_or(record.ttl, |current: u32| current.min(record.ttl)));
        }
        match record.record_type {
            TYPE_SOA => has_soa_authority = true,
            TYPE_NS => has_ns_authority = true,
            _ => {}
        }
        offset = record.next_offset;
    }

    for _ in 0..additional_count {
        let record = read_dns_record(packet, offset)?;
        if record.record_type != TYPE_OPT {
            min_ttl = Some(min_ttl.map_or(record.ttl, |current: u32| current.min(record.ttl)));
        }
        offset = record.next_offset;
    }

    let authoritative_negative = has_soa_authority && !has_ns_authority;
    let cacheable = match rcode {
        RCODE_NOERROR => {
            if has_answer {
                !matches!(question_type, TYPE_A | TYPE_AAAA) || has_ip_answer
            } else {
                authoritative_negative
            }
        }
        RCODE_NXDOMAIN => authoritative_negative,
        _ => false,
    };
    if !cacheable {
        return None;
    }

    min_ttl
}

struct DnsRecordHeader {
    record_type: u16,
    record_class: u16,
    ttl: u32,
    data_offset: usize,
    data_len: usize,
    next_offset: usize,
}

fn read_dns_record(packet: &[u8], offset: usize) -> Option<DnsRecordHeader> {
    let header_offset = skip_dns_name(packet, offset)?;
    if header_offset + 10 > packet.len() {
        return None;
    }

    let record_type = read_u16(packet, header_offset)?;
    let record_class = read_u16(packet, header_offset + 2)?;
    let ttl = read_u32(packet, header_offset + 4)?;
    let data_len = read_u16(packet, header_offset + 8)? as usize;
    let next_offset = header_offset.checked_add(10)?.checked_add(data_len)?;
    if next_offset > packet.len() {
        return None;
    }

    Some(DnsRecordHeader {
        record_type,
        record_class,
        ttl,
        data_offset: header_offset + 10,
        data_len,
        next_offset,
    })
}

#[cfg(test)]
pub(crate) fn response_min_record_ttl(packet: &[u8]) -> Option<u32> {
    response_cache_ttl(packet)
}

/// 判断 OPT 记录里的选项是否可以在移除 OPT 后安全复用应答。
/// 未知选项一律按"会影响"处理——宁可少缓存，也不能返回错的应答。
fn edns_options_are_cache_safe(packet: &[u8], data_offset: usize, data_len: usize) -> bool {
    let Some(mut rest) = packet.get(data_offset..data_offset.saturating_add(data_len)) else {
        return false;
    };

    while !rest.is_empty() {
        if rest.len() < 4 {
            return false;
        }
        let code = u16::from_be_bytes([rest[0], rest[1]]);
        let option_len = usize::from(u16::from_be_bytes([rest[2], rest[3]]));
        let Some(next) = rest.get(4usize.saturating_add(option_len)..) else {
            return false;
        };
        if !matches!(code, EDNS_OPTION_TCP_KEEPALIVE | EDNS_OPTION_PADDING) {
            return false;
        }
        rest = next;
    }

    true
}

/// 入缓存前移除 OPT，让缓存条目不保存逐事务的 EDNS 伪记录。
/// 命中时会按当前查询重新生成一个空 OPT；Cookie 查询本身不会进入缓存。
/// 返回 false 表示无法保证条目与客户端无关，调用方应放弃缓存。
pub(crate) fn normalize_cached_response(response: &mut Vec<u8>) -> bool {
    let Ok(question) = parse_question(response) else {
        return false;
    };
    let (Some(answer_count), Some(authority_count), Some(additional_count)) = (
        read_u16(response, 6),
        read_u16(response, 8),
        read_u16(response, 10),
    ) else {
        return false;
    };
    if additional_count == 0 {
        return true;
    }

    let mut offset = question.question_end;
    for _ in 0..answer_count.saturating_add(authority_count) {
        let Some(record) = read_dns_record(response, offset) else {
            return false;
        };
        offset = record.next_offset;
    }

    for _ in 0..additional_count {
        let record_offset = offset;
        let Some(record) = read_dns_record(response, offset) else {
            return false;
        };
        if record.record_type == TYPE_OPT {
            // OPT 之后还有记录时不做原地裁剪：后续记录可能带压缩指针，位移会破坏它们。
            if record.next_offset != response.len() {
                return false;
            }
            response[10..12].copy_from_slice(&(additional_count - 1).to_be_bytes());
            response.truncate(record_offset);
            return true;
        }
        offset = record.next_offset;
    }

    true
}

pub(crate) fn prepare_cached_response(
    cached_response: &[u8],
    query: &[u8],
    ttl: u32,
) -> Option<Vec<u8>> {
    let parsed_query = parse_query(query).ok()?;
    let mut response = prepare_response_for_query(cached_response, query)?;
    rewrite_response_ttls(&mut response, ttl)?;
    if let Some(udp_size) = parsed_query.edns_udp_size {
        append_empty_opt(&mut response, udp_size, parsed_query.dnssec_ok)?;
    }
    Some(response)
}

fn append_empty_opt(response: &mut Vec<u8>, udp_size: u16, dnssec_ok: bool) -> Option<()> {
    const EMPTY_OPT_LEN: usize = 11;
    if response.len().checked_add(EMPTY_OPT_LEN)? > MAX_DNS_PACKET_SIZE {
        return None;
    }
    let additional_count = read_u16(response, 10)?.checked_add(1)?;
    response[10..12].copy_from_slice(&additional_count.to_be_bytes());
    response.push(0);
    response.extend_from_slice(&TYPE_OPT.to_be_bytes());
    response.extend_from_slice(&udp_size.to_be_bytes());
    response.extend_from_slice(&if dnssec_ok { 0x0000_8000_u32 } else { 0 }.to_be_bytes());
    response.extend_from_slice(&0_u16.to_be_bytes());
    Some(())
}

pub(crate) fn prepare_response_for_query(response: &[u8], query: &[u8]) -> Option<Vec<u8>> {
    let response_question = parse_question(response).ok()?;
    let query_question = parse_question(query).ok()?;
    if response_question.domain != query_question.domain
        || response_question.qtype != query_question.qtype
        || response_question.qclass != query_question.qclass
        || response_question.question_end != query_question.question_end
    {
        return None;
    }

    let mut prepared = response.to_vec();
    prepared[0..2].copy_from_slice(&query[0..2]);
    prepared[DNS_HEADER_LEN..response_question.question_end]
        .copy_from_slice(&query[DNS_HEADER_LEN..query_question.question_end]);
    Some(prepared)
}

pub(crate) fn udp_payload_size(query: &[u8]) -> usize {
    parse_query(query)
        .ok()
        .and_then(|parsed| parsed.edns_udp_size)
        .map_or(512, usize::from)
        .clamp(512, MAX_UDP_DNS_PAYLOAD)
}

pub(crate) fn truncate_response_for_udp(
    query: &[u8],
    response: &[u8],
    max_size: usize,
) -> Option<Vec<u8>> {
    if response.len() <= max_size {
        return Some(response.to_vec());
    }
    if response.len() < DNS_HEADER_LEN {
        return None;
    }

    let question = parse_question(query).ok()?;
    let mut truncated = Vec::with_capacity(question.question_end);
    truncated.extend_from_slice(query.get(0..2)?);
    truncated.push(response[2] | 0x02);
    truncated.push(response[3]);
    write_u16(&mut truncated, 1);
    write_u16(&mut truncated, 0);
    write_u16(&mut truncated, 0);
    write_u16(&mut truncated, 0);
    truncated.extend_from_slice(query.get(DNS_HEADER_LEN..question.question_end)?);
    (truncated.len() <= max_size).then_some(truncated)
}

fn rewrite_response_ttls(packet: &mut [u8], ttl: u32) -> Option<()> {
    if packet.len() < DNS_HEADER_LEN {
        return None;
    }

    let question_count = read_u16(packet, 4).unwrap_or(0);
    let answer_count = read_u16(packet, 6).unwrap_or(0);
    let authority_count = read_u16(packet, 8).unwrap_or(0);
    let additional_count = read_u16(packet, 10).unwrap_or(0);
    let mut offset = DNS_HEADER_LEN;

    for _ in 0..question_count {
        let next_offset = skip_dns_name(packet, offset)?;
        offset = next_offset.checked_add(4)?;
        if offset > packet.len() {
            return None;
        }
    }

    for _ in 0..answer_count
        .saturating_add(authority_count)
        .saturating_add(additional_count)
    {
        let next_offset = skip_dns_name(packet, offset)?;
        offset = next_offset;
        if offset + 10 > packet.len() {
            return None;
        }

        let record_type = read_u16(packet, offset)?;
        if record_type != TYPE_OPT {
            write_u32_at(packet, offset + 4, ttl)?;
        }
        let data_len = read_u16(packet, offset + 8)? as usize;
        offset = offset.checked_add(10)?.checked_add(data_len)?;
        if offset > packet.len() {
            return None;
        }
    }

    Some(())
}

fn skip_dns_name(packet: &[u8], mut offset: usize) -> Option<usize> {
    loop {
        let length = *packet.get(offset)? as usize;
        offset += 1;

        if length == 0 {
            return Some(offset);
        }

        if length & 0b1100_0000 == 0b1100_0000 {
            packet.get(offset)?;
            return Some(offset + 1);
        }

        if length & 0b1100_0000 != 0 {
            return None;
        }

        offset = offset.checked_add(length)?;
        if offset > packet.len() {
            return None;
        }
    }
}

pub(crate) fn read_u16(bytes: &[u8], offset: usize) -> Option<u16> {
    let first = *bytes.get(offset)?;
    let second = *bytes.get(offset + 1)?;
    Some(u16::from_be_bytes([first, second]))
}

fn write_u16(target: &mut Vec<u8>, value: u16) {
    target.extend_from_slice(&value.to_be_bytes());
}

fn read_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    let first = *bytes.get(offset)?;
    let second = *bytes.get(offset + 1)?;
    let third = *bytes.get(offset + 2)?;
    let fourth = *bytes.get(offset + 3)?;
    Some(u32::from_be_bytes([first, second, third, fourth]))
}

fn write_u32_at(target: &mut [u8], offset: usize, value: u32) -> Option<()> {
    let bytes = value.to_be_bytes();
    target.get_mut(offset..offset + 4)?.copy_from_slice(&bytes);
    Some(())
}

#[cfg(test)]
mod service_binding_tests {
    use super::*;
    #[test]
    fn diagnostic_https_and_svcb_answers_show_service_priority_target_and_port() {
        for qtype in [TYPE_SVCB, TYPE_HTTPS] {
            let packet = crate::dns::diagnostics::build_query("svc.example", qtype).unwrap();
            let q = parse_query(&packet).unwrap().question;
            let answer = build_record_response(&packet, &q, qtype, &[0, 1, 0, 0, 3, 0, 2, 1, 187]);
            assert_eq!(
                summarize_response(&answer).unwrap().answers[0].value,
                "1 . port=443"
            );
        }
    }
}
