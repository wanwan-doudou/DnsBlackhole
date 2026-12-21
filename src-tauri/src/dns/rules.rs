use std::{
    borrow::Cow,
    collections::{HashMap, HashSet},
    net::IpAddr,
    sync::Arc,
};

use serde::{Deserialize, Deserializer, Serialize, Serializer};

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleSummary {
    pub block_rules: usize,
    pub allow_rules: usize,
    pub ignored_rules: usize,
    pub ignored_comment_rules: usize,
    pub ignored_regex_rules: usize,
    pub ignored_unsupported_rules: usize,
    pub ignored_invalid_rules: usize,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleAnalysis {
    pub summary: RuleSummary,
    pub disabled_rules: usize,
    pub diagnostics: Vec<RuleLineDiagnostic>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleLineDiagnostic {
    pub line: usize,
    pub severity: String,
    pub reason: String,
    pub message: String,
}

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct CompiledRules {
    blocks: RuleSet,
    allows: RuleSet,
    /// 清单名称表：规则条目里只存索引，避免几百万条规则各克隆一份清单名
    sources: Vec<Box<str>>,
    summary: RuleSummary,
    has_dnsrewrites: bool,
    has_important_blocks: bool,
    has_important_allows: bool,
    /// 本次编译收集到的 badfilter 禁用目标。增量合并自定义规则时要继续尊重它，
    /// 否则被清单 badfilter 禁掉的规则会从自定义规则那边重新生效。
    disabled: HashSet<Box<str>>,
    /// 自定义规则只保存很小的增量层，并共享只读的远程清单索引。
    /// 纯清单缓存落盘时该字段始终为空，不改变 postcard 格式。
    #[serde(skip)]
    base: Option<Arc<CompiledRules>>,
}

/// 紧凑的规范规则哈希表：所有域名拼接进单块连续字节池 `arena`，
/// 每个槽位仅占 8 字节（4B 偏移 + 1B 长度 + 1B 形态 + 2B 来源索引），
/// 消除数百万次 `Box<str>` 零散堆分配并避免 2 的幂过度扩容。
#[derive(Clone, Default, Serialize, Deserialize)]
struct CompactSimpleMap {
    #[serde(with = "chunked_bytes")]
    arena: Box<[u8]>,
    #[serde(with = "compact_slots_bytes")]
    slots: Box<[CompactSimpleSlot]>,
    len: usize,
}

#[derive(Clone, Copy, Default)]
struct CompactSimpleSlot {
    offset: u32,
    /// 0 表示空槽；有效域名长度在 1..=255 之间。
    len: u8,
    /// `SimpleKind` 编码（0..=5）；构造期 `PROMOTED_KIND` 表示该域名已升级至 complex。
    kind: u8,
    source_id: u16,
}

const PROMOTED_KIND: u8 = u8::MAX;
const SERIALIZE_CHUNK_BYTES: usize = 256 * 1024;
const MAX_DESERIALIZE_ARENA_BYTES: usize = 512 * 1024 * 1024;
const MAX_DESERIALIZE_SLOTS: usize = 64 * 1024 * 1024;

#[derive(Clone, Default, Serialize, Deserialize)]
struct RuleSet {
    simple_exact: CompactSimpleMap,
    simple_suffix: CompactSimpleMap,
    complex_exact: HashMap<Box<str>, Box<[ComplexRule]>>,
    complex_suffix: HashMap<Box<str>, Box<[ComplexRule]>>,
}

#[derive(Clone, Copy)]
struct SimpleRule {
    source_id: u16,
    kind: SimpleKind,
}

/// 能够由域名逐字节重建规则原文的规范形态
#[derive(Clone, Copy)]
enum SimpleKind {
    /// `||domain^`（允许规则为 `@@||domain^`）
    Suffix,
    /// `domain`（允许规则为 `@@domain`）
    ExactPlain,
    /// `0.0.0.0 domain`
    HostsZero4,
    /// `127.0.0.1 domain`
    HostsLocal4,
    /// `:: domain`
    HostsZero6,
    /// `::1 domain`
    HostsLocal6,
}

impl SimpleKind {
    fn to_u8(self) -> u8 {
        match self {
            Self::Suffix => 0,
            Self::ExactPlain => 1,
            Self::HostsZero4 => 2,
            Self::HostsLocal4 => 3,
            Self::HostsZero6 => 4,
            Self::HostsLocal6 => 5,
        }
    }

    fn from_u8(value: u8) -> Option<Self> {
        match value {
            0 => Some(Self::Suffix),
            1 => Some(Self::ExactPlain),
            2 => Some(Self::HostsZero4),
            3 => Some(Self::HostsLocal4),
            4 => Some(Self::HostsZero6),
            5 => Some(Self::HostsLocal6),
            _ => None,
        }
    }
}

#[inline]
fn hash_domain(bytes: &[u8]) -> u64 {
    const K: u64 = 0x517c_c1b7_2722_0a95;
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    let (chunks, remainder) = bytes.as_chunks::<8>();
    for &chunk in chunks {
        let word = u64::from_le_bytes(chunk);
        h = (h.rotate_left(5) ^ word).wrapping_mul(K);
    }
    for &byte in remainder {
        h = (h.rotate_left(5) ^ u64::from(byte)).wrapping_mul(K);
    }
    h ^= h >> 33;
    h = h.wrapping_mul(0xff51_afd7_ed55_8ccd);
    h ^= h >> 33;
    h = h.wrapping_mul(0xc4ce_b9fe_1a85_ec53);
    h ^ (h >> 33)
}

#[inline]
fn slot_index(hash: u64, capacity: usize) -> usize {
    // Lemire fast range reduction：无需 2 的幂对齐即可把 64 位哈希均匀映射到 [0, capacity)。
    ((u128::from(hash) * u128::from(capacity as u64)) >> 64) as usize
}

/// 分块序列化大字节数组，让 `postcard::from_io` 通过 `deserialize_byte_buf`
/// （走 `try_take_n_temp` 复用 1 MiB scratch 缓冲而非永久消耗它）分批顺序读取，
/// 避免单字段超过 scratch 上限且免去逐字节 varint 编解码开销。
mod chunked_bytes {
    use super::*;
    use serde::{
        de::{self, DeserializeSeed, SeqAccess, Visitor},
        ser::SerializeSeq,
    };

    struct BytesChunk<'a>(&'a [u8]);

    impl Serialize for BytesChunk<'_> {
        fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            serializer.serialize_bytes(self.0)
        }
    }

    struct AppendChunk<'a> {
        out: &'a mut Vec<u8>,
        total: usize,
    }

    impl<'de> DeserializeSeed<'de> for AppendChunk<'_> {
        type Value = ();

        fn deserialize<D: Deserializer<'de>>(
            self,
            deserializer: D,
        ) -> Result<Self::Value, D::Error> {
            struct ChunkVisitor<'a> {
                out: &'a mut Vec<u8>,
                total: usize,
            }
            impl Visitor<'_> for ChunkVisitor<'_> {
                type Value = ();

                fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                    formatter.write_str("a byte chunk")
                }

                fn visit_bytes<E: de::Error>(self, value: &[u8]) -> Result<Self::Value, E> {
                    if self.out.len().saturating_add(value.len()) > self.total {
                        return Err(de::Error::custom("arena chunk overflow"));
                    }
                    self.out.extend_from_slice(value);
                    Ok(())
                }

                fn visit_byte_buf<E: de::Error>(self, value: Vec<u8>) -> Result<Self::Value, E> {
                    self.visit_bytes(&value)
                }
            }
            // 必须使用 `deserialize_byte_buf`，让 postcard 走 `try_take_n_temp` 复用 scratch 缓冲。
            deserializer.deserialize_byte_buf(ChunkVisitor {
                out: self.out,
                total: self.total,
            })
        }
    }

    pub(super) fn serialize<S: Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
        let total = bytes.len() as u64;
        let chunks = bytes.chunks(SERIALIZE_CHUNK_BYTES);
        let mut seq = serializer.serialize_seq(Some(chunks.len() + 1))?;
        seq.serialize_element(&total)?;
        for chunk in chunks {
            seq.serialize_element(&BytesChunk(chunk))?;
        }
        seq.end()
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Box<[u8]>, D::Error> {
        struct ArenaVisitor;
        impl<'de> Visitor<'de> for ArenaVisitor {
            type Value = Box<[u8]>;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("chunked arena bytes")
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let total_u64: u64 = seq
                    .next_element()?
                    .ok_or_else(|| de::Error::invalid_length(0, &self))?;
                let total = usize::try_from(total_u64)
                    .map_err(|_| de::Error::custom("arena length overflow"))?;
                if total > MAX_DESERIALIZE_ARENA_BYTES {
                    return Err(de::Error::custom("arena exceeds maximum allowed size"));
                }
                let mut out = Vec::with_capacity(total);
                while seq
                    .next_element_seed(AppendChunk {
                        out: &mut out,
                        total,
                    })?
                    .is_some()
                {}
                if out.len() != total {
                    return Err(de::Error::custom("arena length mismatch"));
                }
                Ok(out.into_boxed_slice())
            }
        }
        deserializer.deserialize_seq(ArenaVisitor)
    }
}

mod compact_slots_bytes {
    use super::*;
    use serde::{
        de::{self, DeserializeSeed, SeqAccess, Visitor},
        ser::SerializeSeq,
    };

    const SLOTS_PER_CHUNK: usize = SERIALIZE_CHUNK_BYTES / 8;

    struct BytesChunk<'a>(&'a [u8]);

    impl Serialize for BytesChunk<'_> {
        fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            serializer.serialize_bytes(self.0)
        }
    }

    struct AppendSlotsChunk<'a> {
        out: &'a mut Vec<CompactSimpleSlot>,
        total: usize,
    }

    impl<'de> DeserializeSeed<'de> for AppendSlotsChunk<'_> {
        type Value = ();

        fn deserialize<D: Deserializer<'de>>(
            self,
            deserializer: D,
        ) -> Result<Self::Value, D::Error> {
            struct ChunkVisitor<'a> {
                out: &'a mut Vec<CompactSimpleSlot>,
                total: usize,
            }
            impl Visitor<'_> for ChunkVisitor<'_> {
                type Value = ();

                fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                    formatter.write_str("a compact slots byte chunk")
                }

                fn visit_bytes<E: de::Error>(self, bytes: &[u8]) -> Result<Self::Value, E> {
                    let (chunks, remainder) = bytes.as_chunks::<8>();
                    if !remainder.is_empty() {
                        return Err(de::Error::custom("slot chunk is not 8-byte aligned"));
                    }
                    if self.out.len().saturating_add(chunks.len()) > self.total {
                        return Err(de::Error::custom("slot chunk overflow"));
                    }
                    for raw in chunks {
                        self.out.push(CompactSimpleSlot {
                            offset: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
                            len: raw[4],
                            kind: raw[5],
                            source_id: u16::from_le_bytes([raw[6], raw[7]]),
                        });
                    }
                    Ok(())
                }

                fn visit_byte_buf<E: de::Error>(self, value: Vec<u8>) -> Result<Self::Value, E> {
                    self.visit_bytes(&value)
                }
            }
            // 必须使用 `deserialize_byte_buf`，让 postcard 走 `try_take_n_temp` 复用 scratch 缓冲。
            deserializer.deserialize_byte_buf(ChunkVisitor {
                out: self.out,
                total: self.total,
            })
        }
    }

    pub(super) fn serialize<S: Serializer>(
        slots: &[CompactSimpleSlot],
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        let total = slots.len() as u64;
        let chunks = slots.chunks(SLOTS_PER_CHUNK);
        let mut seq = serializer.serialize_seq(Some(chunks.len() + 1))?;
        seq.serialize_element(&total)?;
        let mut scratch = Vec::with_capacity(slots.len().min(SLOTS_PER_CHUNK) * 8);
        for chunk in chunks {
            scratch.clear();
            for slot in chunk {
                scratch.extend_from_slice(&slot.offset.to_le_bytes());
                scratch.push(slot.len);
                scratch.push(slot.kind);
                scratch.extend_from_slice(&slot.source_id.to_le_bytes());
            }
            seq.serialize_element(&BytesChunk(&scratch))?;
        }
        seq.end()
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Box<[CompactSimpleSlot]>, D::Error> {
        struct SlotsVisitor;
        impl<'de> Visitor<'de> for SlotsVisitor {
            type Value = Box<[CompactSimpleSlot]>;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("chunked compact slots")
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let total_u64: u64 = seq
                    .next_element()?
                    .ok_or_else(|| de::Error::invalid_length(0, &self))?;
                let total = usize::try_from(total_u64)
                    .map_err(|_| de::Error::custom("slot count overflow"))?;
                if total > MAX_DESERIALIZE_SLOTS {
                    return Err(de::Error::custom("slot count exceeds maximum allowed size"));
                }
                let mut out = Vec::with_capacity(total);
                while seq
                    .next_element_seed(AppendSlotsChunk {
                        out: &mut out,
                        total,
                    })?
                    .is_some()
                {}
                if out.len() != total {
                    return Err(de::Error::custom("slot count mismatch"));
                }
                Ok(out.into_boxed_slice())
            }
        }
        deserializer.deserialize_seq(SlotsVisitor)
    }
}

#[derive(Clone, Serialize, Deserialize)]
struct ComplexRule {
    raw: Box<str>,
    source_id: u16,
    rule_type: RuleType,
    important: bool,
    query_types: QueryTypes,
    denyallow: Box<[Box<str>]>,
    /// `$dnsrewrite=` 指定的自定义应答；为 None 时按全局拦截方式回应。
    dnsrewrite: Option<DnsRewriteAction>,
}

/// `$dnsrewrite` 修饰符解析结果。与 AdGuard 语法保持一致：
/// 短写法 `=1.2.3.4` / `=example.com` / `=NXDOMAIN`，
/// 完整写法 `=NOERROR;TXT;hello`。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum DnsRewriteAction {
    /// 直接返回指定 RCODE，不带任何 answer
    RCode(u8),
    /// A / AAAA 地址；查询类型不匹配时返回空 NOERROR
    Address(IpAddr),
    /// CNAME 目标域名
    Cname(Box<str>),
    /// 其它记录类型的文本值（TXT / MX / SRV / PTR ...）
    Record { rtype: u16, value: Box<str> },
    /// 查询时合并得到的记录集合，不写入编译缓存。
    Multiple(Box<[DnsRewriteAction]>),
}

#[derive(Clone, Default, PartialEq, Serialize, Deserialize)]
enum QueryTypes {
    #[default]
    Any,
    Include(Box<[u16]>),
    Exclude(Box<[u16]>),
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
enum RuleType {
    Exact,
    Suffix,
    Hosts,
}

#[derive(Debug, Clone)]
pub(crate) struct BlockMatch {
    pub(crate) rule: String,
    pub(crate) source: String,
    pub(crate) rule_type: String,
    pub(crate) important_overrode: bool,
    pub(crate) allowlist_rule: Option<String>,
    /// 命中规则自带的 `$dnsrewrite` 应答，优先于全局拦截方式。
    pub(crate) dnsrewrite: Option<DnsRewriteAction>,
}

/// 命中结果的只读视图：只有真正命中时才把规则原文物化成 String
struct MatchedRule<'a> {
    domain: &'a str,
    source_id: u16,
    rule_type: RuleType,
    raw: MatchedRaw<'a>,
    dnsrewrite: Option<&'a DnsRewriteAction>,
}

enum MatchedRaw<'a> {
    Stored(&'a str),
    Canonical(SimpleKind),
}

impl MatchedRule<'_> {
    fn raw_text(&self, is_allow: bool) -> String {
        match self.raw {
            MatchedRaw::Stored(raw) => raw.to_string(),
            MatchedRaw::Canonical(kind) => canonical_rule_text(kind, self.domain, is_allow),
        }
    }
}

impl DnsRewriteAction {
    /// 供诊断页展示的可读描述。
    pub(crate) fn describe(&self) -> String {
        match self {
            Self::Multiple(actions) => actions
                .iter()
                .map(Self::describe)
                .collect::<Vec<_>>()
                .join("；"),
            Self::RCode(0) => "返回空 NOERROR".to_string(),
            Self::RCode(2) => "返回 SERVFAIL".to_string(),
            Self::RCode(3) => "返回 NXDOMAIN".to_string(),
            Self::RCode(5) => "返回 REFUSED".to_string(),
            Self::RCode(other) => format!("返回 RCODE {other}"),
            Self::Address(address) => format!("重写为 {address}"),
            Self::Cname(target) => format!("重写为 CNAME {target}"),
            Self::Record { rtype, value } => {
                format!("重写为 {} 记录 {value}", query_type_name(*rtype))
            }
        }
    }
}

fn query_type_name(rtype: u16) -> &'static str {
    match rtype {
        TYPE_PTR_NUMBER => "PTR",
        TYPE_MX_NUMBER => "MX",
        TYPE_TXT_NUMBER => "TXT",
        TYPE_SRV_NUMBER => "SRV",
        _ => "自定义",
    }
}

const SOURCE_MARKER_PREFIX: &str = "! dnsblackhole-source:";
const DEFAULT_SOURCE: &str = "自定义规则";

/// 逐行扫描规则文本，统一处理来源标记与 badfilter 禁用行，
/// 保证 summarize 与 compile 对每一行的判定完全一致。
fn scan_rules<'a>(raw: &'a str, handle: impl FnMut(ScanEvent<'a>)) {
    let empty = HashSet::new();
    scan_rules_with_disabled(raw, &empty, handle);
}

/// extra_disabled 承载另一段规则里的 badfilter 目标，用于把自定义规则增量合并进
/// 已编译的清单结果时仍然尊重清单的禁用。返回本段自己收集到的禁用目标。
fn scan_rules_with_disabled<'a>(
    raw: &'a str,
    extra_disabled: &HashSet<Box<str>>,
    mut handle: impl FnMut(ScanEvent<'a>),
) -> HashSet<String> {
    let disabled = raw
        .lines()
        .filter_map(badfilter_target)
        .collect::<HashSet<_>>();

    for line in raw.lines() {
        let trimmed = line.trim();
        if let Some(encoded) = trimmed.strip_prefix(SOURCE_MARKER_PREFIX) {
            if let Ok(value) = serde_json::from_str::<String>(encoded) {
                handle(ScanEvent::Source(value));
            }
            continue;
        }
        if disabled.contains(trimmed) || extra_disabled.contains(trimmed) {
            continue;
        }
        if let Some((kind, domains)) = parse_hosts_rules(trimmed) {
            let single_domain = domains.len() == 1;
            for domain in domains {
                match domain {
                    Some(domain) => {
                        let canonical = (single_domain
                            && is_canonical_rule_text(trimmed, kind, &domain, false))
                        .then_some(kind);
                        handle(ScanEvent::Rule(ParsedRule::Block(RuleData {
                            domain,
                            include_subdomains: false,
                            raw: trimmed,
                            rule_type: RuleType::Hosts,
                            important: false,
                            query_types: QueryTypes::Any,
                            denyallow: Vec::new(),
                            dnsrewrite: None,
                            canonical,
                        })));
                    }
                    None => handle(ScanEvent::Rule(ParsedRule::Ignored(
                        IgnoredRuleReason::Invalid,
                    ))),
                }
            }
            continue;
        }
        handle(ScanEvent::Rule(parse_rule(line)));
    }
    disabled
}

enum ScanEvent<'a> {
    Source(String),
    Rule(ParsedRule<'a>),
}

/// 只解析计数，不构建索引结构，避免为了统计条数把几 GB 的规则索引建了又丢
pub fn summarize_rules(raw: &str) -> RuleSummary {
    let mut summary = RuleSummary::default();
    scan_rules(raw, |event| {
        if let ScanEvent::Rule(parsed) = event {
            count_rule(&mut summary, &parsed);
        }
    });
    summary
}

/// 为编辑器提供逐行反馈。诊断复用生产解析器，避免前端校验和实际生效结果不一致。
pub fn analyze_rules(raw: &str) -> RuleAnalysis {
    let mut analysis = RuleAnalysis {
        summary: summarize_rules(raw),
        disabled_rules: raw
            .lines()
            .filter(|line| badfilter_target(line).is_some())
            .count(),
        diagnostics: Vec::new(),
    };
    for (index, line) in raw.lines().enumerate() {
        let summary = summarize_rules(line);
        let diagnostic = if summary.ignored_regex_rules > 0 {
            Some(("warning", "regex", "暂不支持正则表达式规则，该行不会生效"))
        } else if summary.ignored_unsupported_rules > 0 {
            Some(("warning", "unsupported", "包含不支持的修饰符，该行不会生效"))
        } else if summary.ignored_invalid_rules > 0 {
            Some(("error", "invalid", "规则格式或域名无效，该行不会生效"))
        } else {
            None
        };
        if let Some((severity, reason, message)) = diagnostic {
            analysis.diagnostics.push(RuleLineDiagnostic {
                line: index + 1,
                severity: severity.to_string(),
                reason: reason.to_string(),
                message: message.to_string(),
            });
        }
    }
    analysis
}

pub fn compile_rules(raw: &str) -> CompiledRules {
    compile_rules_with_disabled(raw, &HashSet::new())
}

fn compile_rules_with_disabled(raw: &str, extra_disabled: &HashSet<Box<str>>) -> CompiledRules {
    let capacities = estimate_rule_capacities(raw);
    let mut blocks =
        RuleSetBuilder::with_capacities(capacities.block_exact, capacities.block_suffix);
    let mut allows =
        RuleSetBuilder::with_capacities(capacities.allow_exact, capacities.allow_suffix);
    let mut summary = RuleSummary::default();
    let mut has_dnsrewrites = false;
    let mut has_important_blocks = false;
    let mut has_important_allows = false;
    let mut sources: Vec<Box<str>> = vec![DEFAULT_SOURCE.into()];
    let mut source_id: u16 = 0;

    let own_disabled = scan_rules_with_disabled(raw, extra_disabled, |event| match event {
        ScanEvent::Source(name) => source_id = intern_source(&mut sources, &name),
        ScanEvent::Rule(parsed) => {
            count_rule(&mut summary, &parsed);
            match parsed {
                ParsedRule::Block(rule) => {
                    has_dnsrewrites |= rule.dnsrewrite.is_some();
                    has_important_blocks |= rule.important;
                    blocks.insert(rule, source_id, false);
                }
                ParsedRule::Allow(rule) => {
                    has_important_allows |= rule.important;
                    allows.insert(rule, source_id, true);
                }
                ParsedRule::Ignored(_) | ParsedRule::Disable => {}
            }
        }
    });

    let mut disabled = extra_disabled.clone();
    disabled.extend(own_disabled.into_iter().map(String::into_boxed_str));
    CompiledRules {
        blocks: blocks.finish(),
        allows: allows.finish(),
        sources,
        summary,
        disabled,
        has_dnsrewrites,
        has_important_blocks,
        has_important_allows,
        base: None,
    }
}

/// 自定义规则里的 badfilter 需要回溯禁用清单里已编译的规则，增量合并做不到，
/// 命中时必须退回整体编译。
pub(crate) fn custom_rules_have_badfilter(raw: &str) -> bool {
    raw.lines().any(|line| badfilter_target(line).is_some())
}

#[derive(Default)]
struct RuleCapacities {
    block_exact: usize,
    block_suffix: usize,
    allow_exact: usize,
    allow_suffix: usize,
}

/// 预估四个索引的容量，避免数百万条规则启动时反复扩容和搬迁哈希表。
fn estimate_rule_capacities(raw: &str) -> RuleCapacities {
    let mut capacities = RuleCapacities::default();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty()
            || trimmed.starts_with('#')
            || trimmed.starts_with('!')
            || trimmed.contains("$badfilter")
        {
            continue;
        }
        let (is_allow, rule) = trimmed
            .strip_prefix("@@")
            .map_or((false, trimmed), |rule| (true, rule));
        let pattern = rule.split_once('$').map_or(rule, |(pattern, _)| pattern);
        let mut parts = pattern.split_whitespace();
        let host_prefix = parts
            .next()
            .is_some_and(|value| matches!(value, "0.0.0.0" | "127.0.0.1" | "::" | "::1"));
        let exact_count = if host_prefix {
            parts
                .take_while(|token| !token.starts_with('#') && !token.starts_with('!'))
                .count()
                .max(1)
        } else {
            1
        };
        let suffix = pattern.starts_with("||") || pattern.starts_with("*.");
        let capacity = match (is_allow, suffix) {
            (false, false) => &mut capacities.block_exact,
            (false, true) => &mut capacities.block_suffix,
            (true, false) => &mut capacities.allow_exact,
            (true, true) => &mut capacities.allow_suffix,
        };
        *capacity = capacity.saturating_add(exact_count);
    }
    capacities
}

fn count_rule(summary: &mut RuleSummary, parsed: &ParsedRule<'_>) {
    match parsed {
        ParsedRule::Block(_) => summary.block_rules += 1,
        ParsedRule::Allow(_) => summary.allow_rules += 1,
        ParsedRule::Ignored(reason) => {
            summary.ignored_rules += 1;
            match reason {
                IgnoredRuleReason::Comment => summary.ignored_comment_rules += 1,
                IgnoredRuleReason::Regex => summary.ignored_regex_rules += 1,
                IgnoredRuleReason::Unsupported => summary.ignored_unsupported_rules += 1,
                IgnoredRuleReason::Invalid => summary.ignored_invalid_rules += 1,
            }
        }
        ParsedRule::Disable => {}
    }
}

fn intern_source(sources: &mut Vec<Box<str>>, name: &str) -> u16 {
    if let Some(index) = sources
        .iter()
        .position(|existing| existing.as_ref() == name)
    {
        return index as u16;
    }
    if sources.len() > usize::from(u16::MAX) {
        return 0;
    }
    sources.push(name.into());
    (sources.len() - 1) as u16
}

impl CompiledRules {
    pub(crate) fn summary(&self) -> RuleSummary {
        self.summary.clone()
    }

    /// 在已编译的清单结果上原地追加自定义规则。插入顺序与整体编译一致（清单先、
    /// 自定义后），因此与清单重复的规则仍然保留清单里的那一条。
    /// 调用前需用 [`custom_rules_have_badfilter`] 排除自定义 badfilter。
    #[cfg(test)]
    pub(crate) fn merge_custom_rules(&mut self, custom: &str) {
        let Self {
            blocks,
            allows,
            sources,
            summary,
            disabled,
            base: _,
            has_dnsrewrites,
            has_important_blocks,
            has_important_allows,
        } = self;
        let mut blocks_builder = RuleSetBuilder::from_rule_set(std::mem::take(blocks));
        let mut allows_builder = RuleSetBuilder::from_rule_set(std::mem::take(allows));
        let default_id = intern_source(sources, DEFAULT_SOURCE);
        let mut source_id = default_id;
        scan_rules_with_disabled(custom, &*disabled, |event| match event {
            ScanEvent::Source(name) => source_id = intern_source(sources, &name),
            ScanEvent::Rule(parsed) => {
                count_rule(summary, &parsed);
                match parsed {
                    ParsedRule::Block(rule) => {
                        *has_dnsrewrites |= rule.dnsrewrite.is_some();
                        *has_important_blocks |= rule.important;
                        blocks_builder.insert(rule, source_id, false);
                    }
                    ParsedRule::Allow(rule) => {
                        *has_important_allows |= rule.important;
                        allows_builder.insert(rule, source_id, true);
                    }
                    ParsedRule::Ignored(_) | ParsedRule::Disable => {}
                }
            }
        });
        *blocks = blocks_builder.finish();
        *allows = allows_builder.finish();
    }

    /// 只编译自定义规则这一小层，并共享远程清单的数百万条索引。
    /// 查询时按原有的域名优先级跨层匹配，效果与原地合入保持一致。
    pub(crate) fn with_custom_layer(base: Arc<Self>, custom: &str) -> Self {
        let mut overlay = compile_rules_with_disabled(custom, &base.disabled);
        overlay.summary = combined_summary(&base.summary, &overlay.summary);
        overlay.base = Some(base);
        overlay
    }

    #[cfg(test)]
    pub(crate) fn is_blocked(&self, domain: &str, qtype: u16) -> bool {
        self.blocking_match(domain, qtype).is_some()
    }

    pub(crate) fn blocking_match(&self, domain: &str, qtype: u16) -> Option<BlockMatch> {
        if let Some(base) = self.base.as_deref() {
            blocking_match_layers(&[base, self], domain, qtype)
        } else {
            blocking_match_layers(&[self], domain, qtype)
        }
    }

    pub(super) fn allowing_rule(&self, domain: &str, qtype: u16) -> Option<String> {
        let find = |layers: &[&CompiledRules]| {
            find_layered_match(layers, domain, qtype, true, true)
                .or_else(|| find_layered_match(layers, domain, qtype, false, true))
                .map(|r| r.raw)
        };
        if let Some(base) = self.base.as_deref() {
            find(&[base, self])
        } else {
            find(&[self])
        }
    }
    fn source_name(&self, source_id: u16) -> String {
        self.sources
            .get(usize::from(source_id))
            .map(|name| name.to_string())
            .unwrap_or_else(|| DEFAULT_SOURCE.to_string())
    }
}

fn combined_summary(base: &RuleSummary, overlay: &RuleSummary) -> RuleSummary {
    RuleSummary {
        block_rules: base.block_rules + overlay.block_rules,
        allow_rules: base.allow_rules + overlay.allow_rules,
        ignored_rules: base.ignored_rules + overlay.ignored_rules,
        ignored_comment_rules: base.ignored_comment_rules + overlay.ignored_comment_rules,
        ignored_regex_rules: base.ignored_regex_rules + overlay.ignored_regex_rules,
        ignored_unsupported_rules: base.ignored_unsupported_rules
            + overlay.ignored_unsupported_rules,
        ignored_invalid_rules: base.ignored_invalid_rules + overlay.ignored_invalid_rules,
    }
}

struct RuleCandidate {
    raw: String,
    source: String,
    rule_type: RuleType,
    dnsrewrite: Option<DnsRewriteAction>,
}

fn blocking_match_layers(
    layers: &[&CompiledRules],
    domain: &str,
    qtype: u16,
) -> Option<BlockMatch> {
    if let Some(rewrite) = rewrite_match_layers(layers, domain, qtype) {
        return Some(rewrite);
    }
    if layers.iter().any(|layer| layer.has_important_allows)
        && find_layered_match(layers, domain, qtype, true, true).is_some()
    {
        return None;
    }
    if layers.iter().any(|layer| layer.has_important_blocks)
        && let Some(block) = find_layered_match(layers, domain, qtype, true, false)
    {
        let allow = find_layered_match(layers, domain, qtype, false, true);
        let important_overrode = allow.is_some();
        return Some(build_block_match(block, allow, important_overrode));
    }
    if layers.iter().any(|layer| !layer.allows.is_empty())
        && find_layered_match(layers, domain, qtype, false, true).is_some()
    {
        return None;
    }
    find_layered_match(layers, domain, qtype, false, false)
        .map(|block| build_block_match(block, None, false))
}

// 重写记录必须跨清单和域名后缀收集，不能复用普通过滤的“首条命中”路径。
fn rewrite_match_layers(layers: &[&CompiledRules], domain: &str, qtype: u16) -> Option<BlockMatch> {
    if !layers.iter().any(|layer| layer.has_dnsrewrites) {
        return None;
    }
    let mut matches = Vec::new();
    let mut name = domain;
    loop {
        for exact in [true, false] {
            if exact && name != domain {
                continue;
            }
            for layer in layers.iter().filter(|layer| layer.has_dnsrewrites) {
                let map = if exact {
                    &layer.blocks.complex_exact
                } else {
                    &layer.blocks.complex_suffix
                };
                if let Some(rules) = map.get(name) {
                    for rule in rules.iter() {
                        if rule.dnsrewrite.is_some() && rule.matches(domain, qtype, rule.important)
                        {
                            matches.push((*layer, rule));
                        }
                    }
                }
            }
        }
        let Some((_, suffix)) = name.split_once('.') else {
            break;
        };
        name = suffix;
    }
    if matches.iter().any(|(_, rule)| rule.important) {
        matches.retain(|(_, rule)| rule.important);
    }
    // RCODE 整体替换应答；CNAME 只能选择一个目标，优先于普通记录集合。
    let priority = |action: &DnsRewriteAction| match action {
        DnsRewriteAction::RCode(_) => 0,
        DnsRewriteAction::Cname(_) => 1,
        _ => 2,
    };
    let best = matches
        .iter()
        .map(|(_, rule)| priority(rule.dnsrewrite.as_ref().unwrap()))
        .min()?;
    matches.retain(|(_, rule)| priority(rule.dnsrewrite.as_ref().unwrap()) == best);
    if best < 2 {
        matches.truncate(1);
    }
    let (layer, first) = matches[0];
    let mut actions = Vec::new();
    for (_, rule) in &matches {
        let action = rule.dnsrewrite.as_ref().unwrap();
        if !actions.contains(action) {
            actions.push(action.clone());
        }
    }
    let action = if actions.len() == 1 {
        actions.remove(0)
    } else {
        DnsRewriteAction::Multiple(actions.into_boxed_slice())
    };
    let allow = find_layered_match(layers, domain, qtype, false, true);
    Some(BlockMatch {
        rule: matches
            .iter()
            .map(|(_, rule)| rule.raw.as_ref())
            .collect::<Vec<_>>()
            .join("\n"),
        source: layer.source_name(first.source_id),
        rule_type: format!("{} rewrite", first.rule_type.as_str()),
        important_overrode: first.important && allow.is_some(),
        allowlist_rule: allow.map(|rule| rule.raw),
        dnsrewrite: Some(action),
    })
}

fn find_layered_match(
    layers: &[&CompiledRules],
    domain: &str,
    qtype: u16,
    important: bool,
    allow: bool,
) -> Option<RuleCandidate> {
    if let Some(found) = lookup_layers(layers, domain, domain, qtype, important, allow, true) {
        return Some(found);
    }
    if let Some(found) = lookup_layers(layers, domain, domain, qtype, important, allow, false) {
        return Some(found);
    }

    let mut offset = 0;
    while let Some(dot_index) = domain[offset..].find('.') {
        offset += dot_index + 1;
        if let Some(found) = lookup_layers(
            layers,
            &domain[offset..],
            domain,
            qtype,
            important,
            allow,
            false,
        ) {
            return Some(found);
        }
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn lookup_layers(
    layers: &[&CompiledRules],
    lookup: &str,
    query_domain: &str,
    qtype: u16,
    important: bool,
    allow: bool,
    exact: bool,
) -> Option<RuleCandidate> {
    for rules in layers {
        let rule_set = if allow { &rules.allows } else { &rules.blocks };
        if let Some(matched) = rule_set.lookup(lookup, query_domain, qtype, important, exact) {
            return Some(RuleCandidate {
                raw: matched.raw_text(allow),
                source: rules.source_name(matched.source_id),
                rule_type: matched.rule_type,
                dnsrewrite: matched.dnsrewrite.cloned(),
            });
        }
    }
    None
}

fn build_block_match(
    block: RuleCandidate,
    allow: Option<RuleCandidate>,
    important_overrode: bool,
) -> BlockMatch {
    BlockMatch {
        rule: block.raw,
        source: block.source,
        rule_type: format!("{} block", block.rule_type.as_str()),
        important_overrode,
        allowlist_rule: allow.map(|rule| rule.raw),
        dnsrewrite: block.dnsrewrite,
    }
}

impl CompactSimpleMap {
    fn is_empty(&self) -> bool {
        self.len == 0
    }

    fn get(&self, key: &str) -> Option<(&str, SimpleRule)> {
        if self.len == 0 || self.slots.is_empty() {
            return None;
        }
        let key_bytes = key.as_bytes();
        let Ok(key_len) = u8::try_from(key_bytes.len()) else {
            return None;
        };
        if key_len == 0 {
            return None;
        }
        let cap = self.slots.len();
        let mut idx = slot_index(hash_domain(key_bytes), cap);
        loop {
            let slot = self.slots[idx];
            if slot.len == 0 {
                return None;
            }
            if slot.len == key_len && slot.kind != PROMOTED_KIND {
                let start = slot.offset as usize;
                let end = start.saturating_add(usize::from(slot.len));
                if self.arena.get(start..end) == Some(key_bytes) {
                    let stored = std::str::from_utf8(&self.arena[start..end]).ok()?;
                    let kind = SimpleKind::from_u8(slot.kind)?;
                    return Some((
                        stored,
                        SimpleRule {
                            source_id: slot.source_id,
                            kind,
                        },
                    ));
                }
            }
            idx += 1;
            if idx == cap {
                idx = 0;
            }
        }
    }
}

struct CompactSimpleBuilder {
    arena: Vec<u8>,
    slots: Vec<CompactSimpleSlot>,
    len: usize,
    promoted: usize,
}

impl CompactSimpleBuilder {
    fn with_capacity(estimated_entries: usize) -> Self {
        if estimated_entries == 0 {
            return Self {
                arena: Vec::new(),
                slots: Vec::new(),
                len: 0,
                promoted: 0,
            };
        }
        let target_slots = Self::slots_for_entries(estimated_entries);
        Self {
            arena: Vec::with_capacity(estimated_entries.saturating_mul(18)),
            slots: vec![CompactSimpleSlot::default(); target_slots],
            len: 0,
            promoted: 0,
        }
    }

    #[cfg(test)]
    fn from_map(map: CompactSimpleMap) -> Self {
        Self {
            arena: map.arena.into_vec(),
            slots: map.slots.into_vec(),
            len: map.len,
            promoted: 0,
        }
    }

    fn slots_for_entries(entries: usize) -> usize {
        entries
            .saturating_mul(4)
            .div_ceil(3)
            .saturating_add(1)
            .max(4)
    }

    fn can_fit(&self, domain_len: usize) -> bool {
        domain_len > 0
            && domain_len <= usize::from(u8::MAX)
            && self
                .arena
                .len()
                .checked_add(domain_len)
                .is_some_and(|next| next <= u32::MAX as usize)
    }

    fn ensure_capacity_for_insert(&mut self) {
        if self.slots.is_empty() {
            self.slots = vec![CompactSimpleSlot::default(); 8];
            return;
        }
        let occupied = self.len.saturating_add(self.promoted).saturating_add(1);
        if occupied.saturating_mul(4) > self.slots.len().saturating_mul(3) {
            let next_entries = self.len.saturating_mul(2).max(8);
            let next_cap = Self::slots_for_entries(next_entries);
            self.rehash(next_cap);
        }
    }

    fn rehash(&mut self, new_capacity: usize) {
        let mut next_slots = vec![CompactSimpleSlot::default(); new_capacity.max(4)];
        let cap = next_slots.len();
        for slot in self.slots.drain(..) {
            if slot.len == 0 || slot.kind == PROMOTED_KIND {
                continue;
            }
            let start = slot.offset as usize;
            let end = start + usize::from(slot.len);
            let mut idx = slot_index(hash_domain(&self.arena[start..end]), cap);
            while next_slots[idx].len != 0 {
                idx += 1;
                if idx == cap {
                    idx = 0;
                }
            }
            next_slots[idx] = slot;
        }
        self.slots = next_slots;
        self.promoted = 0;
    }

    fn find_slot_index(&self, key_bytes: &[u8]) -> Option<usize> {
        if self.len == 0 || self.slots.is_empty() {
            return None;
        }
        let Ok(key_len) = u8::try_from(key_bytes.len()) else {
            return None;
        };
        if key_len == 0 {
            return None;
        }
        let cap = self.slots.len();
        let mut idx = slot_index(hash_domain(key_bytes), cap);
        loop {
            let slot = self.slots[idx];
            if slot.len == 0 {
                return None;
            }
            if slot.len == key_len && slot.kind != PROMOTED_KIND {
                let start = slot.offset as usize;
                let end = start + usize::from(slot.len);
                if &self.arena[start..end] == key_bytes {
                    return Some(idx);
                }
            }
            idx += 1;
            if idx == cap {
                idx = 0;
            }
        }
    }

    fn contains(&self, domain: &str) -> bool {
        self.find_slot_index(domain.as_bytes()).is_some()
    }

    fn promote(&mut self, domain: &str) -> Option<SimpleRule> {
        let idx = self.find_slot_index(domain.as_bytes())?;
        let slot = &mut self.slots[idx];
        let kind = SimpleKind::from_u8(slot.kind)?;
        let source_id = slot.source_id;
        slot.kind = PROMOTED_KIND;
        self.len -= 1;
        self.promoted += 1;
        Some(SimpleRule { source_id, kind })
    }

    fn insert_if_absent(&mut self, domain: &str, rule: SimpleRule) {
        let key_bytes = domain.as_bytes();
        let Ok(key_len) = u8::try_from(key_bytes.len()) else {
            return;
        };
        if key_len == 0 {
            return;
        }
        self.ensure_capacity_for_insert();
        let cap = self.slots.len();
        let mut idx = slot_index(hash_domain(key_bytes), cap);
        loop {
            let slot = self.slots[idx];
            if slot.len == 0 {
                let offset = self.arena.len() as u32;
                self.arena.extend_from_slice(key_bytes);
                self.slots[idx] = CompactSimpleSlot {
                    offset,
                    len: key_len,
                    kind: rule.kind.to_u8(),
                    source_id: rule.source_id,
                };
                self.len += 1;
                return;
            }
            if slot.len == key_len && slot.kind != PROMOTED_KIND {
                let start = slot.offset as usize;
                let end = start + usize::from(slot.len);
                if &self.arena[start..end] == key_bytes {
                    return;
                }
            }
            idx += 1;
            if idx == cap {
                idx = 0;
            }
        }
    }

    fn finish(mut self) -> CompactSimpleMap {
        if self.len == 0 {
            return CompactSimpleMap::default();
        }
        // 多清单去重或预估偏高时，按实际去重条数收紧槽位数组，避免永久闲置数百万空槽。
        let target_cap = Self::slots_for_entries(self.len);
        if self.promoted > 0 || self.slots.len() > target_cap.saturating_add(target_cap / 8) {
            self.rehash(target_cap);
        }
        self.arena.shrink_to_fit();
        CompactSimpleMap {
            arena: self.arena.into_boxed_slice(),
            slots: self.slots.into_boxed_slice(),
            len: self.len,
        }
    }
}

struct RuleSetBuilder {
    simple_exact: CompactSimpleBuilder,
    simple_suffix: CompactSimpleBuilder,
    complex_exact: HashMap<Box<str>, Vec<ComplexRule>>,
    complex_suffix: HashMap<Box<str>, Vec<ComplexRule>>,
}

impl RuleSetBuilder {
    fn with_capacities(exact: usize, suffix: usize) -> Self {
        Self {
            simple_exact: CompactSimpleBuilder::with_capacity(exact),
            simple_suffix: CompactSimpleBuilder::with_capacity(suffix),
            complex_exact: HashMap::new(),
            complex_suffix: HashMap::new(),
        }
    }

    #[cfg(test)]
    fn from_rule_set(set: RuleSet) -> Self {
        Self {
            simple_exact: CompactSimpleBuilder::from_map(set.simple_exact),
            simple_suffix: CompactSimpleBuilder::from_map(set.simple_suffix),
            complex_exact: set
                .complex_exact
                .into_iter()
                .map(|(key, list)| (key, list.into_vec()))
                .collect(),
            complex_suffix: set
                .complex_suffix
                .into_iter()
                .map(|(key, list)| (key, list.into_vec()))
                .collect(),
        }
    }

    fn insert(&mut self, rule: RuleData<'_>, source_id: u16, is_allow: bool) {
        let RuleData {
            domain,
            include_subdomains,
            raw,
            rule_type,
            important,
            query_types,
            denyallow,
            dnsrewrite,
            canonical,
        } = rule;
        let (simple, complex) = if include_subdomains {
            (&mut self.simple_suffix, &mut self.complex_suffix)
        } else {
            (&mut self.simple_exact, &mut self.complex_exact)
        };

        if let Some(rules) = complex.get_mut(domain.as_ref()) {
            if complex_covers_semantics(rules, important, &query_types, &denyallow, &dnsrewrite) {
                return;
            }
            rules.push(ComplexRule {
                raw: raw.into(),
                source_id,
                rule_type,
                important,
                query_types,
                denyallow: denyallow.into_boxed_slice(),
                dnsrewrite,
            });
            return;
        }

        let is_plain_semantics = !important
            && query_types == QueryTypes::Any
            && denyallow.is_empty()
            && dnsrewrite.is_none();

        if let Some(kind) = canonical
            && simple.can_fit(domain.len())
        {
            simple.insert_if_absent(domain.as_ref(), SimpleRule { source_id, kind });
            return;
        }

        // 已有同域名规范规则且语义完全覆盖当前规则（如非规范写法的普通 hosts/域名行）时直接去重。
        if is_plain_semantics && simple.contains(domain.as_ref()) {
            return;
        }

        let incoming = ComplexRule {
            raw: raw.into(),
            source_id,
            rule_type,
            important,
            query_types,
            denyallow: denyallow.into_boxed_slice(),
            dnsrewrite,
        };
        if let Some(existing_simple) = simple.promote(domain.as_ref()) {
            let first = existing_simple.to_complex(domain.as_ref(), is_allow);
            complex.insert(domain.into_owned().into_boxed_str(), vec![first, incoming]);
        } else {
            complex.insert(domain.into_owned().into_boxed_str(), vec![incoming]);
        }
    }

    fn finish(self) -> RuleSet {
        RuleSet {
            simple_exact: self.simple_exact.finish(),
            simple_suffix: self.simple_suffix.finish(),
            complex_exact: self
                .complex_exact
                .into_iter()
                .map(|(key, list)| (key, list.into_boxed_slice()))
                .collect(),
            complex_suffix: self
                .complex_suffix
                .into_iter()
                .map(|(key, list)| (key, list.into_boxed_slice()))
                .collect(),
        }
    }
}

impl RuleSet {
    fn is_empty(&self) -> bool {
        self.simple_exact.is_empty()
            && self.simple_suffix.is_empty()
            && self.complex_exact.is_empty()
            && self.complex_suffix.is_empty()
    }

    fn lookup<'a>(
        &'a self,
        key: &str,
        query_domain: &str,
        qtype: u16,
        important: bool,
        exact: bool,
    ) -> Option<MatchedRule<'a>> {
        // important 规则只会落在极小的 complex 表里，绝不触碰数十 MiB 的 simple 大表。
        let complex = if exact {
            &self.complex_exact
        } else {
            &self.complex_suffix
        };
        if !complex.is_empty()
            && let Some((stored_key, rules)) = complex.get_key_value(key)
        {
            return rules
                .iter()
                .find(|rule| {
                    rule.dnsrewrite.is_none() && rule.matches(query_domain, qtype, important)
                })
                .map(|rule| MatchedRule {
                    domain: stored_key,
                    source_id: rule.source_id,
                    rule_type: rule.rule_type,
                    raw: MatchedRaw::Stored(&rule.raw),
                    dnsrewrite: rule.dnsrewrite.as_ref(),
                });
        }
        if important {
            return None;
        }
        let simple = if exact {
            &self.simple_exact
        } else {
            &self.simple_suffix
        };
        simple.get(key).map(|(stored_key, rule)| MatchedRule {
            domain: stored_key,
            source_id: rule.source_id,
            rule_type: rule.kind.rule_type(),
            raw: MatchedRaw::Canonical(rule.kind),
            dnsrewrite: None,
        })
    }
}

fn complex_covers_semantics(
    rules: &[ComplexRule],
    important: bool,
    query_types: &QueryTypes,
    denyallow: &[Box<str>],
    dnsrewrite: &Option<DnsRewriteAction>,
) -> bool {
    rules.iter().any(|rule| {
        rule.important == important
            && rule.query_types == *query_types
            && rule.denyallow.as_ref() == denyallow
            && rule.dnsrewrite == *dnsrewrite
    })
}

impl SimpleRule {
    fn to_complex(self, domain: &str, is_allow: bool) -> ComplexRule {
        ComplexRule {
            raw: canonical_rule_text(self.kind, domain, is_allow).into_boxed_str(),
            source_id: self.source_id,
            rule_type: self.kind.rule_type(),
            important: false,
            query_types: QueryTypes::Any,
            denyallow: Box::default(),
            dnsrewrite: None,
        }
    }
}

impl SimpleKind {
    fn rule_type(self) -> RuleType {
        match self {
            Self::Suffix => RuleType::Suffix,
            Self::ExactPlain => RuleType::Exact,
            Self::HostsZero4 | Self::HostsLocal4 | Self::HostsZero6 | Self::HostsLocal6 => {
                RuleType::Hosts
            }
        }
    }
}

fn canonical_rule_text(kind: SimpleKind, domain: &str, is_allow: bool) -> String {
    let allow_prefix = if is_allow { "@@" } else { "" };
    match kind {
        SimpleKind::Suffix => format!("{allow_prefix}||{domain}^"),
        SimpleKind::ExactPlain => format!("{allow_prefix}{domain}"),
        SimpleKind::HostsZero4 => format!("0.0.0.0 {domain}"),
        SimpleKind::HostsLocal4 => format!("127.0.0.1 {domain}"),
        SimpleKind::HostsZero6 => format!(":: {domain}"),
        SimpleKind::HostsLocal6 => format!("::1 {domain}"),
    }
}

/// 整行原文是否恰好等于该形态的规范写法（是则无需保存原文，命中时重建）
fn is_canonical_rule_text(line: &str, kind: SimpleKind, domain: &str, is_allow: bool) -> bool {
    let rest = if is_allow {
        match line.strip_prefix("@@") {
            Some(rest) => rest,
            None => return false,
        }
    } else {
        line
    };
    match kind {
        SimpleKind::Suffix => {
            rest.strip_prefix("||")
                .and_then(|value| value.strip_suffix('^'))
                == Some(domain)
        }
        SimpleKind::ExactPlain => rest == domain,
        SimpleKind::HostsZero4 => rest.strip_prefix("0.0.0.0 ") == Some(domain),
        SimpleKind::HostsLocal4 => rest.strip_prefix("127.0.0.1 ") == Some(domain),
        SimpleKind::HostsZero6 => rest.strip_prefix(":: ") == Some(domain),
        SimpleKind::HostsLocal6 => rest.strip_prefix("::1 ") == Some(domain),
    }
}

impl ComplexRule {
    fn matches(&self, domain: &str, qtype: u16, important: bool) -> bool {
        self.important == important
            && self.query_types.matches(qtype)
            && !self
                .denyallow
                .iter()
                .any(|excluded| domain_matches(domain, excluded))
    }
}

impl RuleType {
    fn as_str(self) -> &'static str {
        match self {
            Self::Exact => "exact",
            Self::Suffix => "suffix",
            Self::Hosts => "hosts",
        }
    }
}

impl QueryTypes {
    fn matches(&self, qtype: u16) -> bool {
        match self {
            Self::Any => true,
            Self::Include(types) => types.contains(&qtype),
            Self::Exclude(types) => !types.contains(&qtype),
        }
    }
}

/// 简单域名集合：命中域名本身或其任意父域名即算匹配，用于日志忽略等场景。
#[derive(Clone, Default)]
pub(crate) struct DomainSet {
    domains: HashSet<String>,
}

impl DomainSet {
    pub(crate) fn contains(&self, domain: &str) -> bool {
        if self.domains.is_empty() {
            return false;
        }
        if self.domains.contains(domain) {
            return true;
        }

        let mut offset = 0;
        while let Some(dot_index) = domain[offset..].find('.') {
            offset += dot_index + 1;
            if self.domains.contains(&domain[offset..]) {
                return true;
            }
        }

        false
    }
}

pub(crate) fn compile_domain_set(raw: &str) -> DomainSet {
    let mut domains = HashSet::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with('!') {
            continue;
        }

        let pattern = trimmed.strip_prefix("*.").unwrap_or(trimmed);
        if let Some(domain) = normalize_domain(pattern) {
            domains.insert(domain.into_owned());
        }
    }
    DomainSet { domains }
}

/// 解析出的单条规则：域名尽量借用原文本，只有插入索引时才转为独立分配
struct RuleData<'a> {
    domain: Cow<'a, str>,
    include_subdomains: bool,
    raw: &'a str,
    rule_type: RuleType,
    important: bool,
    query_types: QueryTypes,
    denyallow: Vec<Box<str>>,
    dnsrewrite: Option<DnsRewriteAction>,
    canonical: Option<SimpleKind>,
}

enum ParsedRule<'a> {
    Block(RuleData<'a>),
    Allow(RuleData<'a>),
    Ignored(IgnoredRuleReason),
    Disable,
}

enum IgnoredRuleReason {
    Comment,
    Regex,
    Unsupported,
    Invalid,
}

fn parse_rule(line: &str) -> ParsedRule<'_> {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with('!') {
        return ParsedRule::Ignored(IgnoredRuleReason::Comment);
    }

    parse_filter_rule(trimmed)
}

fn parse_hosts_rules(line: &str) -> Option<(SimpleKind, Vec<Option<Cow<'_, str>>>)> {
    let mut parts = line.split_whitespace();
    let ip = parts.next()?;
    let kind = match ip {
        "0.0.0.0" => SimpleKind::HostsZero4,
        "127.0.0.1" => SimpleKind::HostsLocal4,
        "::" => SimpleKind::HostsZero6,
        "::1" => SimpleKind::HostsLocal6,
        _ => return None,
    };
    let domains = parts
        .take_while(|token| !token.starts_with('#') && !token.starts_with('!'))
        .map(normalize_domain)
        .collect::<Vec<_>>();
    if domains.is_empty() {
        return Some((kind, vec![None]));
    }
    Some((kind, domains))
}

fn parse_filter_rule(line: &str) -> ParsedRule<'_> {
    let (is_allow, rest) = if let Some(value) = line.strip_prefix("@@") {
        (true, value)
    } else {
        (false, line)
    };

    let (pattern, modifiers) = rest.split_once('$').unwrap_or((rest, ""));
    let Ok(modifiers) = parse_modifiers(modifiers) else {
        return ParsedRule::Ignored(IgnoredRuleReason::Unsupported);
    };
    if modifiers.badfilter {
        return ParsedRule::Disable;
    }

    let Some(mut rule) = parse_pattern(pattern.trim()) else {
        return ParsedRule::Ignored(ignored_pattern_reason(pattern.trim()));
    };
    rule.raw = line;
    rule.important = modifiers.important;
    rule.query_types = modifiers.query_types;
    rule.denyallow = modifiers.denyallow;
    rule.dnsrewrite = modifiers.dnsrewrite;
    // dnsrewrite 只在拦截规则上有意义，允许规则带上它属于无效写法。
    if is_allow && rule.dnsrewrite.is_some() {
        return ParsedRule::Ignored(IgnoredRuleReason::Unsupported);
    }

    if !rule.important
        && rule.query_types == QueryTypes::Any
        && rule.denyallow.is_empty()
        && rule.dnsrewrite.is_none()
    {
        let kind = match rule.rule_type {
            RuleType::Suffix => SimpleKind::Suffix,
            RuleType::Exact | RuleType::Hosts => SimpleKind::ExactPlain,
        };
        rule.canonical = is_canonical_rule_text(line, kind, &rule.domain, is_allow).then_some(kind);
    }

    if is_allow {
        ParsedRule::Allow(rule)
    } else {
        ParsedRule::Block(rule)
    }
}

fn parse_pattern(pattern: &str) -> Option<RuleData<'_>> {
    if pattern.starts_with('/') && pattern.ends_with('/') {
        return None;
    }

    if let Some(rest) = pattern.strip_prefix("||") {
        let domain = rest.trim_end_matches('^').trim_end_matches('|');
        return normalize_domain(domain).map(|domain| RuleData {
            domain,
            include_subdomains: true,
            raw: "",
            rule_type: RuleType::Suffix,
            important: false,
            query_types: QueryTypes::Any,
            denyallow: Vec::new(),
            dnsrewrite: None,
            canonical: None,
        });
    }

    let stripped = pattern.trim_matches('|').trim_end_matches('^');
    let include_subdomains = pattern.starts_with("*.");
    let domain = stripped.strip_prefix("*.").unwrap_or(stripped);

    normalize_domain(domain).map(|domain| RuleData {
        domain,
        include_subdomains,
        raw: "",
        rule_type: if include_subdomains {
            RuleType::Suffix
        } else {
            RuleType::Exact
        },
        important: false,
        query_types: QueryTypes::Any,
        denyallow: Vec::new(),
        dnsrewrite: None,
        canonical: None,
    })
}

#[derive(Default)]
struct Modifiers {
    important: bool,
    badfilter: bool,
    query_types: QueryTypes,
    denyallow: Vec<Box<str>>,
    dnsrewrite: Option<DnsRewriteAction>,
}

fn parse_modifiers(raw: &str) -> Result<Modifiers, ()> {
    let mut parsed = Modifiers::default();
    if raw.is_empty() {
        return Ok(parsed);
    }
    for modifier in raw.split(',') {
        // dnsrewrite 的值（TXT 内容、CNAME 目标）大小写敏感，必须用原文解析，
        // 不能走下面统一小写化的分支。
        if let Some(value) = strip_prefix_ignore_ascii_case(modifier, "dnsrewrite=") {
            parsed.dnsrewrite = Some(parse_dnsrewrite(value)?);
            continue;
        }
        let lower = modifier.to_ascii_lowercase();
        if lower == "important" {
            parsed.important = true;
        } else if lower == "badfilter" {
            parsed.badfilter = true;
        } else if let Some(value) = lower.strip_prefix("dnstype=") {
            parsed.query_types = parse_query_types(value)?;
        } else if let Some(value) = lower.strip_prefix("denyallow=") {
            parsed.denyallow = value
                .split('|')
                .map(|part| {
                    normalize_domain(part).map(|domain| domain.into_owned().into_boxed_str())
                })
                .collect::<Option<Vec<_>>>()
                .ok_or(())?;
            if parsed.denyallow.is_empty() {
                return Err(());
            }
        } else {
            return Err(());
        }
    }
    Ok(parsed)
}

/// 大小写不敏感地剥掉前缀，用于需要保留值原文的修饰符。
fn strip_prefix_ignore_ascii_case<'a>(value: &'a str, prefix: &str) -> Option<&'a str> {
    let candidate = value.get(..prefix.len())?;
    candidate
        .eq_ignore_ascii_case(prefix)
        .then(|| &value[prefix.len()..])
}

fn rcode_number(value: &str) -> Option<u8> {
    match value.to_ascii_uppercase().as_str() {
        "NOERROR" => Some(0),
        "FORMERR" => Some(1),
        "SERVFAIL" => Some(2),
        "NXDOMAIN" => Some(3),
        "NOTIMP" => Some(4),
        "REFUSED" => Some(5),
        _ => None,
    }
}

/// 解析 `$dnsrewrite=` 的值。支持两种写法：
/// - 短写法：`1.2.3.4`（A/AAAA）、`example.com`（CNAME）、`REFUSED`（RCODE）
/// - 完整写法：`RCODE;TYPE;VALUE`，例如 `NOERROR;TXT;hello`、`NOERROR;MX;10 mail.example.com`
fn parse_dnsrewrite(raw: &str) -> Result<DnsRewriteAction, ()> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Err(());
    }

    let parts = raw.split(';').collect::<Vec<_>>();
    if parts.len() == 1 {
        let value = parts[0].trim();
        if let Some(rcode) = rcode_number(value) {
            return Ok(DnsRewriteAction::RCode(rcode));
        }
        if let Ok(address) = value.parse::<IpAddr>() {
            return Ok(DnsRewriteAction::Address(address));
        }
        let domain = normalize_domain(value).ok_or(())?;
        super::protocol::encode_dns_name(&domain).ok_or(())?;
        return Ok(DnsRewriteAction::Cname(
            domain.into_owned().into_boxed_str(),
        ));
    }

    // 完整写法。`RCODE;` 之后没有类型时等价于只返回该 RCODE。
    let rcode = rcode_number(parts[0].trim()).ok_or(())?;
    let record_type = parts.get(1).map(|value| value.trim()).unwrap_or("");
    if record_type.is_empty() {
        return Ok(DnsRewriteAction::RCode(rcode));
    }
    if rcode != 0 {
        // 非 NOERROR 的应答不携带 answer，指定记录类型属于无效组合。
        return Err(());
    }
    // 值本身可能含分号（如 TXT），重新拼回去。
    let value = parts[2..].join(";");
    let value = value.trim();
    if value.is_empty() {
        return Err(());
    }
    let rtype = query_type_number(record_type).ok_or(())?;
    match rtype {
        TYPE_A_NUMBER => value
            .parse::<std::net::Ipv4Addr>()
            .map(|addr| DnsRewriteAction::Address(IpAddr::V4(addr)))
            .map_err(|_| ()),
        TYPE_AAAA_NUMBER => value
            .parse::<std::net::Ipv6Addr>()
            .map(|addr| DnsRewriteAction::Address(IpAddr::V6(addr)))
            .map_err(|_| ()),
        TYPE_CNAME_NUMBER => {
            let domain = normalize_domain(value).ok_or(())?;
            super::protocol::encode_dns_name(&domain).ok_or(())?;
            Ok(DnsRewriteAction::Cname(
                domain.into_owned().into_boxed_str(),
            ))
        }
        // 只接受能正确编成线格式的类型，其余按不支持处理，
        // 避免规则看起来生效却返回结构错误的应答。
        TYPE_PTR_NUMBER | TYPE_MX_NUMBER | TYPE_TXT_NUMBER | TYPE_SRV_NUMBER => {
            super::protocol::encode_rewrite_rdata(rtype, value, rtype).ok_or(())?;
            Ok(DnsRewriteAction::Record {
                rtype,
                value: value.into(),
            })
        }
        _ => Err(()),
    }
}

const TYPE_A_NUMBER: u16 = 1;
const TYPE_AAAA_NUMBER: u16 = 28;
const TYPE_CNAME_NUMBER: u16 = 5;
const TYPE_PTR_NUMBER: u16 = 12;
const TYPE_MX_NUMBER: u16 = 15;
const TYPE_TXT_NUMBER: u16 = 16;
const TYPE_SRV_NUMBER: u16 = 33;

fn parse_query_types(raw: &str) -> Result<QueryTypes, ()> {
    let values = raw.split('|').collect::<Vec<_>>();
    if values.is_empty() {
        return Err(());
    }
    let excluded = values[0].starts_with('~');
    let mut types = Vec::with_capacity(values.len());
    for value in values {
        if value.starts_with('~') != excluded {
            return Err(());
        }
        types.push(query_type_number(value.trim_start_matches('~')).ok_or(())?);
    }
    Ok(if excluded {
        QueryTypes::Exclude(types.into_boxed_slice())
    } else {
        QueryTypes::Include(types.into_boxed_slice())
    })
}

fn query_type_number(value: &str) -> Option<u16> {
    match value.to_ascii_uppercase().as_str() {
        "A" => Some(1),
        "NS" => Some(2),
        "CNAME" => Some(5),
        "SOA" => Some(6),
        "PTR" => Some(12),
        "MX" => Some(15),
        "TXT" => Some(16),
        "AAAA" => Some(28),
        "SRV" => Some(33),
        "NAPTR" => Some(35),
        "DS" => Some(43),
        "RRSIG" => Some(46),
        "NSEC" => Some(47),
        "DNSKEY" => Some(48),
        "TLSA" => Some(52),
        "SVCB" => Some(64),
        "HTTPS" => Some(65),
        "CAA" => Some(257),
        "ANY" => Some(255),
        value => value.parse().ok().filter(|value| *value > 0),
    }
}

fn badfilter_target(line: &str) -> Option<String> {
    let trimmed = line.trim();
    let (pattern, modifiers) = trimmed.split_once('$')?;
    let remaining = modifiers
        .split(',')
        .filter(|modifier| !modifier.eq_ignore_ascii_case("badfilter"))
        .collect::<Vec<_>>();
    if remaining.len() == modifiers.split(',').count() {
        return None;
    }
    if remaining.is_empty() {
        Some(pattern.to_string())
    } else {
        Some(format!("{pattern}${}", remaining.join(",")))
    }
}

fn domain_matches(domain: &str, suffix: &str) -> bool {
    domain == suffix
        || domain
            .strip_suffix(suffix)
            .is_some_and(|prefix| prefix.ends_with('.'))
}

fn ignored_pattern_reason(pattern: &str) -> IgnoredRuleReason {
    if pattern.starts_with('/') && pattern.ends_with('/') {
        IgnoredRuleReason::Regex
    } else {
        IgnoredRuleReason::Invalid
    }
}

fn normalize_domain(value: &str) -> Option<Cow<'_, str>> {
    let domain = value.trim().trim_end_matches('.');

    if domain.is_empty() {
        return None;
    }
    if domain.contains('/') || domain.contains('*') || domain.contains(' ') {
        return None;
    }
    if !domain
        .chars()
        .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.'))
    {
        return None;
    }

    if domain.bytes().any(|byte| byte.is_ascii_uppercase()) {
        Some(Cow::Owned(domain.to_ascii_lowercase()))
    } else {
        Some(Cow::Borrowed(domain))
    }
}
