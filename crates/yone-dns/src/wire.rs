//! Bounded DNS wire-format types and validation-first codec.
//!
//! The decoder accepts only canonical, ASCII domain names, rejects forward,
//! dangling, and cyclic compression pointers, verifies that the message is
//! consumed exactly, and caps both record counts and byte size. It never
//! includes untrusted bytes in an error value.

use std::collections::BTreeSet;
use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

/// Largest DNS message representable by a two-byte length prefix.
pub const MAX_WIRE_MESSAGE_BYTES: usize = 65_535;
/// Largest expanded DNS name in wire format, including the root label.
pub const MAX_DNS_NAME_BYTES: usize = 255;
/// Largest single DNS label.
pub const MAX_LABEL_BYTES: usize = 63;

/// Stable wire-codec error classifications. No untrusted payload is retained.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum WireError {
    Truncated,
    MessageTooLong,
    TooManyQuestions,
    TooManyRecords,
    NameTooLong,
    LabelTooLong,
    InvalidLabel,
    InvalidName,
    ReservedLabelType,
    InvalidNamePointer,
    CompressionNotAllowed,
    PointerJumpsExceeded,
    TrailingData,
    InvalidRdata,
    InvalidOpt,
    InvalidRecord,
}

impl fmt::Display for WireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = match self {
            Self::Truncated => "truncated DNS message",
            Self::MessageTooLong => "DNS message exceeds configured size bound",
            Self::TooManyQuestions => "too many DNS questions",
            Self::TooManyRecords => "too many DNS resource records",
            Self::NameTooLong => "DNS name exceeds 255 wire bytes",
            Self::LabelTooLong => "DNS label exceeds 63 bytes",
            Self::InvalidLabel => "DNS label contains unsupported bytes",
            Self::InvalidName => "invalid DNS name",
            Self::ReservedLabelType => "reserved DNS label type",
            Self::InvalidNamePointer => "invalid DNS compression pointer",
            Self::CompressionNotAllowed => "compression pointer is not allowed in this field",
            Self::PointerJumpsExceeded => "DNS compression pointer jump limit exceeded",
            Self::TrailingData => "trailing bytes after DNS message",
            Self::InvalidRdata => "malformed DNS resource data",
            Self::InvalidOpt => "malformed EDNS OPT pseudo-record",
            Self::InvalidRecord => "malformed DNS resource record",
        };
        f.write_str(text)
    }
}

impl std::error::Error for WireError {}

/// A canonical ASCII DNS name: lowercase, without a trailing dot.
///
/// The root name is represented as ".". Non-ASCII names must be supplied in
/// their IDNA A-label (punycode) form. Printable ASCII labels (including
/// underscore and star) are accepted so service records remain usable.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Name(String);

impl Name {
    /// Canonicalizes and validates a textual DNS name. A single trailing dot is
    /// accepted.
    pub fn parse(input: &str) -> Result<Self, WireError> {
        if input.is_empty() {
            return Err(WireError::InvalidName);
        }
        if input == "." {
            return Ok(Self(".".to_owned()));
        }
        let trimmed = input.strip_suffix('.').unwrap_or(input);
        let mut canonical = String::with_capacity(trimmed.len());
        let mut wire_len = 1usize;
        for (index, label) in trimmed.split('.').enumerate() {
            if label.is_empty() {
                return Err(WireError::InvalidName);
            }
            if label.len() > MAX_LABEL_BYTES {
                return Err(WireError::LabelTooLong);
            }
            if label
                .bytes()
                .any(|b| !(0x21..=0x7e).contains(&b) || b == b'\\')
            {
                return Err(WireError::InvalidLabel);
            }
            wire_len = wire_len
                .checked_add(1 + label.len())
                .ok_or(WireError::NameTooLong)?;
            if wire_len > MAX_DNS_NAME_BYTES {
                return Err(WireError::NameTooLong);
            }
            if index != 0 {
                canonical.push('.');
            }
            canonical.push_str(&label.to_ascii_lowercase());
        }
        Ok(Self(canonical))
    }

    /// Parses a lookup host. Unlike general DNS names this rejects the root
    /// and wildcard labels.
    pub fn parse_host(input: &str) -> Result<Self, WireError> {
        let name = Self::parse(input)?;
        if name.is_root() || name.labels().any(|label| label.contains('*')) {
            return Err(WireError::InvalidName);
        }
        Ok(name)
    }

    /// The DNS root name.
    pub fn root() -> Self {
        Self(".".to_owned())
    }

    /// The root name.
    pub fn is_root(&self) -> bool {
        self.0 == "."
    }

    /// Canonical textual representation.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Iterates labels from left to right. The root has no labels.
    pub fn labels(&self) -> impl Iterator<Item = &str> {
        let slice = if self.is_root() { "" } else { self.0.as_str() };
        slice.split('.').filter(|label| !label.is_empty())
    }

    /// Number of labels. The root has zero.
    pub fn label_count(&self) -> usize {
        self.labels().count()
    }

    /// Returns true when self is suffix or a subdomain of suffix.
    pub fn is_subdomain_of(&self, suffix: &Name) -> bool {
        if suffix.is_root() {
            return true;
        }
        self.0 == suffix.0
            || (self.0.len() > suffix.0.len()
                && self.0.ends_with(&suffix.0)
                && self.0.as_bytes()[self.0.len() - suffix.0.len() - 1] == b'.')
    }

    /// Returns true only for a proper subdomain: the suffix itself and the
    /// root do not match. Label boundaries are preserved.
    pub fn is_strict_subdomain_of(&self, suffix: &Name) -> bool {
        !suffix.is_root()
            && self.0.len() > suffix.0.len()
            && self.0.ends_with(&suffix.0)
            && self.0.as_bytes()[self.0.len() - suffix.0.len() - 1] == b'.'
    }
}

impl fmt::Display for Name {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for Name {
    type Err = WireError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl AsRef<str> for Name {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl TryFrom<&str> for Name {
    type Error = WireError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::parse(value)
    }
}

/// DNS resource record type.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RecordType(pub u16);

impl RecordType {
    pub const A: Self = Self(1);
    pub const NS: Self = Self(2);
    pub const CNAME: Self = Self(5);
    pub const SOA: Self = Self(6);
    pub const PTR: Self = Self(12);
    pub const MX: Self = Self(15);
    pub const TXT: Self = Self(16);
    pub const AAAA: Self = Self(28);
    pub const SRV: Self = Self(33);
    pub const OPT: Self = Self(41);
    pub const SVCB: Self = Self(64);
    pub const HTTPS: Self = Self(65);
    pub const ANY: Self = Self(255);

    pub const fn as_u16(self) -> u16 {
        self.0
    }

    pub const fn from_u16(value: u16) -> Self {
        Self(value)
    }
}

impl fmt::Display for RecordType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "TYPE{}", self.0)
    }
}

impl From<u16> for RecordType {
    fn from(value: u16) -> Self {
        Self(value)
    }
}

/// DNS class (IN is the only class accepted by resolver configuration).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RecordClass(pub u16);

impl RecordClass {
    pub const IN: Self = Self(1);
    pub const ANY: Self = Self(255);

    pub const fn as_u16(self) -> u16 {
        self.0
    }

    pub const fn from_u16(value: u16) -> Self {
        Self(value)
    }
}

impl From<u16> for RecordClass {
    fn from(value: u16) -> Self {
        Self(value)
    }
}

/// DNS header flag bits.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Flags(pub u16);

impl Flags {
    pub const QR: u16 = 0x8000;
    pub const AA: u16 = 0x0400;
    pub const TC: u16 = 0x0200;
    pub const RD: u16 = 0x0100;
    pub const RA: u16 = 0x0080;
    pub const AD: u16 = 0x0020;
    pub const CD: u16 = 0x0010;

    pub const fn qr(self) -> bool {
        self.0 & Self::QR != 0
    }

    pub fn set_qr(&mut self, value: bool) {
        self.set_bit(Self::QR, value);
    }

    pub const fn opcode(self) -> u8 {
        ((self.0 >> 11) & 0x0f) as u8
    }

    pub fn set_opcode(&mut self, opcode: u8) {
        self.0 = (self.0 & !0x7800) | (((opcode as u16) & 0x0f) << 11);
    }

    pub const fn authoritative(self) -> bool {
        self.0 & Self::AA != 0
    }

    pub fn set_authoritative(&mut self, value: bool) {
        self.set_bit(Self::AA, value);
    }

    pub const fn truncated(self) -> bool {
        self.0 & Self::TC != 0
    }

    pub fn set_truncated(&mut self, value: bool) {
        self.set_bit(Self::TC, value);
    }

    pub const fn recursion_desired(self) -> bool {
        self.0 & Self::RD != 0
    }

    pub fn set_recursion_desired(&mut self, value: bool) {
        self.set_bit(Self::RD, value);
    }

    pub const fn recursion_available(self) -> bool {
        self.0 & Self::RA != 0
    }

    pub fn set_recursion_available(&mut self, value: bool) {
        self.set_bit(Self::RA, value);
    }

    pub const fn authentic_data(self) -> bool {
        self.0 & Self::AD != 0
    }

    pub const fn checking_disabled(self) -> bool {
        self.0 & Self::CD != 0
    }

    pub const fn base_rcode(self) -> u8 {
        (self.0 & 0x0f) as u8
    }

    fn set_rcode_low(&mut self, rcode: u8) {
        self.0 = (self.0 & !0x000f) | (rcode as u16 & 0x000f);
    }

    fn set_bit(&mut self, bit: u16, value: bool) {
        if value {
            self.0 |= bit;
        } else {
            self.0 &= !bit;
        }
    }
}

/// Combined DNS response code (header RCODE plus EDNS extended bits).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ResponseCode {
    NoError,
    FormErr,
    ServFail,
    NxDomain,
    NotImp,
    Refused,
    BadVers,
    Other(u16),
}

impl ResponseCode {
    pub const fn from_u16(code: u16) -> Self {
        match code {
            0 => Self::NoError,
            1 => Self::FormErr,
            2 => Self::ServFail,
            3 => Self::NxDomain,
            4 => Self::NotImp,
            5 => Self::Refused,
            16 => Self::BadVers,
            other => Self::Other(other),
        }
    }

    pub const fn as_u16(self) -> u16 {
        match self {
            Self::NoError => 0,
            Self::FormErr => 1,
            Self::ServFail => 2,
            Self::NxDomain => 3,
            Self::NotImp => 4,
            Self::Refused => 5,
            Self::BadVers => 16,
            Self::Other(other) => other,
        }
    }
}

impl fmt::Display for ResponseCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RCODE{}", self.as_u16())
    }
}

/// One question in the DNS question section.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DnsQuestion {
    pub name: Name,
    pub qtype: RecordType,
    pub qclass: RecordClass,
}

impl DnsQuestion {
    pub fn new(name: Name, qtype: RecordType) -> Self {
        Self {
            name,
            qtype,
            qclass: RecordClass::IN,
        }
    }
}

/// One EDNS0 option.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EdnsOption {
    pub code: u16,
    pub data: Vec<u8>,
}

/// Decoded EDNS0 OPT pseudo-record. OPT records are not exposed as ordinary
/// resource records and may appear at most once in the additional section.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Edns {
    pub udp_payload_size: u16,
    pub extended_rcode: u8,
    pub version: u8,
    pub dnssec_ok: bool,
    /// Remaining EDNS flags (the DO bit is stored separately).
    pub flags: u16,
    pub options: Vec<EdnsOption>,
}

impl Edns {
    /// Constructs a plain EDNS0 OPT record with the given advertised UDP size.
    pub fn new(udp_payload_size: u16) -> Self {
        Self {
            udp_payload_size,
            extended_rcode: 0,
            version: 0,
            dnssec_ok: false,
            flags: 0,
            options: Vec::new(),
        }
    }
}

/// One SvcParam (RFC 9460) in wire order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SvcParam {
    pub key: u16,
    pub value: Vec<u8>,
}

/// Typed resource data for supported RR types, with an inert raw fallback for
/// unknown types. Unknown data is never interpreted or followed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RData {
    A(Ipv4Addr),
    AAAA(Ipv6Addr),
    NS(Name),
    CNAME(Name),
    PTR(Name),
    MX {
        preference: u16,
        exchange: Name,
    },
    TXT(Vec<Vec<u8>>),
    SOA {
        mname: Name,
        rname: Name,
        serial: u32,
        refresh: u32,
        retry: u32,
        expire: u32,
        minimum: u32,
    },
    SRV {
        priority: u16,
        weight: u16,
        port: u16,
        target: Name,
    },
    SVCB {
        priority: u16,
        target: Name,
        params: Vec<SvcParam>,
    },
    HTTPS {
        priority: u16,
        target: Name,
        params: Vec<SvcParam>,
    },
    Unknown(Vec<u8>),
}

/// A resource record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResourceRecord {
    pub name: Name,
    pub record_type: RecordType,
    pub class: RecordClass,
    pub ttl: u32,
    pub rdata: RData,
}

/// A complete DNS message. OPT pseudo-records live in DnsMessage::edns.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DnsMessage {
    pub id: u16,
    pub flags: Flags,
    pub questions: Vec<DnsQuestion>,
    pub answers: Vec<ResourceRecord>,
    pub authorities: Vec<ResourceRecord>,
    pub additionals: Vec<ResourceRecord>,
    pub edns: Option<Edns>,
}

impl DnsMessage {
    /// Constructs a recursive query with one IN question.
    pub fn query(id: u16, name: Name, qtype: RecordType) -> Self {
        let mut flags = Flags::default();
        flags.set_recursion_desired(true);
        Self {
            id,
            flags,
            questions: vec![DnsQuestion::new(name, qtype)],
            answers: Vec::new(),
            authorities: Vec::new(),
            additionals: Vec::new(),
            edns: None,
        }
    }

    /// Combined response code including EDNS extended RCODE bits.
    pub fn rcode(&self) -> ResponseCode {
        let low = self.flags.base_rcode() as u16;
        let high = self
            .edns
            .as_ref()
            .map_or(0u16, |edns| (edns.extended_rcode as u16) << 4);
        ResponseCode::from_u16(low | high)
    }

    /// Sets the combined response code; allocates EDNS only when required for
    /// a code that does not fit in the four header bits.
    pub fn set_rcode(&mut self, rcode: ResponseCode) {
        let value = rcode.as_u16();
        self.flags.set_rcode_low(value as u8);
        if value > 15 {
            self.edns
                .get_or_insert_with(|| Edns::new(1232))
                .extended_rcode = (value >> 4) as u8;
        } else if let Some(edns) = self.edns.as_mut() {
            edns.extended_rcode = 0;
        }
    }
}

/// Resource and byte bounds for decoding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecodeLimits {
    /// Maximum accepted message length. Clamped to the protocol maximum.
    pub max_bytes: usize,
    pub max_questions: usize,
    pub max_records: usize,
    pub max_pointer_jumps: usize,
}

impl Default for DecodeLimits {
    fn default() -> Self {
        Self {
            max_bytes: MAX_WIRE_MESSAGE_BYTES,
            max_questions: 16,
            max_records: 1024,
            max_pointer_jumps: 16,
        }
    }
}

/// Resource and byte bounds for encoding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EncodeLimits {
    pub max_bytes: usize,
    pub max_questions: usize,
    pub max_records: usize,
}

impl Default for EncodeLimits {
    fn default() -> Self {
        Self {
            max_bytes: MAX_WIRE_MESSAGE_BYTES,
            max_questions: 16,
            max_records: 1024,
        }
    }
}

struct DecodeContext<'a> {
    bytes: &'a [u8],
    limits: DecodeLimits,
    valid_name_offsets: BTreeSet<usize>,
}

impl DecodeContext<'_> {
    fn decode_name(
        &mut self,
        start: usize,
        allow_pointer: bool,
    ) -> Result<(Name, usize), WireError> {
        if start >= self.bytes.len() {
            return Err(WireError::Truncated);
        }
        let mut pos = start;
        let mut after_original: Option<usize> = None;
        let mut labels: Vec<String> = Vec::new();
        let mut wire_len = 1usize;
        let mut jumps = 0usize;
        let mut collected_offsets = vec![start];

        loop {
            if pos >= self.bytes.len() {
                return Err(WireError::Truncated);
            }
            let length_byte = self.bytes[pos];
            match length_byte & 0xc0 {
                0x00 => {
                    let label_len = length_byte as usize;
                    if label_len == 0 {
                        collected_offsets.push(pos);
                        let consumed = after_original.unwrap_or(pos + 1);
                        self.valid_name_offsets.extend(collected_offsets);
                        let name = if labels.is_empty() {
                            Name::root()
                        } else {
                            Name(labels.join("."))
                        };
                        return Ok((name, consumed));
                    }
                    if label_len > MAX_LABEL_BYTES {
                        return Err(WireError::LabelTooLong);
                    }
                    let label_start = pos + 1;
                    let label_end = label_start
                        .checked_add(label_len)
                        .ok_or(WireError::Truncated)?;
                    if label_end > self.bytes.len() {
                        return Err(WireError::Truncated);
                    }
                    wire_len = wire_len
                        .checked_add(1 + label_len)
                        .ok_or(WireError::NameTooLong)?;
                    if wire_len > MAX_DNS_NAME_BYTES {
                        return Err(WireError::NameTooLong);
                    }
                    let label_bytes = &self.bytes[label_start..label_end];
                    if label_bytes
                        .iter()
                        .any(|b| !(0x21..=0x7e).contains(b) || *b == b'\\')
                    {
                        return Err(WireError::InvalidLabel);
                    }
                    let label = std::str::from_utf8(label_bytes)
                        .map_err(|_| WireError::InvalidLabel)?
                        .to_ascii_lowercase();
                    collected_offsets.push(pos);
                    labels.push(label);
                    pos = label_end;
                }
                0xc0 => {
                    if !allow_pointer {
                        return Err(WireError::CompressionNotAllowed);
                    }
                    if pos + 1 >= self.bytes.len() {
                        return Err(WireError::Truncated);
                    }
                    if after_original.is_none() {
                        after_original = Some(pos + 2);
                    }
                    let pointer =
                        (((length_byte & 0x3f) as usize) << 8) | self.bytes[pos + 1] as usize;
                    if pointer >= pos || !self.valid_name_offsets.contains(&pointer) {
                        return Err(WireError::InvalidNamePointer);
                    }
                    jumps += 1;
                    if jumps > self.limits.max_pointer_jumps {
                        return Err(WireError::PointerJumpsExceeded);
                    }
                    pos = pointer;
                }
                _ => return Err(WireError::ReservedLabelType),
            }
        }
    }

    fn read_u16(&self, position: &mut usize) -> Result<u16, WireError> {
        let end = position.checked_add(2).ok_or(WireError::Truncated)?;
        if end > self.bytes.len() {
            return Err(WireError::Truncated);
        }
        let value = u16::from_be_bytes([self.bytes[*position], self.bytes[*position + 1]]);
        *position = end;
        Ok(value)
    }

    fn read_u32(&self, position: &mut usize) -> Result<u32, WireError> {
        let end = position.checked_add(4).ok_or(WireError::Truncated)?;
        if end > self.bytes.len() {
            return Err(WireError::Truncated);
        }
        let value = u32::from_be_bytes([
            self.bytes[*position],
            self.bytes[*position + 1],
            self.bytes[*position + 2],
            self.bytes[*position + 3],
        ]);
        *position = end;
        Ok(value)
    }

    fn decode_rdata(
        &mut self,
        record_type: RecordType,
        start: usize,
        end: usize,
    ) -> Result<RData, WireError> {
        let raw = &self.bytes[start..end];
        match record_type {
            RecordType::A => {
                if raw.len() != 4 {
                    return Err(WireError::InvalidRdata);
                }
                Ok(RData::A(Ipv4Addr::new(raw[0], raw[1], raw[2], raw[3])))
            }
            RecordType::AAAA => {
                if raw.len() != 16 {
                    return Err(WireError::InvalidRdata);
                }
                let mut octets = [0u8; 16];
                octets.copy_from_slice(raw);
                Ok(RData::AAAA(Ipv6Addr::from(octets)))
            }
            RecordType::NS | RecordType::CNAME | RecordType::PTR => {
                let (name, next) = self.decode_name(start, true)?;
                if next != end {
                    return Err(WireError::InvalidRdata);
                }
                Ok(match record_type {
                    RecordType::NS => RData::NS(name),
                    RecordType::CNAME => RData::CNAME(name),
                    _ => RData::PTR(name),
                })
            }
            RecordType::MX => {
                let mut position = start;
                let preference = self.read_u16(&mut position)?;
                let (exchange, next) = self.decode_name(position, true)?;
                if next != end {
                    return Err(WireError::InvalidRdata);
                }
                Ok(RData::MX {
                    preference,
                    exchange,
                })
            }
            RecordType::TXT => {
                if raw.is_empty() {
                    return Err(WireError::InvalidRdata);
                }
                let mut chunks = Vec::new();
                let mut position = 0usize;
                while position < raw.len() {
                    let chunk_len = raw[position] as usize;
                    position += 1;
                    let chunk_end = position
                        .checked_add(chunk_len)
                        .ok_or(WireError::InvalidRdata)?;
                    if chunk_end > raw.len() {
                        return Err(WireError::InvalidRdata);
                    }
                    chunks.push(raw[position..chunk_end].to_vec());
                    position = chunk_end;
                }
                Ok(RData::TXT(chunks))
            }
            RecordType::SOA => {
                let mut position = start;
                let (mname, next) = self.decode_name(position, true)?;
                position = next;
                let (rname, next) = self.decode_name(position, true)?;
                position = next;
                let serial = self.read_u32(&mut position)?;
                let refresh = self.read_u32(&mut position)?;
                let retry = self.read_u32(&mut position)?;
                let expire = self.read_u32(&mut position)?;
                let minimum = self.read_u32(&mut position)?;
                if position != end {
                    return Err(WireError::InvalidRdata);
                }
                Ok(RData::SOA {
                    mname,
                    rname,
                    serial,
                    refresh,
                    retry,
                    expire,
                    minimum,
                })
            }
            RecordType::SRV => {
                let mut position = start;
                let priority = self.read_u16(&mut position)?;
                let weight = self.read_u16(&mut position)?;
                let port = self.read_u16(&mut position)?;
                let (target, next) = self.decode_name(position, false)?;
                if next != end {
                    return Err(WireError::InvalidRdata);
                }
                Ok(RData::SRV {
                    priority,
                    weight,
                    port,
                    target,
                })
            }
            RecordType::SVCB | RecordType::HTTPS => {
                let mut position = start;
                let priority = self.read_u16(&mut position)?;
                let (target, next) = self.decode_name(position, false)?;
                position = next;
                let mut params = Vec::new();
                let mut previous_key: Option<u16> = None;
                while position < end {
                    let key = self.read_u16(&mut position)?;
                    let value_len = self.read_u16(&mut position)? as usize;
                    if let Some(previous) = previous_key {
                        if key <= previous {
                            return Err(WireError::InvalidRdata);
                        }
                    }
                    let value_end = position
                        .checked_add(value_len)
                        .ok_or(WireError::InvalidRdata)?;
                    if value_end > end {
                        return Err(WireError::InvalidRdata);
                    }
                    params.push(SvcParam {
                        key,
                        value: self.bytes[position..value_end].to_vec(),
                    });
                    previous_key = Some(key);
                    position = value_end;
                }
                if position != end || (priority == 0 && !params.is_empty()) {
                    return Err(WireError::InvalidRdata);
                }
                if record_type == RecordType::HTTPS {
                    Ok(RData::HTTPS {
                        priority,
                        target,
                        params,
                    })
                } else {
                    Ok(RData::SVCB {
                        priority,
                        target,
                        params,
                    })
                }
            }
            _ => Ok(RData::Unknown(raw.to_vec())),
        }
    }
}

/// Strictly decodes one complete DNS message with default resource bounds.
pub fn decode_message(bytes: &[u8]) -> Result<DnsMessage, WireError> {
    decode_message_with_limits(bytes, DecodeLimits::default())
}

/// Strictly decodes one complete DNS message.
pub fn decode_message_with_limits(
    bytes: &[u8],
    limits: DecodeLimits,
) -> Result<DnsMessage, WireError> {
    if bytes.len() > MAX_WIRE_MESSAGE_BYTES || bytes.len() > limits.max_bytes {
        return Err(WireError::MessageTooLong);
    }
    if bytes.len() < 12 {
        return Err(WireError::Truncated);
    }
    let id = u16::from_be_bytes([bytes[0], bytes[1]]);
    let flags = Flags(u16::from_be_bytes([bytes[2], bytes[3]]));
    let qdcount = u16::from_be_bytes([bytes[4], bytes[5]]) as usize;
    let ancount = u16::from_be_bytes([bytes[6], bytes[7]]) as usize;
    let nscount = u16::from_be_bytes([bytes[8], bytes[9]]) as usize;
    let arcount = u16::from_be_bytes([bytes[10], bytes[11]]) as usize;
    if qdcount > limits.max_questions {
        return Err(WireError::TooManyQuestions);
    }
    let total_records = ancount
        .checked_add(nscount)
        .and_then(|n| n.checked_add(arcount))
        .ok_or(WireError::TooManyRecords)?;
    if total_records > limits.max_records {
        return Err(WireError::TooManyRecords);
    }

    let mut context = DecodeContext {
        bytes,
        limits,
        valid_name_offsets: BTreeSet::new(),
    };
    let mut position = 12usize;

    let mut questions = Vec::with_capacity(qdcount.min(16));
    for _ in 0..qdcount {
        let (name, next) = context.decode_name(position, true)?;
        position = next;
        let qtype = RecordType(context.read_u16(&mut position)?);
        let qclass = RecordClass(context.read_u16(&mut position)?);
        questions.push(DnsQuestion {
            name,
            qtype,
            qclass,
        });
    }

    let mut edns: Option<Edns> = None;
    let mut decode_section = |count: usize,
                              is_additional: bool|
     -> Result<Vec<ResourceRecord>, WireError> {
        let mut records = Vec::with_capacity(count.min(64));
        for _ in 0..count {
            let (owner, next) = context.decode_name(position, true)?;
            position = next;
            let record_type = RecordType(context.read_u16(&mut position)?);
            let class = RecordClass(context.read_u16(&mut position)?);
            let ttl = context.read_u32(&mut position)?;
            let rdlength = context.read_u16(&mut position)? as usize;
            let rdata_start = position;
            let rdata_end = rdata_start
                .checked_add(rdlength)
                .ok_or(WireError::InvalidRecord)?;
            if rdata_end > bytes.len() {
                return Err(WireError::Truncated);
            }
            if record_type == RecordType::OPT {
                if !is_additional || edns.is_some() || !owner.is_root() {
                    return Err(WireError::InvalidOpt);
                }
                let extended_rcode = ((ttl >> 24) & 0xff) as u8;
                let version = ((ttl >> 16) & 0xff) as u8;
                let raw_flags = (ttl & 0xffff) as u16;
                let mut options = Vec::new();
                let mut option_pos = rdata_start;
                while option_pos < rdata_end {
                    if option_pos + 4 > rdata_end {
                        return Err(WireError::InvalidOpt);
                    }
                    let code = u16::from_be_bytes([bytes[option_pos], bytes[option_pos + 1]]);
                    let data_len =
                        u16::from_be_bytes([bytes[option_pos + 2], bytes[option_pos + 3]]) as usize;
                    option_pos += 4;
                    let option_end = option_pos
                        .checked_add(data_len)
                        .ok_or(WireError::InvalidOpt)?;
                    if option_end > rdata_end {
                        return Err(WireError::InvalidOpt);
                    }
                    options.push(EdnsOption {
                        code,
                        data: bytes[option_pos..option_end].to_vec(),
                    });
                    option_pos = option_end;
                }
                edns = Some(Edns {
                    udp_payload_size: class.0,
                    extended_rcode,
                    version,
                    dnssec_ok: raw_flags & 0x8000 != 0,
                    flags: raw_flags & 0x7fff,
                    options,
                });
                position = rdata_end;
                continue;
            }
            let rdata = context.decode_rdata(record_type, rdata_start, rdata_end)?;
            position = rdata_end;
            records.push(ResourceRecord {
                name: owner,
                record_type,
                class,
                ttl,
                rdata,
            });
        }
        Ok(records)
    };

    let answers = decode_section(ancount, false)?;
    let authorities = decode_section(nscount, false)?;
    let additionals = decode_section(arcount, true)?;

    if position != bytes.len() {
        return Err(WireError::TrailingData);
    }
    Ok(DnsMessage {
        id,
        flags,
        questions,
        answers,
        authorities,
        additionals,
        edns,
    })
}

fn push_u16(output: &mut Vec<u8>, value: u16) {
    output.extend_from_slice(&value.to_be_bytes());
}

fn push_u32(output: &mut Vec<u8>, value: u32) {
    output.extend_from_slice(&value.to_be_bytes());
}

fn push_name(output: &mut Vec<u8>, name: &Name) {
    if name.is_root() {
        output.push(0);
        return;
    }
    for label in name.labels() {
        output.push(label.len() as u8);
        output.extend_from_slice(label.as_bytes());
    }
    output.push(0);
}

fn encode_svc_params(
    output: &mut Vec<u8>,
    params: &[SvcParam],
    priority: u16,
    max_bytes: usize,
) -> Result<(), WireError> {
    if priority == 0 && !params.is_empty() {
        return Err(WireError::InvalidRdata);
    }
    let mut previous: Option<u16> = None;
    for param in params {
        if let Some(previous) = previous {
            if param.key <= previous {
                return Err(WireError::InvalidRdata);
            }
        }
        if param.value.len() > u16::MAX as usize {
            return Err(WireError::InvalidRdata);
        }
        if output
            .len()
            .saturating_add(4)
            .saturating_add(param.value.len())
            > max_bytes
        {
            return Err(WireError::MessageTooLong);
        }
        push_u16(output, param.key);
        push_u16(output, param.value.len() as u16);
        output.extend_from_slice(&param.value);
        previous = Some(param.key);
    }
    Ok(())
}

fn encode_rdata(
    output: &mut Vec<u8>,
    record_type: RecordType,
    rdata: &RData,
    max_bytes: usize,
) -> Result<(), WireError> {
    match (record_type, rdata) {
        (RecordType::A, RData::A(address)) => output.extend_from_slice(&address.octets()),
        (RecordType::AAAA, RData::AAAA(address)) => output.extend_from_slice(&address.octets()),
        (RecordType::NS, RData::NS(name))
        | (RecordType::CNAME, RData::CNAME(name))
        | (RecordType::PTR, RData::PTR(name)) => push_name(output, name),
        (
            RecordType::MX,
            RData::MX {
                preference,
                exchange,
            },
        ) => {
            push_u16(output, *preference);
            push_name(output, exchange);
        }
        (RecordType::TXT, RData::TXT(chunks)) => {
            if chunks.is_empty() {
                return Err(WireError::InvalidRdata);
            }
            for chunk in chunks {
                if chunk.len() > 255 {
                    return Err(WireError::InvalidRdata);
                }
                if output.len().saturating_add(1).saturating_add(chunk.len()) > max_bytes {
                    return Err(WireError::MessageTooLong);
                }
                output.push(chunk.len() as u8);
                output.extend_from_slice(chunk);
            }
        }
        (
            RecordType::SOA,
            RData::SOA {
                mname,
                rname,
                serial,
                refresh,
                retry,
                expire,
                minimum,
            },
        ) => {
            push_name(output, mname);
            push_name(output, rname);
            push_u32(output, *serial);
            push_u32(output, *refresh);
            push_u32(output, *retry);
            push_u32(output, *expire);
            push_u32(output, *minimum);
        }
        (
            RecordType::SRV,
            RData::SRV {
                priority,
                weight,
                port,
                target,
            },
        ) => {
            push_u16(output, *priority);
            push_u16(output, *weight);
            push_u16(output, *port);
            push_name(output, target);
        }
        (
            RecordType::SVCB,
            RData::SVCB {
                priority,
                target,
                params,
            },
        )
        | (
            RecordType::HTTPS,
            RData::HTTPS {
                priority,
                target,
                params,
            },
        ) => {
            push_u16(output, *priority);
            push_name(output, target);
            encode_svc_params(output, params, *priority, max_bytes)?;
        }
        (record_type, RData::Unknown(raw))
            if !matches!(
                record_type,
                RecordType::A
                    | RecordType::AAAA
                    | RecordType::NS
                    | RecordType::CNAME
                    | RecordType::PTR
                    | RecordType::MX
                    | RecordType::TXT
                    | RecordType::SOA
                    | RecordType::SRV
                    | RecordType::SVCB
                    | RecordType::HTTPS
                    | RecordType::OPT
            ) =>
        {
            if raw.len() > u16::MAX as usize {
                return Err(WireError::InvalidRdata);
            }
            if output.len().saturating_add(raw.len()) > max_bytes {
                return Err(WireError::MessageTooLong);
            }
            output.extend_from_slice(raw);
        }
        _ => return Err(WireError::InvalidRdata),
    }
    Ok(())
}

fn encode_record(
    output: &mut Vec<u8>,
    record: &ResourceRecord,
    max_bytes: usize,
) -> Result<(), WireError> {
    push_name(output, &record.name);
    push_u16(output, record.record_type.0);
    push_u16(output, record.class.0);
    push_u32(output, record.ttl);
    let rdata_len_position = output.len();
    push_u16(output, 0);
    let rdata_start = output.len();
    encode_rdata(output, record.record_type, &record.rdata, max_bytes)?;
    let rdata_len = output.len() - rdata_start;
    if rdata_len > u16::MAX as usize {
        return Err(WireError::InvalidRdata);
    }
    output[rdata_len_position..rdata_len_position + 2]
        .copy_from_slice(&(rdata_len as u16).to_be_bytes());
    Ok(())
}

/// Encodes one DNS message without compression and with default bounds.
pub fn encode_message(message: &DnsMessage) -> Result<Vec<u8>, WireError> {
    encode_message_with_limits(message, EncodeLimits::default())
}

/// Encodes one DNS message without compression under explicit resource bounds.
pub fn encode_message_with_limits(
    message: &DnsMessage,
    limits: EncodeLimits,
) -> Result<Vec<u8>, WireError> {
    let max_bytes = limits.max_bytes.min(MAX_WIRE_MESSAGE_BYTES);
    let total_records = message
        .answers
        .len()
        .checked_add(message.authorities.len())
        .and_then(|n| n.checked_add(message.additionals.len()))
        .and_then(|n| n.checked_add(usize::from(message.edns.is_some())))
        .ok_or(WireError::TooManyRecords)?;
    if message.questions.len() > limits.max_questions || message.questions.len() > u16::MAX as usize
    {
        return Err(WireError::TooManyQuestions);
    }
    if total_records > limits.max_records {
        return Err(WireError::TooManyRecords);
    }
    let section_count: [usize; 4] = [
        message.questions.len(),
        message.answers.len(),
        message.authorities.len(),
        message.additionals.len() + usize::from(message.edns.is_some()),
    ];
    if section_count.iter().any(|count| *count > u16::MAX as usize) {
        return Err(WireError::TooManyRecords);
    }
    if message
        .edns
        .as_ref()
        .is_some_and(|edns| edns.options.len() > 65_535)
    {
        return Err(WireError::TooManyRecords);
    }

    let mut output = Vec::with_capacity(64);
    push_u16(&mut output, message.id);
    push_u16(&mut output, message.flags.0);
    push_u16(&mut output, section_count[0] as u16);
    push_u16(&mut output, section_count[1] as u16);
    push_u16(&mut output, section_count[2] as u16);
    push_u16(&mut output, section_count[3] as u16);

    for question in &message.questions {
        push_name(&mut output, &question.name);
        push_u16(&mut output, question.qtype.0);
        push_u16(&mut output, question.qclass.0);
        if output.len() > max_bytes {
            return Err(WireError::MessageTooLong);
        }
    }
    for section in [&message.answers, &message.authorities, &message.additionals] {
        for record in section {
            encode_record(&mut output, record, max_bytes)?;
            if output.len() > max_bytes {
                return Err(WireError::MessageTooLong);
            }
        }
    }
    if let Some(edns) = &message.edns {
        output.push(0);
        push_u16(&mut output, RecordType::OPT.0);
        push_u16(&mut output, edns.udp_payload_size);
        let raw_flags = (edns.flags & 0x7fff) | if edns.dnssec_ok { 0x8000 } else { 0 };
        let ttl =
            ((edns.extended_rcode as u32) << 24) | ((edns.version as u32) << 16) | raw_flags as u32;
        push_u32(&mut output, ttl);
        let options_len: usize = edns
            .options
            .iter()
            .map(|option| 4usize.saturating_add(option.data.len()))
            .sum();
        if options_len > u16::MAX as usize {
            return Err(WireError::InvalidOpt);
        }
        push_u16(&mut output, options_len as u16);
        for option in &edns.options {
            if option.data.len() > u16::MAX as usize {
                return Err(WireError::InvalidOpt);
            }
            if output
                .len()
                .saturating_add(4)
                .saturating_add(option.data.len())
                > max_bytes
            {
                return Err(WireError::MessageTooLong);
            }
            push_u16(&mut output, option.code);
            push_u16(&mut output, option.data.len() as u16);
            output.extend_from_slice(&option.data);
        }
    }
    if output.len() > max_bytes {
        return Err(WireError::MessageTooLong);
    }
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rr(name: &str, record_type: RecordType, ttl: u32, rdata: RData) -> ResourceRecord {
        ResourceRecord {
            name: Name::parse(name).unwrap(),
            record_type,
            class: RecordClass::IN,
            ttl,
            rdata,
        }
    }

    fn sample_response() -> DnsMessage {
        let mut message =
            DnsMessage::query(0, Name::parse("www.example.test").unwrap(), RecordType::A);
        message.flags.set_qr(true);
        message.flags.set_recursion_available(true);
        message.answers = vec![
            rr(
                "www.example.test",
                RecordType::CNAME,
                60,
                RData::CNAME(Name::parse("edge.example.test").unwrap()),
            ),
            rr(
                "edge.example.test",
                RecordType::A,
                30,
                RData::A(Ipv4Addr::new(192, 0, 2, 10)),
            ),
        ];
        message.additionals = vec![rr(
            "example.test",
            RecordType::A,
            120,
            RData::A(Ipv4Addr::new(192, 0, 2, 1)),
        )];
        message.authorities = vec![rr(
            "example.test",
            RecordType::SOA,
            300,
            RData::SOA {
                mname: Name::parse("ns.example.test").unwrap(),
                rname: Name::parse("hostmaster.example.test").unwrap(),
                serial: 7,
                refresh: 3600,
                retry: 600,
                expire: 86_400,
                minimum: 60,
            },
        )];
        let mut edns = Edns::new(1232);
        edns.dnssec_ok = true;
        edns.options.push(EdnsOption {
            code: 12,
            data: vec![1, 2, 3, 4],
        });
        message.edns = Some(edns);
        message
    }

    #[test]
    fn names_canonicalize_and_validate() {
        assert_eq!(
            Name::parse("WWW.Example.COM.").unwrap().as_str(),
            "www.example.com"
        );
        assert_eq!(Name::parse(".").unwrap(), Name::root());
        assert_eq!(
            Name::parse("_Service._Tcp.example").unwrap().label_count(),
            3
        );
        assert_eq!(Name::parse("").unwrap_err(), WireError::InvalidName);
        assert_eq!(Name::parse("a..b").unwrap_err(), WireError::InvalidName);
        assert_eq!(Name::parse("a\\b").unwrap_err(), WireError::InvalidLabel);
        assert_eq!(
            Name::parse(&format!("{}.com", "a".repeat(64))).unwrap_err(),
            WireError::LabelTooLong
        );
        let too_long = [
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(62),
        ]
        .join(".");
        assert_eq!(Name::parse(&too_long).unwrap_err(), WireError::NameTooLong);
        assert!(Name::parse_host("*.example.com").is_err());
        assert!(Name::parse_host(".").is_err());
    }

    #[test]
    fn message_round_trip_without_compression() {
        let message = sample_response();
        let bytes = encode_message(&message).unwrap();
        let decoded = decode_message(&bytes).unwrap();
        assert_eq!(decoded, message);
        assert_eq!(decoded.id, 0);
        assert_eq!(decoded.rcode(), ResponseCode::NoError);
        assert!(decoded.flags.qr());
        assert!(decoded.flags.recursion_desired());
        assert!(decoded.edns.as_ref().unwrap().dnssec_ok);
    }

    #[test]
    fn decodes_compressed_names_and_rejects_bad_pointers() {
        let mut message =
            DnsMessage::query(7, Name::parse("www.example.test").unwrap(), RecordType::A);
        message.flags.set_qr(true);
        let mut bytes = encode_message(&message).unwrap();
        let answer_offset = bytes.len() as u16;
        bytes[6..8].copy_from_slice(&1u16.to_be_bytes());
        bytes.extend_from_slice(&[0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 60, 0, 2, 0xc0, 16]);
        assert_eq!(answer_offset, 34);
        let decoded = decode_message(&bytes).unwrap();
        assert_eq!(
            decoded.answers[0].name,
            Name::parse("www.example.test").unwrap()
        );
        assert_eq!(
            decoded.answers[0].rdata,
            RData::CNAME(Name::parse("example.test").unwrap())
        );

        let loop_bytes = vec![
            0, 1, 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0, 0xc0, 12, 0, 1, 0, 1,
        ];
        assert_eq!(
            decode_message(&loop_bytes).unwrap_err(),
            WireError::InvalidNamePointer
        );
        let forward = vec![
            0, 1, 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0, 0xc0, 14, 0, 1, 0, 1, 0,
        ];
        assert_eq!(
            decode_message(&forward).unwrap_err(),
            WireError::InvalidNamePointer
        );
        let header_ptr = vec![
            0, 1, 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0, 0xc0, 2, 0, 1, 0, 1,
        ];
        assert_eq!(
            decode_message(&header_ptr).unwrap_err(),
            WireError::InvalidNamePointer
        );
        let dangling = vec![
            0, 1, 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0, 0xc0, 250, 0, 1, 0, 1,
        ];
        assert_eq!(
            decode_message(&dangling).unwrap_err(),
            WireError::InvalidNamePointer
        );
    }

    #[test]
    fn rejects_truncation_trailing_data_and_reserved_labels() {
        let bytes = encode_message(&sample_response()).unwrap();
        for cut in 0..12 {
            assert_eq!(
                decode_message(&bytes[..cut]).unwrap_err(),
                WireError::Truncated
            );
        }
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert_eq!(
            decode_message(&trailing).unwrap_err(),
            WireError::TrailingData
        );
        let mut counted_too_high = bytes.clone();
        counted_too_high[7] = counted_too_high[7].wrapping_add(1);
        assert!(decode_message(&counted_too_high).is_err());
        let reserved = vec![0, 1, 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0, 0x80, 0, 1, 0, 1];
        assert_eq!(
            decode_message(&reserved).unwrap_err(),
            WireError::ReservedLabelType
        );
        let max = DecodeLimits {
            max_bytes: 16,
            ..DecodeLimits::default()
        };
        assert_eq!(
            decode_message_with_limits(&bytes, max).unwrap_err(),
            WireError::MessageTooLong
        );
        let many = DecodeLimits {
            max_records: 1,
            ..DecodeLimits::default()
        };
        assert_eq!(
            decode_message_with_limits(&bytes, many).unwrap_err(),
            WireError::TooManyRecords
        );
        let many_q = DecodeLimits {
            max_questions: 0,
            ..DecodeLimits::default()
        };
        assert_eq!(
            decode_message_with_limits(&bytes, many_q).unwrap_err(),
            WireError::TooManyQuestions
        );
    }

    #[test]
    fn rdata_round_trip_all_supported_types() {
        let mut message = DnsMessage::query(
            0x1234,
            Name::parse("example.test").unwrap(),
            RecordType::ANY,
        );
        message.flags.set_qr(true);
        message.answers = vec![
            rr(
                "example.test",
                RecordType::AAAA,
                1,
                RData::AAAA("2001:db8::1".parse().unwrap()),
            ),
            rr(
                "example.test",
                RecordType::NS,
                2,
                RData::NS(Name::parse("ns.example.test").unwrap()),
            ),
            rr(
                "example.test",
                RecordType::PTR,
                3,
                RData::PTR(Name::parse("pointer.example.test").unwrap()),
            ),
            rr(
                "example.test",
                RecordType::MX,
                4,
                RData::MX {
                    preference: 10,
                    exchange: Name::parse("mx.example.test").unwrap(),
                },
            ),
            rr(
                "example.test",
                RecordType::TXT,
                5,
                RData::TXT(vec![b"hello".to_vec(), vec![0xff, 0x00]]),
            ),
            rr(
                "example.test",
                RecordType::SRV,
                6,
                RData::SRV {
                    priority: 1,
                    weight: 2,
                    port: 443,
                    target: Name::parse("srv.example.test").unwrap(),
                },
            ),
            rr(
                "example.test",
                RecordType::SVCB,
                7,
                RData::SVCB {
                    priority: 1,
                    target: Name::parse("svc.example.test").unwrap(),
                    params: vec![SvcParam {
                        key: 1,
                        value: vec![2, b'h', b'2'],
                    }],
                },
            ),
            rr(
                "example.test",
                RecordType::HTTPS,
                8,
                RData::HTTPS {
                    priority: 1,
                    target: Name::parse("https.example.test").unwrap(),
                    params: vec![
                        SvcParam {
                            key: 1,
                            value: vec![2, b'h', b'3'],
                        },
                        SvcParam {
                            key: 4,
                            value: b"192.0.2.1".to_vec(),
                        },
                    ],
                },
            ),
            rr(
                "example.test",
                RecordType(99),
                9,
                RData::Unknown(vec![0xde, 0xad, 0xbe, 0xef]),
            ),
        ];
        let bytes = encode_message(&message).unwrap();
        let decoded = decode_message(&bytes).unwrap();
        assert_eq!(decoded, message);
    }

    #[test]
    fn extended_rcode_and_edns_validation() {
        let mut message = DnsMessage::query(1, Name::parse("example.test").unwrap(), RecordType::A);
        message.flags.set_qr(true);
        message.set_rcode(ResponseCode::Other(0x123));
        let bytes = encode_message(&message).unwrap();
        let decoded = decode_message(&bytes).unwrap();
        assert_eq!(decoded.rcode(), ResponseCode::Other(0x123));
        assert_eq!(decoded.edns.as_ref().unwrap().extended_rcode, 0x12);

        let mut bad = bytes.clone();
        bad[6..8].copy_from_slice(&1u16.to_be_bytes());
        bad[10..12].copy_from_slice(&0u16.to_be_bytes());
        assert_eq!(decode_message(&bad).unwrap_err(), WireError::InvalidOpt);

        let mut dup = encode_message(&{
            let mut m = DnsMessage::query(1, Name::parse("example.test").unwrap(), RecordType::A);
            m.edns = Some(Edns::new(1232));
            m
        })
        .unwrap();
        dup[10..12].copy_from_slice(&2u16.to_be_bytes());
        let opt: [u8; 11] = [0, 0, 41, 0x04, 0xd0, 0, 0, 0, 0, 0, 0];
        dup.extend_from_slice(&opt);
        assert_eq!(decode_message(&dup).unwrap_err(), WireError::InvalidOpt);
    }

    #[test]
    fn malformed_rdata_is_rejected() {
        let a_only = {
            let mut m = DnsMessage::query(1, Name::parse("a.test").unwrap(), RecordType::A);
            m.flags.set_qr(true);
            m.answers = vec![rr(
                "a.test",
                RecordType::A,
                1,
                RData::A(Ipv4Addr::LOCALHOST),
            )];
            encode_message(&m).unwrap()
        };
        let mut bad = a_only.clone();
        let rdlen_pos = bad.len() - 6;
        bad[rdlen_pos..rdlen_pos + 2].copy_from_slice(&5u16.to_be_bytes());
        bad.push(0);
        assert_eq!(decode_message(&bad).unwrap_err(), WireError::InvalidRdata);

        let mut srv_query = DnsMessage::query(1, Name::parse("srv.test").unwrap(), RecordType::SRV);
        srv_query.flags.set_qr(true);
        let mut raw = encode_message(&srv_query).unwrap();
        let owner = Name::parse("srv.test").unwrap();
        raw[6..8].copy_from_slice(&1u16.to_be_bytes());
        let mut record = Vec::new();
        push_name(&mut record, &owner);
        push_u16(&mut record, RecordType::SRV.0);
        push_u16(&mut record, RecordClass::IN.0);
        push_u32(&mut record, 30);
        let rdata = [0, 1, 0, 2, 0, 80, 0xc0, 12];
        push_u16(&mut record, rdata.len() as u16);
        record.extend_from_slice(&rdata);
        raw.extend_from_slice(&record);
        assert_eq!(
            decode_message(&raw).unwrap_err(),
            WireError::CompressionNotAllowed
        );
    }

    #[test]
    fn fuzzed_prefixes_and_mutations_never_panic() {
        let valid = encode_message(&sample_response()).unwrap();
        let mut seed = 0x9e37_79b9_7f4a_7c15u64;
        for length in 0..=valid.len() {
            let _ = decode_message(&valid[..length]);
        }
        for _ in 0..4000 {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            let mut mutated = valid.clone();
            let changes = (seed as usize % 8) + 1;
            for _ in 0..changes {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                let index = seed as usize % mutated.len();
                mutated[index] ^= (seed >> 32) as u8;
            }
            let _ = decode_message(&mutated);
        }
        for length in 0..256usize {
            let garbage: Vec<u8> = (0..length).map(|i| (i as u8).wrapping_mul(73)).collect();
            let _ = decode_message(&garbage);
        }
    }
}
