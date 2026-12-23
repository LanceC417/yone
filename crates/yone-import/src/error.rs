//! Stable, secret-free error classification for offline import.

use std::fmt;

/// Stable import failure category. Values never contain input text, decoded
/// credentials, subscription URLs, or parser snippets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ImportError {
    InputTooLarge,
    EmptyInput,
    InvalidUtf8,
    ControlCharacter,
    LineTooLong,
    TooManyNodes,
    TooManyQueryParameters,
    QueryTooLong,
    Base64Invalid,
    Base64NestingLimit,
    UnknownFormat,
    UnsupportedScheme,
    UnsupportedProtocol,
    UnsupportedTransport,
    UnsupportedSecurity,
    UnsupportedPlugin,
    UnsupportedField,
    InvalidField,
    FieldTooLong,
    MissingField,
    MissingPort,
    InvalidPort,
    InvalidHost,
    InvalidUuid,
    EmptyCredential,
    InsecureSkipVerify,
    DuplicateParameter,
    InvalidUri,
    InvalidJson,
    JsonLimitExceeded,
    UnsupportedSip008Version,
    InvalidYaml,
    YamlMissingProxies,
    YamlNodeLimit,
    YamlDepthLimit,
    YamlAliasLimit,
    YamlUnsupportedTag,
    YamlDuplicateKey,
    NoNodes,
    Serialization,
}

impl ImportError {
    /// Stable machine-readable code; safe for logs and UI mapping.
    pub const fn code(self) -> &'static str {
        match self {
            Self::InputTooLarge => "INPUT_TOO_LARGE",
            Self::EmptyInput => "EMPTY_INPUT",
            Self::InvalidUtf8 => "INVALID_UTF8",
            Self::ControlCharacter => "CONTROL_CHARACTER",
            Self::LineTooLong => "LINE_TOO_LONG",
            Self::TooManyNodes => "TOO_MANY_NODES",
            Self::TooManyQueryParameters => "TOO_MANY_QUERY_PARAMETERS",
            Self::QueryTooLong => "QUERY_TOO_LONG",
            Self::Base64Invalid => "BASE64_INVALID",
            Self::Base64NestingLimit => "BASE64_NESTING_LIMIT",
            Self::UnknownFormat => "UNKNOWN_FORMAT",
            Self::UnsupportedScheme => "UNSUPPORTED_SCHEME",
            Self::UnsupportedProtocol => "UNSUPPORTED_PROTOCOL",
            Self::UnsupportedTransport => "UNSUPPORTED_TRANSPORT",
            Self::UnsupportedSecurity => "UNSUPPORTED_SECURITY",
            Self::UnsupportedPlugin => "UNSUPPORTED_PLUGIN",
            Self::UnsupportedField => "UNSUPPORTED_FIELD",
            Self::InvalidField => "INVALID_FIELD",
            Self::FieldTooLong => "FIELD_TOO_LONG",
            Self::MissingField => "MISSING_FIELD",
            Self::MissingPort => "MISSING_PORT",
            Self::InvalidPort => "INVALID_PORT",
            Self::InvalidHost => "INVALID_HOST",
            Self::InvalidUuid => "INVALID_UUID",
            Self::EmptyCredential => "EMPTY_CREDENTIAL",
            Self::InsecureSkipVerify => "INSECURE_SKIP_VERIFY",
            Self::DuplicateParameter => "DUPLICATE_PARAMETER",
            Self::InvalidUri => "INVALID_URI",
            Self::InvalidJson => "INVALID_JSON",
            Self::JsonLimitExceeded => "JSON_LIMIT_EXCEEDED",
            Self::UnsupportedSip008Version => "UNSUPPORTED_SIP008_VERSION",
            Self::InvalidYaml => "INVALID_YAML",
            Self::YamlMissingProxies => "YAML_MISSING_PROXIES",
            Self::YamlNodeLimit => "YAML_NODE_LIMIT",
            Self::YamlDepthLimit => "YAML_DEPTH_LIMIT",
            Self::YamlAliasLimit => "YAML_ALIAS_LIMIT",
            Self::YamlUnsupportedTag => "YAML_UNSUPPORTED_TAG",
            Self::YamlDuplicateKey => "YAML_DUPLICATE_KEY",
            Self::NoNodes => "NO_NODES",
            Self::Serialization => "SERIALIZATION",
        }
    }

    /// Fixed human-readable explanation containing no input-derived data.
    pub const fn description(self) -> &'static str {
        match self {
            Self::InputTooLarge => "input exceeds the byte limit",
            Self::EmptyInput => "input is empty",
            Self::InvalidUtf8 => "input is not valid UTF-8",
            Self::ControlCharacter => "input contains a forbidden control character",
            Self::LineTooLong => "an entry line exceeds the byte limit",
            Self::TooManyNodes => "the entry count exceeds the node limit",
            Self::TooManyQueryParameters => "a URI has too many query parameters",
            Self::QueryTooLong => "a URI query exceeds the byte limit",
            Self::Base64Invalid => "base64 payload is malformed or non-canonical",
            Self::Base64NestingLimit => "base64 wrapping exceeds the nesting limit",
            Self::UnknownFormat => "input does not match a supported import format",
            Self::UnsupportedScheme => "the share-link scheme is not supported",
            Self::UnsupportedProtocol => "the proxy protocol is not supported",
            Self::UnsupportedTransport => "the transport is not supported",
            Self::UnsupportedSecurity => "the security mode is not supported",
            Self::UnsupportedPlugin => "the Shadowsocks plugin or option is not supported",
            Self::UnsupportedField => "a field is not supported by this importer",
            Self::InvalidField => "a field value is invalid",
            Self::FieldTooLong => "a field exceeds its byte limit",
            Self::MissingField => "a required field is missing",
            Self::MissingPort => "an explicit port is required",
            Self::InvalidPort => "port must be an integer in 1..=65535",
            Self::InvalidHost => "server must be an IP literal or valid DNS hostname",
            Self::InvalidUuid => "UUID must use the strict 8-4-4-4-12 hexadecimal form",
            Self::EmptyCredential => "a credential or auth field is empty",
            Self::InsecureSkipVerify => "certificate verification bypass is rejected",
            Self::DuplicateParameter => "a parameter is duplicated or ambiguous",
            Self::InvalidUri => "URI syntax is invalid",
            Self::InvalidJson => "JSON is malformed or has an invalid shape",
            Self::JsonLimitExceeded => "JSON exceeds structural limits",
            Self::UnsupportedSip008Version => "only SIP008 version 1 is supported",
            Self::InvalidYaml => "YAML is malformed or has an invalid shape",
            Self::YamlMissingProxies => "YAML has no top-level proxies list",
            Self::YamlNodeLimit => "YAML exceeds the node limit",
            Self::YamlDepthLimit => "YAML exceeds the nesting depth limit",
            Self::YamlAliasLimit => "YAML exceeds the anchor/alias limit",
            Self::YamlUnsupportedTag => "YAML custom tags are not supported",
            Self::YamlDuplicateKey => "YAML mapping contains a duplicate key",
            Self::NoNodes => "no proxy nodes were found",
            Self::Serialization => "YAML serialization failed",
        }
    }
}

impl fmt::Display for ImportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code(), self.description())
    }
}

impl std::error::Error for ImportError {}

/// One rejected item in collect mode. Carries only an index and a static code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RejectedItem {
    /// Zero-based index among entries in the source container.
    pub index: usize,
    /// Stable secret-free reason.
    pub error: ImportError,
}
