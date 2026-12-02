#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use wardline_core::capability::{host_matches_pattern, parse_canonical_destination};
use wardline_core::path::{looks_like_windows_path, normalize_host_lexical_path};
use wardline_core::{ArchExecutionMode, IsolationLevel};

use crate::sessions::{SessionConfig, SessionPhase};
use crate::PolicyError;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EgressMode {
    Blocked,
    #[default]
    ProxyOnly,
    DirectAllowed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchitectureConfig {
    #[serde(default)]
    pub mode: ArchExecutionMode,
}

impl Default for ArchitectureConfig {
    fn default() -> Self {
        Self {
            mode: ArchExecutionMode::StrictNative,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionConfig {
    #[serde(default)]
    pub isolation: IsolationLevel,
    #[serde(default = "default_dot")]
    pub working_dir: String,
    #[serde(default)]
    pub inherit_env: bool,
    #[serde(default)]
    pub allowed_env: Vec<String>,
    #[serde(default = "default_true")]
    pub deny_scripts: bool,
    #[serde(default = "default_true")]
    pub deny_lolbins: bool,
    #[serde(default)]
    pub allow_binaries: Vec<String>,
    #[serde(default)]
    pub allow_inline_shell: bool,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u32,
    #[serde(default = "default_memory_mb")]
    pub max_memory_mb: u64,
    #[serde(default = "default_max_procs")]
    pub max_processes: u32,
    #[serde(default = "default_cpu_rate")]
    pub cpu_rate_percent: u32,
    #[serde(default = "default_true")]
    pub acg: bool,
    #[serde(default = "default_true")]
    pub cet_shadow_stack: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkspaceMode {
    #[default]
    InPlace,
    #[serde(rename = "session-copy", alias = "session_copy")]
    SessionCopy,
    #[serde(rename = "escrow")]
    Escrow,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct FilesystemConfig {
    #[serde(default)]
    pub workspace_read: Vec<String>,
    #[serde(default)]
    pub workspace_write: Vec<String>,
    #[serde(default)]
    pub denied_prefixes: Vec<String>,
    #[serde(default)]
    pub workspace_mode: WorkspaceMode,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct DestinationAlias {
    pub alias: String,
    pub host: String,
    #[serde(default)]
    pub methods: Vec<String>,
    #[serde(default)]
    pub paths: Vec<String>,
    #[serde(default)]
    pub bind_grant: Option<String>,
    #[serde(default)]
    pub max_bytes_total: Option<u64>,
    #[serde(default)]
    pub max_requests: Option<u64>,
    #[serde(default)]
    pub trusted_source: bool,
    #[serde(default)]
    pub allow_confidential_egress: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct NetworkConfig {
    #[serde(default)]
    pub egress_mode: EgressMode,
    #[serde(default)]
    pub allow_ipv6: bool,
    #[serde(default)]
    pub allow_private_ips: bool,
    #[serde(default)]
    pub allow_metadata_ips: bool,
    #[serde(default)]
    pub allowed_destinations: Vec<String>,
    #[serde(default)]
    pub destinations: Vec<DestinationAlias>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CredentialsConfig {
    #[serde(default)]
    pub allowed_grants: Vec<String>,
    #[serde(default = "default_max_bytes")]
    pub max_bytes_per_request: u64,
}

impl Default for CredentialsConfig {
    fn default() -> Self {
        Self {
            allowed_grants: Vec::new(),
            max_bytes_per_request: default_max_bytes(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ApprovalRule {
    pub action: String,
    #[serde(default)]
    pub methods: Vec<String>,
    #[serde(default)]
    pub hosts: Vec<String>,
    #[serde(default)]
    pub paths: Vec<String>,
    #[serde(default)]
    pub binaries: Vec<String>,
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalConfig {
    #[serde(default = "default_true")]
    pub require_on_write: bool,
    #[serde(default = "default_true")]
    pub require_on_network_post: bool,
    #[serde(default = "default_ttl_secs")]
    pub default_ttl_secs: u64,
    #[serde(default)]
    pub require_for: Vec<ApprovalRule>,
}

impl Default for ApprovalConfig {
    fn default() -> Self {
        Self {
            require_on_write: true,
            require_on_network_post: true,
            default_ttl_secs: default_ttl_secs(),
            require_for: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct OperatorForbidConfig {
    #[serde(default)]
    pub binaries: Vec<String>,
    #[serde(default)]
    pub hosts: Vec<String>,
    #[serde(default)]
    pub paths: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditConfig {
    #[serde(default = "default_log_path")]
    pub log_path: String,
    #[serde(default = "default_lock_mode")]
    pub lock_mode: String,
    #[serde(default = "default_seal_interval")]
    pub seal_interval_events: u64,
}

impl Default for AuditConfig {
    fn default() -> Self {
        Self {
            log_path: default_log_path(),
            lock_mode: default_lock_mode(),
            seal_interval_events: default_seal_interval(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProvenancePolicyConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_true")]
    pub taint_external_http: bool,
    #[serde(default = "default_true")]
    pub require_approval_when_tainted: bool,
    #[serde(default)]
    pub deny_mutating_when_tainted: bool,
    #[serde(default)]
    pub require_approval_on_escrow_commit: bool,
}

impl Default for ProvenancePolicyConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            taint_external_http: true,
            require_approval_when_tainted: true,
            deny_mutating_when_tainted: false,
            require_approval_on_escrow_commit: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyManifest {
    pub version: u32,
    pub name: String,
    #[serde(default)]
    pub architecture: ArchitectureConfig,
    pub execution: ExecutionConfig,
    #[serde(default)]
    pub filesystem: FilesystemConfig,
    #[serde(default)]
    pub network: NetworkConfig,
    #[serde(default)]
    pub credentials: CredentialsConfig,
    #[serde(default)]
    pub approvals: ApprovalConfig,
    #[serde(default)]
    pub audit: AuditConfig,
    #[serde(default)]
    pub operator_forbid: OperatorForbidConfig,
    #[serde(default)]
    pub session: Option<SessionConfig>,
    #[serde(default)]
    pub provenance: ProvenancePolicyConfig,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DestinationRule {
    pub scheme: String,
    pub host_pattern: String,
    pub port: u16,
    pub path_prefix: String,
    pub allow_subpaths: bool,
}

impl DestinationRule {
    pub fn matches(&self, scheme: &str, host: &str, port: u16, path: &str) -> bool {
        if self.scheme != scheme || self.port != port {
            return false;
        }
        if !host_matches_pattern(host, &self.host_pattern) {
            return false;
        }
        if self.allow_subpaths {
            if self.path_prefix == "/" {
                return true;
            }
            path == self.path_prefix || path.starts_with(&format!("{}/", self.path_prefix))
        } else {
            path == self.path_prefix
        }
    }
}

#[derive(Debug, Clone)]
pub struct CompiledPolicy {
    pub manifest: PolicyManifest,
    pub read_roots: Vec<String>,
    pub write_roots: Vec<String>,
    pub denied_prefixes_raw_lc: Vec<String>,
    pub destination_rules: Vec<DestinationRule>,
}

fn default_dot() -> String {
    ".".to_string()
}
const fn default_true() -> bool {
    true
}
const fn default_timeout_ms() -> u32 {
    30_000
}
const fn default_memory_mb() -> u64 {
    512
}
const fn default_max_procs() -> u32 {
    16
}
const fn default_cpu_rate() -> u32 {
    50
}
const fn default_max_bytes() -> u64 {
    1_048_576
}
const fn default_ttl_secs() -> u64 {
    300
}
fn default_log_path() -> String {
    ".wardline/audit.wlog".to_string()
}
fn default_lock_mode() -> String {
    "exclusive_blocking".to_string()
}
const fn default_seal_interval() -> u64 {
    64
}

impl CompiledPolicy {
    pub fn from_toml_str(src: &str) -> Result<Self, PolicyError> {
        let manifest: PolicyManifest = toml::from_str(src)?;
        Self::compile(manifest)
    }

    pub fn compile(manifest: PolicyManifest) -> Result<Self, PolicyError> {
        if manifest.version != 1 {
            return Err(PolicyError::UnsupportedVersion(manifest.version));
        }
        if manifest.name.trim().is_empty() {
            return Err(PolicyError::Validation("policy name cannot be empty".into()));
        }
        if manifest.execution.timeout_ms == 0 || manifest.execution.max_memory_mb == 0 {
            return Err(PolicyError::Validation(
                "timeout_ms and max_memory_mb must be greater than zero".into(),
            ));
        }
        if manifest.execution.max_processes == 0
            || manifest.execution.cpu_rate_percent == 0
            || manifest.execution.cpu_rate_percent > 100
        {
            return Err(PolicyError::Validation(
                "max_processes must be >= 1 and cpu_rate_percent in 1..=100".into(),
            ));
        }

        let mut read_roots = Vec::with_capacity(manifest.filesystem.workspace_read.len());
        for raw in &manifest.filesystem.workspace_read {
            let norm = normalize_host_lexical_path(raw)
                .map_err(|e| PolicyError::Validation(format!("workspace_read '{raw}': {e}")))?;
            read_roots.push(norm);
        }

        let mut write_roots = Vec::with_capacity(manifest.filesystem.workspace_write.len());
        for raw in &manifest.filesystem.workspace_write {
            let norm = normalize_host_lexical_path(raw)
                .map_err(|e| PolicyError::Validation(format!("workspace_write '{raw}': {e}")))?;
            write_roots.push(norm);
        }

        let denied_prefixes_raw_lc = manifest
            .filesystem
            .denied_prefixes
            .iter()
            .map(|p| {
                normalize_host_lexical_path(p)
                    .unwrap_or_else(|_| {
                        if cfg!(windows) || looks_like_windows_path(p) {
                            p.replace('/', "\\")
                        } else {
                            p.replace('\\', "/")
                        }
                    })
                    .to_ascii_lowercase()
            })
            .collect();

        let destination_rules = compile_destination_rules(&manifest.network)?;

        if let Some(ref session) = manifest.session {
            for phase_cfg in [&session.setup, &session.run].into_iter().flatten() {
                for pat in &phase_cfg.allowed_destinations {
                    let _ = parse_destination_rule(pat)?;
                }
            }
        }

        Ok(Self {
            manifest,
            read_roots,
            write_roots,
            denied_prefixes_raw_lc,
            destination_rules,
        })
    }

    pub fn with_session_phase(&self, phase: SessionPhase) -> CompiledPolicy {
        let mut next = self.clone();
        let phase_cfg = match phase {
            SessionPhase::Setup => self.manifest.session.as_ref().and_then(|s| s.setup.as_ref()),
            SessionPhase::Run => self.manifest.session.as_ref().and_then(|s| s.run.as_ref()),
        };
        let Some(cfg) = phase_cfg else {
            return next;
        };
        if let Some(mode) = cfg.egress_mode {
            next.manifest.network.egress_mode = mode;
        }
        if !cfg.allow_binaries.is_empty() {
            next.manifest.execution.allow_binaries = cfg.allow_binaries.clone();
        }
        if !cfg.allowed_destinations.is_empty() {
            next.manifest.network.allowed_destinations = cfg.allowed_destinations.clone();
            if let Ok(rules) = compile_destination_rules(&next.manifest.network) {
                next.destination_rules = rules;
            }
        }
        next
    }

    pub fn resolve_destination_alias(&self, alias_or_host: &str) -> Option<&DestinationAlias> {
        self.manifest.network.destinations.iter().find(|d| {
            d.alias.eq_ignore_ascii_case(alias_or_host)
                || d.host.eq_ignore_ascii_case(alias_or_host)
                || d.host
                    .strip_prefix("https://")
                    .or_else(|| d.host.strip_prefix("http://"))
                    .is_some_and(|h| h.split(['/', ':']).next().is_some_and(|hn| hn.eq_ignore_ascii_case(alias_or_host)))
        })
    }

    pub fn resolve_destination_for_url(&self, raw_url: &str) -> Option<&DestinationAlias> {
        let (scheme, host, port, path) = parse_canonical_destination(raw_url).ok()?;
        self.manifest
            .network
            .destinations
            .iter()
            .find(|alias| alias_matches_destination(alias, &scheme, &host, port, &path))
    }

    pub fn is_trusted_http_source(&self, raw_url: &str) -> bool {
        let Ok((scheme, host, port, path)) = parse_canonical_destination(raw_url) else {
            return false;
        };
        let mut any_matched = false;
        for alias in &self.manifest.network.destinations {
            if alias_matches_destination(alias, &scheme, &host, port, &path) {
                any_matched = true;
                if !alias.trusted_source {
                    return false;
                }
            }
        }
        any_matched
    }
}

fn alias_matches_destination(
    alias: &DestinationAlias,
    scheme: &str,
    host: &str,
    port: u16,
    path: &str,
) -> bool {
    let Ok(rules) = compile_alias_rules(alias) else {
        return false;
    };
    rules.iter().any(|r| r.matches(scheme, host, port, path))
}

fn compile_alias_rules(alias: &DestinationAlias) -> Result<Vec<DestinationRule>, PolicyError> {
    let base = if alias.host.contains("://") {
        alias.host.trim_end_matches('/').to_string()
    } else {
        format!("https://{}", alias.host.trim_end_matches('/'))
    };
    let mut rules = Vec::new();
    if alias.paths.is_empty() {
        rules.push(parse_destination_rule(&format!("{base}/**"))?);
    } else {
        for p in &alias.paths {
            let clean_p = if p.starts_with('/') {
                p.clone()
            } else {
                format!("/{p}")
            };
            rules.push(parse_destination_rule(&format!("{base}{clean_p}"))?);
        }
    }
    Ok(rules)
}

fn parse_destination_rule(pat: &str) -> Result<DestinationRule, PolicyError> {
    let (scheme, host, port, raw_path) = parse_canonical_destination(pat)
        .map_err(|e| PolicyError::Validation(format!("allowed_destination '{pat}': {e}")))?;
    let (path_prefix, allow_subpaths) = if let Some(stripped) = raw_path.strip_suffix("/**") {
        (
            if stripped.is_empty() {
                "/".to_string()
            } else {
                stripped.to_string()
            },
            true,
        )
    } else {
        (raw_path, false)
    };
    Ok(DestinationRule {
        scheme,
        host_pattern: host,
        port,
        path_prefix,
        allow_subpaths,
    })
}

fn compile_destination_rules(network: &NetworkConfig) -> Result<Vec<DestinationRule>, PolicyError> {
    let mut destination_rules = Vec::with_capacity(network.allowed_destinations.len());
    for pat in &network.allowed_destinations {
        destination_rules.push(parse_destination_rule(pat)?);
    }
    for alias in &network.destinations {
        destination_rules.extend(compile_alias_rules(alias)?);
    }
    Ok(destination_rules)
}
