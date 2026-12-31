use serde::{Deserialize, Serialize};

/// Explicit support state for each provider capability.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CapabilityState {
    Supported,
    Missing,
    Unverified,
}

/// Kernel-assigned trust classification used to derive EvidenceOrigin authoritatively.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProviderTrustClass {
    SimulatedTestDouble,
    ExternalPlugin,
    KernelLocalCommand,
    RemoteBackend,
}

/// Capabilities declared by a provider backend (Section 6).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProviderCapabilities {
    pub provider_id: String,
    pub provider_kind: String,
    pub trust_class: ProviderTrustClass,
    /// True if submitting work or operations can incur billing or external side effects.
    pub side_effecting: bool,
    pub version: Option<String>,
    pub environment: String,
    pub verification_note: String,
    /// Must be true when the provider guarantees no implicit transport/SDK retries.
    pub no_implicit_retry: bool,
    pub discovery: CapabilityState,
    pub session_create: CapabilityState,
    pub work_submit: CapabilityState,
    pub progress_events: CapabilityState,
    pub status_query: CapabilityState,
    pub session_resume: CapabilityState,
    pub cancel_confirm: CapabilityState,
    pub artifact_refs: CapabilityState,
    pub usage_reporting: CapabilityState,
    pub readonly_operation_query: CapabilityState,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProviderProbeReport {
    pub provider_id: String,
    pub reachable: bool,
    pub verified: bool,
    pub detail: String,
    pub capabilities: ProviderCapabilities,
}
