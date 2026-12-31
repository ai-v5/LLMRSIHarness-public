pub mod backends;
pub mod dsh;
pub mod execution;
pub mod jsonrpc_stdio;
pub mod local_cmd;
pub mod test_double;

pub use backends::{AntigravityProvider, CodexCliProvider};
pub use dsh::{DshConfig, DshProvider, DEFAULT_DSH_PERMISSION_MODE};
pub use jsonrpc_stdio::JsonRpcStdioProvider;
pub use local_cmd::LocalCommandProvider;
pub use test_double::{
    FaultInjectingProvider, FaultMode, SharedRemoteSink, TestDoubleProvider, WorkDoubleBehavior,
};

use rsi_core::RsiError;
use rsi_protocol::{Provider, ProviderCapabilities};
use std::collections::HashMap;
use std::sync::{Arc, RwLock};

#[derive(Default, Clone)]
pub struct ProviderRegistry {
    providers: Arc<RwLock<HashMap<String, Arc<dyn Provider>>>>,
}

impl ProviderRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers the default public providers (test double + unverified DSH/Codex/Antigravity skeletons).
    pub fn with_defaults() -> Self {
        let reg = Self::new();
        reg.register(Arc::new(TestDoubleProvider::new("test-double")));
        reg.register(Arc::new(DshProvider::new()));
        reg.register(Arc::new(CodexCliProvider::new()));
        reg.register(Arc::new(AntigravityProvider::new()));
        reg
    }

    pub fn register(&self, provider: Arc<dyn Provider>) {
        if let Ok(mut guard) = self.providers.write() {
            guard.insert(provider.id().to_string(), provider);
        }
    }

    pub fn get(&self, provider_id: &str) -> Result<Arc<dyn Provider>, RsiError> {
        let guard = self
            .providers
            .read()
            .map_err(|e| RsiError::ProviderError(format!("provider registry lock: {e}")))?;
        guard
            .get(provider_id)
            .cloned()
            .ok_or_else(|| RsiError::NotFound {
                entity: "Provider",
                id: provider_id.to_string(),
            })
    }

    pub fn list_capabilities(&self) -> Vec<ProviderCapabilities> {
        self.providers
            .read()
            .map(|g| g.values().map(|p| p.capabilities()).collect())
            .unwrap_or_default()
    }
}
