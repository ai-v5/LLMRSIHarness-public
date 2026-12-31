use chrono::Utc;
use rsi_core::id::new_knowledge_id;
use rsi_core::{
    redact_sensitive_text, AccessScope, KnowledgeCategory, KnowledgeEntry, RsiError,
    VerificationStatus,
};
use rsi_storage::SqliteStore;

/// Manages persistent, scoped knowledge entries with monotonic ACL inheritance and secret redaction.
#[derive(Clone)]
pub struct KnowledgeManager {
    store: SqliteStore,
}

impl KnowledgeManager {
    pub fn new(store: SqliteStore) -> Self {
        Self { store }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn add_entry(
        &self,
        title: impl Into<String>,
        category: KnowledgeCategory,
        content: impl Into<String>,
        source_task_id: impl Into<String>,
        source_agent_id: impl Into<String>,
        evidence_ids: Vec<String>,
        applicability: impl Into<String>,
        verification: VerificationStatus,
        confidence_bps: u16,
        access_scope: AccessScope,
    ) -> Result<KnowledgeEntry, RsiError> {
        let entry = KnowledgeEntry {
            id: new_knowledge_id(),
            title: title.into(),
            category,
            content: content.into(),
            source_task_id: source_task_id.into(),
            source_agent_id: source_agent_id.into(),
            evidence_ids,
            applicability: applicability.into(),
            verification,
            confidence_bps: confidence_bps.min(10_000),
            version: 1,
            expires_at: None,
            access_scope,
            superseded_by: None,
            created_at: Utc::now(),
        };
        self.store.insert_knowledge_entry(&entry)?;
        Ok(entry)
    }

    /// Creates a derived summary/knowledge entry whose AccessScope is strictly the tightest
    /// intersection of all source entries (never widening visibility by rewriting).
    #[allow(clippy::too_many_arguments)]
    pub fn derive_entry(
        &self,
        source_ids: &[String],
        title: impl Into<String>,
        category: KnowledgeCategory,
        content: impl Into<String>,
        source_task_id: impl Into<String>,
        source_agent_id: impl Into<String>,
        applicability: impl Into<String>,
    ) -> Result<KnowledgeEntry, RsiError> {
        let mut scopes = Vec::with_capacity(source_ids.len());
        let mut evidence_ids = Vec::new();
        for sid in source_ids {
            let src = self.store.get_knowledge_entry(sid)?;
            scopes.push(src.access_scope);
            evidence_ids.extend(src.evidence_ids);
        }
        let tightest = AccessScope::tightest(&scopes);
        self.add_entry(
            title,
            category,
            content,
            source_task_id,
            source_agent_id,
            evidence_ids,
            applicability,
            VerificationStatus::Unverified,
            7_000,
            tightest,
        )
    }

    /// Retrieves knowledge authorized for `requester_task_id` matching optional query/category.
    pub fn search_for_task(
        &self,
        requester_task_id: &str,
        query: Option<&str>,
        category: Option<KnowledgeCategory>,
    ) -> Result<Vec<KnowledgeEntry>, RsiError> {
        let task = self.store.get_task(requester_task_id)?;
        let harness = self
            .store
            .get_harness_revision(&task.current_harness_rev_id)?;
        let now = Utc::now();
        let q = query.map(|s| s.to_ascii_lowercase());

        let entries = self.store.list_all_knowledge()?;
        let mut out = Vec::new();
        for mut e in entries {
            if e.superseded_by.is_some() {
                continue;
            }
            if let Some(exp) = e.expires_at {
                if exp <= now {
                    continue;
                }
            }
            if !e.access_scope.can_read(requester_task_id) {
                continue;
            }
            // If cross-task read is disabled on the requester's harness, block entries from other tasks.
            if !harness.knowledge.allow_cross_task_read && e.source_task_id != requester_task_id {
                continue;
            }
            if let Some(cat) = category {
                if e.category != cat {
                    continue;
                }
            }
            if let Some(ref needle) = q {
                let hay =
                    format!("{} {} {}", e.title, e.content, e.applicability).to_ascii_lowercase();
                if !hay.contains(needle) {
                    continue;
                }
            }
            e.content = redact_sensitive_text(&e.content);
            out.push(e);
        }
        Ok(out)
    }

    /// Exports only entries allowed by the task's export policy and scope, redacting sensitive strings.
    pub fn export_safe_entries(
        &self,
        requester_task_id: &str,
        public_only: bool,
    ) -> Result<Vec<KnowledgeEntry>, RsiError> {
        let task = self.store.get_task(requester_task_id)?;
        let harness = self
            .store
            .get_harness_revision(&task.current_harness_rev_id)?;
        if !harness.knowledge.allow_export {
            return Err(RsiError::PermissionDenied(format!(
                "task '{requester_task_id}' harness prohibits knowledge export"
            )));
        }

        let entries = self.search_for_task(requester_task_id, None, None)?;
        let filtered = entries
            .into_iter()
            .filter(|e| !public_only || e.access_scope.is_public())
            .map(|mut e| {
                e.content = redact_sensitive_text(&e.content);
                e.title = redact_sensitive_text(&e.title);
                e
            })
            .collect();
        Ok(filtered)
    }
}
