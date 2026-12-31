pub mod acceptance;
pub mod experiment;
pub mod matrix;
pub mod rubric;
pub mod verifier;

pub use acceptance::{
    compute_median_and_iqr, mann_whitney_lower_is_better_significant, AcceptanceEngine,
    AcceptanceOutcome, ReleaseBenchmarkMetrics,
};
pub use experiment::{
    EvaluationIntegrityGuard, ExperimentComparisonSummary, ExperimentEngine, ExperimentMeasurement,
};
pub use matrix::{EvidenceMatrixReport, EvidenceMatrixReporter, EvidenceMatrixRow};
pub use rubric::RubricJudgeEngine;
pub use verifier::{
    DeliveryVerifier, EvidenceVerifier, FilesystemDeliveryVerifier, KernelArtifactChecksumVerifier,
    KernelCommandEvidenceVerifier, TestDeliveryVerifier,
};
