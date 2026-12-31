pub mod presenter;
pub mod server;
pub mod snapshot;

pub use presenter::{
    default_presenter_role_spec, synthesize_default_presenter_spec, AgentRoleAnnotation,
    PresenterFlowEdge, PresenterFlowNode, PresenterKpi, PresenterSection, PresenterSeries,
    PresenterViewSpec, PRESENTER_SCHEMA_VERSION,
};
pub use server::{
    serve_dashboard, spawn_dashboard_for_test, DashboardHandle, DashboardServerConfig,
    DEFAULT_DASHBOARD_HTML,
};
pub use snapshot::{
    AgentGraph, AgentGraphEdge, AgentGraphNode, DashboardReader, FleetOverview,
    TaskDashboardSnapshot, TaskSummaryCard,
};
