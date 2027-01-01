//! Compatibility surface for generation tools that are absent from this profile.
//! Arguments are intentionally not decoded: the capability cannot be enabled by
//! providing paths, selecting another layout, injecting a runner, or using force.

use crate::{ServiceError, Services};
use ioc_core::{Envelope, Tool};
use serde_json::{Value, json};

/// Legacy argument type retained for source compatibility.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GenerateArgs {
    pub ioc_path: String,
    pub output_dir: String,
    pub force: bool,
}

/// This entry point has the same unconditional refusal as service dispatch.
pub fn generate_project(_services: &Services, _args: &Value) -> Envelope {
    unavailable(Tool::GenerateProject)
}

pub(crate) fn unavailable(tool: Tool) -> Envelope {
    let mut response = ServiceError::BackendUnavailable(
        "Project generation is excluded from this distribution pending licence clearance.".into(),
    )
    .to_envelope(tool)
    .with_detail("reason", json!("license_clearance_required"))
    .with_data("available", json!(false));
    if tool == Tool::GenerateOffline {
        // Legacy envelope field; available=false means that no engine was run.
        response = response.with_data("engine", json!("rust"));
    }
    response
}
