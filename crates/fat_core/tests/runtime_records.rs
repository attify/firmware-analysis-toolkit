use fat_core::artifacts::{ArtifactKind, ArtifactRecord, ArtifactRetentionPolicy};
use fat_core::debug::{DebugCapability, DebugSurfaceKind};
use fat_core::diagnostics::{
    DiagnosticActionability, DiagnosticClass, DiagnosticConfidence, DiagnosticOwner,
    DiagnosticPhase, DiagnosticRecord, DiagnosticSeverity,
};
use fat_core::ids::stable_prefixed_id;
use fat_core::recipes::{FallbackPolicy, RecipeRecord};
use fat_core::runs::{
    RunOrigin, RunRecord, RunStatus, RuntimeEndpoint, RuntimeEndpointKind, SubstrateKind,
};
use fat_core::sessions::{GoalProgress, SessionOrigin, SessionRecord, SessionStatus};

#[test]
fn constructors_use_stable_prefixed_ids() {
    let session_a = SessionRecord::new(
        "project-1",
        "target-1",
        "reach shell",
        "qemu-direct",
        SessionOrigin::Manual,
        "2026-03-27T00:00:00Z",
    );
    let session_b = SessionRecord::new(
        "project-1",
        "target-1",
        "reach shell",
        "qemu-direct",
        SessionOrigin::Manual,
        "2026-03-27T00:00:00Z",
    );
    assert_eq!(session_a.session_id, session_b.session_id);
    assert!(session_a.session_id.starts_with("sess-"));

    let run = RunRecord::new(
        &session_a.session_id,
        "recipe-1",
        "qemu-direct",
        SubstrateKind::NativeHost,
        1,
        RunOrigin::Manual,
    );
    assert!(run.run_id.starts_with("run-"));

    let artifact = ArtifactRecord::new(
        "project-1",
        "target-1",
        &session_a.session_id,
        &run.run_id,
        ArtifactKind::RuntimeLog,
        "console",
        "backend-driver",
        "driver-1",
        "2026-03-27T00:01:00Z",
        "logs/console.txt",
        "text/plain",
        120,
        None,
        "run-scoped evidence",
        ArtifactRetentionPolicy::Session,
    );
    assert!(artifact.artifact_id.starts_with("art-"));

    let diagnostic = DiagnosticRecord::new(
        &run.run_id,
        DiagnosticPhase::Boot,
        DiagnosticOwner::BackendDriver,
        DiagnosticClass::LaunchFailed,
        Some("qemu-exit".to_string()),
        DiagnosticSeverity::High,
        DiagnosticConfidence::High,
        DiagnosticActionability::FallbackRecommended,
        "boot exited before userspace",
        vec![artifact.artifact_id.clone()],
        vec![],
        vec!["retry with alternate substrate".to_string()],
    );
    assert!(diagnostic.diagnostic_id.starts_with("diag-"));

    let recipe = RecipeRecord::new(
        "target-1",
        "1.0.0",
        "reach shell",
        "qemu-direct",
        "native-host",
    )
    .with_fallback_policy(FallbackPolicy::RetryWithFallback);
    assert!(recipe.recipe_id.starts_with("recipe-"));
    assert_eq!(recipe.fallback_policy, FallbackPolicy::RetryWithFallback);
}

#[test]
fn stable_prefixed_ids_distinguish_slug_collisions_and_remain_stable() {
    let colliding_a = stable_prefixed_id("sess", ["Project One"]);
    let colliding_b = stable_prefixed_id("sess", ["Project/One"]);
    let repeated = stable_prefixed_id("sess", ["Project One"]);

    assert_eq!(colliding_a, repeated);
    assert_ne!(colliding_a, colliding_b);
    assert!(colliding_a.starts_with("sess-project-one-"));
    assert!(colliding_b.starts_with("sess-project-one-"));

    let session_a = SessionRecord::new(
        "project-3",
        "target-3",
        "reach shell",
        "qemu-direct",
        SessionOrigin::Manual,
        "2026-03-27T02:00:00Z",
    );
    let session_b = SessionRecord::new(
        "project-3",
        "target-3",
        "reach shell",
        "qemu-direct",
        SessionOrigin::Manual,
        "2026-03-27T02:00:00Z",
    );

    assert_eq!(session_a.session_id, session_b.session_id);
}

#[test]
fn core_enums_round_trip_through_json() {
    let values = [
        serde_json::to_value(SessionStatus::Draft).unwrap(),
        serde_json::to_value(GoalProgress::Substantial).unwrap(),
        serde_json::to_value(RunStatus::DegradedCompleted).unwrap(),
        serde_json::to_value(SubstrateKind::ManagedLinuxVm).unwrap(),
        serde_json::to_value(RuntimeEndpointKind::Debugger).unwrap(),
        serde_json::to_value(DebugSurfaceKind::Monitor).unwrap(),
        serde_json::to_value(DebugCapability::DiagnosticsSupported).unwrap(),
    ];

    assert_eq!(
        serde_json::from_value::<SessionStatus>(values[0].clone()).unwrap(),
        SessionStatus::Draft
    );
    assert_eq!(
        serde_json::from_value::<GoalProgress>(values[1].clone()).unwrap(),
        GoalProgress::Substantial
    );
    assert_eq!(
        serde_json::from_value::<RunStatus>(values[2].clone()).unwrap(),
        RunStatus::DegradedCompleted
    );
    assert_eq!(
        serde_json::from_value::<SubstrateKind>(values[3].clone()).unwrap(),
        SubstrateKind::ManagedLinuxVm
    );
    assert_eq!(
        serde_json::from_value::<RuntimeEndpointKind>(values[4].clone()).unwrap(),
        RuntimeEndpointKind::Debugger
    );
    assert_eq!(
        serde_json::from_value::<DebugSurfaceKind>(values[5].clone()).unwrap(),
        DebugSurfaceKind::Monitor
    );
    assert_eq!(
        serde_json::from_value::<DebugCapability>(values[6].clone()).unwrap(),
        DebugCapability::DiagnosticsSupported
    );
}

#[test]
fn declared_only_port_records_round_trip_and_legacy_shape_is_recognised() {
    let declared =
        RuntimeEndpoint::new(RuntimeEndpointKind::PortForward, "port-80", "127.0.0.1", 80)
            .with_target_port(80)
            .as_declared_only();
    let serialized = serde_json::to_value(&declared).expect("serialize declared endpoint");
    assert_eq!(serialized["declared_only"], true);
    assert!(declared.is_declared_only());

    // Records written before the flag existed keep the same shape and are
    // recognised by it, so they are not advertised as host endpoints either.
    let legacy_json = serde_json::json!({
        "kind": "port-forward",
        "name": "port-8080",
        "host": "127.0.0.1",
        "port": 8080,
        "target_port": 8080,
        "uri": null,
    });
    let legacy: RuntimeEndpoint =
        serde_json::from_value(legacy_json).expect("read legacy endpoint");
    assert!(!legacy.declared_only);
    assert!(legacy.is_declared_only());

    let real_forward = RuntimeEndpoint::new(
        RuntimeEndpointKind::PortForward,
        "http-80",
        "127.0.0.1",
        45678,
    )
    .with_target_port(80)
    .with_uri("http://127.0.0.1:45678");
    assert!(!real_forward.is_declared_only());
    assert!(serde_json::to_value(&real_forward)
        .expect("serialize real endpoint")
        .get("declared_only")
        .is_none());
}

#[test]
fn legacy_declared_only_shape_does_not_hide_real_port_forward_records() {
    // Only the exact old synthesized signature may be inferred for pre-flag
    // records; real forwards with similar names must stay visible.
    let non_loopback = RuntimeEndpoint::new(
        RuntimeEndpointKind::PortForward,
        "port-80",
        "192.168.0.1",
        80,
    )
    .with_target_port(80);
    assert!(!non_loopback.is_declared_only());

    let suffixed = RuntimeEndpoint::new(
        RuntimeEndpointKind::PortForward,
        "port-80-tcp",
        "127.0.0.1",
        80,
    )
    .with_target_port(80);
    assert!(!suffixed.is_declared_only());

    let with_uri =
        RuntimeEndpoint::new(RuntimeEndpointKind::PortForward, "port-80", "127.0.0.1", 80)
            .with_target_port(80)
            .with_uri("http://127.0.0.1:80");
    assert!(!with_uri.is_declared_only());

    let no_target =
        RuntimeEndpoint::new(RuntimeEndpointKind::PortForward, "port-80", "127.0.0.1", 80);
    assert!(!no_target.is_declared_only());

    let different_target = RuntimeEndpoint::new(
        RuntimeEndpointKind::PortForward,
        "port-8080",
        "127.0.0.1",
        8080,
    )
    .with_target_port(80);
    assert!(!different_target.is_declared_only());

    let wrong_kind = RuntimeEndpoint::new(RuntimeEndpointKind::Service, "port-80", "127.0.0.1", 80)
        .with_target_port(80);
    assert!(!wrong_kind.is_declared_only());

    let exact_legacy = RuntimeEndpoint::new(
        RuntimeEndpointKind::PortForward,
        "port-8080",
        "127.0.0.1",
        8080,
    )
    .with_target_port(8080);
    assert!(exact_legacy.is_declared_only());
}

#[test]
fn stable_prefixed_id_helper_uses_component_slugs() {
    let id = stable_prefixed_id("sess", ["Project One", "Target/Two", ""]);
    assert!(id.starts_with("sess-project-one-target-two-"));
    assert_eq!(
        id,
        stable_prefixed_id("sess", ["Project One", "Target/Two", ""])
    );
}
