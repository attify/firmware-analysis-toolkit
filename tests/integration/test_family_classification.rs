#[test]
fn test_family_classification_prefers_linux_router_arm_for_busybox_web_ui_arm_firmware() {
    let guess = fat_family::classifier::classify_for_test(vec![
        "arch:armel",
        "fs:squashfs",
        "init:busybox",
        "web:cgi",
        "nvram:present",
    ]);
    assert_eq!(guess.family_id, "linux-router-arm");
    assert!(guess.confidence > 0.5);
}

#[test]
fn test_family_classification_prefers_linux_router_mips_for_busybox_web_ui_mips_firmware() {
    let guess = fat_family::classifier::classify_for_test(vec![
        "arch:mipsel",
        "fs:squashfs",
        "init:busybox",
        "web:cgi",
        "nvram:present",
    ]);
    assert_eq!(guess.family_id, "linux-router-mips");
    assert!(guess.confidence > 0.5);
}

#[test]
fn test_family_classification_prefers_linux_edge_ai_onnx_for_onnx_runtime_signals() {
    let guess = fat_family::classifier::classify_for_test(vec![
        "arch:arm64",
        "fs:squashfs",
        "ai_format:onnx",
        "ai_lib:onnxruntime",
        "ai_lib:openvino",
    ]);
    assert_eq!(guess.family_id, "linux-edge-ai-onnx");
    assert!(guess.confidence > 0.5);
}

#[test]
fn test_family_classification_prefers_qualcomm_edge_ai_dlc_for_qnn_signals() {
    let guess = fat_family::classifier::classify_for_test(vec![
        "arch:arm64",
        "ai_format:dlc",
        "ai_lib:snpe",
        "ai_lib:qnn",
        "ai_lib:hexagon",
    ]);
    assert_eq!(guess.family_id, "qualcomm-edge-ai-dlc");
    assert!(guess.confidence > 0.5);
}

#[test]
fn preflight_requires_compatible_architecture_and_role_evidence() {
    use fat_family::classifier::classify_for_preflight;

    for signals in [
        vec!["fs:squashfs"],
        vec!["fs:squashfs", "arch:mixed"],
        vec![
            "fs:squashfs",
            "arch:armel",
            "busybox:present",
            "init:systemd",
        ],
        vec!["arch:armel", "fs:squashfs", "init:busybox", "web:cgi"],
        vec!["arch:mipsel", "fs:squashfs"],
        vec!["arch:arm64", "fs:squashfs", "init:busybox"],
        vec!["nvram:present", "web:cgi"],
        vec!["arch:unknown", "video:onvif"],
        vec!["arch:mips", "web:cgi", "nvram:present", "video:onvif"], // tied router and camera
        vec!["arch:mips", "arch:mixed", "nvram:present", "web:cgi"],
        vec!["arch:armel", "arch:mips", "video:onvif"],
        vec!["arch:arm", "arch:arm64", "service:dhcp", "web:cgi"],
        vec!["arch:arm64", "service:dhcp"],
        vec!["arch:arm64", "ai_format:onnx", "ai_lib:qnn"],
        vec!["arch:armel", "video:onvif"],
        vec!["arch:arm", "service:serial"],
        vec!["arch:arm64", "ai_format:tflite"],
    ] {
        let guess = classify_for_preflight(&signals);
        assert_eq!(guess.family_id, "unknown", "{signals:?}");
        assert_eq!(guess.confidence, 0.0);
        assert!(guess.evidence.is_empty());
    }
}

#[test]
fn preflight_scores_only_supported_roles_and_counts_architecture_once() {
    use fat_family::classifier::classify_for_preflight;

    for (signals, expected) in [
        (
            vec!["arch:armel", "nvram:present", "web:cgi"],
            "linux-router-arm",
        ),
        (
            vec!["arch:mips", "nvram:present", "web:cgi"],
            "linux-router-mips",
        ),
        (
            vec!["arch:mipsel", "video:onvif", "init:busybox"],
            "linux-camera-mips",
        ),
        (
            vec!["arch:armel", "device:medical"],
            "linux-medical-appliance-arm",
        ),
        (
            vec!["arch:aarch64", "service:dhcp", "web:cgi"],
            "linux-gateway-arm64",
        ),
        (
            vec![
                "arch:mips",
                "video:onvif",
                "ai_format:magik",
                "ai_lib:jzdl",
                "ai_lib:venus",
            ],
            "linux-camera-ai-mips",
        ),
        (
            vec!["arch:xtensa", "ai_format:tflite", "ai_lib:tflitemicro"],
            "mcu-ai-tflite",
        ),
        (
            vec![
                "ai_format:tflite",
                "ai_lib:coral",
                "video:onvif",
                "fs:squashfs",
            ],
            "linux-camera-ai-tflite",
        ),
        (
            vec!["ai_format:dlc", "ai_lib:qnn", "ai_lib:snpe"],
            "qualcomm-edge-ai-dlc",
        ),
        (
            vec!["arch:arm64", "ai_format:onnx", "ai_lib:onnxruntime"],
            "linux-edge-ai-onnx",
        ),
        (vec!["vm:java", "service:tomcat"], "linux-java-appliance"),
    ] {
        let guess = classify_for_preflight(&signals);
        assert_eq!(guess.family_id, expected, "{signals:?}");
        assert!(guess.confidence > 0.0);
        assert!(guess.evidence.iter().any(|e| e.signal == signals[0]));
    }

    let once = classify_for_preflight(["arch:armel", "nvram:present", "web:cgi"]);
    let both = classify_for_preflight([" ARCH:ARMEL ", "arch:arm", "nvram:present", "web:cgi"]);
    assert_eq!(once.confidence, both.confidence);
    assert_eq!(once.evidence.len(), both.evidence.len());
}
