use crate::model::{FamilyEvidence, FamilyGuess, FamilyTraits};

const FAMILY_TRAITS: &[FamilyTraits] = &[
    FamilyTraits {
        family_id: "linux-router-arm",
        labels: &["linux", "router", "arm"],
        signals: &[
            ("arch:armel", 0.35),
            ("arch:arm", 0.35),
            ("fs:squashfs", 0.15),
            ("init:busybox", 0.20),
            ("web:cgi", 0.15),
            ("nvram:present", 0.25),
        ],
    },
    FamilyTraits {
        family_id: "linux-router-mips",
        labels: &["linux", "router", "mips"],
        signals: &[
            ("arch:mips", 0.35),
            ("arch:mipsel", 0.35),
            ("fs:squashfs", 0.15),
            ("init:busybox", 0.20),
            ("web:cgi", 0.15),
            ("nvram:present", 0.25),
        ],
    },
    FamilyTraits {
        family_id: "linux-camera-mips",
        labels: &["linux", "camera", "mips"],
        signals: &[
            ("arch:mips", 0.30),
            ("fs:squashfs", 0.20),
            ("init:busybox", 0.10),
            ("web:cgi", 0.15),
            ("video:onvif", 0.30),
        ],
    },
    FamilyTraits {
        family_id: "linux-camera-ai-mips",
        labels: &["linux", "camera", "ai", "mips", "magik"],
        signals: &[
            ("arch:mips", 0.25),
            ("fs:squashfs", 0.15),
            ("init:busybox", 0.10),
            ("ai_format:magik", 0.25),
            ("ai_lib:jzdl", 0.15),
            ("ai_lib:venus", 0.15),
            ("ai_embed:mk_h", 0.10),
        ],
    },
    FamilyTraits {
        family_id: "mcu-ai-tflite",
        labels: &["mcu", "ai", "tflite", "esp32"],
        signals: &[
            ("ai_format:tflite", 0.30),
            ("ai_lib:tflitemicro", 0.20),
            ("ai_embed:c_array", 0.25),
            ("ai_lib:esp-nn", 0.15),
            ("arch:xtensa", 0.10),
        ],
    },
    FamilyTraits {
        family_id: "linux-camera-ai-tflite",
        labels: &["linux", "camera", "ai", "tflite"],
        signals: &[
            ("ai_format:tflite", 0.30),
            ("ai_lib:edgetpu", 0.15),
            ("ai_lib:coral", 0.15),
            ("fs:squashfs", 0.10),
            ("init:busybox", 0.10),
        ],
    },
    FamilyTraits {
        family_id: "linux-edge-ai-onnx",
        labels: &["linux", "edge", "ai", "onnx"],
        signals: &[
            ("ai_format:onnx", 0.35),
            ("ai_lib:onnxruntime", 0.20),
            ("ai_lib:openvino", 0.15),
            ("ai_lib:tensorrt", 0.15),
            ("ai_lib:vitis_ai", 0.10),
            ("arch:arm64", 0.10),
            ("fs:squashfs", 0.10),
        ],
    },
    FamilyTraits {
        family_id: "qualcomm-edge-ai-dlc",
        labels: &["qualcomm", "edge", "ai", "dlc", "qnn"],
        signals: &[
            ("ai_format:dlc", 0.35),
            ("ai_lib:snpe", 0.20),
            ("ai_lib:qnn", 0.20),
            ("ai_lib:hexagon", 0.15),
            ("ai_lib:hta", 0.10),
            ("arch:arm64", 0.10),
        ],
    },
    FamilyTraits {
        family_id: "linux-gateway-arm64",
        labels: &["linux", "gateway", "arm64"],
        signals: &[
            ("arch:arm64", 0.45),
            ("fs:squashfs", 0.15),
            ("init:busybox", 0.10),
            ("web:cgi", 0.10),
            ("service:dhcp", 0.20),
        ],
    },
    FamilyTraits {
        family_id: "linux-java-appliance",
        labels: &["linux", "java", "appliance"],
        signals: &[
            ("vm:java", 0.40),
            ("service:tomcat", 0.30),
            ("fs:squashfs", 0.10),
            ("web:jsp", 0.25),
        ],
    },
    FamilyTraits {
        family_id: "linux-medical-appliance-arm",
        labels: &["linux", "medical", "arm"],
        signals: &[
            ("arch:arm", 0.30),
            ("fs:squashfs", 0.15),
            ("init:busybox", 0.10),
            ("service:serial", 0.20),
            ("device:medical", 0.40),
        ],
    },
];

pub fn classify_for_test(signals: Vec<&str>) -> FamilyGuess {
    classify(signals)
}

/// Score compatibility hints for the existing runtime planner.
pub fn classify<I, S>(signals: I) -> FamilyGuess
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    select_family(signals, Purpose::Compatibility)
}

/// A device label needs role evidence and a consistent CPU when it names one.
/// Only eligible families compete, so a high generic score cannot hide a match.
pub fn classify_for_preflight<I, S>(signals: I) -> FamilyGuess
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    select_family(signals, Purpose::Preflight)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Purpose {
    Compatibility,
    Preflight,
}

fn architecture(signal: &str) -> &str {
    match signal {
        "arch:armel" => "arch:arm",
        "arch:mipsel" => "arch:mips",
        "arch:aarch64" => "arch:arm64",
        other => other,
    }
}

fn supported(traits: &FamilyTraits, signals: &[String]) -> bool {
    let has = |expected: &str| signals.iter().any(|s| s == expected);
    let cpu = |expected: &str| {
        let mut inputs = signals.iter().filter(|s| s.starts_with("arch:")).peekable();
        inputs.peek().is_some() && inputs.all(|s| architecture(s) == expected)
    };
    let web_ui = has("web:cgi") || has("web:uhttpd");
    let router = has("nvram:present") && web_ui;
    let ai_library = || {
        traits
            .signals
            .iter()
            .any(|(s, _)| s.starts_with("ai_lib:") && has(s))
    };
    match traits.family_id {
        "linux-router-arm" => cpu("arch:arm") && router,
        "linux-router-mips" => cpu("arch:mips") && router,
        "linux-camera-mips" => cpu("arch:mips") && has("video:onvif"),
        "linux-camera-ai-mips" => cpu("arch:mips") && has("ai_format:magik") && has("video:onvif"),
        "linux-gateway-arm64" => cpu("arch:arm64") && has("service:dhcp") && web_ui,
        "linux-medical-appliance-arm" => cpu("arch:arm") && has("device:medical"),
        "linux-java-appliance" => has("vm:java") && (has("service:tomcat") || has("web:jsp")),
        "mcu-ai-tflite" => {
            has("ai_format:tflite") && (cpu("arch:xtensa") || has("ai_lib:tflitemicro"))
        }
        "linux-camera-ai-tflite" => has("ai_format:tflite") && has("video:onvif"),
        "linux-edge-ai-onnx" => has("ai_format:onnx") && ai_library(),
        "qualcomm-edge-ai-dlc" => has("ai_format:dlc") && ai_library(),
        _ => false,
    }
}

fn select_family<I, S>(signals: I, purpose: Purpose) -> FamilyGuess
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let normalized_signals: Vec<String> = signals
        .into_iter()
        .map(|signal| signal.as_ref().trim().to_ascii_lowercase())
        .collect();

    let mut best_family_id = "unknown";
    let mut best_score = 0.0_f32;
    let mut best_max_score = 0.0_f32;
    let mut best_evidence = Vec::new();

    for traits in FAMILY_TRAITS {
        if purpose == Purpose::Preflight && !supported(traits, &normalized_signals) {
            continue;
        }
        let (score, max_score, evidence) = score_family(traits, &normalized_signals, purpose);
        if purpose == Purpose::Preflight && (score - best_score).abs() <= f32::EPSILON {
            // A tied role is unresolved regardless of declaration order.
            best_family_id = "unknown";
            best_max_score = 0.0;
            best_evidence.clear();
        } else if score > best_score {
            best_family_id = traits.family_id;
            best_score = score;
            best_max_score = max_score;
            best_evidence = evidence;
        }
    }

    let confidence = if best_max_score > 0.0 {
        (best_score / best_max_score).clamp(0.0, 1.0)
    } else {
        0.0
    };

    FamilyGuess {
        family_id: best_family_id.to_string(),
        confidence,
        evidence: best_evidence,
    }
}

fn score_family(
    traits: &FamilyTraits,
    signals: &[String],
    purpose: Purpose,
) -> (f32, f32, Vec<FamilyEvidence>) {
    let mut score = 0.0_f32;
    let mut evidence = Vec::new();
    let mut max_score = 0.0_f32;
    let mut counted_cpu = false;

    for &(signal, weight) in traits.signals {
        let matched = if purpose == Purpose::Preflight && signal.starts_with("arch:") {
            // ARM/ARMEL and MIPS/MIPSEL each describe one CPU for these families.
            if counted_cpu {
                continue;
            }
            counted_cpu = true;
            signals
                .iter()
                .find(|s| architecture(s) == architecture(signal))
        } else {
            signals.iter().find(|s| *s == signal)
        };
        max_score += weight;
        if let Some(observed) = matched {
            score += weight;
            evidence.push(FamilyEvidence {
                signal: observed.clone(),
                weight,
            });
        }
    }

    (score, max_score, evidence)
}
