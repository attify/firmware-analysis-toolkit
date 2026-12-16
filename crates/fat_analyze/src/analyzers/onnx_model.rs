use super::edge_ai_common;
use super::model_metadata::{join_limited, metadata, unique_limited};
use crate::edge_ai::{scan_edge_ai_root, EdgeAiFormat};
use crate::{Analyzer, NormalizedAnalysisRequest};
use fat_core::finding::Finding;
use fat_plugin_api::{AnalysisResult, PluginDescriptor};
use std::path::Path;
#[derive(Debug, Clone)]
struct OnnxMetadata {
    ir_version: u32,
    file_size: u64,
    producer_name: Option<String>,
    external: Vec<String>,
    graph_name: Option<String>,
    op_types: Vec<String>,
    input_names: Vec<String>,
    output_names: Vec<String>,
    input_shapes: Vec<String>,
    output_shapes: Vec<String>,
}

#[derive(Debug, Clone, Copy)]
struct ProtoField<'a> {
    number: u32,
    value: ProtoValue<'a>,
}

#[derive(Debug, Clone, Copy)]
enum ProtoValue<'a> {
    Varint(u64),
    LengthDelimited(&'a [u8]),
    Other,
}

fn parse_onnx_header(data: &[u8]) -> Option<OnnxMetadata> {
    if data.len() < 4 {
        return None;
    }

    let mut ir_version = None;
    let mut producer_name = None;
    let mut graph = None;

    for field in proto_fields(data)? {
        match (field.number, field.value) {
            (1, ProtoValue::Varint(value)) => ir_version = u32::try_from(value).ok(),
            (2, ProtoValue::LengthDelimited(value)) => producer_name = proto_string(value),
            (7, ProtoValue::LengthDelimited(value)) => graph = Some(value),
            _ => {}
        }
    }

    let ir_version = ir_version?;
    if !(1..=12).contains(&ir_version) {
        return None;
    }

    let graph = parse_onnx_graph(graph?)?;
    if graph.output_names.is_empty() || (graph.op_types.is_empty() && graph.input_names.is_empty())
    {
        return None;
    }

    Some(OnnxMetadata {
        ir_version,
        file_size: data.len() as u64,
        producer_name,
        graph_name: graph.name,
        external: graph.external,
        op_types: graph.op_types,
        input_names: graph.input_names,
        output_names: graph.output_names,
        input_shapes: graph.input_shapes,
        output_shapes: graph.output_shapes,
    })
}

#[derive(Default)]
struct OnnxGraphMetadata {
    name: Option<String>,
    external: Vec<String>,
    op_types: Vec<String>,
    input_names: Vec<String>,
    output_names: Vec<String>,
    input_shapes: Vec<String>,
    output_shapes: Vec<String>,
}

fn parse_onnx_graph(data: &[u8]) -> Option<OnnxGraphMetadata> {
    let mut graph = OnnxGraphMetadata::default();

    for field in proto_fields(data)? {
        match (field.number, field.value) {
            (1, ProtoValue::LengthDelimited(value)) => {
                graph.op_types.push(parse_onnx_node_op_type(value)?);
            }
            (2, ProtoValue::LengthDelimited(value)) => graph.name = proto_string(value),
            (5, ProtoValue::LengthDelimited(tensor)) => {
                for f in proto_fields(tensor)? {
                    if let (13, ProtoValue::LengthDelimited(pair)) = (f.number, f.value) {
                        let fields = proto_fields(pair)?;
                        let get = |i| {
                            fields.iter().find_map(|x| match x.value {
                                ProtoValue::LengthDelimited(s) if x.number == i => proto_string(s),
                                _ => None,
                            })
                        };
                        if get(1).as_deref() == Some("location") && graph.external.len() < 128 {
                            graph.external.push(get(2)?)
                        }
                    }
                }
            }
            (11, ProtoValue::LengthDelimited(value)) => {
                if let Some(value_info) = parse_onnx_value_info(value) {
                    if !value_info.name.is_empty() {
                        graph.input_names.push(value_info.name.clone());
                    }
                    if let Some(shape) = value_info.shape {
                        graph
                            .input_shapes
                            .push(format!("{}:{}", value_info.name, shape));
                    }
                }
            }
            (12, ProtoValue::LengthDelimited(value)) => {
                if let Some(value_info) = parse_onnx_value_info(value) {
                    if !value_info.name.is_empty() {
                        graph.output_names.push(value_info.name.clone());
                    }
                    if let Some(shape) = value_info.shape {
                        graph
                            .output_shapes
                            .push(format!("{}:{}", value_info.name, shape));
                    }
                }
            }
            _ => {}
        }
    }

    graph.op_types = unique_limited(graph.op_types, 32);
    graph.input_names = unique_limited(graph.input_names, 16);
    graph.output_names = unique_limited(graph.output_names, 16);
    graph.input_shapes = unique_limited(graph.input_shapes, 16);
    graph.output_shapes = unique_limited(graph.output_shapes, 16);
    Some(graph)
}

fn parse_onnx_node_op_type(data: &[u8]) -> Option<String> {
    for field in proto_fields(data)? {
        if let (4, ProtoValue::LengthDelimited(value)) = (field.number, field.value) {
            return proto_string(value);
        }
    }
    None
}

struct OnnxValueInfo {
    name: String,
    shape: Option<String>,
}

fn parse_onnx_value_info(data: &[u8]) -> Option<OnnxValueInfo> {
    let mut name = None;
    let mut type_proto = None;

    for field in proto_fields(data)? {
        match (field.number, field.value) {
            (1, ProtoValue::LengthDelimited(value)) => name = proto_string(value),
            (2, ProtoValue::LengthDelimited(value)) => type_proto = Some(value),
            _ => {}
        }
    }

    Some(OnnxValueInfo {
        name: name?,
        shape: type_proto.and_then(parse_onnx_type_shape),
    })
}

fn parse_onnx_type_shape(data: &[u8]) -> Option<String> {
    for field in proto_fields(data)? {
        if let (1, ProtoValue::LengthDelimited(tensor_type)) = (field.number, field.value) {
            for tensor_field in proto_fields(tensor_type)? {
                if let (2, ProtoValue::LengthDelimited(shape)) =
                    (tensor_field.number, tensor_field.value)
                {
                    return parse_onnx_shape(shape);
                }
            }
        }
    }
    None
}

fn parse_onnx_shape(data: &[u8]) -> Option<String> {
    let mut dims = Vec::new();
    for field in proto_fields(data)? {
        if let (1, ProtoValue::LengthDelimited(dim)) = (field.number, field.value) {
            dims.push(parse_onnx_dim(dim)?);
        }
    }

    (!dims.is_empty()).then(|| dims.join("x"))
}

fn parse_onnx_dim(data: &[u8]) -> Option<String> {
    for field in proto_fields(data)? {
        match (field.number, field.value) {
            (1, ProtoValue::Varint(value)) => return Some(value.to_string()),
            (2, ProtoValue::LengthDelimited(value)) => {
                if let Some(value) = proto_string(value) {
                    return Some(value);
                }
            }
            _ => {}
        }
    }
    Some("?".to_string())
}

fn proto_fields(data: &[u8]) -> Option<Vec<ProtoField<'_>>> {
    let mut offset = 0;
    let mut fields = Vec::new();

    while offset < data.len() {
        let (tag, next_offset) = read_varint(data, offset)?;
        offset = next_offset;
        if fields.len() >= 100000 || tag >> 3 == 0 || tag >> 3 > 0x1fffffff {
            return None;
        }
        let number = (tag >> 3) as u32;
        let wire_type = (tag & 0x07) as u8;

        match wire_type {
            0 => {
                let (value, next_offset) = read_varint(data, offset)?;
                offset = next_offset;
                fields.push(ProtoField {
                    number,
                    value: ProtoValue::Varint(value),
                });
            }
            2 => {
                let (len, data_offset) = read_varint(data, offset)?;
                let len = usize::try_from(len).ok()?;
                let end = data_offset.checked_add(len)?;
                if end > data.len() {
                    return None;
                }
                offset = end;
                fields.push(ProtoField {
                    number,
                    value: ProtoValue::LengthDelimited(&data[data_offset..end]),
                });
            }
            1 => {
                let next_offset = offset.checked_add(8)?;
                if next_offset > data.len() {
                    return None;
                }
                offset = next_offset;
                fields.push(ProtoField {
                    number,
                    value: ProtoValue::Other,
                });
            }
            5 => {
                let next_offset = offset.checked_add(4)?;
                if next_offset > data.len() {
                    return None;
                }
                offset = next_offset;
                fields.push(ProtoField {
                    number,
                    value: ProtoValue::Other,
                });
            }
            _ => return None,
        }
    }

    Some(fields)
}

fn read_varint(data: &[u8], mut offset: usize) -> Option<(u64, usize)> {
    let mut value = 0u64;
    let mut shift = 0u32;

    while offset < data.len() && shift <= 63 {
        let byte = data[offset];
        if shift == 63 && byte > 1 {
            return None;
        }
        offset += 1;
        value |= ((byte & 0x7F) as u64) << shift;
        if byte & 0x80 == 0 {
            return Some((value, offset));
        }
        shift += 7;
    }

    None
}

fn proto_string(data: &[u8]) -> Option<String> {
    if data.len() > 4096 {
        return None;
    }
    std::str::from_utf8(data)
        .ok()
        .filter(|value| !value.is_empty())
        .map(ToString::to_string)
}

fn onnx_metadata(metadata_value: &OnnxMetadata) -> super::model_metadata::ModelMetadata {
    let mut values = metadata([
        ("format", "onnx".to_string()),
        ("artifact_kind", "model".to_string()),
        ("ir_version", metadata_value.ir_version.to_string()),
        ("file_size_bytes", metadata_value.file_size.to_string()),
        ("op_types", join_limited(&metadata_value.op_types, 32)),
        ("input_names", join_limited(&metadata_value.input_names, 16)),
        (
            "output_names",
            join_limited(&metadata_value.output_names, 16),
        ),
        (
            "input_shapes",
            join_limited(&metadata_value.input_shapes, 16),
        ),
        (
            "output_shapes",
            join_limited(&metadata_value.output_shapes, 16),
        ),
    ]);

    if !metadata_value.external.is_empty() {
        values.insert(
            "external_files".into(),
            serde_json::to_string(&metadata_value.external).unwrap(),
        );
    }
    if let Some(value) = &metadata_value.producer_name {
        values.insert("producer_name".to_string(), value.clone());
    }
    if let Some(value) = &metadata_value.graph_name {
        values.insert("graph_name".to_string(), value.clone());
    }

    values
}

pub(crate) fn inspect(data: &[u8]) -> Option<super::model_metadata::ModelMetadata> {
    parse_onnx_header(data).as_ref().map(onnx_metadata)
}

#[derive(Debug, Default)]
pub struct OnnxModelAnalyzer;

pub fn scan_rootfs(root: &Path) -> Vec<Finding> {
    scan_edge_ai_root(root, &[EdgeAiFormat::Onnx])
        .map(|r| r.findings)
        .unwrap_or_default()
}
impl Analyzer for OnnxModelAnalyzer {
    fn descriptor(&self) -> PluginDescriptor {
        edge_ai_common::descriptor("onnx-model", "Onnx model scanner")
    }
    fn analyze(&self, request: &NormalizedAnalysisRequest) -> AnalysisResult {
        edge_ai_common::project(request, "onnx-model")
    }
}
