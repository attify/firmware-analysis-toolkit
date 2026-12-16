//! TFLite schema v3, including streaming models with initialization subgraphs.
//! This inspects the model's graph and I/O, without interpreting kernel options.
use super::flatbuffer::{Buffer, Read, Table};
use serde::Serialize;
use std::collections::BTreeMap;

#[derive(Serialize)]
pub(super) struct Graph<'a> {
    name: &'a str,
    pub operator_count: usize,
    pub tensor_count: usize,
    pub operations: BTreeMap<String, usize>,
    pub inputs: Vec<Tensor<'a>>,
    pub outputs: Vec<Tensor<'a>>,
}
#[derive(Serialize)]
pub(super) struct Tensor<'a> {
    pub index: usize,
    pub name: &'a str,
    pub shape: Vec<i32>,
    pub dtype: &'static str,
    pub scale: Vec<f32>,
    pub zero_point: Vec<i64>,
    pub quantized_dimension: usize,
}
#[derive(Serialize)]
pub(super) struct Model<'a> {
    version: usize,
    pub subgraphs: Vec<Graph<'a>>,
    signatures: Vec<serde_json::Value>,
    pub minimum_bytes: usize,
}

const TYPES: &[&str] = &[
    "FLOAT32",
    "FLOAT16",
    "INT32",
    "UINT8",
    "INT64",
    "STRING",
    "BOOL",
    "INT16",
    "COMPLEX64",
    "INT8",
    "FLOAT64",
    "COMPLEX128",
    "UINT64",
    "RESOURCE",
    "VARIANT",
    "UINT32",
    "UINT16",
    "INT4",
    "BFLOAT16",
    "INT2",
    "UINT4",
    "FLOAT8_E4M3FN",
    "FLOAT8_E5M2",
];

fn opcode(table: Table<'_>) -> Read<String> {
    let code = table.index(3)?.max(table.scalar::<1>(0)?[0] as usize);
    let name = match code {
        0 => "ADD",
        1 => "AVERAGE_POOL_2D",
        2 => "CONCATENATION",
        3 => "CONV_2D",
        4 => "DEPTHWISE_CONV_2D",
        5 => "DEPTH_TO_SPACE",
        6 => "DEQUANTIZE",
        9 => "FULLY_CONNECTED",
        14 => "LOGISTIC",
        16 => "LSTM",
        17 => "MAX_POOL_2D",
        18 => "MUL",
        19 => "RELU",
        21 => "RELU6",
        22 => "RESHAPE",
        25 => "SOFTMAX",
        27 => "SVDF",
        28 => "TANH",
        32 => table.text(1)?,
        34 => "PAD",
        36 => "GATHER",
        39 => "TRANSPOSE",
        40 => "MEAN",
        41 => "SUB",
        42 => "DIV",
        43 => "SQUEEZE",
        45 => "STRIDED_SLICE",
        49 => "SPLIT",
        53 => "CAST",
        65 => "SLICE",
        77 => "SHAPE",
        83 => "PACK",
        88 => "UNPACK",
        102 => "SPLIT_V",
        114 => "QUANTIZE",
        118 => "IF",
        119 => "WHILE",
        129 => "CALL_ONCE",
        142 => "VAR_HANDLE",
        143 => "READ_VARIABLE",
        144 => "ASSIGN_VARIABLE",
        _ => return Ok(format!("BUILTIN_{code}")),
    };
    Ok(name.to_string())
}

fn tensor<'a>(t: Table<'a>, index: usize) -> Read<Tensor<'a>> {
    let dtype = *TYPES
        .get(t.scalar::<1>(1)?[0] as usize)
        .ok_or("unknown tensor dtype")?;
    let mut tensor = Tensor {
        index,
        name: t.text(3)?,
        shape: t.values(0, 32, i32::from_le_bytes)?,
        dtype,
        scale: vec![],
        zero_point: vec![],
        quantized_dimension: 0,
    };
    if let Some(q) = t.child(4)? {
        tensor.scale = q.values(2, 16384, f32::from_le_bytes)?;
        tensor.zero_point = q.values(3, 16384, i64::from_le_bytes)?;
        tensor.quantized_dimension = q.index(6)?;
        if tensor.scale.iter().any(|s| !s.is_finite()) {
            return Err("invalid tensor scale");
        }
    }
    Ok(tensor)
}

pub(super) fn parse<'a>(buf: &'a Buffer<'a>) -> Read<Model<'a>> {
    if buf.range(4, 4)? != b"TFL3" {
        return Err("missing TFL3");
    }
    let root = buf.table(0)?;
    let version = root.index(0)?;
    if version != 3 {
        return Err("unsupported TFLite schema");
    }
    let codes = root
        .tables(1, 4096)?
        .into_iter()
        .map(opcode)
        .collect::<Read<Vec<_>>>()?;
    let buffers = root.tables(4, 65536)?;
    if buffers.is_empty() {
        return Err("no TFLite buffers");
    }
    for b in &buffers {
        b.blob(0)?;
        let offset = u64::from_le_bytes(b.scalar(1)?);
        let size = u64::from_le_bytes(b.scalar(2)?);
        if offset > 1 || size != 0 {
            if offset <= 1 {
                return Err("invalid external buffer");
            }
            buf.range(
                usize::try_from(offset).map_err(|_| "buffer offset")?,
                usize::try_from(size).map_err(|_| "buffer length")?,
            )?;
        }
    }
    root.text(3)?;
    for metadata in root.tables(6, 4096)? {
        metadata.text(0)?;
        if metadata.index(1)? >= buffers.len() {
            return Err("invalid metadata buffer");
        }
    }
    let mut subgraphs = Vec::new();
    for g in root.tables(2, 256)? {
        let ts = g.tables(0, 65536)?;
        for t in &ts {
            if t.index(2)? >= buffers.len() {
                return Err("invalid tensor buffer");
            }
            t.text(3)?;
            t.values(0, 32, i32::from_le_bytes)?;
            t.child(4)?;
        }
        let io = |field| -> Read<Vec<Tensor<'a>>> {
            g.values(field, 1024, u32::from_le_bytes)?
                .into_iter()
                .map(|idx| {
                    let i = idx as usize;
                    tensor(*ts.get(i).ok_or("invalid graph tensor index")?, i)
                })
                .collect()
        };
        let inputs = io(1)?;
        let outputs = io(2)?;
        let operators = g.tables(3, 65536)?;
        let mut operations = BTreeMap::new();
        for op in &operators {
            let code = codes.get(op.index(0)?).ok_or("invalid operator index")?;
            *operations.entry(code.clone()).or_default() += 1;
            for field in [1, 2, 8] {
                for idx in op.values(field, 4096, i32::from_le_bytes)? {
                    if !(idx == -1 && field == 1) && idx as usize >= ts.len() {
                        return Err("invalid operator tensor index");
                    }
                }
            }
            op.child(4)?;
            op.blob(5)?;
        }
        subgraphs.push(Graph {
            name: g.text(4)?,
            operator_count: operators.len(),
            tensor_count: ts.len(),
            operations,
            inputs,
            outputs,
        });
    }
    if subgraphs
        .first()
        .is_none_or(|g| g.outputs.is_empty() || g.tensor_count == 0)
    {
        return Err("missing TFLite output graph");
    }
    let mut signatures = Vec::new();
    for s in root.tables(7, 256)? {
        let index = s.index(4)?;
        let graph = subgraphs.get(index).ok_or("invalid signature graph")?;
        let map = |field| -> Read<BTreeMap<&str, usize>> {
            s.tables(field, 1024)?
                .into_iter()
                .map(|m| {
                    let i = m.index(1)?;
                    if i >= graph.tensor_count {
                        return Err("invalid signature tensor");
                    }
                    Ok((m.text(0)?, i))
                })
                .collect()
        };
        signatures.push(serde_json::json!({"name":s.text(2)?,"subgraph":index,"inputs":map(0)?,"outputs":map(1)?}));
    }
    Ok(Model {
        version,
        subgraphs,
        signatures,
        minimum_bytes: buf.end(),
    })
}
