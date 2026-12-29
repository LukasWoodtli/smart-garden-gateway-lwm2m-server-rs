// SPDX-FileCopyrightText: GARDENA GmbH
//
// SPDX-License-Identifier: GPL-3.0-or-later

//! SenML+CBOR → event payload, in the shape of the Python server's
//! `BnwDataConverter.data_to_bnw` (ipso.py).

use std::collections::{BTreeMap, HashMap};

use base64::{engine::general_purpose::STANDARD, Engine};
use ciborium::value::Value as Cbor;
use serde_json::{json, Value};
use tracing::warn;

use crate::lwm2m::ipso::{IpsoModel, ObjectDef, ResourceType};

/// Object or instance ID of an object link that points nowhere.
const NO_LINK: u32 = 65535;

enum SenmlValue {
    Int(i64),
    Float(f64),
    Str(String),
    Bool(bool),
    Bytes(Vec<u8>),
    ObjLink(String),
}

struct Record {
    path: Vec<u32>,
    value: SenmlValue,
}

enum RawResource {
    Single(SenmlValue),
    /// Resource instance ID → value.
    Multiple(BTreeMap<u32, SenmlValue>),
}

/// obj_id → inst_id → res_id → value(s)
type RawPayload = BTreeMap<u32, BTreeMap<u32, BTreeMap<u32, RawResource>>>;

/// Resolves object IDs to definitions with the device's object versions.
struct Objects<'a> {
    ipso: &'a IpsoModel,
    versions: &'a HashMap<u32, String>,
}

impl Objects<'_> {
    fn get(&self, obj_id: u32) -> Option<&ObjectDef> {
        let ver = self.versions.get(&obj_id).map(String::as_str);
        self.ipso.get_versioned(obj_id, ver)
    }
}

/// Parse a SenML+CBOR payload and build the event `payload` object grouped by
/// IPSO object name → instance id → resource name.  `ts` is the server time
/// for every value.  Returns `None` if the payload decodes but contains no
/// objects known to the IPSO model.
pub fn decode_senml(
    data: &[u8],
    ipso: &IpsoModel,
    obj_versions: &HashMap<u32, String>,
    ts: u64,
) -> Option<Value> {
    let objects = Objects {
        ipso,
        versions: obj_versions,
    };
    let mut payload = serde_json::Map::new();

    for (obj_id, instances) in &group_records(parse_records(data)?) {
        let Some(obj_def) = objects.get(*obj_id) else {
            continue;
        };
        let obj_json = encode_object(obj_def, instances, &objects, ts);
        payload.insert(obj_def.name.clone(), obj_json);
    }

    if payload.is_empty() {
        None
    } else {
        Some(Value::Object(payload))
    }
}

/// Paths of the containers that hold values, as Python's `data.walk()`: the
/// instance path for a single resource, the resource path for a resource
/// instance.  In record order, without duplicates.
pub fn content_paths(data: &[u8]) -> Vec<Vec<u32>> {
    let mut paths: Vec<Vec<u32>> = Vec::new();
    for record in parse_records(data).unwrap_or_default() {
        let container = record.path[..record.path.len() - 1].to_vec();
        if !paths.contains(&container) {
            paths.push(container);
        }
    }
    paths
}

/// Path of the `/dp` update event, as the Python Send handler: one content
/// path gives that path, several paths in one object give the object, other
/// cases give the root.
pub fn event_path(content_paths: &[Vec<u32>]) -> Vec<u32> {
    match content_paths {
        [path] => path.clone(),
        [first, rest @ ..] if rest.iter().all(|path| path[0] == first[0]) => vec![first[0]],
        _ => Vec::new(),
    }
}

/// `/<obj>/<inst>/<res>[/<res_inst>]` IDs → `obj_name/inst/res_name[/res_inst]`,
/// as Python's `to_name_path`.  Unknown objects and resources keep their IDs.
pub fn name_path(path: &[u32], ipso: &IpsoModel, versions: &HashMap<u32, String>) -> String {
    let objects = Objects { ipso, versions };
    let obj_def = path.first().and_then(|obj_id| objects.get(*obj_id));
    path.iter()
        .enumerate()
        .map(|(level, id)| match (level, obj_def) {
            (0, Some(def)) => def.name.clone(),
            (2, Some(def)) => def
                .resources
                .get(id)
                .map_or_else(|| id.to_string(), |r| r.name.clone()),
            _ => id.to_string(),
        })
        .collect::<Vec<_>>()
        .join("/")
}

fn parse_records(data: &[u8]) -> Option<Vec<Record>> {
    let top: Cbor = match ciborium::from_reader(data) {
        Ok(v) => v,
        Err(e) => {
            warn!(bytes = data.len(), "CBOR decode failed: {e}");
            return None;
        }
    };

    let Cbor::Array(entries) = top else {
        warn!("Expected CBOR array at top level");
        return None;
    };

    let mut base_name = String::new();
    let mut records = Vec::new();

    for entry in &entries {
        let Cbor::Map(fields) = entry else { continue };
        if let Some(bn) = text_field(fields, -2) {
            base_name = bn.to_owned();
        }
        let full_path = format!("{base_name}{}", text_field(fields, 0).unwrap_or(""));
        let (Some(path), Some(value)) = (parse_lwm2m_path(&full_path), record_value(fields)) else {
            continue;
        };
        records.push(Record { path, value });
    }

    Some(records)
}

fn text_field(fields: &[(Cbor, Cbor)], label: i64) -> Option<&str> {
    fields.iter().find_map(|(key, val)| match (key, val) {
        (Cbor::Integer(i), Cbor::Text(s)) if i128::from(*i) == i128::from(label) => {
            Some(s.as_str())
        }
        _ => None,
    })
}

fn record_value(fields: &[(Cbor, Cbor)]) -> Option<SenmlValue> {
    fields.iter().find_map(|(key, val)| match (key, val) {
        (Cbor::Integer(i), _) => match (i128::from(*i), val) {
            (2, Cbor::Integer(v)) => Some(SenmlValue::Int(i128::from(*v) as i64)),
            (2, Cbor::Float(f)) => Some(SenmlValue::Float(*f)),
            (3, Cbor::Text(s)) => Some(SenmlValue::Str(s.clone())),
            (4, Cbor::Bool(b)) => Some(SenmlValue::Bool(*b)),
            (8, Cbor::Bytes(b)) => Some(SenmlValue::Bytes(b.clone())),
            _ => None,
        },
        (Cbor::Text(label), Cbor::Text(s)) if label == "vlo" => {
            Some(SenmlValue::ObjLink(s.clone()))
        }
        _ => None,
    })
}

/// Parse `/<obj>/<inst>/<res>[/<res_inst>]` into its 3 or 4 IDs.  LwM2M IDs
/// are 16 bit; larger IDs are rejected, as they size the resource arrays.
fn parse_lwm2m_path(path: &str) -> Option<Vec<u32>> {
    let ids: Vec<u32> = path
        .trim_start_matches('/')
        .split('/')
        .map(|id| id.parse::<u16>().map(u32::from))
        .collect::<Result<_, _>>()
        .ok()?;
    (3..=4).contains(&ids.len()).then_some(ids)
}

/// Resource instance IDs at or above this are skipped. A resource array is
/// as long as its highest instance ID plus one, so an ID of 65535 would
/// allocate 65536 entries on the memory-limited gateway for a single record.
const MAX_RESOURCE_INSTANCES: usize = 1024;

fn group_records(records: Vec<Record>) -> RawPayload {
    let mut raw = RawPayload::new();
    for Record { path, value } in records {
        if path
            .get(3)
            .is_some_and(|id| *id as usize >= MAX_RESOURCE_INSTANCES)
        {
            warn!(?path, "Skipping resource instance ID above the limit");
            continue;
        }
        let resources = raw.entry(path[0]).or_default().entry(path[1]).or_default();
        match path.get(3) {
            Some(res_inst) => {
                let entry = resources
                    .entry(path[2])
                    .or_insert_with(|| RawResource::Multiple(BTreeMap::new()));
                if let RawResource::Single(_) = entry {
                    *entry = RawResource::Multiple(BTreeMap::new());
                }
                if let RawResource::Multiple(values) = entry {
                    values.insert(*res_inst, value);
                }
            }
            None => {
                resources.insert(path[2], RawResource::Single(value));
            }
        }
    }
    raw
}

fn encode_object(
    obj_def: &ObjectDef,
    instances: &BTreeMap<u32, BTreeMap<u32, RawResource>>,
    objects: &Objects,
    ts: u64,
) -> Value {
    let mut obj_json = serde_json::Map::new();
    obj_json.insert("_urn".into(), Value::String(obj_def.urn.clone()));

    for (inst_id, resources) in instances {
        let mut inst_json = serde_json::Map::new();
        for (res_id, resource) in resources {
            let (res_name, res_type) = match obj_def.resources.get(res_id) {
                Some(r) => (r.name.clone(), &r.resource_type),
                None => (res_id.to_string(), &ResourceType::Integer),
            };
            inst_json.insert(res_name, encode_resource(resource, res_type, objects, ts));
        }
        obj_json.insert(inst_id.to_string(), Value::Object(inst_json));
    }

    Value::Object(obj_json)
}

fn encode_resource(
    resource: &RawResource,
    res_type: &ResourceType,
    objects: &Objects,
    ts: u64,
) -> Value {
    let (value_key, array_key) = value_keys(res_type);
    match resource {
        RawResource::Single(v) => json!({value_key: encode_value(v, res_type, objects), "ts": ts}),
        RawResource::Multiple(values) => {
            let len = values.keys().last().map_or(0, |id| *id as usize + 1);
            let mut array = vec![Value::Null; len];
            for (id, v) in values {
                array[*id as usize] = encode_value(v, res_type, objects);
            }
            json!({array_key: array, "ts": ts})
        }
    }
}

/// Value key and array key for an IPSO type (`ProtocolPayloadValueType` in
/// the Python server).
fn value_keys(res_type: &ResourceType) -> (&'static str, &'static str) {
    use ResourceType::*;
    match res_type {
        String => ("vs", "as"),
        Integer | UnsignedInteger => ("vi", "ai"),
        Float => ("vf", "af"),
        Boolean => ("vb", "ab"),
        Opaque => ("vo", "ao"),
        Time => ("vt", "at"),
        Objlnk | CoreLink => ("vl", "al"),
    }
}

fn encode_value(v: &SenmlValue, res_type: &ResourceType, objects: &Objects) -> Value {
    match (v, res_type) {
        (SenmlValue::ObjLink(link), ResourceType::Objlnk) => name_link(link, objects),
        // Zephyr sends an unset object link as a single null or 0xff byte.
        (SenmlValue::Bytes(b), ResourceType::Objlnk) if b[..] == [0] || b[..] == [0xff] => {
            Value::Null
        }
        (SenmlValue::Int(i), _) => json!(i),
        (SenmlValue::Float(f), _) => json!(f),
        (SenmlValue::Str(s) | SenmlValue::ObjLink(s), _) => json!(s),
        (SenmlValue::Bool(b), _) => json!(b),
        (SenmlValue::Bytes(b), _) => json!(STANDARD.encode(b)),
    }
}

/// `"<obj>:<inst>"` → `"</obj_name/inst>"`, `"</obj_name>"` for instance
/// 65535, or `null` for object 65535 and unknown objects.
fn name_link(link: &str, objects: &Objects) -> Value {
    let Some((obj, inst)) = link.split_once(':') else {
        return Value::Null;
    };
    let (Ok(obj_id), Ok(inst_id)) = (obj.parse::<u32>(), inst.parse::<u32>()) else {
        return Value::Null;
    };
    match objects.get(obj_id) {
        Some(_) if obj_id == NO_LINK => Value::Null,
        Some(def) if inst_id == NO_LINK => json!(format!("</{}>", def.name)),
        Some(def) => json!(format!("</{}/{inst_id}>", def.name)),
        None => Value::Null,
    }
}

/// Narrow a decoded payload to the container at `path`, as Python's
/// `extract_payload_at_uri`.  The object's `_urn` is kept on the result.
/// Returns `None` if a level is missing or not an object.
pub fn extract_payload_at_path(payload: Value, path: &[u32]) -> Option<Value> {
    if path.is_empty() {
        return Some(payload);
    }
    let mut node = first_value(payload, |_| true)?;
    let urn = node.get("_urn").cloned();
    if let Some(inst_id) = path.get(1) {
        node = take_entry(node, &inst_id.to_string())?;
    }
    if path.len() > 2 {
        node = first_value(node, |key| key != "_urn")?;
    }
    if let (Some(urn), Some(map)) = (urn, node.as_object_mut()) {
        map.entry("_urn").or_insert(urn);
    }
    Some(node)
}

fn first_value(value: Value, accept: impl Fn(&str) -> bool) -> Option<Value> {
    value
        .as_object()?
        .iter()
        .find(|(key, _)| accept(key))
        .map(|(_, v)| v.clone())
}

fn take_entry(value: Value, key: &str) -> Option<Value> {
    match value {
        Value::Object(mut map) => map.remove(key),
        _ => None,
    }
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use ciborium::value::Value as Cbor;
    use serde_json::json;

    const URN: &str = "urn:oma:lwm2m:x:32765:0.0";
    const TS: u64 = 1;

    fn testing_model() -> IpsoModel {
        IpsoModel::load_dirs(&[concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/ipso-registry/definitions"
        )])
    }

    fn versions() -> HashMap<u32, String> {
        HashMap::from([(32765, "0.0".to_owned())])
    }

    fn record(name: &str, label: impl Into<Cbor>, value: impl Into<Cbor>) -> Cbor {
        Cbor::Map(vec![
            (Cbor::from(0), Cbor::from(name)),
            (label.into(), value.into()),
        ])
    }

    fn senml(records: Vec<Cbor>) -> Vec<u8> {
        let mut buf = Vec::new();
        ciborium::into_writer(&Cbor::Array(records), &mut buf).unwrap();
        buf
    }

    fn decode(records: Vec<Cbor>) -> serde_json::Value {
        decode_senml(&senml(records), &testing_model(), &versions(), TS).expect("payload")
    }

    fn resource(payload: &serde_json::Value, inst: &str, name: &str) -> serde_json::Value {
        payload["testing"][inst][name].clone()
    }

    #[test]
    fn value_key_comes_from_ipso_type() {
        let payload = decode(vec![record("/32765/0/15", 2, 5)]);
        assert_eq!(
            payload,
            json!({"testing": {"_urn": URN, "0": {"unsigned_integer_single": {"vi": 5, "ts": 1}}}})
        );

        let payload = decode(vec![record("/32765/0/11", 2, 7)]);
        assert_eq!(
            resource(&payload, "0", "time_single"),
            json!({"vt": 7, "ts": 1})
        );
    }

    #[test]
    fn wire_type_differing_from_ipso_type_keeps_ipso_key() {
        let payload = decode(vec![record("/32765/0/3", 2, 21.5)]);
        assert_eq!(
            resource(&payload, "0", "integer_single"),
            json!({"vi": 21.5, "ts": 1})
        );
    }

    #[test]
    fn multiple_instances_are_indexed_with_null_gaps() {
        let payload = decode(vec![
            record("/32765/0/2/0", 3, "x"),
            record("/32765/0/2/2", 3, "z"),
        ]);
        assert_eq!(
            resource(&payload, "0", "string_multiple"),
            json!({"as": ["x", null, "z"], "ts": 1})
        );
    }

    #[test]
    fn object_links_become_name_links() {
        let payload = decode(vec![record("/32765/0/13", "vlo", "32765:1")]);
        assert_eq!(
            resource(&payload, "0", "objectlink_single"),
            json!({"vl": "</testing/1>", "ts": 1})
        );

        let payload = decode(vec![record("/32765/0/13", "vlo", "65535:65535")]);
        assert_eq!(
            resource(&payload, "0", "objectlink_single"),
            json!({"vl": null, "ts": 1})
        );
    }

    #[test]
    fn wakaama_data_to_bnw_senml_cbor_objlink_object() {
        let payload = decode(vec![record("/32765/0/13", "vlo", "32765:65535")]);
        assert_eq!(
            resource(&payload, "0", "objectlink_single"),
            json!({"vl": "</testing>", "ts": 1})
        );
    }

    #[test]
    fn wakaama_data_to_bnw_senml_cbor_objlink_null_byte() {
        let payload = decode(vec![record("/32765/0/13", 8, vec![0u8])]);
        assert_eq!(
            resource(&payload, "0", "objectlink_single"),
            json!({"vl": null, "ts": 1})
        );
    }

    #[test]
    fn opaque_values_are_base64() {
        let payload = decode(vec![record("/32765/0/9", 8, vec![1u8, 2])]);
        assert_eq!(
            resource(&payload, "0", "opaque_single"),
            json!({"vo": "AQI=", "ts": 1})
        );
    }

    #[test]
    fn unknown_resource_does_not_drop_known_ones() {
        let payload = decode(vec![
            record("/32765/0/99", 2, 1),
            record("/32765/0/1", 3, "a"),
        ]);
        assert_eq!(
            resource(&payload, "0", "string_single"),
            json!({"vs": "a", "ts": 1})
        );
        assert_eq!(resource(&payload, "0", "99"), json!({"vi": 1, "ts": 1}));
    }

    #[test]
    fn ids_above_u16_are_skipped() {
        let payload = decode(vec![
            record("/32765/0/2/10000000", 3, "x"),
            record("/32765/0/4/4294967295", 2, 1),
            record("/32765/0/1", 3, "a"),
        ]);
        assert_eq!(
            payload["testing"]["0"],
            json!({"string_single": {"vs": "a", "ts": 1}})
        );
    }

    #[test]
    fn resource_instances_at_the_cap_are_skipped() {
        let payload = decode(vec![
            record("/32765/0/2/1024", 3, "x"),
            record("/32765/0/2/65535", 3, "y"),
            record("/32765/0/2/1023", 3, "z"),
        ]);
        let array = resource(&payload, "0", "string_multiple");
        let array = array["as"].as_array().expect("array");
        assert_eq!(array.len(), MAX_RESOURCE_INSTANCES);
        assert_eq!(array[1023], json!("z"));
    }

    #[test]
    fn unknown_object_is_skipped() {
        let data = senml(vec![record("/4242/0/1", 2, 1)]);
        assert_eq!(decode_senml(&data, &testing_model(), &versions(), TS), None);
    }

    #[test]
    fn content_paths_lists_value_containers() {
        let data = senml(vec![
            record("/32765/0/1", 3, "a"),
            record("/32765/1/1", 3, "b"),
            record("/32765/0/3", 2, 1),
        ]);
        assert_eq!(content_paths(&data), vec![vec![32765, 0], vec![32765, 1]]);

        let data = senml(vec![
            record("/32765/0/2/0", 3, "x"),
            record("/32765/0/2/1", 3, "y"),
        ]);
        assert_eq!(content_paths(&data), vec![vec![32765, 0, 2]]);
    }

    #[test]
    fn extract_resource() {
        let payload = decode(vec![record("/32765/0/1", 3, "a")]);
        assert_eq!(
            extract_payload_at_path(payload, &[32765, 0, 1]),
            Some(json!({"vs": "a", "ts": 1, "_urn": URN}))
        );
    }

    #[test]
    fn extract_instance() {
        let payload = decode(vec![record("/32765/0/1", 3, "a")]);
        assert_eq!(
            extract_payload_at_path(payload, &[32765, 0]),
            Some(json!({"string_single": {"vs": "a", "ts": 1}, "_urn": URN}))
        );
    }

    #[test]
    fn extract_object() {
        let payload = decode(vec![record("/32765/0/15", 2, 5)]);
        assert_eq!(
            extract_payload_at_path(payload, &[32765]),
            Some(json!({"_urn": URN, "0": {"unsigned_integer_single": {"vi": 5, "ts": 1}}}))
        );
    }

    #[test]
    fn extract_root() {
        let payload = decode(vec![record("/32765/0/1", 3, "a")]);
        assert_eq!(extract_payload_at_path(payload.clone(), &[]), Some(payload));
    }

    #[test]
    fn extract_missing_instance() {
        let payload = decode(vec![record("/32765/0/1", 3, "a")]);
        assert_eq!(extract_payload_at_path(payload, &[32765, 5]), None);
    }

    /// Python's `test_name_path_to_string` (tests/test_ipso.py).
    #[test]
    fn name_path_to_string() {
        let ipso = testing_model();
        let name = |path: &[u32]| name_path(path, &ipso, &versions());
        assert_eq!(name(&[]), "");
        assert_eq!(name(&[32765]), "testing");
        assert_eq!(name(&[32765, 0]), "testing/0");
        assert_eq!(name(&[32765, 0, 1]), "testing/0/string_single");
        assert_eq!(name(&[32765, 0, 2, 1]), "testing/0/string_multiple/1");
    }

    #[test]
    fn name_path_keeps_unknown_ids_as_numbers() {
        let ipso = testing_model();
        let name = |path: &[u32]| name_path(path, &ipso, &versions());
        assert_eq!(name(&[9999, 0, 1]), "9999/0/1");
        assert_eq!(name(&[32765, 0, 999]), "testing/0/999");
    }

    #[test]
    fn event_path_of_one_container_is_that_container() {
        assert_eq!(event_path(&[vec![32765, 0]]), vec![32765, 0]);
        assert_eq!(event_path(&[vec![32765, 0, 2]]), vec![32765, 0, 2]);
    }

    #[test]
    fn event_path_of_containers_in_one_object_is_the_object() {
        let paths = [vec![32765, 0], vec![32765, 1, 2]];
        assert_eq!(event_path(&paths), vec![32765]);
    }

    #[test]
    fn event_path_of_several_objects_is_root() {
        assert_eq!(event_path(&[vec![32765, 0], vec![3, 0]]), Vec::<u32>::new());
        assert_eq!(event_path(&[]), Vec::<u32>::new());
    }
}
