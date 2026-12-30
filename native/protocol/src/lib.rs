//! Wire formats shared by the Hub and the paired device. Keep the untagged
//! result fields flat: 0.9 clients read result.ok directly on the wire.
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use rand::RngCore;
use ring::digest::{SHA256, digest};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const MAX_BODY: usize = 256 * 1024;
pub const MAX_FRAME: usize = 12 * 1024 * 1024;
pub const HEARTBEAT_SECS: u64 = 20;
pub const OFFLINE_SECS: u64 = 90;
pub const TOOLS: &[&str] = &[
    "exec",
    "start_job",
    "query_job",
    "cancel_job",
    "file_read",
    "file_write",
    "file_list",
];
pub const FILE_OPS: &[&str] = &["stat", "read", "begin", "append", "commit", "scan", "mkdir"];

#[derive(Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum DeviceFrame {
    Auth {
        device_id: String,
        key: String,
        #[serde(default)]
        platform: String,
        #[serde(default)]
        info: Map<String, Value>,
    },
    Heartbeat {
        #[serde(default)]
        info: Map<String, Value>,
    },
    Result {
        task_id: String,
        #[serde(flatten)]
        fields: Map<String, Value>,
    },
    Xfer {
        #[serde(flatten)]
        fields: Map<String, Value>,
    },
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum HubFrame {
    AuthAck {
        ok: bool,
        #[serde(default, skip_serializing_if = "String::is_empty")]
        device_id: String,
        #[serde(default, skip_serializing_if = "String::is_empty")]
        reason: String,
    },
    Command {
        task_id: String,
        tool: String,
        arguments: Map<String, Value>,
    },
    Xfer {
        #[serde(flatten)]
        fields: Map<String, Value>,
    },
}

pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut bytes = [0; N];
    rand::rng().fill_bytes(&mut bytes);
    bytes
}

pub fn new_id(prefix: &str) -> String {
    format!("{prefix}-{}", hex::encode(random_bytes::<6>()))
}

pub fn token() -> String {
    URL_SAFE_NO_PAD.encode(random_bytes::<32>())
}

pub fn sha256(data: impl AsRef<[u8]>) -> String {
    hex::encode(digest(&SHA256, data.as_ref()).as_ref())
}

pub fn valid_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

pub fn timeout(value: &Value) -> Result<Option<f64>, &'static str> {
    if value.is_null() {
        return Ok(None);
    }
    value
        .as_f64()
        .filter(|s| *s > 0.0 && *s <= 86_400.0)
        .map(Some)
        .ok_or("timeout must be in (0, 86400] seconds")
}

/// Python json.dumps(value, sort_keys=True) for recipe identifiers. Recipes use
/// integer timeouts, strings, booleans, arrays and dictionaries.
pub fn recipe_json(v: &Value) -> String {
    sorted_json(v, true)
}

/// Legacy Python serialization used for hashes that bind approvals to content.
pub fn sorted_json(v: &Value, ascii: bool) -> String {
    match v {
        Value::Array(list) => format!(
            "[{}]",
            list.iter()
                .map(|v| sorted_json(v, ascii))
                .collect::<Vec<_>>()
                .join(", ")
        ),
        Value::Object(map) => {
            let mut keys: Vec<_> = map.keys().collect();
            keys.sort();
            let entries: Vec<_> = keys
                .iter()
                .map(|k| {
                    format!(
                        "{}: {}",
                        sorted_json(&Value::String((*k).clone()), ascii),
                        sorted_json(&map[*k], ascii)
                    )
                })
                .collect();
            format!("{{{}}}", entries.join(", "))
        }
        Value::String(_) if ascii => {
            use std::fmt::Write;
            let mut result = String::new();
            for unit in v.to_string().encode_utf16() {
                if unit >= 127 {
                    let _ = write!(&mut result, "\\u{unit:04x}");
                } else {
                    result.push(unit as u8 as char);
                }
            }
            result
        }
        _ => v.to_string(),
    }
}

pub fn epoch() -> f64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs_f64()
}

pub fn stun_url(default: &str) -> Option<String> {
    let raw = std::env::var("TW_STUN_URL").unwrap_or_else(|_| default.to_owned());
    let raw = raw.trim();
    let addr = raw.strip_prefix("stun:")?;
    let (host, port) = addr.split_once(':').unwrap_or((addr, "3478"));
    if host.is_empty()
        || host.len() > 253
        || !host
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b".-".contains(&c))
        || !port.bytes().all(|b| b.is_ascii_digit())
        || port.len() > 5
        || port.parse::<u16>().ok()? == 0
    {
        return None;
    }
    Some(raw.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn v09_frames() {
        let value = json!({"type":"result","task_id":"task-123","ok":false,"error":"设备忙","exit_code":null});
        let msg: DeviceFrame = serde_json::from_value(value.clone()).unwrap();
        assert_eq!(serde_json::to_value(msg).unwrap(), value);
        assert!(
            serde_json::from_value::<HubFrame>(
                json!({"type":"command","tool":"exec","task_id":"1","arguments":"bad"})
            )
            .is_err()
        );
        assert!(matches!(
            serde_json::from_value::<HubFrame>(
                json!({"type":"auth_ack","ok":false,"reason":"invalid device or key"})
            ),
            Ok(HubFrame::AuthAck { ok: false, .. })
        ));
    }

    #[test]
    fn timeout_is_strict() {
        for val in [json!(-1), json!(0), json!("1"), json!(true), json!(86401)] {
            assert!(timeout(&val).is_err());
        }
        assert_eq!(timeout(&json!(86400)).unwrap(), Some(86400.0));
    }
}
