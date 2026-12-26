use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;

use crate::TsharkVersion;
use crate::discovery::{
    MAX_FIELDS_STDOUT_BYTES, MAX_STDERR_BYTES, new_command, run_command_with_limits,
};

/// Semantic key candidates covering tshark 3.4 through 5.0.x field renames.
pub const FIELD_FALLBACKS: &[(&str, &[&str])] = &[
    (
        "tls_sni",
        &[
            "tls.handshake.extensions_server_name",
            "ssl.handshake.extensions_server_name",
        ],
    ),
    (
        "tls_alpn",
        &[
            "tls.handshake.extensions_alpn_str",
            "ssl.handshake.extensions_alpn_str",
        ],
    ),
    (
        "tls_record_version",
        &["tls.record.version", "ssl.record.version"],
    ),
    (
        "tls_handshake_type",
        &["tls.handshake.type", "ssl.handshake.type"],
    ),
    ("http2_method", &["http2.headers.method"]),
    ("http2_authority", &["http2.headers.authority"]),
    ("http2_path", &["http2.headers.path"]),
    ("http2_status", &["http2.headers.status"]),
    ("http2_content_type", &["http2.headers.content_type"]),
    ("wifi_ssid", &["wlan.ssid", "wlan_mgt.ssid"]),
    (
        "eapol_key_info",
        &["wlan_rsna_eapol.keydes.key_info", "eapol.keydes.key_info"],
    ),
    ("eapol_msgnr", &["wlan_rsna_eapol.keydes.msgnr"]),
    ("bt_obex_opcode", &["obex.opcode", "btobex.opcode"]),
    ("bt_obex_header_id", &["obex.header.id", "btobex.header.id"]),
    (
        "bt_obex_name",
        &["obex.name", "obex.header.value.unicode", "btobex.name"],
    ),
    ("bt_obex_type", &["obex.type", "btobex.type"]),
    ("usb_hid_data", &["usbhid.data", "usb.capdata"]),
    (
        "quic_sni",
        &[
            "tls.handshake.extensions_server_name",
            "quic.tls.handshake.extensions_server_name",
        ],
    ),
    ("bt_att_opcode", &["btatt.opcode"]),
    ("bt_att_handle", &["btatt.handle"]),
    ("bt_att_value", &["btatt.value"]),
    ("smb_filename", &["smb2.filename", "smb.file"]),
    ("ntlm_username", &["ntlmssp.auth.username"]),
    ("ntlm_domain", &["ntlmssp.auth.domain"]),
    ("krb_cname", &["kerberos.CNameString"]),
    ("krb_realm", &["kerberos.realm"]),
    ("krb_error_code", &["kerberos.error_code"]),
    ("smb2_cmd", &["smb2.cmd"]),
    ("smb2_filename", &["smb2.filename"]),
    ("smb2_tree", &["smb2.tree"]),
    ("smb2_nt_status", &["smb2.nt_status"]),
    ("quic_version", &["quic.version"]),
];

const MAX_FIELD_CACHE_ENTRIES: usize = 16;

type FieldCacheMap = HashMap<(PathBuf, String), Result<FieldMap, String>>;

static FIELD_CACHE: LazyLock<Mutex<FieldCacheMap>> = LazyLock::new(|| Mutex::new(HashMap::new()));

/// Dynamic field table obtained from `tshark -G fields` plus semantic fallbacks.
#[derive(Clone, Debug, Default)]
pub struct FieldMap {
    fields: Arc<HashSet<String>>,
}

impl FieldMap {
    /// Parse `tshark -G fields` output.
    ///
    /// Only tab-separated lines whose first column is `F` are considered; the
    /// field name is taken from the third column (index 2).
    pub fn parse(output: &str) -> Self {
        let mut fields = HashSet::new();
        for line in output.lines() {
            let mut columns = line.split('\t');
            if columns.next() != Some("F") {
                continue;
            }
            if let Some(name) = columns.nth(1) {
                let name = name.trim();
                if !name.is_empty() {
                    fields.insert(name.to_string());
                }
            }
        }
        Self {
            fields: Arc::new(fields),
        }
    }

    pub fn len(&self) -> usize {
        self.fields.len()
    }

    pub fn is_empty(&self) -> bool {
        self.fields.is_empty()
    }

    pub fn has_field(&self, field: &str) -> bool {
        self.fields.contains(field)
    }

    /// Resolve a semantic key to the first candidate field present in this tshark build.
    pub fn resolve(&self, key: &str) -> Option<&str> {
        let (_, candidates) = FIELD_FALLBACKS
            .iter()
            .find(|(candidate_key, _)| *candidate_key == key)?;
        candidates
            .iter()
            .copied()
            .find(|field| self.fields.contains(*field))
    }

    /// Resolve every built-in semantic key in a stable order.
    pub fn resolved_mappings(&self) -> Vec<(&'static str, Option<String>)> {
        FIELD_FALLBACKS
            .iter()
            .map(|(key, _)| (*key, self.resolve(key).map(str::to_owned)))
            .collect()
    }
}

/// Load (or reuse from the bounded global cache) the field map for a tshark path/version pair.
/// Caches failures as well so callers do not repeatedly pay probe timeouts.
pub(crate) fn load_field_map(
    path: &Path,
    version: &TsharkVersion,
    timeout: Option<Duration>,
) -> Result<FieldMap, String> {
    let key = (path.to_path_buf(), version.raw.clone());

    {
        let cache = FIELD_CACHE.lock().unwrap_or_else(|err| err.into_inner());
        if let Some(res) = cache.get(&key) {
            return res.clone();
        }
    }

    let mut cmd = new_command(path);
    cmd.args(["-G", "fields"]);
    let result = match run_command_with_limits(
        &mut cmd,
        timeout,
        "tshark -G fields",
        MAX_FIELDS_STDOUT_BYTES,
        MAX_STDERR_BYTES,
    ) {
        Ok(output) if output.status.success() => {
            let parsed = FieldMap::parse(&String::from_utf8_lossy(&output.stdout));
            if parsed.is_empty() {
                Err("未解析到任何 tshark 字段".to_string())
            } else {
                Ok(parsed)
            }
        }
        Ok(output) => {
            let stderr = String::from_utf8_lossy(&output.stderr);
            Err(format!("退出状态 {}：{}", output.status, stderr.trim()))
        }
        Err(err) => Err(err.to_string()),
    };

    let mut cache = FIELD_CACHE.lock().unwrap_or_else(|err| err.into_inner());
    if cache.len() >= MAX_FIELD_CACHE_ENTRIES && !cache.contains_key(&key) {
        cache.clear();
    }
    cache.insert(key, result.clone());
    result
}
