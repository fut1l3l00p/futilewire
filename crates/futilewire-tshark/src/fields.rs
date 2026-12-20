use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;

use crate::TsharkVersion;
use crate::discovery::{new_command, run_command_with_timeout};

/// Semantic key candidates covering tshark 3.4 through 5.0.x field renames.
pub const FIELD_FALLBACKS: &[(&str, &[&str])] = &[
    (
        "tls_sni",
        &[
            "tls.handshake.extensions_server_name",
            "ssl.handshake.extensions_server_name",
        ],
    ),
    ("wifi_ssid", &["wlan.ssid", "wlan_mgt.ssid"]),
    (
        "eapol_key_info",
        &["wlan_rsna_eapol.keydes.key_info", "eapol.keydes.key_info"],
    ),
    ("eapol_msgnr", &["wlan_rsna_eapol.keydes.msgnr"]),
    ("bt_obex_opcode", &["obex.opcode", "btobex.opcode"]),
    ("bt_obex_header_id", &["obex.header.id", "btobex.header.id"]),
    ("usb_hid_data", &["usbhid.data", "usb.capdata"]),
    (
        "quic_sni",
        &[
            "tls.handshake.extensions_server_name",
            "quic.tls.handshake.extensions_server_name",
        ],
    ),
    ("bt_att_handle", &["btatt.handle"]),
    ("bt_att_value", &["btatt.value"]),
    ("smb_filename", &["smb2.filename", "smb.file"]),
];

static FIELD_CACHE: LazyLock<Mutex<HashMap<(PathBuf, String), FieldMap>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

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

/// Load (or reuse from the global cache) the field map for a tshark path/version pair.
pub(crate) fn load_field_map(
    path: &Path,
    version: &TsharkVersion,
    timeout: Option<Duration>,
) -> FieldMap {
    let key = (path.to_path_buf(), version.raw.clone());

    {
        let cache = FIELD_CACHE.lock().unwrap_or_else(|err| err.into_inner());
        if let Some(map) = cache.get(&key) {
            return map.clone();
        }
    }

    let mut cmd = new_command(path);
    cmd.args(["-G", "fields"]);
    match run_command_with_timeout(&mut cmd, timeout, "tshark -G fields") {
        Ok(output) if output.status.success() => {
            let parsed = FieldMap::parse(&String::from_utf8_lossy(&output.stdout));
            let mut cache = FIELD_CACHE.lock().unwrap_or_else(|err| err.into_inner());
            cache.insert(key, parsed.clone());
            parsed
        }
        _ => FieldMap::default(),
    }
}
