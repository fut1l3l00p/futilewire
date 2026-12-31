use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};

use crate::TsharkVersion;
use crate::discovery::{
    MAX_FIELDS_STDOUT_BYTES, MAX_STDERR_BYTES, new_command, run_command_with_limits,
};

/// Semantic key candidates covering tshark 3.4 through 5.0.x field renames.
/// Only keys actually consumed by the bridge are kept here.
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
    ("bt_obex_opcode", &["obex.opcode", "btobex.opcode"]),
    ("bt_obex_header_id", &["obex.header.id", "btobex.header.id"]),
    (
        "bt_obex_name",
        &["obex.name", "obex.header.value.unicode", "btobex.name"],
    ),
    ("bt_obex_type", &["obex.type", "btobex.type"]),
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
    ("ntlm_username", &["ntlmssp.auth.username"]),
    ("ntlm_domain", &["ntlmssp.auth.domain"]),
    ("krb_cname", &["kerberos.CNameString"]),
    ("krb_realm", &["kerberos.realm"]),
    ("krb_error_code", &["kerberos.error_code"]),
    ("smb2_cmd", &["smb2.cmd"]),
    ("smb2_filename", &["smb2.filename", "smb.file"]),
    ("smb2_tree", &["smb2.tree"]),
    ("smb2_nt_status", &["smb2.nt_status"]),
    ("quic_version", &["quic.version"]),
    ("wifi_ssid", &["wlan.ssid", "wlan_mgt.ssid"]),
    (
        "eapol_key_info",
        &["wlan_rsna_eapol.keydes.key_info", "eapol.keydes.key_info"],
    ),
    ("eapol_msgnr", &["wlan_rsna_eapol.keydes.msgnr"]),
    ("usb_hid_data", &["usbhid.data", "usb.capdata"]),
    ("smb_filename", &["smb2.filename", "smb.file"]),
];

const MAX_FIELD_CACHE_ENTRIES: usize = 4;
const MAX_CACHED_ERROR_BYTES: usize = 4 * 1024;
/// Brief backoff after a transient `-G fields` failure for a lazy field map.
/// Failures are never cached permanently, so later calls retry automatically.
const FAILED_LOAD_RETRY_DELAY: Duration = Duration::from_millis(250);

fn truncate_error_message(message: String) -> String {
    if message.len() <= MAX_CACHED_ERROR_BYTES {
        return message;
    }
    const SUFFIX: &str = "...(truncated)";
    let mut end = MAX_CACHED_ERROR_BYTES.saturating_sub(SUFFIX.len());
    while end > 0 && !message.is_char_boundary(end) {
        end -= 1;
    }
    let mut truncated = String::with_capacity(end + SUFFIX.len());
    truncated.push_str(&message[..end]);
    truncated.push_str(SUFFIX);
    truncated
}

type FieldSet = Arc<HashSet<String>>;
type FieldCacheMap = HashMap<(PathBuf, String), FieldMap>;

static FIELD_CACHE: LazyLock<Mutex<FieldCacheMap>> = LazyLock::new(|| Mutex::new(HashMap::new()));

fn empty_field_set() -> FieldSet {
    Arc::new(HashSet::new())
}

fn field_cache_key(path: &Path, version: &TsharkVersion) -> (PathBuf, String) {
    (
        path.to_path_buf(),
        format!("{}.{}.{}", version.major, version.minor, version.patch),
    )
}

#[derive(Debug)]
struct LazyFields {
    path: PathBuf,
    version: TsharkVersion,
    timeout: Option<Duration>,
    loaded: Mutex<Option<FieldSet>>,
    last_failure: Mutex<Option<Instant>>,
}

#[derive(Debug)]
enum FieldMapInner {
    Static(FieldSet),
    Lazy(LazyFields),
}

/// Dynamic field table obtained from `tshark -G fields` plus semantic fallbacks.
///
/// A map created by detection is lazy: the external `-G fields` invocation runs
/// only when a field lookup is first performed, and successful results are
/// shared through the bounded process-wide cache and this map's `Arc`.
#[derive(Clone, Debug)]
pub struct FieldMap {
    inner: Arc<FieldMapInner>,
}

impl Default for FieldMap {
    fn default() -> Self {
        Self {
            inner: Arc::new(FieldMapInner::Static(empty_field_set())),
        }
    }
}

impl FieldMap {
    /// Parse `tshark -G fields` output.
    ///
    /// Only tab-separated lines whose first column is `F` are considered; the
    /// field name is taken from the third column (index 2).
    pub fn parse(output: &str) -> Self {
        Self::parse_bytes(output.as_bytes())
    }

    fn parse_bytes(output: &[u8]) -> Self {
        let mut fields = HashSet::new();
        for raw_line in output.split(|&b| b == b'\n') {
            let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
            let Some(rest) = line.strip_prefix(b"F\t") else {
                continue;
            };
            let Some(desc_tab) = rest.iter().position(|&b| b == b'\t') else {
                continue;
            };
            let after_desc = &rest[desc_tab + 1..];
            let name_bytes = match after_desc.iter().position(|&b| b == b'\t') {
                Some(end) => &after_desc[..end],
                None => after_desc,
            };
            let name = String::from_utf8_lossy(name_bytes);
            let name = name.trim();
            if !name.is_empty() {
                fields.insert(name.to_string());
            }
        }
        Self {
            inner: Arc::new(FieldMapInner::Static(Arc::new(fields))),
        }
    }

    fn snapshot(&self) -> FieldSet {
        match &*self.inner {
            FieldMapInner::Static(fields) => Arc::clone(fields),
            FieldMapInner::Lazy(lazy) => {
                {
                    let guard = lazy.loaded.lock().unwrap_or_else(|err| err.into_inner());
                    if let Some(fields) = guard.as_ref() {
                        return Arc::clone(fields);
                    }
                }
                {
                    let guard = lazy
                        .last_failure
                        .lock()
                        .unwrap_or_else(|err| err.into_inner());
                    if let Some(at) = *guard
                        && at.elapsed() < FAILED_LOAD_RETRY_DELAY
                    {
                        return empty_field_set();
                    }
                }
                match load_field_map(&lazy.path, &lazy.version, lazy.timeout) {
                    Ok(field_map) => {
                        let fields = match &*field_map.inner {
                            FieldMapInner::Static(fields) => Arc::clone(fields),
                            FieldMapInner::Lazy(_) => empty_field_set(),
                        };
                        let mut guard = lazy.loaded.lock().unwrap_or_else(|err| err.into_inner());
                        *guard = Some(Arc::clone(&fields));
                        let mut failure = lazy
                            .last_failure
                            .lock()
                            .unwrap_or_else(|err| err.into_inner());
                        *failure = None;
                        fields
                    }
                    Err(_) => {
                        let mut failure = lazy
                            .last_failure
                            .lock()
                            .unwrap_or_else(|err| err.into_inner());
                        *failure = Some(Instant::now());
                        empty_field_set()
                    }
                }
            }
        }
    }

    /// Return the cached field count without triggering a blocking `tshark -G fields`
    /// load. For a lazy map that has not loaded yet this returns `0`.
    pub fn cached_len(&self) -> usize {
        match &*self.inner {
            FieldMapInner::Static(fields) => fields.len(),
            FieldMapInner::Lazy(lazy) => {
                let guard = lazy.loaded.lock().unwrap_or_else(|err| err.into_inner());
                guard.as_ref().map_or(0, |fields| fields.len())
            }
        }
    }

    /// Resolve a semantic key using only already-loaded cached fields; never
    /// spawns a subprocess. Returns `None` if the lazy map has not loaded yet.
    pub fn cached_resolve(&self, key: &str) -> Option<&'static str> {
        match &*self.inner {
            FieldMapInner::Static(fields) => Self::resolve_in(fields, key),
            FieldMapInner::Lazy(lazy) => {
                let guard = lazy.loaded.lock().unwrap_or_else(|err| err.into_inner());
                guard
                    .as_ref()
                    .and_then(|fields| Self::resolve_in(fields, key))
            }
        }
    }

    pub fn len(&self) -> usize {
        self.snapshot().len()
    }

    pub fn is_empty(&self) -> bool {
        self.snapshot().is_empty()
    }

    pub fn has_field(&self, field: &str) -> bool {
        self.snapshot().contains(field)
    }

    fn resolve_in(fields: &HashSet<String>, key: &str) -> Option<&'static str> {
        let (_, candidates) = FIELD_FALLBACKS
            .iter()
            .find(|(candidate_key, _)| *candidate_key == key)?;
        candidates
            .iter()
            .copied()
            .find(|field| fields.contains(*field))
    }

    /// Resolve a semantic key to the first candidate field present in this tshark build.
    pub fn resolve(&self, key: &str) -> Option<&'static str> {
        let fields = self.snapshot();
        Self::resolve_in(&fields, key)
    }

    /// Resolve every built-in semantic key in a stable order.
    pub fn resolved_mappings(&self) -> Vec<(&'static str, Option<String>)> {
        let fields = self.snapshot();
        FIELD_FALLBACKS
            .iter()
            .map(|(key, _)| (*key, Self::resolve_in(&fields, key).map(str::to_owned)))
            .collect()
    }
}

/// Create a lazy field map for `path`/`version`; no `-G fields` subprocess is
/// spawned until a lookup is actually needed.
pub(crate) fn lazy_field_map(
    path: &Path,
    version: &TsharkVersion,
    timeout: Option<Duration>,
) -> FieldMap {
    FieldMap {
        inner: Arc::new(FieldMapInner::Lazy(LazyFields {
            path: path.to_path_buf(),
            version: version.clone(),
            timeout,
            loaded: Mutex::new(None),
            last_failure: Mutex::new(None),
        })),
    }
}

/// Return the cached field count for `path`/`version` if a successful load already happened.
pub(crate) fn cached_field_count(path: &Path, version: &TsharkVersion) -> Option<usize> {
    let key = field_cache_key(path, version);
    let cache = FIELD_CACHE.lock().unwrap_or_else(|err| err.into_inner());
    cache.get(&key).map(FieldMap::len)
}

/// Load (or reuse from the bounded global cache) the field map for a tshark path/version pair.
/// Only successful results are cached so transient failures can be retried later.
pub(crate) fn load_field_map(
    path: &Path,
    version: &TsharkVersion,
    timeout: Option<Duration>,
) -> Result<FieldMap, String> {
    let key = field_cache_key(path, version);

    {
        let cache = FIELD_CACHE.lock().unwrap_or_else(|err| err.into_inner());
        if let Some(res) = cache.get(&key) {
            return Ok(res.clone());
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
            let parsed = FieldMap::parse_bytes(&output.stdout);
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
    }
    .map_err(truncate_error_message);

    match result {
        Ok(field_map) => {
            let mut cache = FIELD_CACHE.lock().unwrap_or_else(|err| err.into_inner());
            if cache.len() >= MAX_FIELD_CACHE_ENTRIES && !cache.contains_key(&key) {
                cache.clear();
            }
            cache.insert(key, field_map.clone());
            Ok(field_map)
        }
        Err(message) => Err(message),
    }
}
