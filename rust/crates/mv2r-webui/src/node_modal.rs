//! Node add/edit modal, subscription edit modal and proxy-chain modal
//! (U9 batch 4).
//!
//! Exported page globals: `openEditNodeModal`, `_populateEditCategory`,
//! `openNewNodeModal`, `_populateEditModal`, `updateEditFormVisibility`,
//! `closeEditNodeModal`, `_collectEditFormData`, `_updateHy2ObfsVisibility`,
//! `saveEditedNode`, `openEditSubModal`, `closeEditSubModal`,
//! `saveEditedSubscription`, `_getAllNodeOptions`, `_findNodeByKey`,
//! `_findKeyByRawUri`, `_renderChainHops`, `addChainHop`, `removeChainHop`,
//! `openProxyChainModal`, `closeProxyChainModal`, `saveProxyChain`,
//! `openProxyChainEditModal`, `_setAlpnSelect`, `_parseXrayWgGenkey`,
//! `_warpReservedFromClientId`.
//!
//! `collect_edit_form_data` is verified against the existing `editCollect`
//! fixtures (`main_logic.json`, extracted from the reference
//! `_collectEditFormData`); per-node details/serialization come from
//! `mv2r-core::node_config`.

#[cfg(target_arch = "wasm32")]
use mv2r_core::chain::{build_chain_uri, parse_chain_hops, CHAIN_MAX_HOPS, CHAIN_MIN_HOPS};
use mv2r_core::node_config;
use mv2r_core::profiles as core_profiles;
#[cfg(target_arch = "wasm32")]
use mv2r_core::routing_ui;
#[cfg(target_arch = "wasm32")]
use mv2r_core::settings::DEFAULT_SUB_USERAGENT;
#[cfg(target_arch = "wasm32")]
use mv2r_core::util::to_js_json;
use mv2r_core::util::{
    js_number_to_string, js_ordered_keys, js_to_string, js_trim, to_js_json_pretty, truthy,
};
use serde_json::{json, Map, Value};
use wasm_bindgen::prelude::*;

// ---------------------------------------------------------------------------
// pure edit-form reading (`_collectEditFormData`)
// ---------------------------------------------------------------------------

fn input_str(inputs: &Value, id: &str) -> String {
    match inputs.get(id) {
        Some(Value::String(s)) => s.clone(),
        Some(v) if truthy(Some(v)) => js_to_string(v),
        Some(Value::Null) | None => String::new(),
        Some(v) => js_to_string(v),
    }
}

fn input_checked(inputs: &Value, id: &str) -> bool {
    inputs.get(id).map(|v| truthy(Some(v))).unwrap_or(false)
}

/// Pure `_collectEditFormData()` over an inputs snapshot
/// (`{ "<element-id>": "value" | bool }`, the shape used by the
/// `editCollect` fixtures). `protocol` is `currentEditingProtocol`.
pub fn collect_edit_form_data(inputs: &Value, protocol: Option<&str>) -> Value {
    collect_edit_form_data_nonroot(inputs, protocol, false)
}

/// [`collect_edit_form_data`] with the page's `MV_NONROOT` flag.
pub fn collect_edit_form_data_nonroot(
    inputs: &Value,
    protocol: Option<&str>,
    non_root: bool,
) -> Value {
    use crate::main_logic::{edit_json_field, edit_trim_default, edit_wg_mtu, hy2_obfs_cleanup};
    let trim_raw = |id: &str| js_trim(&input_str(inputs, id)).to_string();
    let raw = |id: &str| input_str(inputs, id);

    let name = edit_trim_default(&input_str(inputs, "edit-remarks"), "Unnamed Node");
    let address = trim_raw("edit-address");
    let port = edit_trim_default(&input_str(inputs, "edit-port"), "443");
    let uuid = trim_raw("edit-uuid");
    let encryption = trim_raw("edit-encryption");
    let vless_encryption = edit_trim_default(&input_str(inputs, "edit-vless-encryption"), "none");
    let flow = raw("edit-flow");
    let network = raw("edit-network");
    let tcp_header_type = raw("edit-header-type");
    let tcp_http_host = trim_raw("edit-tcp-http-host");
    let tcp_http_path = edit_trim_default(&input_str(inputs, "edit-tcp-http-path"), "/");
    let kcp_header = raw("edit-kcp-header");
    let kcp_host = trim_raw("edit-kcp-host");
    let kcp_seed = trim_raw("edit-kcp-seed");
    let ws_path = edit_trim_default(&input_str(inputs, "edit-ws-path"), "/");
    let ws_host = trim_raw("edit-ws-host");
    let httpupgrade_host = trim_raw("edit-httpupgrade-host");
    let httpupgrade_path = edit_trim_default(&input_str(inputs, "edit-httpupgrade-path"), "/");
    let xhttp_mode = raw("edit-xhttp-mode");
    let xhttp_host = trim_raw("edit-xhttp-host");
    let xhttp_path = edit_trim_default(&input_str(inputs, "edit-xhttp-path"), "/");
    let xhttp_extra = trim_raw("edit-xhttp-extra");
    let xdrive_service = raw("edit-xdrive-service");
    let xdrive_folder = trim_raw("edit-xdrive-folder");
    let xdrive_secrets = trim_raw("edit-xdrive-secrets");
    let xdrive_extra = edit_json_field(&raw("edit-xdrive-extra"));
    let final_mask = edit_json_field(&raw("edit-finalmask"));
    let h2_host = trim_raw("edit-h2-host");
    let h2_path = edit_trim_default(&input_str(inputs, "edit-h2-path"), "/");
    let grpc_mode = raw("edit-grpc-mode");
    let grpc_auth = trim_raw("edit-grpc-auth");
    let grpc_service_name = trim_raw("edit-grpc-service");
    let security = raw("edit-security");
    let sni = trim_raw("edit-sni");
    let fingerprint = raw("edit-fingerprint");
    // non-root: the toggle is locked off and its fields hidden, so keep whatever the node already had
    // non-root shows a root-only method as off: keep its saved values
    let spoof_method = raw("edit-spoof-method");
    let spoof = if input_checked(inputs, "edit-spoof-enabled")
        || (non_root && spoof_method != "decoy222")
    {
        trim_raw("edit-spoof")
    } else {
        String::new()
    };
    let spoof_count = edit_trim_default(&input_str(inputs, "edit-spoof-count"), "1");
    let spoof_ttl = trim_raw("edit-spoof-ttl");
    let alpn = trim_raw("edit-alpn");
    let pcs = trim_raw("edit-pcs");
    let ech = trim_raw("edit-ech");
    let vcn = trim_raw("edit-vcn");
    let public_key = trim_raw("edit-pbk");
    let short_id = trim_raw("edit-sid");
    let spider_x = trim_raw("edit-spx");
    let pqv = trim_raw("edit-pqv");
    let alter_id = edit_trim_default(&input_str(inputs, "edit-alterid"), "0");
    let header_type = raw("edit-header-type");
    let wg_secret_key = trim_raw("edit-wg-secret-key");
    let wg_public_key = trim_raw("edit-wg-public-key");
    let wg_preshared_key = trim_raw("edit-wg-preshared-key");
    let wg_reserved = trim_raw("edit-wg-reserved");
    let wg_local_address =
        edit_trim_default(&input_str(inputs, "edit-wg-local-address"), "172.16.0.2/32");
    let wg_mtu = edit_wg_mtu(&input_str(inputs, "edit-wg-mtu"));
    let hy2_obfs_type = raw("edit-hy2-obfs-type");
    let hy2_obfs_password = trim_raw("edit-hy2-obfs-password");
    let hy2_min_packet = trim_raw("edit-hy2-min-packet");
    let hy2_max_packet = trim_raw("edit-hy2-max-packet");
    let hy2_port_hopping = trim_raw("edit-hy2-port-hopping");
    let hy2_hop_interval = trim_raw("edit-hy2-hop-interval");
    let hy2_bandwidth_down = trim_raw("edit-hy2-bandwidth-down");
    let hy2_bandwidth_up = trim_raw("edit-hy2-bandwidth-up");
    let hy2_sni = trim_raw("edit-hy2-sni");
    let proxy_username = trim_raw("edit-proxy-username");
    let proxy_password = trim_raw("edit-proxy-password");
    let ss_method = raw("edit-ss-method");
    let masque_host = trim_raw("edit-masque-host");
    let masque_path = trim_raw("edit-masque-path");
    let masque_headers = edit_json_field(&raw("edit-masque-headers"));
    let masque_dns = trim_raw("edit-masque-dns");
    let masque_warp_private_key = trim_raw("edit-masque-wpk");
    let masque_warp_public_key = trim_raw("edit-masque-wpub");
    let masque_address = trim_raw("edit-masque-address");

    let mut d = json!({
        "name": name,
        "address": address,
        "port": port,
        "uuid": uuid,
        "encryption": encryption,
        "vlessEncryption": vless_encryption,
        "flow": flow,
        "network": network,
        "tcpHeaderType": tcp_header_type,
        "tcpHttpHost": tcp_http_host,
        "tcpHttpPath": tcp_http_path,
        "kcpHeader": kcp_header,
        "kcpHost": kcp_host,
        "kcpSeed": kcp_seed,
        "wsPath": ws_path,
        "wsHost": ws_host,
        "httpupgradeHost": httpupgrade_host,
        "httpupgradePath": httpupgrade_path,
        "xhttpMode": xhttp_mode,
        "xhttpHost": xhttp_host,
        "xhttpPath": xhttp_path,
        "xhttpExtra": xhttp_extra,
        "xdriveService": xdrive_service,
        "xdriveFolder": xdrive_folder,
        "xdriveSecrets": xdrive_secrets,
        "xdriveExtra": xdrive_extra,
        "finalMask": final_mask,
        "h2Host": h2_host,
        "h2Path": h2_path,
        "grpcMode": grpc_mode,
        "grpcAuth": grpc_auth,
        "grpcServiceName": grpc_service_name,
        "security": security,
        "sni": sni,
        "fingerprint": fingerprint,
        "spoof": spoof,
        "spoofMethod": spoof_method,
        "spoofCount": spoof_count,
        "spoofTTL": spoof_ttl,
        "alpn": alpn,
        "allowInsecure": false,
        "pcs": pcs,
        "ech": ech,
        "vcn": vcn,
        "publicKey": public_key,
        "shortId": short_id,
        "spiderX": spider_x,
        "pqv": pqv,
        "alterId": alter_id,
        "headerType": header_type,
        "wgSecretKey": wg_secret_key,
        "wgPublicKey": wg_public_key,
        "wgPresharedKey": wg_preshared_key,
        "wgReserved": wg_reserved,
        "wgLocalAddress": wg_local_address,
        "wgMTU": wg_mtu,
        "hy2ObfsType": hy2_obfs_type,
        "hy2ObfsPassword": hy2_obfs_password,
        "hy2MinPacket": hy2_min_packet,
        "hy2MaxPacket": hy2_max_packet,
        "hy2PortHopping": hy2_port_hopping,
        "hy2HopInterval": hy2_hop_interval,
        "hy2BandwidthDown": hy2_bandwidth_down,
        "hy2BandwidthUp": hy2_bandwidth_up,
        "hy2Sni": hy2_sni,
        "proxyUsername": proxy_username,
        "proxyPassword": proxy_password,
        "ssMethod": ss_method,
        "masqueHost": masque_host,
        "masquePath": masque_path,
        "masqueHeaders": masque_headers,
        "masqueDns": masque_dns,
        "masqueWarpPrivateKey": masque_warp_private_key,
        "masqueWarpPublicKey": masque_warp_public_key,
        "masqueAddress": masque_address,
    });
    if protocol == Some("masque") {
        let sni_m = trim_raw("edit-masque-sni");
        let alpn_m = raw("edit-masque-alpn");
        let fp_m = raw("edit-masque-fp");
        let pcs_m = trim_raw("edit-masque-pcs");
        let vcn_m = trim_raw("edit-masque-vcn");
        if let Some(map) = d.as_object_mut() {
            map.insert("uuid".into(), Value::String(String::new()));
            map.insert("security".into(), Value::String("tls".into()));
            map.insert("sni".into(), Value::String(sni_m));
            map.insert("alpn".into(), Value::String(alpn_m));
            map.insert("fingerprint".into(), Value::String(fp_m));
            map.insert("pcs".into(), Value::String(pcs_m));
            map.insert("vcn".into(), Value::String(vcn_m));
            map.insert("ech".into(), Value::String(String::new()));
        }
    }
    if protocol == Some("hysteria2") {
        let ech_h = trim_raw("edit-hy2-ech");
        let pcs_h = trim_raw("edit-hy2-pcs");
        let allow = input_checked(inputs, "edit-hy2-allowinsecure");
        let obfs_type = d
            .get("hy2ObfsType")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let pw = d
            .get("hy2ObfsPassword")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let mn = d
            .get("hy2MinPacket")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let mx = d
            .get("hy2MaxPacket")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let (pw, mn, mx) = hy2_obfs_cleanup(&obfs_type, pw, mn, mx);
        if let Some(map) = d.as_object_mut() {
            map.insert("ech".into(), Value::String(ech_h));
            map.insert("pcs".into(), Value::String(pcs_h));
            map.insert("allowInsecure".into(), Value::Bool(allow));
            map.insert("hy2ObfsPassword".into(), Value::String(pw));
            map.insert("hy2MinPacket".into(), Value::String(mn));
            map.insert("hy2MaxPacket".into(), Value::String(mx));
        }
    }
    d
}

/// Inputs object used by `_collectEditFormData` on the DOM side.
pub const EDIT_VALUE_IDS: [&str; 80] = [
    "edit-remarks",
    "edit-address",
    "edit-port",
    "edit-uuid",
    "edit-encryption",
    "edit-vless-encryption",
    "edit-flow",
    "edit-network",
    "edit-header-type",
    "edit-tcp-http-host",
    "edit-tcp-http-path",
    "edit-kcp-header",
    "edit-kcp-host",
    "edit-kcp-seed",
    "edit-ws-path",
    "edit-ws-host",
    "edit-httpupgrade-host",
    "edit-httpupgrade-path",
    "edit-xhttp-mode",
    "edit-xhttp-host",
    "edit-xhttp-path",
    "edit-xhttp-extra",
    "edit-xdrive-service",
    "edit-xdrive-folder",
    "edit-xdrive-secrets",
    "edit-xdrive-extra",
    "edit-finalmask",
    "edit-h2-host",
    "edit-h2-path",
    "edit-grpc-mode",
    "edit-grpc-auth",
    "edit-grpc-service",
    "edit-security",
    "edit-sni",
    "edit-fingerprint",
    "edit-spoof",
    "edit-spoof-method",
    "edit-spoof-count",
    "edit-spoof-ttl",
    "edit-alpn",
    "edit-pcs",
    "edit-ech",
    "edit-vcn",
    "edit-pbk",
    "edit-sid",
    "edit-spx",
    "edit-pqv",
    "edit-alterid",
    "edit-wg-secret-key",
    "edit-wg-public-key",
    "edit-wg-preshared-key",
    "edit-wg-reserved",
    "edit-wg-local-address",
    "edit-wg-mtu",
    "edit-hy2-obfs-type",
    "edit-hy2-obfs-password",
    "edit-hy2-min-packet",
    "edit-hy2-max-packet",
    "edit-hy2-port-hopping",
    "edit-hy2-hop-interval",
    "edit-hy2-bandwidth-down",
    "edit-hy2-bandwidth-up",
    "edit-hy2-sni",
    "edit-proxy-username",
    "edit-proxy-password",
    "edit-ss-method",
    "edit-masque-host",
    "edit-masque-path",
    "edit-masque-headers",
    "edit-masque-dns",
    "edit-masque-wpk",
    "edit-masque-wpub",
    "edit-masque-address",
    "edit-masque-sni",
    "edit-masque-alpn",
    "edit-masque-fp",
    "edit-masque-pcs",
    "edit-masque-vcn",
    "edit-hy2-ech",
    "edit-hy2-pcs",
];

// ---------------------------------------------------------------------------
// pure new-node / modal population helpers
// ---------------------------------------------------------------------------

/// `openNewNodeModal(protocol)` draft node fields.
pub fn new_node_draft(protocol: &str, temp_id: &str) -> Value {
    let port = match protocol {
        "wireguard" => "51820",
        "socks" => "1080",
        "http" => "8080",
        _ => "443",
    };
    let security = if protocol == "hysteria2" || protocol == "masque" {
        "tls"
    } else {
        "none"
    };
    json!({
        "id": temp_id,
        "name": "",
        "protocol": protocol,
        "address": "",
        "port": port,
        "uuid": "",
        "security": security,
        "rawUri": format!("{protocol}://@:"),
    })
}

/// The `d` object `_populateEditModal` works on (the `isNew` defaults or
/// `getFullNodeDetails(node)`).
pub fn edit_modal_details(node: &Value, is_new: bool) -> Value {
    if is_new {
        let port = match node.get("port") {
            Some(v) if truthy(Some(v)) => js_to_string(v),
            _ => "443".to_string(),
        };
        let security = match node.get("security") {
            Some(v) if truthy(Some(v)) => js_to_string(v),
            _ => "none".to_string(),
        };
        json!({
            "name": "", "address": "", "port": port, "uuid": "", "encryption": "auto",
            "vlessEncryption": "none", "flow": "", "network": "tcp", "tcpHeaderType": "none",
            "tcpHttpHost": "", "tcpHttpPath": "/", "kcpHeader": "none", "kcpHost": "",
            "kcpSeed": "", "wsPath": "/", "wsHost": "", "httpupgradeHost": "",
            "httpupgradePath": "/", "xhttpMode": "auto", "xhttpHost": "", "xhttpPath": "/",
            "xhttpExtra": "", "xdriveService": "google-drive", "xdriveFolder": "",
            "xdriveSecrets": "", "xdriveExtra": "", "finalMask": "", "h2Host": "",
            "h2Path": "/", "grpcMode": "gun", "grpcAuth": "", "grpcServiceName": "",
            "security": security, "sni": "", "fingerprint": "chrome", "alpn": "",
            "publicKey": "", "shortId": "", "spiderX": "", "pqv": "", "alterId": "0",
            "headerType": "none", "wgSecretKey": "", "wgPublicKey": "",
            "wgPresharedKey": "", "wgReserved": "", "wgLocalAddress": "172.16.0.2/32",
            "hy2ObfsPassword": "", "hy2ObfsType": "", "hy2MinPacket": "", "hy2MaxPacket": "",
            "hy2PortHopping": "", "hy2HopInterval": "", "hy2BandwidthDown": "",
            "hy2BandwidthUp": "", "hy2Sni": "", "proxyUsername": "", "proxyPassword": "",
            "ssMethod": "aes-256-gcm", "masqueHost": "", "masquePath": "",
            "masqueHeaders": "", "masqueDns": "", "masqueWarpPrivateKey": "",
            "masqueWarpPublicKey": "", "masqueAddress": "",
        })
    } else {
        node_config::get_full_node_details(node).unwrap_or_else(|_| json!({}))
    }
}

fn js_prop_string(d: &Value, key: &str) -> String {
    match d.get(key) {
        None => "undefined".to_string(),
        Some(Value::Null) => "null".to_string(),
        Some(Value::Bool(b)) => b.to_string(),
        Some(Value::Number(n)) => js_number_to_string(n.as_f64().unwrap_or(f64::NAN)),
        Some(Value::String(s)) => s.clone(),
        Some(v) => js_to_string(v),
    }
}

fn truthy_or(d: &Value, key: &str, default: &str) -> String {
    match d.get(key) {
        Some(v) if truthy(Some(v)) => js_to_string(v),
        _ => default.to_string(),
    }
}

fn or_empty(d: &Value, key: &str) -> String {
    match d.get(key) {
        Some(v) if truthy(Some(v)) => js_to_string(v),
        _ => String::new(),
    }
}

/// Pure `_populateEditModal` field plan: `{values, checks, selects}` where
/// `selects` holds the final value of the option-guarded selects given the
/// available `options` (`{ "<select-id>": ["value", ...] }`).
pub fn populate_fields(d: &Value, protocol: &str, options: &Value) -> Value {
    populate_fields_nonroot(d, protocol, options, false)
}

/// [`populate_fields`] with the page's `MV_NONROOT` flag.
pub fn populate_fields_nonroot(
    d: &Value,
    protocol: &str,
    options: &Value,
    non_root: bool,
) -> Value {
    let mut values = Map::new();
    let mut put = |k: &str, v: String| {
        values.insert(k.to_string(), Value::String(v));
    };
    put("edit-remarks", js_prop_string(d, "name"));
    put("edit-address", js_prop_string(d, "address"));
    put("edit-port", js_prop_string(d, "port"));
    put("edit-uuid", js_prop_string(d, "uuid"));
    let vless_enc = match d.get("vlessEncryption") {
        Some(v) if truthy(Some(v)) && js_to_string(v) != "none" => js_to_string(v),
        _ => String::new(),
    };
    put("edit-vless-encryption", vless_enc);
    put("edit-flow", js_prop_string(d, "flow"));
    put("edit-network", js_prop_string(d, "network"));
    put("edit-header-type", truthy_or(d, "tcpHeaderType", "none"));
    put("edit-tcp-http-host", js_prop_string(d, "tcpHttpHost"));
    put("edit-tcp-http-path", js_prop_string(d, "tcpHttpPath"));
    put("edit-kcp-header", truthy_or(d, "kcpHeader", "none"));
    put("edit-kcp-host", js_prop_string(d, "kcpHost"));
    put("edit-kcp-seed", js_prop_string(d, "kcpSeed"));
    put("edit-ws-path", js_prop_string(d, "wsPath"));
    put("edit-ws-host", js_prop_string(d, "wsHost"));
    put(
        "edit-httpupgrade-host",
        js_prop_string(d, "httpupgradeHost"),
    );
    put(
        "edit-httpupgrade-path",
        js_prop_string(d, "httpupgradePath"),
    );
    put("edit-xhttp-mode", truthy_or(d, "xhttpMode", "auto"));
    put("edit-xhttp-host", js_prop_string(d, "xhttpHost"));
    put("edit-xhttp-path", js_prop_string(d, "xhttpPath"));
    put("edit-xhttp-extra", js_prop_string(d, "xhttpExtra"));
    put(
        "edit-xdrive-service",
        truthy_or(d, "xdriveService", "google-drive"),
    );
    put("edit-xdrive-folder", or_empty(d, "xdriveFolder"));
    put("edit-xdrive-secrets", or_empty(d, "xdriveSecrets"));
    put("edit-xdrive-extra", or_empty(d, "xdriveExtra"));
    let fm_text = {
        let raw = or_empty(d, "finalMask");
        if raw.is_empty() {
            raw
        } else {
            match mv2r_core::util::parse_js_json(&raw) {
                Ok(v) => to_js_json_pretty(&v),
                Err(_) => raw,
            }
        }
    };
    put("edit-finalmask", fm_text);
    put("edit-h2-host", js_prop_string(d, "h2Host"));
    put("edit-h2-path", js_prop_string(d, "h2Path"));
    put("edit-grpc-mode", js_prop_string(d, "grpcMode"));
    put("edit-grpc-auth", js_prop_string(d, "grpcAuth"));
    put("edit-grpc-service", js_prop_string(d, "grpcServiceName"));
    put("edit-security", js_prop_string(d, "security"));
    put("edit-sni", js_prop_string(d, "sni"));
    put("edit-fingerprint", js_prop_string(d, "fingerprint"));
    let spoof_val = or_empty(d, "spoof");
    let spoof_method = truthy_or(d, "spoofMethod", "wrong-sequence");
    put("edit-spoof", spoof_val.clone());
    put("edit-spoof-method", spoof_method.clone());
    put("edit-spoof-count", truthy_or(d, "spoofCount", "1"));
    put("edit-spoof-ttl", or_empty(d, "spoofTTL"));
    let spoof_on = !spoof_val.is_empty() && (!non_root || spoof_method == "decoy222");

    let alpn_desired = js_trim(&or_empty(d, "alpn")).to_string();
    put("edit-alpn", alpn_desired.clone());
    put("edit-pcs", or_empty(d, "pcs"));
    put("edit-ech", or_empty(d, "ech"));
    put("edit-vcn", or_empty(d, "vcn"));
    put("edit-pbk", js_prop_string(d, "publicKey"));
    put("edit-sid", js_prop_string(d, "shortId"));
    put("edit-spx", or_empty(d, "spiderX"));
    put("edit-pqv", or_empty(d, "pqv"));
    put("edit-alterid", js_prop_string(d, "alterId"));
    put("edit-wg-secret-key", js_prop_string(d, "wgSecretKey"));
    put("edit-wg-public-key", js_prop_string(d, "wgPublicKey"));
    put("edit-wg-preshared-key", js_prop_string(d, "wgPresharedKey"));
    put("edit-wg-reserved", js_prop_string(d, "wgReserved"));
    put("edit-wg-local-address", js_prop_string(d, "wgLocalAddress"));
    put("edit-wg-mtu", truthy_or(d, "wgMTU", "1420"));

    let hy2_obfs_type = match d.get("hy2ObfsPassword") {
        Some(v) if truthy(Some(v)) => {
            if d.get("hy2ObfsType").and_then(Value::as_str) == Some("gecko") {
                "gecko".to_string()
            } else {
                "salamander".to_string()
            }
        }
        _ => "none".to_string(),
    };
    put("edit-hy2-obfs-type", hy2_obfs_type);
    put(
        "edit-hy2-obfs-password",
        js_prop_string(d, "hy2ObfsPassword"),
    );
    put("edit-hy2-min-packet", or_empty(d, "hy2MinPacket"));
    put("edit-hy2-max-packet", or_empty(d, "hy2MaxPacket"));
    put("edit-hy2-ech", or_empty(d, "ech"));
    put("edit-hy2-pcs", or_empty(d, "pcs"));
    put("edit-hy2-port-hopping", js_prop_string(d, "hy2PortHopping"));
    put("edit-hy2-hop-interval", js_prop_string(d, "hy2HopInterval"));
    put(
        "edit-hy2-bandwidth-down",
        js_prop_string(d, "hy2BandwidthDown"),
    );
    put("edit-hy2-bandwidth-up", js_prop_string(d, "hy2BandwidthUp"));
    put("edit-hy2-sni", js_prop_string(d, "hy2Sni"));

    // MASQUE
    let alpn_s = or_empty(d, "alpn");
    let mq_alpn = if alpn_s.is_empty() { "h3" } else { &alpn_s };
    put("edit-masque-alpn", js_trim(mq_alpn).to_string());
    put("edit-masque-sni", or_empty(d, "sni"));
    put("edit-masque-host", or_empty(d, "masqueHost"));
    put("edit-masque-path", or_empty(d, "masquePath"));
    put("edit-masque-headers", or_empty(d, "masqueHeaders"));
    put("edit-masque-dns", or_empty(d, "masqueDns"));
    put("edit-masque-pcs", or_empty(d, "pcs"));
    put("edit-masque-vcn", or_empty(d, "vcn"));
    put("edit-masque-wpk", or_empty(d, "masqueWarpPrivateKey"));
    put("edit-masque-wpub", or_empty(d, "masqueWarpPublicKey"));
    put("edit-masque-address", or_empty(d, "masqueAddress"));
    put("edit-proxy-username", js_prop_string(d, "proxyUsername"));
    put("edit-proxy-password", js_prop_string(d, "proxyPassword"));

    // option-guarded selects
    let has_option = |id: &str, val: &str| -> bool {
        options
            .get(id)
            .and_then(Value::as_array)
            .map(|a| a.iter().any(|x| x.as_str() == Some(val)))
            .unwrap_or(false)
    };
    let mut selects = Map::new();
    let enc_desired = match d.get("encryption") {
        Some(v) if truthy(Some(v)) => js_to_string(v),
        _ => "auto".to_string(),
    };
    let enc_val = if has_option("edit-encryption", &enc_desired) {
        enc_desired
    } else {
        "auto".to_string()
    };
    selects.insert("edit-encryption".into(), Value::String(enc_val));
    let fp_desired = js_prop_string(d, "fingerprint");
    let fp_val = if has_option("edit-masque-fp", &fp_desired) {
        fp_desired
    } else {
        "chrome".to_string()
    };
    selects.insert("edit-masque-fp".into(), Value::String(fp_val));
    let ss_desired = match d.get("ssMethod") {
        Some(v) if truthy(Some(v)) => js_to_string(v),
        _ => "aes-256-gcm".to_string(),
    };
    let ss_val = if has_option("edit-ss-method", &ss_desired) {
        ss_desired
    } else {
        "aes-256-gcm".to_string()
    };
    selects.insert("edit-ss-method".into(), Value::String(ss_val));

    let allow_insecure = d
        .get("allowInsecure")
        .map(|v| truthy(Some(v)))
        .unwrap_or(false);
    let checks = json!({
        "edit-allowinsecure": allow_insecure,
        "edit-hy2-allowinsecure": allow_insecure,
        "edit-spoof-enabled": spoof_on,
    });

    // protocol visibility
    let is_simple = protocol == "socks" || protocol == "http";
    let is_wg = protocol == "wireguard";
    let is_hy2 = protocol == "hysteria2";
    let is_masque = protocol == "masque";
    let is_ss = protocol == "shadowsocks";
    let is_classic = matches!(protocol, "vmess" | "vless" | "trojan" | "shadowsocks");
    let disp = |on: bool| if on { "flex" } else { "none" };
    let bdisp = |on: bool| if on { "block" } else { "none" };
    let displays = json!({
        "field-group-uuid": disp(!(is_wg || is_masque)),
        "field-group-encryption": disp(protocol == "vmess"),
        "field-group-flow": disp(protocol == "vless"),
        "field-group-vless-encryption": disp(protocol == "vless"),
        "field-group-alterid": disp(protocol == "vmess"),
        "field-group-ss-method": disp(is_ss),
        "section-transport-wrapper": bdisp(is_classic),
        "section-security-wrapper": bdisp(is_classic),
        "section-finalmask-wrapper": bdisp(is_classic || is_hy2 || is_masque),
        "subfields-wireguard": disp(is_wg),
        "subfields-hysteria2": disp(is_hy2),
        "subfields-masque": disp(is_masque),
        "subfields-proxy-auth": disp(is_simple || is_masque),
        "spoof-fields": if spoof_on { "" } else { "none" },
    });

    json!({
        "values": Value::Object(values),
        "checks": checks,
        "selects": Value::Object(selects),
        "displays": displays,
    })
}

/// `updateEditFormVisibility()` display map.
pub fn edit_visibility(net: &str, sec: &str, protocol: Option<&str>, tcp_header: &str) -> Value {
    let show_tcp_header = net == "tcp";
    let disp = |on: bool| if on { "flex" } else { "none" };
    let mut out = Map::new();
    out.insert(
        "field-group-header-type".into(),
        Value::String(disp(show_tcp_header).into()),
    );
    out.insert(
        "subfields-tcp-http".into(),
        Value::String(disp(show_tcp_header && tcp_header == "http").into()),
    );
    out.insert(
        "subfields-kcp".into(),
        Value::String(disp(net == "kcp" || net == "mkcp").into()),
    );
    out.insert(
        "subfields-ws".into(),
        Value::String(disp(net == "ws").into()),
    );
    out.insert(
        "subfields-httpupgrade".into(),
        Value::String(disp(net == "httpupgrade").into()),
    );
    out.insert(
        "subfields-xhttp".into(),
        Value::String(disp(net == "xhttp" || net == "splithttp").into()),
    );
    out.insert(
        "subfields-xdrive".into(),
        Value::String(disp(net == "xdrive").into()),
    );
    out.insert(
        "subfields-h2".into(),
        Value::String(disp(net == "h2" || net == "http").into()),
    );
    out.insert(
        "subfields-grpc".into(),
        Value::String(disp(net == "grpc").into()),
    );
    out.insert(
        "subfields-tls".into(),
        Value::String(disp(sec == "tls" || sec == "reality").into()),
    );
    out.insert(
        "subfields-tls-only".into(),
        Value::String(disp(sec == "tls").into()),
    );
    out.insert(
        "subfields-reality".into(),
        Value::String(disp(sec == "reality").into()),
    );
    if protocol == Some("vless") {
        out.insert(
            "field-group-flow".into(),
            Value::String(disp(sec == "tls" || sec == "reality").into()),
        );
    }
    Value::Object(out)
}

/// `_updateHy2ObfsVisibility()` display map (`flex` / `none`).
pub fn hy2_obfs_visibility(obfs_type: &str) -> Value {
    let show = |on: bool| if on { "flex" } else { "none" };
    json!({
        "field-hy2-obfs-password": show(obfs_type != "none"),
        "field-hy2-min-packet": show(obfs_type == "gecko"),
        "field-hy2-max-packet": show(obfs_type == "gecko"),
    })
}

// ---------------------------------------------------------------------------
// pure chain helpers
// ---------------------------------------------------------------------------

/// `_getAllNodeOptions()`.
pub fn chain_node_options(profiles: &Value) -> Vec<Value> {
    let mut options = Vec::new();
    let empty = Map::new();
    let map = profiles.as_object().unwrap_or(&empty);
    for category in js_ordered_keys(map) {
        let Some(nodes) = map[category].get("nodes").and_then(Value::as_array) else {
            continue;
        };
        if nodes.is_empty() {
            continue;
        }
        for node in nodes {
            if node.get("protocol").and_then(Value::as_str) == Some("chain") {
                continue;
            }
            let name = match node.get("name") {
                Some(v) if truthy(Some(v)) => js_to_string(v),
                _ => match node.get("address") {
                    Some(v) if truthy(Some(v)) => js_to_string(v),
                    _ => "undefined".to_string(),
                },
            };
            let proto = match node.get("protocol") {
                Some(v) if truthy(Some(v)) => js_to_string(v),
                _ => String::new(),
            };
            options.push(json!({
                "value": format!("{}:{}", category, dashboard_id_tpl(node.get("id"))),
                "label": format!("[{}] {} — {}", category, name, proto.to_uppercase()),
            }));
        }
    }
    options
}

fn dashboard_id_tpl(v: Option<&Value>) -> String {
    match v {
        None => "undefined".to_string(),
        Some(Value::Null) => "null".to_string(),
        Some(Value::Bool(b)) => b.to_string(),
        Some(Value::Number(n)) => js_number_to_string(n.as_f64().unwrap_or(f64::NAN)),
        Some(Value::String(s)) => s.clone(),
        Some(v) => js_to_string(v),
    }
}

/// `_findNodeByKey(key)`.
pub fn find_node_by_key(profiles: &Value, key: &str) -> Option<Value> {
    if key.is_empty() {
        return None;
    }
    let empty = Map::new();
    let map = profiles.as_object().unwrap_or(&empty);
    for cat in js_ordered_keys(map) {
        let Some(nodes) = map[cat].get("nodes").and_then(Value::as_array) else {
            continue;
        };
        let found = nodes
            .iter()
            .find(|n| format!("{}:{}", cat, dashboard_id_tpl(n.get("id"))) == key);
        if let Some(n) = found {
            return Some(n.clone());
        }
    }
    None
}

/// `_findKeyByRawUri(rawUri)`.
pub fn find_key_by_raw_uri(profiles: &Value, raw_uri: &str) -> String {
    if raw_uri.is_empty() {
        return String::new();
    }
    let empty = Map::new();
    let map = profiles.as_object().unwrap_or(&empty);
    for cat in js_ordered_keys(map) {
        let Some(nodes) = map[cat].get("nodes").and_then(Value::as_array) else {
            continue;
        };
        let found = nodes.iter().find(|n| {
            matches!(n.get("rawUri"), Some(Value::String(s)) if s == raw_uri)
                && n.get("protocol").and_then(Value::as_str) != Some("chain")
        });
        if let Some(n) = found {
            return format!("{}:{}", cat, dashboard_id_tpl(n.get("id")));
        }
    }
    String::new()
}

// ---------------------------------------------------------------------------
// pure saveEditedNode state transition
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeEditOutcome {
    pub applied: bool,
    pub active_changed: bool,
    pub was_active: bool,
    pub moved: bool,
}

fn ensure_category(profiles: &mut Value, category: &str) {
    if !profiles.is_object() {
        *profiles = json!({});
    }
    let map = profiles.as_object_mut().expect("object");
    if !map.contains_key(category) {
        map.insert(category.to_string(), json!({ "url": null, "nodes": [] }));
    }
}

/// Editing context for [`apply_node_edit`].
pub struct NodeEditTarget<'a> {
    pub editing_cat: &'a str,
    pub editing_id: &'a str,
    pub is_new: bool,
    pub dest_cat: &'a str,
}

/// Pure `saveEditedNode()` profile mutation (after details were serialized
/// and `node_entry` built, with the new-node id already assigned).
pub fn apply_node_edit(
    profiles: &mut Value,
    active_config: &mut Option<String>,
    expanded: &mut Value,
    target: &NodeEditTarget<'_>,
    node_entry: &mut Value,
) -> NodeEditOutcome {
    let editing_cat = target.editing_cat;
    let editing_id = target.editing_id;
    let is_new = target.is_new;
    let dest_cat = target.dest_cat;
    let was_active =
        !is_new && active_config.as_deref() == Some(format!("{editing_cat}:{editing_id}").as_str());
    if is_new {
        ensure_category(profiles, dest_cat);
        if let Some(nodes) = profiles
            .get_mut(dest_cat)
            .and_then(|c| c.get_mut("nodes"))
            .and_then(Value::as_array_mut)
        {
            nodes.push(node_entry.clone());
        }
        return NodeEditOutcome {
            applied: true,
            active_changed: false,
            was_active: false,
            moved: false,
        };
    }
    let nodes = profiles
        .get_mut(editing_cat)
        .and_then(|c| c.get_mut("nodes"))
        .and_then(Value::as_array_mut);
    let Some(nodes) = nodes else {
        return NodeEditOutcome {
            applied: false,
            active_changed: false,
            was_active,
            moved: false,
        };
    };
    let idx = nodes
        .iter()
        .position(|n| matches!(n.get("id"), Some(Value::String(s)) if s == editing_id));
    let Some(idx) = idx else {
        return NodeEditOutcome {
            applied: false,
            active_changed: false,
            was_active,
            moved: false,
        };
    };
    if dest_cat == editing_cat {
        nodes[idx] = node_entry.clone();
        return NodeEditOutcome {
            applied: true,
            active_changed: false,
            was_active,
            moved: false,
        };
    }
    // moved to another category
    ensure_category(profiles, dest_cat);
    let dest_nodes = profiles
        .get(dest_cat)
        .and_then(|c| c.get("nodes"))
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let entry_id = node_entry.get("id").cloned().unwrap_or(Value::Null);
    let collision = dest_nodes
        .iter()
        .any(|n| n.get("id").map(|v| v == &entry_id).unwrap_or(false));
    if collision {
        let base = match &entry_id {
            Value::String(s) => s.clone(),
            other => js_to_string(other),
        };
        let new_id = core_profiles::unique_node_id(&dest_nodes, &base);
        if let Some(map) = node_entry.as_object_mut() {
            map.insert("id".into(), Value::String(new_id));
        }
    }
    if let Some(nodes) = profiles
        .get_mut(editing_cat)
        .and_then(|c| c.get_mut("nodes"))
        .and_then(Value::as_array_mut)
    {
        nodes.remove(idx);
    }
    if let Some(dest) = profiles
        .get_mut(dest_cat)
        .and_then(|c| c.get_mut("nodes"))
        .and_then(Value::as_array_mut)
    {
        dest.push(node_entry.clone());
    }
    if !expanded.is_object() {
        *expanded = json!({});
    }
    if let Some(map) = expanded.as_object_mut() {
        map.insert(dest_cat.to_string(), Value::Bool(true));
    }
    let mut active_changed = false;
    if was_active {
        let id_new = node_entry
            .get("id")
            .map(|v| dashboard_id_tpl(Some(v)))
            .unwrap_or_default();
        *active_config = Some(format!("{dest_cat}:{id_new}"));
        active_changed = true;
    }
    NodeEditOutcome {
        applied: true,
        active_changed,
        was_active,
        moved: true,
    }
}

/// Builds the node entry object `saveEditedNode` stores.
pub fn build_node_entry(
    profiles: &Value,
    is_new: bool,
    editing_id: &str,
    dest_cat: &str,
    proto: &str,
    d: &Value,
    new_uri: &str,
) -> Value {
    let d_str = |key: &str| match d.get(key) {
        Some(Value::String(s)) => s.clone(),
        Some(v) if truthy(Some(v)) => js_to_string(v),
        _ => String::new(),
    };
    let mut stored_security = d_str("security");
    let mut stored_uuid = d_str("uuid");
    if proto == "shadowsocks" {
        stored_security = d_str("ssMethod");
        stored_uuid = d_str("uuid");
    }
    if proto == "hysteria2" || proto == "masque" {
        stored_security = "tls".to_string();
    }
    let id = if is_new {
        let hash_node = json!({
            "rawUri": new_uri,
            "protocol": proto,
            "address": d.get("address").cloned().unwrap_or(Value::Null),
            "port": d.get("port").cloned().unwrap_or(Value::Null),
            "uuid": stored_uuid,
            "security": stored_security,
        });
        let taken: Vec<String> = profiles
            .get(dest_cat)
            .and_then(|c| c.get("nodes"))
            .and_then(Value::as_array)
            .map(|nodes| {
                nodes
                    .iter()
                    .filter_map(|n| match n.get("id") {
                        Some(Value::String(s)) => Some(s.clone()),
                        _ => None,
                    })
                    .collect()
            })
            .unwrap_or_default();
        core_profiles::hash_node_id(&hash_node, &taken)
    } else {
        editing_id.to_string()
    };
    json!({
        "id": id,
        "name": d_str("name"),
        "protocol": proto,
        "address": d_str("address"),
        "port": d_str("port"),
        "uuid": stored_uuid,
        "security": stored_security,
        "rawUri": new_uri,
    })
}

// ---------------------------------------------------------------------------
// wasm32 exports
// ---------------------------------------------------------------------------

#[wasm_bindgen(js_name = openEditNodeModal)]
pub fn open_edit_node_modal_js(event: JsValue, category: JsValue, id: JsValue) {
    #[cfg(target_arch = "wasm32")]
    {
        let cat = crate::dom::js_to_string(&category);
        let id = crate::dom::js_to_string(&id);
        web::open_edit_node_modal(&event, &cat, &id);
    }
    #[cfg(not(target_arch = "wasm32"))]
    let _ = (event, category, id);
}

#[wasm_bindgen(js_name = _populateEditCategory)]
pub fn populate_edit_category_js(selected: JsValue) {
    #[cfg(target_arch = "wasm32")]
    {
        let sel = crate::dom::js_to_string(&selected);
        web::populate_edit_category(&sel);
    }
    #[cfg(not(target_arch = "wasm32"))]
    let _ = selected;
}

#[wasm_bindgen(js_name = openNewNodeModal)]
pub fn open_new_node_modal_js(protocol: JsValue) {
    #[cfg(target_arch = "wasm32")]
    {
        let proto = if protocol.is_undefined() || protocol.is_null() {
            String::new()
        } else {
            crate::dom::js_to_string(&protocol)
        };
        web::open_new_node_modal(&proto);
    }
    #[cfg(not(target_arch = "wasm32"))]
    let _ = protocol;
}

#[wasm_bindgen(js_name = _populateEditModal)]
pub fn populate_edit_modal_js(node: JsValue, is_new: JsValue) {
    #[cfg(target_arch = "wasm32")]
    {
        let node = crate::from_js(node).unwrap_or(Value::Null);
        web::populate_edit_modal(&node, is_new.is_truthy());
    }
    #[cfg(not(target_arch = "wasm32"))]
    let _ = (node, is_new);
}

#[wasm_bindgen(js_name = updateEditFormVisibility)]
pub fn update_edit_form_visibility_js() {
    #[cfg(target_arch = "wasm32")]
    web::update_edit_form_visibility();
}

#[wasm_bindgen(js_name = closeEditNodeModal)]
pub fn close_edit_node_modal_js() {
    #[cfg(target_arch = "wasm32")]
    web::close_edit_node_modal();
}

#[wasm_bindgen(js_name = _collectEditFormData)]
pub fn collect_edit_form_data_js() -> JsValue {
    #[cfg(target_arch = "wasm32")]
    {
        let d = web::collect_edit_form_data_dom();
        crate::to_js(d)
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        JsValue::NULL
    }
}

#[wasm_bindgen(js_name = _updateHy2ObfsVisibility)]
pub fn update_hy2_obfs_visibility_js() {
    #[cfg(target_arch = "wasm32")]
    web::update_hy2_obfs_visibility_dom();
}

#[wasm_bindgen(js_name = updateSpoofUi)]
pub fn update_spoof_ui_js() {
    #[cfg(target_arch = "wasm32")]
    web::update_spoof_ui();
}

#[wasm_bindgen(js_name = onSpoofToggle)]
pub fn on_spoof_toggle_js() {
    #[cfg(target_arch = "wasm32")]
    web::on_spoof_toggle();
}

#[wasm_bindgen(js_name = saveEditedNode)]
pub fn save_edited_node_js() {
    #[cfg(target_arch = "wasm32")]
    web::save_edited_node();
}

#[wasm_bindgen(js_name = openEditSubModal)]
pub fn open_edit_sub_modal_js(category: JsValue) {
    #[cfg(target_arch = "wasm32")]
    {
        let cat = crate::dom::js_to_string(&category);
        web::open_edit_sub_modal(&cat);
    }
    #[cfg(not(target_arch = "wasm32"))]
    let _ = category;
}

#[wasm_bindgen(js_name = closeEditSubModal)]
pub fn close_edit_sub_modal_js() {
    #[cfg(target_arch = "wasm32")]
    web::close_edit_sub_modal();
}

#[wasm_bindgen(js_name = saveEditedSubscription)]
pub fn save_edited_subscription_js() {
    #[cfg(target_arch = "wasm32")]
    web::save_edited_subscription();
}

#[wasm_bindgen(js_name = _getAllNodeOptions)]
pub fn get_all_node_options_js() -> JsValue {
    #[cfg(target_arch = "wasm32")]
    {
        let profiles = crate::app_state::profiles();
        crate::to_js(Value::Array(chain_node_options(&profiles)))
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        crate::to_js(Value::Array(Vec::new()))
    }
}

#[wasm_bindgen(js_name = _findNodeByKey)]
pub fn find_node_by_key_js(key: JsValue) -> JsValue {
    #[cfg(target_arch = "wasm32")]
    {
        let key = crate::dom::js_to_string(&key);
        let profiles = crate::app_state::profiles();
        match find_node_by_key(&profiles, &key) {
            Some(node) => crate::to_js(node),
            None => JsValue::NULL,
        }
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = key;
        JsValue::NULL
    }
}

#[wasm_bindgen(js_name = _findKeyByRawUri)]
pub fn find_key_by_raw_uri_js(raw_uri: JsValue) -> String {
    #[cfg(target_arch = "wasm32")]
    {
        let raw = if raw_uri.is_undefined() || raw_uri.is_null() {
            String::new()
        } else {
            crate::dom::js_to_string(&raw_uri)
        };
        let profiles = crate::app_state::profiles();
        find_key_by_raw_uri(&profiles, &raw)
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = raw_uri;
        String::new()
    }
}

#[wasm_bindgen(js_name = _renderChainHops)]
pub fn render_chain_hops_js() {
    #[cfg(target_arch = "wasm32")]
    web::render_chain_hops();
}

#[wasm_bindgen(js_name = addChainHop)]
pub fn add_chain_hop_js() {
    #[cfg(target_arch = "wasm32")]
    web::add_chain_hop();
}

#[wasm_bindgen(js_name = removeChainHop)]
pub fn remove_chain_hop_js(index: f64) {
    #[cfg(target_arch = "wasm32")]
    web::remove_chain_hop(index as i64);
    #[cfg(not(target_arch = "wasm32"))]
    let _ = index;
}

#[wasm_bindgen(js_name = openProxyChainModal)]
pub fn open_proxy_chain_modal_js() {
    #[cfg(target_arch = "wasm32")]
    web::open_proxy_chain_modal();
}

#[wasm_bindgen(js_name = closeProxyChainModal)]
pub fn close_proxy_chain_modal_js() {
    #[cfg(target_arch = "wasm32")]
    web::close_proxy_chain_modal();
}

#[wasm_bindgen(js_name = saveProxyChain)]
pub fn save_proxy_chain_js() {
    #[cfg(target_arch = "wasm32")]
    web::save_proxy_chain();
}

#[wasm_bindgen(js_name = openProxyChainEditModal)]
pub fn open_proxy_chain_edit_modal_js(event: JsValue, category: JsValue, id: JsValue) {
    #[cfg(target_arch = "wasm32")]
    {
        let cat = crate::dom::js_to_string(&category);
        let id = crate::dom::js_to_string(&id);
        web::open_proxy_chain_edit_modal(&event, &cat, &id);
    }
    #[cfg(not(target_arch = "wasm32"))]
    let _ = (event, category, id);
}

#[wasm_bindgen(js_name = _setAlpnSelect)]
pub fn set_alpn_select_js(id: JsValue, val: JsValue) {
    #[cfg(target_arch = "wasm32")]
    {
        let id = crate::dom::js_to_string(&id);
        let val = if val.is_undefined() || val.is_null() || !val.is_truthy() {
            String::new()
        } else {
            crate::dom::js_to_string(&val)
        };
        web::set_alpn_select(&id, &val);
    }
    #[cfg(not(target_arch = "wasm32"))]
    let _ = (id, val);
}

#[wasm_bindgen(js_name = _parseXrayWgGenkey)]
pub fn parse_xray_wg_genkey_js(out: JsValue) -> JsValue {
    let s = if out.is_undefined() || out.is_null() {
        String::new()
    } else {
        to_string_any(&out)
    };
    #[cfg(not(target_arch = "wasm32"))]
    let _ = &s;
    let (private_key, public_key) = node_config::parse_xray_wg_genkey(&s);
    crate::to_js(json!({ "privateKey": private_key, "publicKey": public_key }))
}

#[wasm_bindgen(js_name = _warpReservedFromClientId)]
pub fn warp_reserved_from_client_id_js(client_id: JsValue) -> String {
    let s = if client_id.is_undefined() || client_id.is_null() {
        String::new()
    } else {
        to_string_any(&client_id)
    };
    node_config::warp_reserved_from_client_id(&s)
}

fn to_string_any(v: &JsValue) -> String {
    if let Some(s) = v.as_string() {
        return s;
    }
    #[cfg(target_arch = "wasm32")]
    {
        crate::dom::js_to_string(v)
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        String::new()
    }
}

// ---------------------------------------------------------------------------
// DOM glue (wasm32)
// ---------------------------------------------------------------------------

#[cfg(target_arch = "wasm32")]
macro_rules! write_cb {
    ($path:expr, $content:expr, $cb:expr) => {{
        let __cb = wasm_bindgen::closure::Closure::once_into_js($cb);
        crate::main_shell::web::write_file_b64_global($path, $content, __cb);
    }};
}

#[cfg(target_arch = "wasm32")]
pub(crate) mod web {
    use super::*;
    use crate::app_state as st;
    use crate::dom;
    use crate::paths::run_paths;
    use std::sync::{Mutex, OnceLock};
    use wasm_bindgen::JsCast;
    use web_sys::Element;

    #[derive(Clone, Default)]
    struct EditCtx {
        category: Option<String>,
        node_id: Option<String>,
        protocol: Option<String>,
    }

    static EDIT_CTX: OnceLock<Mutex<EditCtx>> = OnceLock::new();
    static CHAIN_HOP_KEYS: OnceLock<Mutex<Vec<String>>> = OnceLock::new();

    fn edit_ctx() -> &'static Mutex<EditCtx> {
        EDIT_CTX.get_or_init(|| Mutex::new(EditCtx::default()))
    }

    fn chain_keys() -> &'static Mutex<Vec<String>> {
        CHAIN_HOP_KEYS.get_or_init(|| Mutex::new(Vec::new()))
    }

    fn tr(key: &str) -> String {
        crate::i18n::tr(key, &[])
    }

    fn toast(msg: &str, kind: &str) {
        crate::main_shell::web::toast_impl(msg, kind);
    }

    fn stop_prop(evt: &JsValue) {
        if let Ok(f) = dom::get_prop(evt, "stopPropagation").dyn_into::<js_sys::Function>() {
            let _ = f.call0(evt);
        }
    }

    fn el_js(id: &str) -> JsValue {
        match dom::el(id) {
            Some(e) => e.into(),
            None => JsValue::NULL,
        }
    }

    fn set_val(id: &str, value: &str) {
        if let Some(el) = dom::el(id) {
            dom::set_value(&el, value);
        }
    }

    fn set_checked_id(id: &str, value: bool) {
        if let Some(el) = dom::el(id) {
            dom::set_checked(&el, value);
        }
    }

    fn set_display_id(id: &str, value: &str) {
        if let Some(el) = dom::el(id) {
            dom::set_style(&el, "display", value);
        }
    }

    fn select_has_option(select: &Element, value: &str) -> bool {
        let opts = dom::get_prop(select, "options");
        let len = dom::get_prop(&opts, "length").as_f64().unwrap_or(0.0) as u32;
        for i in 0..len {
            let o = dom::get_prop(&opts, &i.to_string());
            let v = dom::get_prop(&o, "value");
            if dom::js_to_string(&v) == value {
                return true;
            }
        }
        false
    }

    fn select_option_values(select: &Element) -> Vec<Value> {
        let opts = dom::get_prop(select, "options");
        let len = dom::get_prop(&opts, "length").as_f64().unwrap_or(0.0) as u32;
        let mut out = Vec::new();
        for i in 0..len {
            let o = dom::get_prop(&opts, &i.to_string());
            out.push(Value::String(dom::js_to_string(&dom::get_prop(
                &o, "value",
            ))));
        }
        out
    }

    pub fn set_alpn_select(id: &str, val: &str) {
        let Some(el) = dom::el(id) else {
            return;
        };
        let val = js_trim(val).to_string();
        if !val.is_empty() && !select_has_option(&el, &val) {
            if let Some(o) = dom::create("option") {
                dom::set_prop(&o, "value", JsValue::from_str(&val));
                dom::set_text(&o, &val);
                dom::append(&el, &o);
            }
        }
        dom::set_value(&el, &val);
    }

    fn call_apply_i18n() {
        if let Ok(f) = dom::global_prop("applyI18n").dyn_into::<js_sys::Function>() {
            let _ = f.call0(&JsValue::UNDEFINED);
        } else {
            crate::main_shell::web::apply_i18n();
        }
    }

    pub fn open_edit_node_modal(evt: &JsValue, category: &str, id: &str) {
        stop_prop(evt);
        crate::main_shell::web::close_all_menus();
        let profiles = st::profiles();
        let Some(node) = crate::state_flow::find_node(&profiles, category, id).cloned() else {
            return;
        };
        let proto = node
            .get("protocol")
            .and_then(Value::as_str)
            .map(str::to_string);
        {
            let mut ctx = edit_ctx().lock().unwrap_or_else(|e| e.into_inner());
            ctx.category = Some(category.to_string());
            ctx.node_id = Some(id.to_string());
            ctx.protocol = proto.clone();
        }
        populate_edit_modal(&node, false);
        populate_edit_category(category);
    }

    pub fn populate_edit_category(selected: &str) {
        let Some(sel) = dom::el("edit-node-category") else {
            return;
        };
        dom::set_inner_html(&sel, "");
        let profiles = st::profiles();
        let mut cats: Vec<String> = profiles
            .as_object()
            .map(|m| {
                js_ordered_keys(m)
                    .into_iter()
                    .cloned()
                    .collect::<Vec<String>>()
            })
            .unwrap_or_default();
        if !cats.iter().any(|c| c == selected) {
            cats.insert(0, selected.to_string());
        }
        for c in &cats {
            if let Some(o) = dom::create("option") {
                dom::set_prop(o.as_ref(), "value", JsValue::from_str(c));
                dom::set_text(&o, c);
                dom::append(&sel, &o);
            }
        }
        dom::set_value(&sel, selected);
    }

    pub fn open_new_node_modal(protocol: &str) {
        let temp_id = format!("__new__{}", random_base36(9));
        let mut profiles = st::profiles();
        if !profiles.is_object() {
            profiles = json!({});
        }
        if let Some(map) = profiles.as_object_mut() {
            if !map.contains_key("Manual") {
                map.insert("Manual".into(), json!({ "url": null, "nodes": [] }));
            }
        }
        st::set_profiles(&profiles);
        let empty_node = new_node_draft(protocol, &temp_id);
        {
            let mut ctx = edit_ctx().lock().unwrap_or_else(|e| e.into_inner());
            ctx.category = Some("Manual".to_string());
            ctx.node_id = Some(temp_id);
            ctx.protocol = Some(protocol.to_string());
        }
        populate_edit_modal(&empty_node, true);
        populate_edit_category("Manual");
    }

    fn random_base36(len: usize) -> String {
        let mut x = js_sys::Math::random();
        let mut out = String::new();
        for _ in 0..len {
            x *= 36.0;
            let d = x.floor() as u32;
            out.push(b"0123456789abcdefghijklmnopqrstuvwxyz"[(d % 36) as usize] as char);
            x -= d as f64;
        }
        out
    }

    pub fn populate_edit_modal(node: &Value, is_new: bool) {
        let d = edit_modal_details(node, is_new);
        let proto = node
            .get("protocol")
            .map(|v| match v {
                Value::String(s) => s.clone(),
                other if truthy(Some(other)) => js_to_string(other),
                _ => String::new(),
            })
            .unwrap_or_default();
        let options = json!({
            "edit-encryption": select_option_values_opt("edit-encryption"),
            "edit-masque-fp": select_option_values_opt("edit-masque-fp"),
            "edit-ss-method": select_option_values_opt("edit-ss-method"),
        });
        let plan = populate_fields_nonroot(&d, &proto, &options, run_paths().non_root);
        if let Some(values) = plan["values"].as_object() {
            for (id, v) in values {
                if let Some(s) = v.as_str() {
                    set_val(id, s);
                }
            }
        }
        if let Some(checks) = plan["checks"].as_object() {
            for (id, v) in checks {
                set_checked_id(id, v.as_bool().unwrap_or(false));
            }
        }
        if let Some(selects) = plan["selects"].as_object() {
            for (id, v) in selects {
                if let Some(s) = v.as_str() {
                    set_val(id, s);
                }
            }
        }
        set_alpn_select(
            "edit-alpn",
            plan["values"]["edit-alpn"].as_str().unwrap_or(""),
        );
        // edit-masque-alpn already computed trimmed in values
        if let Some(s) = plan["values"]["edit-masque-alpn"].as_str() {
            set_alpn_select("edit-masque-alpn", s);
        }
        if let Some(displays) = plan["displays"].as_object() {
            for (id, v) in displays {
                if let Some(s) = v.as_str() {
                    set_display_id(id, s);
                }
            }
        }
        update_spoof_ui();
        update_hy2_obfs_visibility_dom();
        // UUID label
        let uuid_label = dom::document()
            .and_then(|doc| doc.query_selector("#edit-uuid").ok().flatten())
            .and_then(|el| {
                dom::call_method(&el, "closest", &[JsValue::from_str(".edit-item-field")])
            })
            .filter(|v| v.is_truthy())
            .and_then(|field| {
                dom::call_method(&field, "querySelector", &[JsValue::from_str("label")])
            });
        if let Some(label) = uuid_label {
            if proto == "trojan" || proto == "shadowsocks" || proto == "hysteria2" {
                dom::set_attr(&label.unchecked_into::<Element>(), "data-i18n", "lbl_id");
            } else if proto == "http" || proto == "socks" {
                dom::set_style(&label.unchecked_into::<Element>(), "display", "none");
                if let Some(uid) = dom::el("edit-uuid") {
                    if let Some(field) =
                        dom::call_method(&uid, "closest", &[JsValue::from_str(".edit-item-field")])
                    {
                        if let Ok(f) = field.dyn_into::<web_sys::HtmlElement>() {
                            let _ = f.style().set_property("display", "none");
                        }
                    }
                }
            } else {
                dom::set_attr(&label.unchecked_into::<Element>(), "data-i18n", "lbl_id");
            }
        }
        if is_new {
            if let Some(title) = dom::el("modal-edit-title-text") {
                dom::set_attr(&title, "data-i18n", "modal_edit_title");
            }
        }
        update_edit_form_visibility();
        call_apply_i18n();
        if let Some(modal) = dom::el("edit-node-modal") {
            dom::set_style(&modal, "display", "block");
        }
    }

    fn select_option_values_opt(id: &str) -> Vec<Value> {
        match dom::el(id) {
            Some(el) => select_option_values(&el),
            None => Vec::new(),
        }
    }

    pub fn update_edit_form_visibility() {
        let get_val =
            |id: &str| -> String { dom::el(id).map(|e| dom::get_value(&e)).unwrap_or_default() };
        let mut net = get_val("edit-network");
        let sec = get_val("edit-security");
        let tcp_header = get_val("edit-header-type");
        let protocol = edit_ctx()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .protocol
            .clone();
        // xdrive option only enabled for VLESS
        let xd_opt = dom::document().and_then(|doc| {
            doc.query_selector("#edit-network option[value=\"xdrive\"]")
                .ok()
                .flatten()
        });
        if let Some(opt) = xd_opt {
            let vless_only = protocol.as_deref() == Some("vless");
            dom::set_bool_prop(&opt, "disabled", !vless_only);
            dom::set_bool_prop(&opt, "hidden", !vless_only);
            if !vless_only && net == "xdrive" {
                set_val("edit-network", "tcp");
                net = "tcp".to_string();
            }
        }
        let plan = edit_visibility(&net, &sec, protocol.as_deref(), &tcp_header);
        if let Some(map) = plan.as_object() {
            for (id, v) in map {
                if let Some(s) = v.as_str() {
                    set_display_id(id, s);
                }
            }
        }
    }

    pub fn close_edit_node_modal() {
        set_display_id("edit-node-modal", "none");
        let mut ctx = edit_ctx().lock().unwrap_or_else(|e| e.into_inner());
        ctx.category = None;
        ctx.node_id = None;
        ctx.protocol = None;
    }

    fn collect_edit_inputs_dom() -> Value {
        let mut map = Map::new();
        for id in EDIT_VALUE_IDS {
            let v = dom::el(id).map(|e| dom::get_value(&e)).unwrap_or_default();
            map.insert(id.to_string(), Value::String(v));
        }
        let checked = dom::el("edit-hy2-allowinsecure")
            .map(|e| dom::get_prop(&e, "checked").is_truthy())
            .unwrap_or(false);
        map.insert("edit-hy2-allowinsecure".into(), Value::Bool(checked));
        let spoof_checked = dom::el("edit-spoof-enabled")
            .map(|e| dom::get_prop(&e, "checked").is_truthy())
            .unwrap_or(false);
        map.insert("edit-spoof-enabled".into(), Value::Bool(spoof_checked));
        Value::Object(map)
    }

    pub fn collect_edit_form_data_dom() -> Value {
        let protocol = edit_ctx()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .protocol
            .clone();
        let inputs = collect_edit_inputs_dom();
        collect_edit_form_data_nonroot(&inputs, protocol.as_deref(), run_paths().non_root)
    }

    /// `onSpoofToggle()`: turning Spoof SNI on suggests the server's own
    /// domain as the spoof domain. A value the user already has is kept, and
    /// an IP address is never suggested (it is not a valid SNI).
    pub fn on_spoof_toggle() {
        let enabled = dom::el("edit-spoof-enabled")
            .map(|e| dom::get_prop(&e, "checked").is_truthy())
            .unwrap_or(false);
        let spoof_val = dom::el("edit-spoof")
            .map(|e| dom::get_value(&e))
            .unwrap_or_default();
        let address_val = dom::el("edit-address")
            .map(|e| dom::get_value(&e))
            .unwrap_or_default();
        if let Some(suggestion) =
            crate::main_logic::spoof_toggle_suggestion(enabled, &spoof_val, &address_val)
        {
            if let Some(spoof) = dom::el("edit-spoof") {
                dom::set_value(&spoof, &suggestion);
            }
        }
        update_spoof_ui();
    }

    /// `updateSpoofUi()`: shows the spoof fields while enabled, restricts
    /// non-root to decoy222, disables the count for decoy222.
    pub fn update_spoof_ui() {
        let on = dom::el("edit-spoof-enabled")
            .map(|e| dom::get_prop(&e, "checked").is_truthy())
            .unwrap_or(false);
        let non_root = run_paths().non_root;
        if let Some(box_el) = dom::el("spoof-fields") {
            dom::set_style(&box_el, "display", if on { "" } else { "none" });
        }
        let Some(method) = dom::el("edit-spoof-method") else {
            return;
        };
        for o in dom::query_all(&method, "option") {
            let val = dom::get_value(&o);
            dom::set_bool_prop(o.as_ref(), "disabled", non_root && val != "decoy222");
        }
        if non_root && on {
            dom::set_value(&method, "decoy222");
        }
        let decoy = dom::get_value(&method) == "decoy222";
        if let Some(count) = dom::el("edit-spoof-count") {
            dom::set_bool_prop(count.as_ref(), "disabled", decoy);
        }
        if let Some(ttl) = dom::el("edit-spoof-ttl") {
            dom::set_prop(ttl.as_ref(), "placeholder", JsValue::from_str("auto"));
        }
    }

    pub fn update_hy2_obfs_visibility_dom() {
        let obfs_type = dom::el("edit-hy2-obfs-type")
            .map(|e| dom::get_value(&e))
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "none".to_string());
        let plan = hy2_obfs_visibility(&obfs_type);
        if let Some(map) = plan.as_object() {
            for (id, v) in map {
                if let Some(s) = v.as_str() {
                    set_display_id(id, s);
                }
            }
        }
    }

    pub fn save_edited_node() {
        let ctx = edit_ctx().lock().unwrap_or_else(|e| e.into_inner()).clone();
        let (Some(editing_cat), Some(editing_id), Some(proto)) =
            (ctx.category, ctx.node_id, ctx.protocol)
        else {
            return;
        };
        let is_new = editing_id.starts_with("__new__");
        let d = collect_edit_form_data_dom();
        let final_mask = d.get("finalMask").and_then(Value::as_str).unwrap_or("");
        let masque_headers = d.get("masqueHeaders").and_then(Value::as_str).unwrap_or("");
        if let Some(key) =
            crate::main_logic::edit_form_json_error(&proto, final_mask, masque_headers)
        {
            toast(&tr(key), "error");
            return;
        }
        let new_uri = match node_config::serialize_node_details_to_uri(&d, &proto) {
            Ok(u) => u,
            Err(_) => return,
        };
        let mut profiles = st::profiles();
        let dest_cat = dom::el("edit-node-category")
            .map(|e| dom::get_value(&e))
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| editing_cat.clone());
        let mut node_entry = build_node_entry(
            &profiles,
            is_new,
            &editing_id,
            &dest_cat,
            &proto,
            &d,
            &new_uri,
        );
        if !is_new {
            if let Some(prev) =
                crate::state_flow::find_node(&profiles, &editing_cat, &editing_id).cloned()
            {
                let prev_loc = prev.get("loc").filter(|v| truthy(Some(v))).cloned();
                let same_addr = prev.get("address").and_then(Value::as_str)
                    == node_entry.get("address").and_then(Value::as_str);
                let same_port = prev.get("port").map(|v| match v {
                    Value::String(s) => s.clone(),
                    other => js_to_string(other),
                }) == node_entry.get("port").map(|v| match v {
                    Value::String(s) => s.clone(),
                    other => js_to_string(other),
                });
                if let Some(loc) = prev_loc {
                    if same_addr && same_port {
                        if let Some(map) = node_entry.as_object_mut() {
                            map.insert("loc".into(), loc);
                        }
                    }
                }
            }
        }
        if !is_new && dest_cat == editing_cat {
            let idx = profiles
                .get(&editing_cat)
                .and_then(|c| c.get("nodes"))
                .and_then(Value::as_array)
                .and_then(|a| {
                    a.iter().position(|n| {
                        n.get("id").and_then(Value::as_str) == Some(editing_id.as_str())
                    })
                });
            if let Some(idx) = idx {
                let cat = profiles.get(&editing_cat).cloned().unwrap_or(Value::Null);
                let mut adv = st::adv();
                if routing_ui::sync_route_node_name(&mut adv, &cat, idx, &node_entry) {
                    st::set_adv(&adv);
                    let paths = run_paths();
                    let b64 = crate::utoa_js(&to_js_json(&adv));
                    dom::write_file_b64(&paths.settings_file, &b64, |_| {});
                }
            }
        }
        let mut active = st::active_config();
        let mut expanded = st::expanded();
        let target = NodeEditTarget {
            editing_cat: &editing_cat,
            editing_id: &editing_id,
            is_new,
            dest_cat: &dest_cat,
        };
        let out = apply_node_edit(
            &mut profiles,
            &mut active,
            &mut expanded,
            &target,
            &mut node_entry,
        );
        if !out.applied {
            return;
        }
        st::set_profiles(&profiles);
        if out.moved {
            st::set_expanded(&expanded);
        }
        if is_new {
            toast(&tr("toast_new_node_saved"), "success");
        }
        if out.active_changed {
            st::set_active_config(active.as_deref());
            crate::state_flow::web::save_active_config();
        }
        crate::state_flow::web::save_profiles();
        close_edit_node_modal();
        crate::dashboard::web::render_profiles_impl();
        st::call_or("autoFetchFlags", &[JsValue::from_str(&dest_cat)], || {});
        if out.was_active {
            crate::state_flow::web::apply_active_config_impl(false, false, None);
        }
    }

    // ---- subscription edit modal -----------------------------------------

    pub fn open_edit_sub_modal(category: &str) {
        let profiles = st::profiles();
        let Some(cat_data) = profiles.get(category).filter(|v| truthy(Some(v))) else {
            return;
        };
        set_val("edit-sub-cat-name", category);
        let url = cat_data
            .get("url")
            .filter(|v| truthy(Some(v)))
            .map(js_to_string)
            .unwrap_or_default();
        set_val("edit-sub-url", &url);
        set_checked_id(
            "edit-sub-dedup",
            cat_data.get("dedup") != Some(&Value::Bool(false)),
        );
        set_checked_id(
            "edit-sub-insecure",
            cat_data.get("insecure") == Some(&Value::Bool(true)),
        );
        set_checked_id(
            "edit-sub-autoupdate",
            cat_data.get("autoupdate") == Some(&Value::Bool(true)),
        );
        let ua = cat_data
            .get("useragent")
            .filter(|v| truthy(Some(v)))
            .map(js_to_string)
            .unwrap_or_else(|| DEFAULT_SUB_USERAGENT.to_string());
        set_val("edit-sub-useragent", &ua);
        if let Some(modal) = dom::el("edit-sub-modal") {
            let ds = dom::get_prop(&modal, "dataset");
            dom::set_prop(&ds, "originalCat", JsValue::from_str(category));
            dom::set_style(&modal, "display", "block");
        }
    }

    pub fn close_edit_sub_modal() {
        set_display_id("edit-sub-modal", "none");
    }

    pub fn save_edited_subscription() {
        let Some(modal) = dom::el("edit-sub-modal") else {
            return;
        };
        let ds = dom::get_prop(&modal, "dataset");
        let original_cat = dom::string_prop(&ds, "originalCat");
        let get_val = |id: &str| dom::el(id).map(|e| dom::get_value(&e)).unwrap_or_default();
        let get_checked = |id: &str| {
            dom::el(id)
                .map(|e| dom::get_prop(&e, "checked").is_truthy())
                .unwrap_or(false)
        };
        let new_name = js_trim(&get_val("edit-sub-cat-name")).to_string();
        let new_url = js_trim(&get_val("edit-sub-url")).to_string();
        let new_dedup = get_checked("edit-sub-dedup");
        let new_insecure = get_checked("edit-sub-insecure");
        let new_auto = get_checked("edit-sub-autoupdate");
        let ua_trim = js_trim(&get_val("edit-sub-useragent")).to_string();
        let new_ua = if ua_trim.is_empty() {
            DEFAULT_SUB_USERAGENT.to_string()
        } else {
            ua_trim
        };
        if new_name.is_empty() {
            return;
        }
        let mut profiles = st::profiles();
        if !truthy(profiles.get(&original_cat)) {
            return;
        }
        if new_name != original_cat {
            if new_name.contains(':') {
                toast(&tr("toast_category_bad_name"), "error");
                return;
            }
            if truthy(profiles.get(&new_name)) {
                toast(&tr("toast_category_exists"), "error");
                return;
            }
        }
        if new_name != original_cat {
            // update policy-group sources pointing at the old category
            if let Some(map) = profiles.as_object_mut() {
                let keys: Vec<String> = map.keys().cloned().collect();
                for c in keys {
                    if let Some(nodes) = map
                        .get_mut(&c)
                        .and_then(|cv| cv.get_mut("nodes"))
                        .and_then(Value::as_array_mut)
                    {
                        for n in nodes.iter_mut() {
                            let is_group = core_profiles::is_group_node(n);
                            if is_group {
                                if let Some(pg) = n.get_mut("pg").and_then(Value::as_object_mut) {
                                    if pg.get("source").and_then(Value::as_str)
                                        == Some(original_cat.as_str())
                                    {
                                        pg.insert(
                                            "source".to_string(),
                                            Value::String(new_name.clone()),
                                        );
                                    }
                                }
                            }
                        }
                    }
                }
            }
            // settings write kept from the original flow
            let adv = st::adv();
            let b64 = crate::utoa_js(&to_js_json(&adv));
            let settings_file = run_paths().settings_file;
            write_cb!(
                &settings_file,
                &b64,
                |_: JsValue, _: JsValue, _: JsValue| {}
            );
            let moved = profiles
                .as_object()
                .and_then(|m| m.get(&original_cat))
                .cloned()
                .unwrap_or(Value::Null);
            if let Some(map) = profiles.as_object_mut() {
                map.shift_remove(&original_cat);
                map.insert(new_name.clone(), moved);
            }
            let mut active = st::active_config();
            if let Some(ac) = active.clone() {
                if ac.starts_with(&format!("{original_cat}:")) {
                    let id = ac.split(':').nth(1).unwrap_or("");
                    active = Some(format!("{new_name}:{id}"));
                    st::set_active_config(active.as_deref());
                    crate::state_flow::web::save_active_config();
                }
            }
        }
        if let Some(map) = profiles.as_object_mut() {
            if let Some(cat) = map.get_mut(&new_name).and_then(Value::as_object_mut) {
                cat.insert(
                    "url".into(),
                    if new_url.is_empty() {
                        Value::Null
                    } else {
                        Value::String(new_url)
                    },
                );
                cat.insert("dedup".into(), Value::Bool(new_dedup));
                cat.insert("insecure".into(), Value::Bool(new_insecure));
                cat.insert("autoupdate".into(), Value::Bool(new_auto));
                cat.insert("useragent".into(), Value::String(new_ua));
            }
        }
        st::set_profiles(&profiles);
        crate::state_flow::web::save_profiles();
        close_edit_sub_modal();
        crate::dashboard::web::render_profiles_impl();
    }

    // ---- chain modal ------------------------------------------------------

    pub fn render_chain_hops() {
        let Some(box_el) = dom::el("chain-hop-list") else {
            return;
        };
        dom::set_inner_html(&box_el, "");
        let profiles = st::profiles();
        let opts = chain_node_options(&profiles);
        let keys = chain_keys()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let n = keys.len();

        for (i, key) in keys.iter().enumerate() {
            let Some(field) = dom::create("div") else {
                continue;
            };
            dom::set_class(&field, "edit-item-field");
            let Some(head) = dom::create("div") else {
                continue;
            };
            dom::set_class(&head, "chain-hop-head");
            if let Some(label) = dom::create("label") {
                let text = if i == 0 {
                    crate::i18n::tr("lbl_hop_outer", &[("n", &(i + 1).to_string())])
                } else if i == n - 1 {
                    crate::i18n::tr(
                        "lbl_hop_inner",
                        &[("n", &(i + 1).to_string()), ("prev", &i.to_string())],
                    )
                } else {
                    crate::i18n::tr(
                        "lbl_hop_middle",
                        &[("n", &(i + 1).to_string()), ("prev", &i.to_string())],
                    )
                };
                dom::set_text(&label, &text);
                dom::append(&head, &label);
            }
            if n > CHAIN_MIN_HOPS {
                if let Some(rm) = dom::create("button") {
                    dom::set_prop(&rm, "type", JsValue::from_str("button"));
                    dom::set_class(&rm, "chain-hop-remove");
                    dom::set_text(&rm, "×");
                    let title = tr("btn_remove_hop");
                    dom::set_prop(&rm, "title", JsValue::from_str(&title));
                    dom::set_attr(&rm, "aria-label", &title);
                    let idx = i as i64;
                    dom::on_event(&rm, "click", move |_e: web_sys::Event| {
                        remove_chain_hop(idx);
                    });
                    dom::append(&head, &rm);
                }
            }
            dom::append(&field, &head);

            if let Some(sel) = dom::create("select") {
                if let Some(ph) = dom::create("option") {
                    dom::set_prop(&ph, "value", JsValue::from_str(""));
                    dom::set_text(&ph, &tr("chain_select_node"));
                    dom::append(&sel, &ph);
                }
                for o in &opts {
                    if let Some(opt) = dom::create("option") {
                        dom::set_prop(
                            &opt,
                            "value",
                            JsValue::from_str(o["value"].as_str().unwrap_or("")),
                        );
                        dom::set_text(&opt, o["label"].as_str().unwrap_or(""));
                        dom::append(&sel, &opt);
                    }
                }
                dom::set_value(&sel, key);
                let current = dom::get_value(&sel);
                if current != *key {
                    dom::set_value(&sel, "");
                    let mut ks = chain_keys().lock().unwrap_or_else(|e| e.into_inner());
                    if i < ks.len() {
                        ks[i] = String::new();
                    }
                }
                let sel_c = sel.clone();
                let idx = i;
                dom::on_event(&sel, "change", move |_e: web_sys::Event| {
                    let v = dom::get_value(&sel_c);
                    let mut ks = chain_keys().lock().unwrap_or_else(|e| e.into_inner());
                    if idx < ks.len() {
                        ks[idx] = v;
                    }
                });
                dom::append(&field, &sel);
            }
            dom::append(&box_el, &field);
            if i < n.saturating_sub(1) {
                if let Some(arrow) = dom::create("div") {
                    dom::set_class(&arrow, "chain-arrow");
                    dom::set_text(&arrow, "↓");
                    dom::append(&box_el, &arrow);
                }
            }
        }
        if n < CHAIN_MAX_HOPS {
            if let Some(add) = dom::create("button") {
                dom::set_prop(&add, "type", JsValue::from_str("button"));
                dom::set_class(&add, "chain-add-hop");
                dom::set_text(&add, &tr("btn_add_hop"));
                dom::on_event(&add, "click", |_e: web_sys::Event| {
                    add_chain_hop();
                });
                dom::append(&box_el, &add);
            }
        }
    }

    pub fn add_chain_hop() {
        {
            let mut ks = chain_keys().lock().unwrap_or_else(|e| e.into_inner());
            if ks.len() >= CHAIN_MAX_HOPS {
                return;
            }
            ks.push(String::new());
        }
        render_chain_hops();
    }

    pub fn remove_chain_hop(index: i64) {
        {
            let mut ks = chain_keys().lock().unwrap_or_else(|e| e.into_inner());
            if ks.len() <= CHAIN_MIN_HOPS {
                return;
            }
            let len = ks.len() as i64;
            let idx = if index < 0 { len + index } else { index };
            if idx < 0 || idx >= len {
                return;
            }
            ks.remove(idx as usize);
        }
        render_chain_hops();
    }

    pub fn open_proxy_chain_modal() {
        *chain_keys().lock().unwrap_or_else(|e| e.into_inner()) =
            vec![String::new(); CHAIN_MIN_HOPS];
        render_chain_hops();
        set_val("chain-name", "");
        if let Some(modal) = dom::el("proxy-chain-modal") {
            let ds = dom::get_prop(&modal, "dataset");
            dom::delete_prop(&ds, "editingId");
            dom::delete_prop(&ds, "editingCat");
            call_apply_i18n();
            dom::set_style(&modal, "display", "block");
        }
    }

    pub fn close_proxy_chain_modal() {
        if let Some(modal) = dom::el("proxy-chain-modal") {
            dom::set_style(&modal, "display", "none");
            let ds = dom::get_prop(&modal, "dataset");
            dom::delete_prop(&ds, "editingId");
            dom::delete_prop(&ds, "editingCat");
        }
    }

    fn get_dataset(modal: &Element, key: &str) -> Option<String> {
        let ds = dom::get_prop(modal, "dataset");
        let v = dom::get_prop(&ds, key);
        if v.is_undefined() || v.is_null() || !v.is_truthy() {
            None
        } else {
            Some(dom::js_to_string(&v))
        }
    }

    pub fn save_proxy_chain() {
        let keys = chain_keys()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if keys.len() < CHAIN_MIN_HOPS || keys.iter().any(|k| k.is_empty()) {
            toast(&tr("toast_chain_select_nodes"), "error");
            return;
        }
        let profiles = st::profiles();
        let mut hop_nodes: Vec<Value> = Vec::new();
        for k in &keys {
            match find_node_by_key(&profiles, k) {
                Some(n) => hop_nodes.push(n),
                None => return,
            }
        }
        if hop_nodes
            .iter()
            .any(|n| n.get("protocol").and_then(Value::as_str) == Some("chain"))
        {
            toast(&tr("toast_chain_no_chain_hop"), "error");
            return;
        }
        let exit_node = hop_nodes.last().cloned().unwrap_or(Value::Null);
        let typed_name = dom::el("chain-name")
            .map(|e| js_trim(&dom::get_value(&e)).to_string())
            .unwrap_or_default();
        let chain_name = if !typed_name.is_empty() {
            typed_name
        } else {
            hop_nodes
                .iter()
                .map(|n| {
                    for key in ["name", "address"] {
                        if let Some(v) = n.get(key) {
                            if truthy(Some(v)) {
                                return js_to_string(v);
                            }
                        }
                    }
                    String::new()
                })
                .collect::<Vec<String>>()
                .join(" → ")
        };
        let hop_uris: Vec<String> = hop_nodes
            .iter()
            .map(crate::state_flow::node_raw_uri)
            .collect();
        let chain_uri = build_chain_uri(&hop_uris);

        let editing = dom::el("proxy-chain-modal")
            .map(|m| (get_dataset(&m, "editingId"), get_dataset(&m, "editingCat")))
            .unwrap_or((None, None));
        let editing_id = editing.0;
        let editing_cat = editing.1;

        let mut profiles_mut = profiles.clone();
        if !truthy(profiles_mut.get("Manual")) {
            if let Some(map) = profiles_mut.as_object_mut() {
                map.insert("Manual".into(), json!({ "url": null, "nodes": [] }));
            }
        }
        let manual = profiles_mut
            .get("Manual")
            .cloned()
            .unwrap_or_else(|| json!({}));
        let entry_id = match &editing_id {
            Some(id) => id.clone(),
            None => {
                let taken: Vec<String> = manual
                    .get("nodes")
                    .and_then(Value::as_array)
                    .map(|a| {
                        a.iter()
                            .filter_map(|n| match n.get("id") {
                                Some(Value::String(s)) => Some(s.clone()),
                                _ => None,
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                core_profiles::hash_node_id(&json!({ "rawUri": chain_uri }), &taken)
            }
        };
        let chain_entry = json!({
            "id": entry_id,
            "name": chain_name,
            "protocol": "chain",
            "address": exit_node.get("address").cloned().unwrap_or(Value::Null),
            "port": exit_node.get("port").cloned().unwrap_or(Value::Null),
            "uuid": "",
            "security": "",
            "rawUri": chain_uri,
        });
        if let (Some(eid), Some(ecat)) = (&editing_id, &editing_cat) {
            let idx = profiles_mut
                .get(ecat)
                .and_then(|c| c.get("nodes"))
                .and_then(Value::as_array)
                .and_then(|a| {
                    a.iter()
                        .position(|n| n.get("id").and_then(Value::as_str) == Some(eid.as_str()))
                });
            if let Some(idx) = idx {
                let cat = profiles_mut.get(ecat).cloned().unwrap_or(Value::Null);
                let mut adv = st::adv();
                if routing_ui::sync_route_node_name(&mut adv, &cat, idx, &chain_entry) {
                    st::set_adv(&adv);
                    let paths = run_paths();
                    let b64 = crate::utoa_js(&to_js_json(&adv));
                    dom::write_file_b64(&paths.settings_file, &b64, |_| {});
                }
            }
        }
        let mut applied = false;
        if let (Some(eid), Some(ecat)) = (&editing_id, &editing_cat) {
            if let Some(nodes) = profiles_mut
                .get_mut(ecat)
                .and_then(|c| c.get_mut("nodes"))
                .and_then(Value::as_array_mut)
            {
                let idx = nodes
                    .iter()
                    .position(|n| matches!(n.get("id"), Some(Value::String(s)) if s == eid));
                if let Some(i) = idx {
                    nodes[i] = chain_entry.clone();
                    applied = true;
                }
            }
        } else if let Some(nodes) = profiles_mut
            .get_mut("Manual")
            .and_then(|c| c.get_mut("nodes"))
            .and_then(Value::as_array_mut)
        {
            nodes.push(chain_entry);
            applied = true;
        }
        if applied {
            st::set_profiles(&profiles_mut);
        }
        let active_now = st::active_config();
        let is_active_chain = match (&editing_id, &editing_cat) {
            (Some(eid), Some(ecat)) => {
                active_now.as_deref() == Some(format!("{ecat}:{eid}").as_str())
            }
            _ => false,
        };
        crate::state_flow::web::save_profiles();
        close_proxy_chain_modal();
        crate::dashboard::web::render_profiles_impl();
        toast(&tr("toast_chain_saved"), "success");
        let flag_cat = match (&editing_id, &editing_cat) {
            (Some(_), Some(ecat)) => ecat.clone(),
            _ => "Manual".to_string(),
        };
        st::call_or("autoFetchFlags", &[JsValue::from_str(&flag_cat)], || {});
        if applied && is_active_chain {
            crate::state_flow::web::apply_active_config_impl(false, false, None);
        }
    }

    pub fn open_proxy_chain_edit_modal(evt: &JsValue, category: &str, id: &str) {
        stop_prop(evt);
        crate::main_shell::web::close_all_menus();
        let profiles = st::profiles();
        let Some(node) = crate::state_flow::find_node(&profiles, category, id).cloned() else {
            return;
        };
        if node.get("protocol").and_then(Value::as_str) != Some("chain") {
            return;
        }
        let name = match node.get("name") {
            Some(v) if truthy(Some(v)) => js_to_string(v),
            _ => String::new(),
        };
        set_val("chain-name", &name);
        let raw = node.get("rawUri").and_then(Value::as_str).unwrap_or("");
        let mut keys: Vec<String> = parse_chain_hops(raw)
            .iter()
            .map(|hop| find_key_by_raw_uri(&profiles, hop))
            .collect();
        while keys.len() < CHAIN_MIN_HOPS {
            keys.push(String::new());
        }
        *chain_keys().lock().unwrap_or_else(|e| e.into_inner()) = keys;
        render_chain_hops();
        if let Some(modal) = dom::el("proxy-chain-modal") {
            let ds = dom::get_prop(&modal, "dataset");
            dom::set_prop(&ds, "editingId", JsValue::from_str(id));
            dom::set_prop(&ds, "editingCat", JsValue::from_str(category));
            call_apply_i18n();
            dom::set_style(&modal, "display", "block");
        }
        let _ = el_js;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn new_node_drafts() {
        let wg = new_node_draft("wireguard", "__new__x");
        assert_eq!(wg["port"], "51820");
        assert_eq!(wg["security"], "none");
        assert_eq!(wg["rawUri"], "wireguard://@:");
        let hy = new_node_draft("hysteria2", "__new__y");
        assert_eq!(hy["port"], "443");
        assert_eq!(hy["security"], "tls");
        let socks = new_node_draft("socks", "__new__z");
        assert_eq!(socks["port"], "1080");
    }

    #[test]
    fn edit_visibility_table() {
        let v = edit_visibility("ws", "tls", Some("vless"), "none");
        assert_eq!(v["subfields-ws"], "flex");
        assert_eq!(v["subfields-kcp"], "none");
        assert_eq!(v["field-group-header-type"], "none");
        assert_eq!(v["subfields-tls"], "flex");
        assert_eq!(v["subfields-tls-only"], "flex");
        assert_eq!(v["field-group-flow"], "flex");
        let v = edit_visibility("tcp", "none", Some("vless"), "http");
        assert_eq!(v["field-group-header-type"], "flex");
        assert_eq!(v["subfields-tcp-http"], "flex");
        assert_eq!(v["field-group-flow"], "none");
        let v = edit_visibility("tcp", "reality", Some("trojan"), "http");
        assert_eq!(v["subfields-reality"], "flex");
        assert!(v.get("field-group-flow").is_none());
    }

    #[test]
    fn hy2_visibility() {
        assert_eq!(
            hy2_obfs_visibility("none")["field-hy2-obfs-password"],
            "none"
        );
        assert_eq!(hy2_obfs_visibility("gecko")["field-hy2-min-packet"], "flex");
        assert_eq!(
            hy2_obfs_visibility("salamander")["field-hy2-max-packet"],
            "none"
        );
    }

    #[test]
    fn chain_helpers() {
        let profiles = json!({
            "Manual": { "nodes": [
                {"id": "a", "name": "A", "protocol": "vless", "rawUri": "vless://a"},
                {"id": "c", "protocol": "chain", "rawUri": "chain://x"}
            ]},
            "Sub": { "nodes": [ {"id": "b", "address": "b.com", "protocol": "trojan", "rawUri": "trojan://b"} ] }
        });
        let opts = chain_node_options(&profiles);
        assert_eq!(opts.len(), 2);
        assert_eq!(opts[0]["value"], "Manual:a");
        assert_eq!(opts[0]["label"], "[Manual] A — VLESS");
        assert_eq!(opts[1]["value"], "Sub:b");
        assert_eq!(opts[1]["label"], "[Sub] b.com — TROJAN");
        assert_eq!(find_key_by_raw_uri(&profiles, "trojan://b"), "Sub:b");
        assert_eq!(find_key_by_raw_uri(&profiles, "chain://x"), "");
        assert_eq!(find_node_by_key(&profiles, "Sub:b").unwrap()["id"], "b");
    }

    #[test]
    fn node_edit_moves_and_reissues_ids() {
        let mut profiles = json!({
            "Manual": { "url": null, "nodes": [ {"id": "n1", "name": "A"} ] },
            "Dest": { "url": null, "nodes": [ {"id": "n1", "name": "B"} ] }
        });
        let mut active = Some("Manual:n1".to_string());
        let mut expanded = json!({});
        let mut entry = json!({"id": "n1", "name": "Moved"});
        let target = NodeEditTarget {
            editing_cat: "Manual",
            editing_id: "n1",
            is_new: false,
            dest_cat: "Dest",
        };
        let out = apply_node_edit(
            &mut profiles,
            &mut active,
            &mut expanded,
            &target,
            &mut entry,
        );
        assert!(out.applied && out.moved && out.active_changed && out.was_active);
        assert_eq!(entry["id"], "n1-2");
        assert_eq!(active.as_deref(), Some("Dest:n1-2"));
        assert_eq!(expanded["Dest"], true);
        assert!(profiles["Manual"]["nodes"].as_array().unwrap().is_empty());
        assert_eq!(profiles["Dest"]["nodes"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn collect_form_data_matches_defaults() {
        let d = collect_edit_form_data(&json!({}), Some("vless"));
        assert_eq!(d["name"], "Unnamed Node");
        assert_eq!(d["port"], "443");
        assert_eq!(d["vlessEncryption"], "none");
        assert_eq!(d["tcpHttpPath"], "/");
        assert_eq!(d["wsPath"], "/");
        assert_eq!(d["wgLocalAddress"], "172.16.0.2/32");
        assert_eq!(d["wgMTU"], 1420);
        assert_eq!(d["alterId"], "0");
        assert_eq!(d["allowInsecure"], false);
        let d = collect_edit_form_data(
            &json!({
                "edit-finalmask": " { \"a\": 1, \"b\": [1, 2] } ",
                "edit-hy2-obfs-type": "gecko",
                "edit-hy2-obfs-password": " pw ",
                "edit-hy2-min-packet": " 10 ",
                "edit-hy2-max-packet": " 20 ",
                "edit-hy2-allowinsecure": true
            }),
            Some("hysteria2"),
        );
        assert_eq!(d["finalMask"], "{\"a\":1,\"b\":[1,2]}");
        assert_eq!(d["hy2ObfsPassword"], "pw");
        assert_eq!(d["hy2MinPacket"], "10");
        assert_eq!(d["hy2MaxPacket"], "20");
        assert_eq!(d["allowInsecure"], true);
    }
}
