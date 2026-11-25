use std::fs;
use std::path::Path;

fn parse_simple_toml_value(content: &str, key: &str) -> Option<String> {
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = trimmed.split_once('=') {
            if k.trim() == key {
                let val = v.trim().trim_matches('"').trim_matches('\'');
                return Some(val.to_string());
            }
        }
    }
    None
}

fn main() {
    embuild::espidf::sysenv::output();

    println!("cargo:rerun-if-changed=cfg.toml");
    println!("cargo:rerun-if-changed=cfg.toml.example");

    let cfg_path = if Path::new("cfg.toml").exists() {
        "cfg.toml"
    } else {
        "cfg.toml.example"
    };
    let content = fs::read_to_string(cfg_path).expect("failed to read cfg.toml / cfg.toml.example");

    for (toml_key, env_key) in [
        ("wifi_ssid", "ATTEND_WIFI_SSID"),
        ("wifi_pass", "ATTEND_WIFI_PASS"),
        ("server_url", "ATTEND_SERVER_URL"),
        ("event_id", "ATTEND_EVENT_ID"),
        ("device_seed_hex", "ATTEND_DEVICE_SEED_HEX"),
    ] {
        let val = parse_simple_toml_value(&content, toml_key)
            .unwrap_or_else(|| panic!("missing '{toml_key}' in {cfg_path}"));
        println!("cargo:rustc-env={env_key}={val}");
    }
}
