use std::env;
use std::fs;
use std::path::Path;

const EXAMPLE_DEVICE_SEED_HEX: &str =
    "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";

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

fn load_and_validate_cfg(
    dir: &Path,
    allow_example_cfg: bool,
) -> Result<Vec<(&'static str, String)>, String> {
    let cfg_file = dir.join("cfg.toml");
    let example_file = dir.join("cfg.toml.example");

    let cfg_path = if cfg_file.exists() {
        cfg_file
    } else if allow_example_cfg {
        example_file
    } else {
        return Err(
            "missing firmware/cfg.toml: copy cfg.toml.example to cfg.toml and configure \
             your Wi-Fi, server_url, and unique device_seed_hex \
             (or set ATTEND_ALLOW_EXAMPLE_CFG=1 for dry-run/CI builds)"
                .to_string(),
        );
    };

    let content = fs::read_to_string(&cfg_path)
        .map_err(|e| format!("failed to read {}: {e}", cfg_path.display()))?;

    let mut envs = Vec::with_capacity(5);
    for (toml_key, env_key) in [
        ("wifi_ssid", "ATTEND_WIFI_SSID"),
        ("wifi_pass", "ATTEND_WIFI_PASS"),
        ("server_url", "ATTEND_SERVER_URL"),
        ("device_seed_hex", "ATTEND_DEVICE_SEED_HEX"),
    ] {
        let val = parse_simple_toml_value(&content, toml_key)
            .ok_or_else(|| format!("missing '{toml_key}' in {}", cfg_path.display()))?;
        if toml_key == "device_seed_hex"
            && !allow_example_cfg
            && val.eq_ignore_ascii_case(EXAMPLE_DEVICE_SEED_HEX)
        {
            return Err(format!(
                "refusing to build with the public example device_seed_hex in {}: \
                 generate a unique 32-byte hex seed \
                 (or set ATTEND_ALLOW_EXAMPLE_CFG=1 for dry-run/CI builds)",
                cfg_path.display()
            ));
        }
        envs.push((env_key, val));
    }

    // `event_id` is optional because active events are fetched dynamically from `/api/esp-poll`.
    let event_id = parse_simple_toml_value(&content, "event_id").unwrap_or_default();
    envs.push(("ATTEND_EVENT_ID", event_id));

    Ok(envs)
}

#[cfg(not(test))]
fn emit_espidf_sysenv() {
    embuild::espidf::sysenv::output();
}

#[cfg(test)]
fn emit_espidf_sysenv() {}

fn main() {
    emit_espidf_sysenv();

    println!("cargo:rerun-if-changed=cfg.toml");
    println!("cargo:rerun-if-changed=cfg.toml.example");
    println!("cargo:rerun-if-env-changed=ATTEND_ALLOW_EXAMPLE_CFG");

    let allow_example_cfg = env::var("ATTEND_ALLOW_EXAMPLE_CFG").as_deref() == Ok("1");
    let envs = load_and_validate_cfg(Path::new("."), allow_example_cfg)
        .unwrap_or_else(|err| panic!("{err}"));

    for (env_key, val) in envs {
        println!("cargo:rustc-env={env_key}={val}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::time::{SystemTime, UNIX_EPOCH};

    struct TempDir(std::path::PathBuf);

    impl TempDir {
        fn new(label: &str) -> Self {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let path = env::temp_dir().join(format!(
                "attendsol_build_rs_test_{label}_{}_{nanos}",
                std::process::id()
            ));
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn write_cfg(dir: &Path, name: &str, seed: &str, event_line: &str) {
        let body = format!(
            "wifi_ssid = \"TestNet\"\n\
             wifi_pass = \"secret\"\n\
             server_url = \"https://example.trycloudflare.com\"\n\
             {event_line}\
             device_seed_hex = \"{seed}\"\n"
        );
        fs::write(dir.join(name), body).unwrap();
    }

    #[test]
    fn fails_when_cfg_missing_without_override() {
        let dir = TempDir::new("missing");
        write_cfg(&dir.0, "cfg.toml.example", EXAMPLE_DEVICE_SEED_HEX, "");
        let err = load_and_validate_cfg(&dir.0, false).unwrap_err();
        assert!(err.contains("missing firmware/cfg.toml"), "unexpected err: {err}");
    }

    #[test]
    fn allows_example_cfg_when_override_enabled() {
        let dir = TempDir::new("allow_example");
        write_cfg(&dir.0, "cfg.toml.example", EXAMPLE_DEVICE_SEED_HEX, "");
        let map: HashMap<_, _> = load_and_validate_cfg(&dir.0, true)
            .unwrap()
            .into_iter()
            .collect();
        assert_eq!(map.get("ATTEND_DEVICE_SEED_HEX").map(String::as_str), Some(EXAMPLE_DEVICE_SEED_HEX));
        assert_eq!(map.get("ATTEND_EVENT_ID").map(String::as_str), Some(""));
    }

    #[test]
    fn rejects_example_seed_in_cfg_toml_without_override() {
        let dir = TempDir::new("reject_seed");
        write_cfg(
            &dir.0,
            "cfg.toml",
            &EXAMPLE_DEVICE_SEED_HEX.to_ascii_uppercase(),
            "",
        );
        let err = load_and_validate_cfg(&dir.0, false).unwrap_err();
        assert!(err.contains("public example device_seed_hex"), "unexpected err: {err}");
    }

    #[test]
    fn accepts_unique_seed_with_optional_event_id() {
        let dir = TempDir::new("unique_no_event");
        let unique_seed = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        write_cfg(&dir.0, "cfg.toml", unique_seed, "");
        let map: HashMap<_, _> = load_and_validate_cfg(&dir.0, false)
            .unwrap()
            .into_iter()
            .collect();
        assert_eq!(map.get("ATTEND_EVENT_ID").map(String::as_str), Some(""));
        assert_eq!(map.get("ATTEND_DEVICE_SEED_HEX").map(String::as_str), Some(unique_seed));

        write_cfg(&dir.0, "cfg.toml", unique_seed, "event_id = \"d3p26\"\n");
        let map: HashMap<_, _> = load_and_validate_cfg(&dir.0, false)
            .unwrap()
            .into_iter()
            .collect();
        assert_eq!(map.get("ATTEND_EVENT_ID").map(String::as_str), Some("d3p26"));
    }
}
