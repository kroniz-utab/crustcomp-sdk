use serde::Deserialize;

use crate::error::ConfigError;

/// Wrapper used to parse a single TOML literal expression from `--set key=value`.
#[derive(Deserialize)]
struct TomlLiteral {
    v: toml::Value,
}

/// Parsed CLI `--set key=value` override targeting a dotted configuration path.
#[derive(Debug, Clone, PartialEq)]
pub struct CliOverride {
    /// Dotted path segments (e.g. `["logging", "level"]`).
    pub path: Vec<String>,
    /// Parsed TOML value.
    pub value: toml::Value,
}

impl CliOverride {
    /// Parse a `key=value` CLI override expression.
    ///
    /// Values that parse as valid TOML literals (numbers, booleans, arrays, inline tables,
    /// or quoted strings) preserve their TOML type; unquoted non-literal tokens fall back to strings.
    pub fn parse(raw: &str) -> Result<Self, ConfigError> {
        let Some((raw_key, raw_val)) = raw.split_once('=') else {
            return Err(ConfigError::InvalidCliOverride(raw.to_string()));
        };
        if raw_key.is_empty() {
            return Err(ConfigError::InvalidCliOverride(raw.to_string()));
        }

        let path: Vec<String> = raw_key
            .split('.')
            .map(|seg| seg.trim().to_string())
            .collect();
        if path.iter().any(|seg| seg.is_empty()) {
            return Err(ConfigError::InvalidCliOverride(raw.to_string()));
        }

        let value = parse_cli_value(raw_val);
        Ok(Self { path, value })
    }
}

fn parse_cli_value(raw_val: &str) -> toml::Value {
    let snippet = format!("v = {raw_val}");
    match toml::from_str::<TomlLiteral>(&snippet) {
        Ok(parsed) => parsed.v,
        Err(_) => toml::Value::String(raw_val.to_string()),
    }
}

/// Recursively merge `src` TOML table into `dst`.
///
/// Nested tables merge key-by-key; scalars and arrays in `src` replace earlier values in `dst`.
pub(crate) fn deep_merge(dst: &mut toml::Table, src: toml::Table) {
    for (key, src_val) in src {
        match (dst.get_mut(&key), src_val) {
            (Some(toml::Value::Table(dst_tbl)), toml::Value::Table(src_tbl)) => {
                deep_merge(dst_tbl, src_tbl);
            }
            (_, val) => {
                dst.insert(key, val);
            }
        }
    }
}

/// Apply a [`CliOverride`] at its dotted key path inside `root`.
pub(crate) fn apply_override(
    root: &mut toml::Table,
    item: &CliOverride,
) -> Result<(), ConfigError> {
    let Some((leaf, parents)) = item.path.split_last() else {
        return Err(ConfigError::InvalidCliOverride(String::new()));
    };

    let mut cursor = root;
    for segment in parents {
        let needs_table = !matches!(cursor.get(segment), Some(toml::Value::Table(_)));
        if needs_table {
            cursor.insert(segment.clone(), toml::Value::Table(toml::Table::new()));
        }
        let Some(toml::Value::Table(next)) = cursor.get_mut(segment) else {
            return Err(ConfigError::InvalidCliOverride(item.path.join(".")));
        };
        cursor = next;
    }

    cursor.insert(leaf.clone(), item.value.clone());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_override_parses_typed_literals_and_bare_strings() {
        let int_ov = CliOverride::parse("acquisition.port=18000").expect("int");
        assert_eq!(int_ov.path, vec!["acquisition", "port"]);
        assert_eq!(int_ov.value, toml::Value::Integer(18000));

        let bool_ov = CliOverride::parse("enabled=true").expect("bool");
        assert_eq!(bool_ov.value, toml::Value::Boolean(true));

        let str_ov = CliOverride::parse("logging.level=debug").expect("bare string");
        assert_eq!(str_ov.value, toml::Value::String("debug".to_string()));

        let arr_ov = CliOverride::parse("tags=[\"a\",\"b\"]").expect("array");
        assert_eq!(
            arr_ov.value,
            toml::Value::Array(vec![
                toml::Value::String("a".to_string()),
                toml::Value::String("b".to_string()),
            ])
        );

        assert!(CliOverride::parse("missing_equals").is_err());
        assert!(CliOverride::parse("a..b=1").is_err());
        assert!(CliOverride::parse("=1").is_err());
    }
}
