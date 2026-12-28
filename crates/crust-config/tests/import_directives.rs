//! `include` / `del` directive behaviour at the public parser seam.

use std::fs;
use std::os::unix::fs::symlink;
use std::path::Path;

use crust_config::import::{ImportError, parse_cfg_file, parse_cfg_str};
use tempfile::TempDir;

fn write(path: &Path, content: &str) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, content).unwrap();
}

#[test]
fn del_removes_every_named_key_in_active_namespace() {
    let raw = "a = 1\nns {\n a = 2\n b = 3\n c = 4\n del a, \"b\", missing }\n";
    let (table, warnings) = parse_cfg_str(raw, Path::new("x.cfg")).unwrap();
    assert!(warnings.is_empty(), "{warnings:?}");
    assert_eq!(table["a"].as_integer(), Some(1));
    let ns = table["ns"].as_table().unwrap();
    assert_eq!(ns.keys().collect::<Vec<_>>(), ["c"]);
}

#[test]
fn directive_names_remain_usable_as_keys_and_namespaces() {
    let raw = "del = 1\ninclude = 2\ninclude { k = 3 }\n";
    let (table, _) = parse_cfg_str(raw, Path::new("x.cfg")).unwrap();
    assert_eq!(table["del"].as_integer(), Some(1));
    assert_eq!(table["include"]["_value"].as_integer(), Some(2));
    assert_eq!(table["include"]["k"].as_integer(), Some(3));
}

#[test]
fn include_takes_first_item_and_inherits_namespace() {
    let dir = TempDir::new().unwrap();
    let main = dir.path().join("main.cfg");
    let absolute = dir.path().join("abs.cfg");
    write(&dir.path().join("sub/a file.cfg"), "include b.cfg\n");
    write(&dir.path().join("sub/b.cfg"), "b = 1\n");
    write(&absolute, "c = 2\n");
    write(
        &main,
        &format!(
            "ns {{ include \"sub/a file.cfg\", ignored.cfg }}\ninclude {}\n",
            absolute.display()
        ),
    );
    let mut warnings = Vec::new();
    let table = parse_cfg_file(&main, &mut warnings).unwrap();
    assert!(warnings.is_empty(), "{warnings:?}");
    assert_eq!(table["ns"]["b"].as_integer(), Some(1));
    assert_eq!(table["c"].as_integer(), Some(2));
}

#[test]
fn each_file_is_read_once_and_cycles_are_ignored() {
    let dir = TempDir::new().unwrap();
    let main = dir.path().join("main.cfg");
    write(&main, "include a.cfg\nk = 2\ninclude a.cfg\n");
    write(&dir.path().join("a.cfg"), "k = 1\ninclude main.cfg\n");
    let mut warnings = Vec::new();
    let table = parse_cfg_file(&main, &mut warnings).unwrap();
    assert!(warnings.is_empty(), "{warnings:?}");
    assert_eq!(table["k"].as_integer(), Some(2));
}

#[test]
fn missing_or_non_file_include_warns() {
    let dir = TempDir::new().unwrap();
    let main = dir.path().join("main.cfg");
    fs::create_dir(dir.path().join("folder")).unwrap();
    write(&main, "include nope/x.cfg\ninclude folder\nk = 1\n");
    let mut warnings = Vec::new();
    let table = parse_cfg_file(&main, &mut warnings).unwrap();
    assert_eq!(table["k"].as_integer(), Some(1));
    assert_eq!(warnings.len(), 2, "{warnings:?}");
    assert_eq!(warnings[1].line, Some(2));
    assert!(warnings[1].message.contains("not found; skipped"));
}

#[test]
fn include_escaping_root_is_rejected_at_the_directive() {
    let dir = TempDir::new().unwrap();
    let main = dir.path().join("root/main.cfg");
    write(&dir.path().join("outside.cfg"), "k = 1\n");
    write(&main, "");
    symlink("../outside.cfg", main.with_file_name("link.cfg")).unwrap();
    symlink("../gone.cfg", main.with_file_name("dangling.cfg")).unwrap();
    for target in ["../outside.cfg", "../gone.cfg", "link.cfg", "dangling.cfg"] {
        write(&main, &format!("\ninclude {target}\n"));
        match parse_cfg_file(&main, &mut Vec::new()) {
            Err(ImportError::CfgParse {
                path,
                line,
                message,
            }) => {
                assert_eq!((path, line), (main.clone(), 2), "{target}");
                assert!(message.contains("escapes root"), "{message}");
            }
            other => panic!("{target}: {other:?}"),
        }
    }
}
