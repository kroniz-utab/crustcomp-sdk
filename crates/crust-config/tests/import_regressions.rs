use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use crust_config::import::{import_seiscomp, import_seiscomp_with_force};
use crust_config::*;
use tempfile::TempDir;

fn write(p: &Path, s: &str) {
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, s).unwrap();
}

/// Importer must not widen permissions of credential-bearing SeisComP config.
#[test]
fn import_does_not_widen_permissions_of_credential_cfg() {
    let sc = TempDir::new().unwrap();
    let cr = TempDir::new().unwrap();
    let cfg = sc.path().join("etc/scmaster.cfg");
    write(
        &cfg,
        "queue.production.processors.messages.dbstore.db = mysql://sysop:s3cret@localhost/seiscomp\n",
    );
    fs::set_permissions(&cfg, fs::Permissions::from_mode(0o600)).unwrap();
    let root = CrustRoot::from_path(cr.path()).unwrap();
    import_seiscomp(sc.path(), &root).unwrap();
    let out = root.plugin_override_path("scmaster");
    let mode = fs::metadata(&out).unwrap().permissions().mode() & 0o777;
    assert_eq!(
        mode & 0o077,
        0,
        "source was 0600 but imported {} is {mode:o}",
        out.display()
    );
}

/// Re-running the importer must not destroy operator edits (docs tell operators to hand-edit
/// station bindings after import).
#[test]
fn reimport_preserves_operator_edits_to_station_binding() {
    let sc = TempDir::new().unwrap();
    let cr = TempDir::new().unwrap();
    write(
        &sc.path().join("etc/key/station_GE_APE"),
        "scautopick:default\n",
    );
    write(
        &sc.path().join("etc/key/scautopick/profile_default"),
        "detecLocid = 00\n",
    );
    let root = CrustRoot::from_path(cr.path()).unwrap();
    import_seiscomp(sc.path(), &root).unwrap();
    let sta = StationId::parse("GE.APE").unwrap();
    let path = root.station_binding_path(&sta);
    let mut s = fs::read_to_string(&path).unwrap();
    s.push_str("\n[plugins.scautopick]\nmanual_tweak = 1\n");
    fs::write(&path, &s).unwrap();
    import_seiscomp(sc.path(), &root).unwrap();
    let after = fs::read_to_string(&path).unwrap();
    assert!(
        after.contains("manual_tweak"),
        "operator edit lost on re-import:\n{after}"
    );
}

/// Re-import must succeed when the SeisComP inventory files are read-only (0444).
#[test]
fn reimport_with_readonly_inventory_files_succeeds() {
    let sc = TempDir::new().unwrap();
    let cr = TempDir::new().unwrap();
    let inv = sc.path().join("etc/inventory/net.xml");
    write(&inv, "<x/>");
    fs::set_permissions(&inv, fs::Permissions::from_mode(0o444)).unwrap();
    let root = CrustRoot::from_path(cr.path()).unwrap();
    import_seiscomp(sc.path(), &root).unwrap();
    import_seiscomp(sc.path(), &root).expect("second import failed");
}

/// shm_dir() must be stable across init_root (the dir hash must not depend on whether root exists).
#[test]
fn shm_dir_stable_before_and_after_root_exists() {
    let base = TempDir::new().unwrap();
    let real = base.path().join("real");
    fs::create_dir(&real).unwrap();
    let link = base.path().join("link");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    let root = CrustRoot::from_path(link.join("node")).unwrap();
    let before = root.shm_dir();
    init_root(&root).unwrap();
    let after = root.shm_dir();
    assert_eq!(before, after);
}

/// `--set 'port = 18000'` (spaces around '=') must either be rejected or trimmed; it must not
/// create a key literally named "port " that no plugin reads.
#[test]
fn cli_override_with_spaces_around_equals_is_not_a_phantom_key() {
    if let Ok(o) = CliOverride::parse("port = 18000") {
        assert_eq!(
            o.path,
            vec!["port".to_string()],
            "phantom key: {:?}",
            o.path
        );
    }
}

/// `--root /opt/seiscomp import seiscomp /opt/seiscomp` (in-place migration): the source
/// inventory must never be modified.
#[test]
fn import_into_same_dir_does_not_truncate_source_inventory() {
    let sc = TempDir::new().unwrap();
    let inv = sc.path().join("etc/inventory/net.xml");
    write(&inv, "<seiscomp><Inventory/></seiscomp>");
    let root = CrustRoot::from_path(sc.path()).unwrap();
    assert!(
        import_seiscomp(sc.path(), &root).is_err(),
        "same-root import must be refused"
    );
    let after = fs::read_to_string(&inv).unwrap();
    assert_eq!(
        after, "<seiscomp><Inventory/></seiscomp>",
        "source inventory destroyed"
    );
}

/// Same, when `$CRUSTCOMP_ROOT/etc/inventory` is a symlink to the SeisComP inventory dir.
#[test]
fn import_through_symlinked_inventory_does_not_truncate_source() {
    let sc = TempDir::new().unwrap();
    let cr = TempDir::new().unwrap();
    let inv = sc.path().join("etc/inventory/net.xml");
    write(&inv, "<seiscomp><Inventory/></seiscomp>");
    fs::create_dir_all(cr.path().join("etc")).unwrap();
    std::os::unix::fs::symlink(
        sc.path().join("etc/inventory"),
        cr.path().join("etc/inventory"),
    )
    .unwrap();
    let root = CrustRoot::from_path(cr.path()).unwrap();
    let report = import_seiscomp(sc.path(), &root).unwrap();
    assert!(
        report
            .warnings
            .iter()
            .any(|w| w.message.contains("same file")),
        "expected a skip warning: {:?}",
        report.warnings
    );
    let after = fs::read_to_string(&inv).unwrap();
    assert_eq!(
        after, "<seiscomp><Inventory/></seiscomp>",
        "source inventory destroyed"
    );
}

/// A Latin-1 byte inside a comment must not abort the whole import.
#[test]
fn import_survives_non_utf8_comment() {
    let sc = TempDir::new().unwrap();
    let cr = TempDir::new().unwrap();
    fs::create_dir_all(sc.path().join("etc")).unwrap();
    fs::write(
        sc.path().join("etc/global.cfg"),
        b"# Observat\xf3rio\nagencyID = GFZ\n",
    )
    .unwrap();
    let root = CrustRoot::from_path(cr.path()).unwrap();
    import_seiscomp(sc.path(), &root).expect("import aborted by non-UTF-8 comment");
}

/// A CrustComP root nested inside the SeisComP root (or vice versa) is refused up front.
/// `init_root` must not have created anything inside the SeisComP tree.
#[test]
fn import_refuses_root_nested_in_seiscomp_root() {
    let sc = TempDir::new().unwrap();
    write(&sc.path().join("etc/global.cfg"), "agencyID = GFZ\n");
    let root = CrustRoot::from_path(sc.path().join("crust")).unwrap();
    assert!(import_seiscomp(sc.path(), &root).is_err());
    assert!(
        !sc.path().join("crust").exists(),
        "SeisComP tree was mutated"
    );
}

/// Merging into an existing stricter `global.toml` must not widen it to the source's mode.
#[test]
fn import_keeps_stricter_mode_of_existing_global_toml() {
    let sc = TempDir::new().unwrap();
    let cr = TempDir::new().unwrap();
    write(&sc.path().join("etc/global.cfg"), "agencyID = GFZ\n");
    let root = CrustRoot::from_path(cr.path()).unwrap();
    init_root(&root).unwrap();
    let global = root.global_config_path();
    write(&global, "[x]\ny = 1\n");
    fs::set_permissions(&global, fs::Permissions::from_mode(0o600)).unwrap();
    import_seiscomp(sc.path(), &root).unwrap();
    assert_eq!(
        fs::metadata(&global).unwrap().permissions().mode() & 0o777,
        0o600
    );
}

/// Skipping an existing destination is reported, and `force` restores the overwrite.
#[test]
fn reimport_warns_on_skipped_overrides_and_force_overwrites() {
    let sc = TempDir::new().unwrap();
    let cr = TempDir::new().unwrap();
    write(&sc.path().join("etc/scautopick.cfg"), "a = 1\n");
    write(
        &sc.path().join("etc/key/station_GE_APE"),
        "scautopick:default\n",
    );
    write(
        &sc.path().join("etc/key/scautopick/profile_default"),
        "detecLocid = 00\n",
    );
    let root = CrustRoot::from_path(cr.path()).unwrap();
    import_seiscomp(sc.path(), &root).unwrap();
    let plugin = root.plugin_override_path("scautopick");
    let profile = root.profile_path("scautopick_default");
    let sta = root.station_binding_path(&StationId::parse("GE.APE").unwrap());
    for p in [&plugin, &profile, &sta] {
        fs::write(p, "operator = true\n").unwrap();
    }

    let report = import_seiscomp(sc.path(), &root).unwrap();
    assert_eq!(
        report
            .warnings
            .iter()
            .filter(|w| w.message.contains("not overwritten"))
            .count(),
        3
    );
    assert!(
        report.plugin_configs.is_empty()
            && report.profiles.is_empty()
            && report.stations.is_empty()
    );
    for p in [&plugin, &profile, &sta] {
        assert_eq!(fs::read_to_string(p).unwrap(), "operator = true\n");
    }

    let report = import_seiscomp_with_force(sc.path(), &root, true).unwrap();
    assert!(
        report
            .warnings
            .iter()
            .all(|w| !w.message.contains("not overwritten"))
    );
    for p in [&plugin, &profile, &sta] {
        assert!(
            !fs::read_to_string(p).unwrap().contains("operator"),
            "{} not overwritten",
            p.display()
        );
    }
}

/// Non-UTF-8 bytes in a station index file are replaced and reported, not fatal.
#[test]
fn import_survives_non_utf8_station_index_with_warning() {
    let sc = TempDir::new().unwrap();
    let cr = TempDir::new().unwrap();
    fs::create_dir_all(sc.path().join("etc/key")).unwrap();
    fs::write(
        sc.path().join("etc/key/station_GE_APE"),
        b"# Observat\xf3rio\n",
    )
    .unwrap();
    let root = CrustRoot::from_path(cr.path()).unwrap();
    let report = import_seiscomp(sc.path(), &root).expect("import aborted by non-UTF-8 index");
    assert!(
        report
            .warnings
            .iter()
            .any(|w| w.message.contains("not valid UTF-8"))
    );
}

/// Whitespace-only key segments are rejected, as empty ones already were.
#[test]
fn cli_override_rejects_blank_key_segment() {
    assert!(CliOverride::parse("a. =1").is_err());
}

/// A FIFO in the source inventory must be skipped, never opened blocking.
#[test]
fn inventory_fifo_is_skipped_without_blocking() {
    use std::os::unix::ffi::OsStrExt;

    let sc = TempDir::new().unwrap();
    let cr = TempDir::new().unwrap();
    write(&sc.path().join("etc/inventory/ok.xml"), "<seiscomp/>");
    let fifo = sc.path().join("etc/inventory/pipe.xml");
    let c = std::ffi::CString::new(fifo.as_os_str().as_bytes()).unwrap();
    // SAFETY: `c` is a valid NUL-terminated path.
    assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);

    let root = CrustRoot::from_path(cr.path()).unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    let sc_path = sc.path().to_path_buf();
    std::thread::spawn(move || {
        let _ = tx.send(import_seiscomp(&sc_path, &root));
    });
    let report = rx
        .recv_timeout(std::time::Duration::from_secs(2))
        .expect("import blocked on FIFO")
        .unwrap();
    assert!(cr.path().join("etc/inventory/ok.xml").exists());
    assert!(!cr.path().join("etc/inventory/pipe.xml").exists());
    assert!(
        report.warnings.iter().any(|w| w.source == fifo),
        "{:?}",
        report.warnings
    );
}
