//! `rollback_ioc` tests: argument XOR, journal/backup trust, divergence, atomic
//! replace, idempotency and zero-write refusals.
//!
//! The write path is platform-portable (same-directory temp + one atomic rename),
//! so the positive cases run on both platforms; Windows x64 remains the gate.
//! Zero-write is judged with a whole-tree snapshot (paths + content sha256), not
//! just the target file.

use super::*;
use crate::project_store::posix;
use crate::r5_test_support as support;
use ioc_core::{IocFile, Parser};
use ioc_txn::backup::{backup_id_of, backup_source};
use ioc_txn::journal::write_journal;
use serde_json::json;
use std::path::Path;

fn services(root: &Path) -> Services {
    Services::offline(vec![root.to_path_buf()])
}

fn sha(bytes: &[u8]) -> String {
    ioc_core::sha256::sha256_hex(bytes)
}

/// Project with a canonical `.ioc`, one deduplicated backup and an empty journal
/// directory. Returns `(root, ioc, original bytes, storage dir, backup_id)`.
fn project_with_backup(tag: &str) -> (std::path::PathBuf, std::path::PathBuf, Vec<u8>, std::path::PathBuf, String) {
    let root = support::temp_project(tag);
    let ioc = root.join("a.ioc");
    let original = support::write_canonical_ioc(&ioc);
    let workdir = ioc_txn::backup::workdir_for(&ioc).expect("workdir");
    let backup = backup_source(&ioc, &original, &sha(&original), &workdir, 1_767_225_600)
        .expect("backup");
    let storage = workdir.join(ioc_txn::backup::BACKUP_DIR_NAME);
    let backup_id = backup_id_of(&std::fs::read(&backup.path).expect("backup bytes"));
    (root, ioc, original, storage, backup_id)
}

/// Write a valid journal explaining the given `<ip>.<param>` keys.
fn journal_for(storage: &Path, ioc: &Path, backup_id: &str, keys: &[&str], now: u64) -> String {
    let changes: Vec<Value> = keys
        .iter()
        .map(|key| {
            let (ip, param) = key.split_once('.').expect("ip.param");
            json!({ "ip": ip, "param": param, "before": "old", "after": "new" })
        })
        .collect();
    let write = write_journal(
        storage,
        &json!({
            "in_path": posix(ioc),
            "out_path": posix(ioc),
            "backup_id": backup_id,
            "changes": changes,
        }),
        now,
    )
    .expect("write journal");
    write.id.as_str().to_string()
}

fn modify_ioc(ioc: &Path, changes: &[(&str, &str)]) {
    let bytes = std::fs::read(ioc).expect("read ioc");
    let mut file = IocFile::parse(&bytes, Parser::Strict).expect("strict parse");
    for (key, value) in changes {
        file.insert((*key).to_string(), (*value).to_string());
    }
    std::fs::write(ioc, file.to_bytes()).expect("write modified ioc");
}

fn rollback(services: &Services, ioc: &Path, backup_id: Option<&str>, journal_id: Option<&str>) -> Value {
    let mut args = json!({ "ioc_path": posix(ioc) });
    if let Some(backup_id) = backup_id {
        args["backup_id"] = json!(backup_id);
    }
    if let Some(journal_id) = journal_id {
        args["journal_id"] = json!(journal_id);
    }
    services
        .dispatch(Tool::RollbackIoc, args)
        .to_json()
}

// --------------------------------------------------------------------------- arguments

#[test]
fn c2_xor_and_argument_errors_are_rejected_without_touching_disk() {
    let (root, ioc, _original, _storage, backup_id) = project_with_backup("rollback-args");
    let services = services(&root);
    let before = support::snapshot(&root);

    let neither = rollback(&services, &ioc, None, None);
    assert_eq!(neither["code"], json!("E_ARG_MISSING_ARGUMENT"), "{neither}");
    assert_eq!(neither["details"]["reason"], json!("xor_violation"));
    assert_eq!(neither["details"]["backup_id_present"], json!(false));
    assert_eq!(neither["details"]["journal_id_present"], json!(false));
    assert_eq!(neither["launches"], json!(0));
    assert_eq!(neither.as_object().unwrap().len(), 16);

    let both = rollback(&services, &ioc, Some(&backup_id), Some("j-20260101-0001"));
    assert_eq!(both["code"], json!("E_ARG_MISSING_ARGUMENT"), "{both}");
    assert_eq!(both["details"]["reason"], json!("xor_violation"));
    assert_eq!(both["details"]["backup_id_present"], json!(true));
    assert_eq!(both["details"]["journal_id_present"], json!(true));

    // Malformed / mistyped ids are argument errors, not divergence.
    let bad_backup = rollback(&services, &ioc, Some("XYZ"), None);
    assert_eq!(bad_backup["code"], json!("E_ARG_BAD_VALUE"), "{bad_backup}");
    let bad_journal = rollback(&services, &ioc, None, Some("j-2026-1"));
    assert_eq!(bad_journal["code"], json!("E_ARG_BAD_VALUE"), "{bad_journal}");
    let null_ish = services
        .dispatch(
            Tool::RollbackIoc,
            json!({"ioc_path": posix(&ioc), "backup_id": 7}),
        )
        .to_json();
    assert_eq!(null_ish["code"], json!("E_ARG_BAD_TYPE"), "{null_ish}");
    let unknown = services
        .dispatch(
            Tool::RollbackIoc,
            json!({"ioc_path": posix(&ioc), "backup_id": backup_id, "overwrite": true}),
        )
        .to_json();
    assert_eq!(unknown["code"], json!("E_ARG_UNKNOWN_PARAM"), "{unknown}");
    let missing_path = services
        .dispatch(Tool::RollbackIoc, json!({"backup_id": backup_id}))
        .to_json();
    assert_eq!(
        missing_path["code"],
        json!("E_ARG_MISSING_ARGUMENT"),
        "{missing_path}"
    );

    assert_eq!(support::snapshot(&root), before, "argument errors must not write");
    let _ = std::fs::remove_dir_all(&root);
}

// --------------------------------------------------------------------------- pending private edit

#[test]
fn dispatch_rollback_preserves_pending_and_allows_read_only_results() {
    let (root, ioc, original, storage, backup_id) = project_with_backup("rollback-pending");
    let journal_id = journal_for(&storage, &ioc, &backup_id, &["Mcu.Name"], 1_767_225_601);
    let services = services(&root);
    let pending = root.join(".iocmcp/r5-edit.pending.json");
    std::fs::write(&pending, b"{ malformed JSON").unwrap();

    let noop_tree = support::snapshot(&root);
    let noop = rollback(&services, &ioc, None, Some(&journal_id));
    assert_eq!(noop["code"], "OK_NOOP", "{noop}");
    assert_eq!(noop["details"]["state"], "already_restored");
    assert_eq!(support::snapshot(&root), noop_tree);

    modify_ioc(&ioc, &[("Mcu.Name", "STM32G431CBTx")]);
    assert_ne!(std::fs::read(&ioc).unwrap(), original);
    for directory in [false, true] {
        if directory {
            std::fs::remove_file(&pending).unwrap();
            std::fs::create_dir(&pending).unwrap();
        }
        let before = support::snapshot(&root);
        let refused = rollback(&services, &ioc, None, Some(&journal_id));
        assert_eq!(refused["code"], "E_CONF_ROLLBACK_DIVERGED", "{refused}");
        assert_eq!(refused["details"]["reason"], "private_edit_pending");
        assert_eq!(refused["details"]["stage"], "preflight");
        assert_eq!(refused["details"]["committed"], false);
        assert_eq!(refused["launches"], 0);
        let missing = rollback(&services, &ioc, None, Some("j-20260101-9999"));
        assert_eq!(missing["details"]["reason"], "journal_missing");
        assert_eq!(support::snapshot(&root), before);
    }
    // The same request really would write, once the fixture removes its pending leaf.
    std::fs::remove_dir(&pending).unwrap();
    let restored = rollback(&services, &ioc, None, Some(&journal_id));
    assert_eq!(restored["code"], "OK", "{restored}");
    assert_eq!(std::fs::read(&ioc).unwrap(), original);
    let _ = std::fs::remove_dir_all(&root);
}

#[cfg(all(windows, target_arch = "x86_64"))]
#[test]
fn locked_restore_rechecks_pending_that_appears_after_preflight() {
    let (root, ioc, _original, storage, backup_id) = project_with_backup("rollback-pending-recheck");
    let journal_id = journal_for(&storage, &ioc, &backup_id, &["Mcu.Name"], 1_767_225_601);
    modify_ioc(&ioc, &[("Mcu.Name", "STM32G431CBTx")]);
    let services = services(&root);
    let args = RollbackArgs::from_json(&json!({
        "ioc_path": posix(&ioc), "journal_id": journal_id,
    })).unwrap();
    let checked = prepare_rollback(&services, &args).unwrap();
    assert!(checked.restore.is_some());
    std::fs::write(root.join(".iocmcp/r5-edit.pending.json"), b"{ malformed JSON").unwrap();
    let before = support::snapshot(&root);
    let result = restore_with_project_lock(&services, &args, &checked.resolution, Instant::now(), &DiskReadback);
    let Err(failure) = result else { panic!("late pending edit was ignored") };
    let result = failure.into_envelope(Tool::RollbackIoc).to_json();
    assert_eq!(result["code"], "E_CONF_ROLLBACK_DIVERGED", "{result}");
    assert_eq!(result["details"]["reason"], "private_edit_pending");
    assert_eq!(result["details"]["stage"], "before_replace");
    assert_eq!(support::snapshot(&root), before);
    let _ = std::fs::remove_dir_all(&root);
}

#[cfg(all(windows, target_arch = "x86_64"))]
#[test]
fn rollback_restores_backup_from_a_real_private_commit_journal() {
    let root = support::temp_project("rollback-private-commit");
    let ioc = root.join("a.ioc");
    let original = support::write_canonical_ioc(&ioc);
    let mut file = IocFile::parse(&original, Parser::Strict).unwrap();
    file.insert("Mcu.Name".into(), "STM32G431CBTx".into());
    let edited = file.to_bytes();
    let candidate = ioc_txn::edit::VerifiedEdit::new(original.clone(), edited.clone(), "Mcu.Name").unwrap();
    let lock = crate::apply::acquire_edit_lock(&root).unwrap();
    let id = ioc_txn::edit::commit(&lock, &ioc, &candidate, 1_767_225_601).unwrap();
    assert_eq!(lock.release().unwrap(), ioc_txn::lock::ReleaseOutcome::Removed);
    assert_eq!(std::fs::read(&ioc).unwrap(), edited);
    let service = services(&root);
    let restored = rollback(&service, &ioc, None, Some(id.as_str()));
    assert_eq!(restored["code"], "OK", "{restored}");
    assert_eq!(restored["details"]["restored_sha256"], sha(&original));
    assert_eq!(std::fs::read(&ioc).unwrap(), original);
    let before = support::snapshot(&root);
    assert_eq!(rollback(&service, &ioc, None, Some(id.as_str()))["code"], "OK_NOOP");
    assert_eq!(support::snapshot(&root), before);
    let _ = std::fs::remove_dir_all(&root);
}

// --------------------------------------------------------------------------- edit lock (Windows)

#[cfg(all(windows, target_arch = "x86_64"))]
#[test]
fn restore_respects_the_same_project_lock_as_apply() {
    let (root, ioc, original, storage, backup_id) = project_with_backup("rollback-lock-busy");
    let journal_id = journal_for(&storage, &ioc, &backup_id, &["Mcu.Name"], 1_767_225_601);
    let services = services(&root);
    let lock = ioc_txn::lock::acquire_lock(
        &root,
        std::time::Duration::ZERO,
        Instant::now() + std::time::Duration::from_secs(5),
    ).unwrap();
    let noop_tree = support::snapshot(&root);
    let noop = rollback(&services, &ioc, None, Some(&journal_id));
    assert_eq!(noop["code"], "OK_NOOP", "read-only noop: {noop}");
    assert_eq!(support::snapshot(&root), noop_tree);
    modify_ioc(&ioc, &[("Mcu.Name", "STM32G431CBTx")]);
    let locked_tree = support::snapshot(&root);
    let busy = rollback(&services, &ioc, None, Some(&journal_id));
    assert_eq!(busy["code"], "E_IO_SIDEEFFECT_BUSY", "{busy}");
    assert_eq!(busy["launches"], 0);
    assert_eq!(support::snapshot(&root), locked_tree, "busy restore must not touch any file");
    assert_eq!(lock.release().unwrap(), ioc_txn::lock::ReleaseOutcome::Removed);

    let restored = rollback(&services, &ioc, None, Some(&journal_id));
    assert_eq!(restored["code"], "OK", "{restored}");
    assert_eq!(std::fs::read(&ioc).unwrap(), original);
    assert!(!root.join(".iocmcp/cubemx.lock").exists());
    let _ = std::fs::remove_dir_all(&root);
}

#[cfg(all(windows, target_arch = "x86_64"))]
#[test]
fn locked_restore_rechecks_even_changes_to_previously_explained_keys() {
    let (root, ioc, original, storage, backup_id) = project_with_backup("rollback-lock-recheck");
    let journal_id = journal_for(&storage, &ioc, &backup_id, &["Mcu.Name"], 1_767_225_601);
    modify_ioc(&ioc, &[("Mcu.Name", "STM32G431CBTx")]);
    let services = services(&root);
    let args = RollbackArgs::from_json(&json!({"ioc_path": posix(&ioc), "journal_id": journal_id})).unwrap();
    let checked = prepare_rollback(&services, &args).unwrap();
    assert!(checked.restore.is_some());
    // Save a different value for the same journal-explained key after preflight.
    modify_ioc(&ioc, &[("Mcu.Name", "STM32G474RETx")]);
    let updated = support::snapshot(&root);
    let result = restore_with_project_lock(&services, &args, &checked.resolution, Instant::now(), &DiskReadback);
    let Err(failure) = result else { panic!("modified target overwritten") };
    let result = failure.into_envelope(Tool::RollbackIoc).to_json();
    assert_eq!(result["code"], "E_CONF_ROLLBACK_DIVERGED", "{result}");
    assert_eq!(result["details"]["reason"], "rollback_inputs_changed");
    assert_eq!(support::snapshot(&root), updated);
    // A new explicit request resolves the new snapshot and can restore normally.
    assert_eq!(rollback(&services, &ioc, None, Some(&journal_id))["code"], "OK");
    assert_eq!(std::fs::read(&ioc).unwrap(), original);
    let _ = std::fs::remove_dir_all(&root);
}

#[cfg(all(windows, target_arch = "x86_64"))]
#[test]
fn readback_holds_lock_and_reports_unconfirmed_release_without_masking_failure() {
    struct ObserveLock(PathBuf);
    impl Readback for ObserveLock {
        fn read(&self, target: &Path) -> Result<Vec<u8>, String> {
            let project = target.parent().unwrap();
            let peer = ioc_txn::lock::acquire_lock(
                project, std::time::Duration::ZERO, Instant::now() + std::time::Duration::from_secs(1),
            );
            assert!(matches!(peer, Err(ioc_txn::lock::LockError::Busy { .. })), "must hold the lock during readback");
            // Model lost ownership in this private lock fixture. Release must not delete it.
            std::fs::write(&self.0, b"{\"token\":\"other\"}").unwrap();
            Ok(b"deliberate readback mismatch".to_vec())
        }
    }
    let (root, ioc, original, storage, backup_id) = project_with_backup("rollback-lock-release");
    let id = journal_for(&storage, &ioc, &backup_id, &["Mcu.Name"], 1_767_225_601);
    modify_ioc(&ioc, &[("Mcu.Name", "STM32G431CBTx")]);
    let lock_path = root.join(".iocmcp/cubemx.lock");
    let result = rollback_ioc_with(&services(&root), &json!({"ioc_path": posix(&ioc), "journal_id": id}),
        &ObserveLock(lock_path.clone())).to_json();
    assert_eq!(result["code"], "E_CONF_NOT_CONVERGED", "{result}");
    assert_eq!(result["details"]["committed"], true);
    assert!(result["notes"].as_array().unwrap().iter().any(|note|
        note.as_str().unwrap().contains("工程锁释放未确认")));
    assert_eq!(std::fs::read(lock_path).unwrap(), b"{\"token\":\"other\"}");
    assert_eq!(std::fs::read(ioc).unwrap(), original);
    let _ = std::fs::remove_dir_all(&root);
}

// --------------------------------------------------------------------------- trust boundary

#[test]
fn missing_backup_journal_or_corrupt_journal_is_rollback_diverged_and_zero_write() {
    let (root, ioc, _original, storage, _backup_id) = project_with_backup("rollback-missing");
    let services = services(&root);

    let no_backup = rollback(&services, &ioc, Some("0123456789ab"), None);
    assert_eq!(no_backup["code"], json!("E_CONF_ROLLBACK_DIVERGED"), "{no_backup}");
    assert_eq!(no_backup["needs_human"], json!(true));
    assert_eq!(no_backup["details"]["reason"], json!("backup_not_found"));
    assert_eq!(no_backup["launches"], json!(0));

    let no_journal = rollback(&services, &ioc, None, Some("j-20260101-0001"));
    assert_eq!(no_journal["code"], json!("E_CONF_ROLLBACK_DIVERGED"), "{no_journal}");
    assert_eq!(no_journal["details"]["reason"], json!("journal_missing"));

    // Corrupt record, and a structurally valid journal whose in_path is another
    // file: both must be refused, and neither may drive a rollback of this target.
    std::fs::write(storage.join("j-20260101-0002.json"), b"{ not json").unwrap();
    let (other_root, other_ioc, _other_bytes, _other_storage, other_backup) =
        project_with_backup("rollback-missing-other");
    let wrong_path = write_journal(
        &storage,
        &json!({
            "in_path": posix(&other_ioc),
            "out_path": posix(&other_ioc),
            "backup_id": other_backup,
            "changes": [{"ip": "Mcu", "param": "Name", "before": "a", "after": "b"}],
        }),
        1_767_225_600,
    )
    .expect("journal with foreign in_path");
    let before = support::snapshot(&root);

    let corrupt = rollback(&services, &ioc, None, Some("j-20260101-0002"));
    assert_eq!(corrupt["code"], json!("E_CONF_ROLLBACK_DIVERGED"), "{corrupt}");
    assert_eq!(corrupt["details"]["reason"], json!("journal_invalid"));

    let mismatch = rollback(&services, &ioc, None, Some(wrong_path.id.as_str()));
    assert_eq!(mismatch["code"], json!("E_CONF_ROLLBACK_DIVERGED"), "{mismatch}");
    assert_eq!(mismatch["details"]["stage"], json!("journal_lookup"));

    assert_eq!(support::snapshot(&root), before, "trust failures must not write");
    let _ = std::fs::remove_dir_all(&root);
    let _ = std::fs::remove_dir_all(&other_root);
}

// --------------------------------------------------------------------------- happy path

#[test]
fn rollback_restores_exact_backup_bytes_and_declares_file_only_scope() {
    let (root, ioc, original, storage, backup_id) = project_with_backup("rollback-happy");
    let journal_id = journal_for(&storage, &ioc, &backup_id, &["Mcu.Name"], 1_767_225_600);
    modify_ioc(&ioc, &[("Mcu.Name", "STM32G474RETx")]);
    let changed_sha = sha(&std::fs::read(&ioc).unwrap());
    let services = services(&root);

    let json = rollback(&services, &ioc, None, Some(&journal_id));
    assert_eq!(json.as_object().unwrap().len(), 16, "{json}");
    assert_eq!(json["ok"], json!(true), "{json}");
    assert_eq!(json["code"], json!("OK"));
    assert_eq!(json["judgement"], json!("pass"));
    assert_eq!(json["launches"], json!(0));
    assert_eq!(json["receipt"], json!(null));
    assert!(json["message"].as_str().unwrap().starts_with("file only"));
    assert_eq!(json["details"]["scope"], json!("file_only"));
    assert_eq!(
        json["details"]["not_rolled_back"],
        json!(["generated_code", "sideeffect_dirs", "cubemx_memory"])
    );
    assert_eq!(json["data"]["scope"], json!("file_only"));
    assert_eq!(json["data"]["backup_id"], json!(backup_id));
    assert_eq!(json["data"]["restored_sha256"], json!(sha(&original)));
    assert_eq!(json["details"]["journal_id"], json!(journal_id));
    assert_eq!(json["details"]["previous_sha256"], json!(changed_sha));
    let artifacts: Vec<&str> = json["artifacts"]["files"]
        .as_array()
        .unwrap()
        .iter()
        .map(|value| value.as_str().unwrap())
        .collect();
    assert_eq!(artifacts.len(), 1);
    assert!(artifacts[0].ends_with("a.ioc"));

    // Restored bytes are byte-for-byte the backup.
    assert_eq!(std::fs::read(&ioc).unwrap(), original);
}

#[test]
fn second_rollback_is_ok_noop_and_writes_nothing() {
    let (root, ioc, original, storage, backup_id) = project_with_backup("rollback-noop");
    let journal_id = journal_for(&storage, &ioc, &backup_id, &["Mcu.Name"], 1_767_225_600);
    modify_ioc(&ioc, &[("Mcu.Name", "STM32G474RETx")]);
    let services = services(&root);
    let first = rollback(&services, &ioc, None, Some(&journal_id));
    assert_eq!(first["code"], json!("OK"), "{first}");
    assert_eq!(std::fs::read(&ioc).unwrap(), original);
    let after_first = support::snapshot(&root);

    let second = rollback(&services, &ioc, None, Some(&journal_id));
    assert_eq!(second.as_object().unwrap().len(), 16);
    assert_eq!(second["ok"], json!(true), "{second}");
    assert_eq!(second["code"], json!("OK_NOOP"));
    assert_eq!(second["judgement"], json!("pass"));
    assert_eq!(second["launches"], json!(0));
    assert_eq!(second["details"]["content_changed"], json!(false));
    assert_eq!(second["artifacts"]["files"], json!([]));
    assert_eq!(support::snapshot(&root), after_first, "second rollback must be zero-write");
    let _ = std::fs::remove_dir_all(&root);
}

// --------------------------------------------------------------------------- divergence

#[test]
fn changed_original_without_a_trustworthy_journal_is_refused_and_zero_write() {
    let (root, ioc, _original, _storage, backup_id) = project_with_backup("rollback-diverged");
    modify_ioc(&ioc, &[("Mcu.Name", "STM32G474RETx")]);
    let changed = std::fs::read(&ioc).unwrap();
    let before = support::snapshot(&root);
    let services = services(&root);

    let json = rollback(&services, &ioc, Some(&backup_id), None);
    assert_eq!(json["ok"], json!(false));
    assert_eq!(json["code"], json!("E_CONF_ROLLBACK_DIVERGED"), "{json}");
    assert_eq!(json["judgement"], json!("not_applicable"));
    assert_eq!(json["needs_human"], json!(true));
    assert_eq!(json["retryable"], json!(false));
    assert_eq!(json["details"]["reason"], json!("no_trustworthy_journal"));
    assert_eq!(
        json["details"]["diverged_keys"],
        json!(["Mcu.Name"]),
        "{json}"
    );
    assert_eq!(json["launches"], json!(0));
    assert_eq!(std::fs::read(&ioc).unwrap(), changed, "target bytes must be untouched");
    assert_eq!(support::snapshot(&root), before, "divergence must be zero-write");
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn keys_outside_the_journal_allow_set_are_reported_then_refused() {
    let (root, ioc, original, storage, backup_id) = project_with_backup("rollback-unexplained");
    let journal_id = journal_for(&storage, &ioc, &backup_id, &["Mcu.Name"], 1_767_225_600);
    // One explained change (Mcu.Name) + one third-party change (Mcu.IPNb).
    modify_ioc(&ioc, &[("Mcu.Name", "STM32G474RETx"), ("Mcu.IPNb", "9")]);
    let before = support::snapshot(&root);
    let services = services(&root);

    let json = rollback(&services, &ioc, None, Some(&journal_id));
    assert_eq!(json["code"], json!("E_CONF_ROLLBACK_DIVERGED"), "{json}");
    assert_eq!(json["details"]["reason"], json!("unexplained_change"));
    assert_eq!(json["details"]["diverged_keys"], json!(["Mcu.IPNb"]));
    assert_eq!(json["details"]["allowed_keys_count"], json!(1));
    assert_eq!(support::snapshot(&root), before);
    assert_ne!(std::fs::read(&ioc).unwrap(), original, "no partial restore");
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn backup_id_only_is_allowed_when_a_trustworthy_journal_explains_the_diff() {
    let (root, ioc, original, storage, backup_id) = project_with_backup("rollback-union");
    journal_for(&storage, &ioc, &backup_id, &["Mcu.Name"], 1_767_225_600);
    modify_ioc(&ioc, &[("Mcu.Name", "STM32G474RETx")]);
    let services = services(&root);

    let json = rollback(&services, &ioc, Some(&backup_id), None);
    assert_eq!(json["code"], json!("OK"), "{json}");
    assert_eq!(json["details"]["journal_id"], json!(null));
    assert_eq!(std::fs::read(&ioc).unwrap(), original);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn untrusted_journal_is_excluded_and_disclosed_in_notes() {
    let (root, ioc, original, storage, backup_id) = project_with_backup("rollback-skip");
    // Valid journal for a different backup id: it cannot explain our changes.
    journal_for(&storage, &ioc, "0123456789ab", &["Mcu.Name"], 1_767_225_600);
    modify_ioc(&ioc, &[("Mcu.Name", "STM32G474RETx")]);
    let services = services(&root);

    let json = rollback(&services, &ioc, Some(&backup_id), None);
    assert_eq!(json["code"], json!("E_CONF_ROLLBACK_DIVERGED"), "{json}");
    let notes: Vec<&str> = json["notes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|value| value.as_str().unwrap())
        .collect();
    assert!(
        notes.iter().any(|note| note.contains("1 条 journal")),
        "excluded journals must be disclosed: {notes:?}"
    );
    assert_ne!(std::fs::read(&ioc).unwrap(), original);
    let _ = std::fs::remove_dir_all(&root);
}

// --------------------------------------------------------------------------- per-target scope

/// 同一 `.iocmcp/` 下的两个 `.ioc`：`b.ioc` 的 journal 不得授权 `a.ioc` 的改动。
#[test]
fn other_target_journal_does_not_authorise_this_file() {
    let root = support::temp_project("rollback-shared-workdir");
    let a = root.join("a.ioc");
    let b = root.join("b.ioc");
    let original_a = support::write_canonical_ioc(&a);
    let original_b = support::write_canonical_ioc(&b);
    let workdir = ioc_txn::backup::workdir_for(&a).expect("workdir");
    let storage = workdir.join(ioc_txn::backup::BACKUP_DIR_NAME);
    let backup_a =
        backup_source(&a, &original_a, &sha(&original_a), &workdir, 1_767_225_600).expect("backup a");
    let backup_b =
        backup_source(&b, &original_b, &sha(&original_b), &workdir, 1_767_225_600).expect("backup b");
    let backup_id_a = backup_id_of(&std::fs::read(&backup_a.path).unwrap());
    let backup_id_b = backup_id_of(&std::fs::read(&backup_b.path).unwrap());
    // Only b.ioc has a journal, and it explains Mcu.Name.
    let journal_b = journal_for(&storage, &b, &backup_id_b, &["Mcu.Name"], 1_767_225_600);

    // Third-party edit on a.ioc, on the very key b's journal "explains".
    modify_ioc(&a, &[("Mcu.Name", "STM32G474RETx")]);
    modify_ioc(&b, &[("Mcu.Name", "STM32H743ZITx")]);
    let changed_a = std::fs::read(&a).unwrap();
    let services = services(&root);

    let refused = rollback(&services, &a, Some(&backup_id_a), None);
    assert_eq!(refused["code"], json!("E_CONF_ROLLBACK_DIVERGED"), "{refused}");
    assert_eq!(refused["details"]["reason"], json!("no_trustworthy_journal"));
    assert_eq!(refused["details"]["other_target_journals"], json!(1));
    assert_eq!(refused["details"]["matched_journals"], json!(0));
    assert_eq!(refused["details"]["diverged_keys"], json!(["Mcu.Name"]));
    assert_eq!(std::fs::read(&a).unwrap(), changed_a, "a.ioc must be untouched");

    // Pointing b's journal at a.ioc is refused by the path binding.
    let cross = rollback(&services, &a, None, Some(&journal_b));
    assert_eq!(cross["code"], json!("E_CONF_ROLLBACK_DIVERGED"), "{cross}");
    assert_eq!(cross["details"]["reason"], json!("journal_path_mismatch"));
    assert_eq!(std::fs::read(&a).unwrap(), changed_a);

    // The filter is not over-broad: b.ioc's own journal still restores b.ioc.
    let restored_b = rollback(&services, &b, None, Some(&journal_b));
    assert_eq!(restored_b["code"], json!("OK"), "{restored_b}");
    assert_eq!(std::fs::read(&b).unwrap(), original_b);
    let _ = std::fs::remove_dir_all(&root);
}

// --------------------------------------------------------------------------- readback seam

struct FakeReadback(Vec<u8>);

impl Readback for FakeReadback {
    fn read(&self, _target: &Path) -> Result<Vec<u8>, String> {
        Ok(self.0.clone())
    }
}

/// 替换成功但回读不一致 ⇒ `E_CONF_NOT_CONVERGED`（committed/retry_safe 明确），
/// 且目标只被替换一次、不被再次重试或清理。
#[test]
fn readback_mismatch_is_not_converged_and_never_retried() {
    let (root, ioc, original, storage, backup_id) = project_with_backup("rollback-readback");
    let journal_id = journal_for(&storage, &ioc, &backup_id, &["Mcu.Name"], 1_767_225_600);
    modify_ioc(&ioc, &[("Mcu.Name", "STM32G474RETx")]);
    let services = services(&root);
    let args = json!({"ioc_path": posix(&ioc), "journal_id": journal_id});
    let entries_before = std::fs::read_dir(&root).unwrap().count();

    // The fake readback reports bytes that can never match the backup sha.
    let fake = FakeReadback(b"tampered-readback".to_vec());
    let json = rollback_ioc_with(&services, &args, &fake).to_json();
    assert_eq!(json.as_object().unwrap().len(), 16, "{json}");
    assert_eq!(json["ok"], json!(false));
    assert_eq!(json["code"], json!("E_CONF_NOT_CONVERGED"), "{json}");
    assert_eq!(json["needs_human"], json!(true));
    assert_eq!(json["retryable"], json!(false));
    assert_eq!(json["launches"], json!(0));
    assert_eq!(json["details"]["status"], json!("committed_unconfirmed"));
    assert_eq!(json["details"]["committed"], json!(true));
    assert_eq!(json["details"]["retry_safe"], json!(false));
    assert_eq!(json["details"]["backup_id"], json!(backup_id));
    assert_eq!(json["details"]["backup_sha256"], json!(sha(&original)));
    assert_eq!(
        json["details"]["restored_sha256"],
        json!(sha(b"tampered-readback"))
    );
    // The production replace really ran exactly once (target == backup bytes),
    // it was not rolled back again and no temp/cleanup happened.
    assert_eq!(std::fs::read(&ioc).unwrap(), original);
    assert_eq!(std::fs::read_dir(&root).unwrap().count(), entries_before);
    let _ = std::fs::remove_dir_all(&root);
}

// --------------------------------------------------------------------------- trust wording

/// journal 的可信度是「一致性」而非「防伪造」：成功/幂等信封必须显式声明。
#[test]
fn envelopes_state_journal_trust_is_consistency_only() {
    let (root, ioc, _original, storage, backup_id) = project_with_backup("rollback-trust");
    let journal_id = journal_for(&storage, &ioc, &backup_id, &["Mcu.Name"], 1_767_225_600);
    modify_ioc(&ioc, &[("Mcu.Name", "STM32G474RETx")]);
    let services = services(&root);

    let success = rollback(&services, &ioc, None, Some(&journal_id));
    assert_eq!(success["code"], json!("OK"), "{success}");
    assert_eq!(success["details"]["journal_trust"], json!(JOURNAL_TRUST));
    let notes: Vec<&str> = success["notes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|value| value.as_str().unwrap())
        .collect();
    assert!(
        notes.iter().any(|note| note.contains("journal_trust=consistency_only")),
        "{notes:?}"
    );
    assert!(
        notes.iter().any(|note| note.contains(".iocmcp")),
        "the security boundary must be named: {notes:?}"
    );

    let noop = rollback(&services, &ioc, None, Some(&journal_id));
    assert_eq!(noop["code"], json!("OK_NOOP"), "{noop}");
    assert_eq!(noop["details"]["journal_trust"], json!(JOURNAL_TRUST));
    let _ = std::fs::remove_dir_all(&root);
}

// --------------------------------------------------------------------------- guards

#[test]
fn rollback_is_behind_the_write_gate() {
    let (root, ioc, _original, _storage, backup_id) = project_with_backup("rollback-gate");
    let mut services = services(&root);
    services.write_tools_enabled = false;
    let before = support::snapshot(&root);
    let json = rollback(&services, &ioc, Some(&backup_id), None);
    assert_eq!(json["code"], json!("E_ENV_MISSING"), "{json}");
    assert_eq!(json["launches"], json!(0));
    assert_eq!(support::snapshot(&root), before);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn s2_write_scope_is_refused_before_creating_anything() {
    let root = support::temp_project("rollback-s2");
    let project = root.join("st").join("stm32cubemx").join("proj");
    std::fs::create_dir_all(&project).unwrap();
    let ioc = project.join("a.ioc");
    support::write_canonical_ioc(&ioc);
    // The allowed root covers the S2 tree so the *read* direction passes; only the
    // write direction must refuse.
    let services = Services::offline(vec![root.clone()]);
    let before = support::snapshot(&root);
    let json = rollback(&services, &ioc, Some("0123456789ab"), None);
    assert_eq!(json["code"], json!("E_PATH_FORBIDDEN"), "{json}");
    assert!(
        json["message"].as_str().unwrap().contains("S2"),
        "must name S2: {}",
        json["message"]
    );
    assert!(!project.join(".iocmcp").exists(), "S2 refusal must not create the workdir");
    assert_eq!(support::snapshot(&root), before);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn rollback_leaves_sibling_files_and_foreign_backups_alone() {
    let (root, ioc, original, storage, backup_id) = project_with_backup("rollback-scope");
    let journal_id = journal_for(&storage, &ioc, &backup_id, &["Mcu.Name"], 1_767_225_600);
    let sibling = root.join("not-an-ioc.txt");
    std::fs::write(&sibling, b"sibling").unwrap();
    let other = root.join("b.ioc");
    std::fs::write(&other, b"#h\r\nMcu.Name=OTHER\r\n").unwrap();
    modify_ioc(&ioc, &[("Mcu.Name", "STM32G474RETx")]);
    let other_before = std::fs::read(&other).unwrap();
    let services = services(&root);

    let json = rollback(&services, &ioc, None, Some(&journal_id));
    assert_eq!(json["code"], json!("OK"), "{json}");
    assert_eq!(std::fs::read(&ioc).unwrap(), original);
    assert_eq!(std::fs::read(&sibling).unwrap(), b"sibling");
    assert_eq!(std::fs::read(&other).unwrap(), other_before);
    let _ = std::fs::remove_dir_all(&root);
}

#[cfg(windows)]
#[test]
fn atomic_replace_failure_keeps_target_and_backup_bytes() {
    // Hold the target open without FILE_SHARE_DELETE so the rename is refused;
    // the failure must leave both the target and the backup intact.
    let (root, ioc, original, storage, backup_id) = project_with_backup("rollback-locked");
    let journal_id = journal_for(&storage, &ioc, &backup_id, &["Mcu.Name"], 1_767_225_600);
    modify_ioc(&ioc, &[("Mcu.Name", "STM32G474RETx")]);
    let changed = std::fs::read(&ioc).unwrap();
    let services = services(&root);

    use std::os::windows::fs::OpenOptionsExt;
    const FILE_SHARE_READ: u32 = 0x1;
    let _handle = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .open(&ioc)
        .expect("hold the target open");

    let json = rollback(&services, &ioc, None, Some(&journal_id));
    assert_eq!(json["ok"], json!(false), "{json}");
    assert!(
        matches!(
            json["code"].as_str(),
            Some("E_PATH_FORBIDDEN") | Some("E_PATH_NOT_FOUND")
        ),
        "{json}"
    );
    assert_eq!(json["details"]["stage"], json!("atomic_replace"));
    // NTFS measured: a handle without FILE_SHARE_DELETE makes
    // MoveFileExW(REPLACE_EXISTING) fail with 5 (ERROR_ACCESS_DENIED); the probe
    // also records 32 (ERROR_SHARING_VIOLATION) for ReplaceFileW, hence both are
    // accepted here and both map to E_PATH_FORBIDDEN.
    assert!(
        matches!(json["details"]["raw_os_error"].as_i64(), Some(5) | Some(32)),
        "{json}"
    );
    assert_eq!(std::fs::read(&ioc).unwrap(), changed, "target bytes must be untouched");
    assert_eq!(
        std::fs::read(
            storage
                .join(std::fs::read_dir(&storage)
                    .unwrap()
                    .filter_map(|entry| entry.ok().map(|entry| entry.path()))
                    .find(|path| path.extension().and_then(|ext| ext.to_str()) == Some("ioc"))
                    .expect("backup file"))
        )
        .unwrap(),
        original,
        "the backup must survive a failed replace"
    );
    let _ = std::fs::remove_dir_all(&root);
}
