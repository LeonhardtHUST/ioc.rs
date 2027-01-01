use super::*;

fn image(value: &str) -> Vec<u8> {
    let mut file = IocFile::new();
    file.insert("TIM6.Prescaler".into(), value.into());
    file.insert("TIM6.Period".into(), "300".into());
    file.to_bytes()
}

#[test]
fn validation_refuses_noop_extra_edit_removed_key_or_noncanonical_input() {
    let old = image("100");
    let new = image("200");
    assert!(VerifiedEdit::new(old.clone(), new.clone(), "TIM6.Prescaler").is_ok());
    assert!(VerifiedEdit::new(old.clone(), old.clone(), "TIM6.Prescaler").is_err());
    assert!(VerifiedEdit::new(old.clone(), new.clone(), "TIM6.Period").is_err());
    let mut other = IocFile::parse(&new, Parser::Strict).unwrap();
    other.insert("TIM6.Period".into(), "23".into());
    assert!(VerifiedEdit::new(old.clone(), other.to_bytes(), "TIM6.Prescaler").is_err());
    let mut missing = IocFile::new();
    missing.insert("TIM6.Prescaler".into(), "200".into());
    assert!(VerifiedEdit::new(old.clone(), missing.to_bytes(), "TIM6.Prescaler").is_err());
    let text = String::from_utf8(new.clone())
        .unwrap()
        .replace("\r\n", "\n");
    assert!(VerifiedEdit::new(old.clone(), text.into_bytes(), "TIM6.Prescaler").is_err());
    let mut with_bom = b"\xef\xbb\xbf".to_vec();
    with_bom.extend(new);
    assert!(VerifiedEdit::new(old, with_bom, "TIM6.Prescaler").is_err());
}

#[cfg(all(windows, target_arch = "x86_64"))]
mod native {
    use super::*;
    use crate::journal::read_journal;
    use crate::lock::{ReleaseOutcome, acquire_lock};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

    const NOW: u64 = 1_767_225_600;
    static SEQ: AtomicU64 = AtomicU64::new(0);

    fn acquire(root: &Path) -> LockGuard {
        acquire_lock(
            root,
            Duration::ZERO,
            Instant::now() + Duration::from_secs(5),
        )
        .unwrap()
    }
    fn fixture() -> (PathBuf, VerifiedEdit) {
        let root = std::env::temp_dir().join(format!(
            "iocrs-edit-{}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&root).unwrap();
        let edit = VerifiedEdit::new(image("100"), image("200"), "TIM6.Prescaler").unwrap();
        fs::write(root.join("a.ioc"), &edit.before).unwrap();
        (root, edit)
    }
    fn release(guard: LockGuard) {
        assert_eq!(guard.release().unwrap(), ReleaseOutcome::Removed);
    }
    fn stored_pending(scope: &Scope<'_>) -> (Pending, JournalRecord, PathBuf) {
        let pending: Pending = serde_json::from_slice(&fs::read(scope.marker()).unwrap()).unwrap();
        let record = JournalRecord::from_json(&pending.journal).unwrap();
        let leaf = scope
            .storage
            .join(format!("{}.json", record.journal_id.as_str()));
        (pending, record, leaf)
    }

    #[test]
    fn pending_assessment_is_read_only_and_recovery_uses_current_evidence() {
        use std::collections::BTreeMap;
        type Snapshot = BTreeMap<PathBuf, (Option<Vec<u8>>, SystemTime)>;
        fn visit(root: &Path, path: &Path, evidence: &mut Snapshot) {
            let metadata = fs::symlink_metadata(path).unwrap();
            assert!(metadata.is_dir() || metadata.is_file());
            evidence.insert(
                path.strip_prefix(root).unwrap().to_owned(),
                (
                    metadata.is_file().then(|| fs::read(path).unwrap()),
                    metadata.modified().unwrap(),
                ),
            );
            if metadata.is_dir() {
                for item in fs::read_dir(path).unwrap() {
                    visit(root, &item.unwrap().path(), evidence);
                }
            }
        }

        let (root, edit) = fixture();
        let target = root.join("a.ioc");
        let guard = acquire(&root);
        let scope = Scope::new(&guard, &target).unwrap();
        let snapshot = || {
            let mut evidence = Snapshot::new();
            visit(&root, &root, &mut evidence);
            evidence
        };
        let read_only = || {
            let before = snapshot();
            let observed = scope.assess_pending().map(|m| m.map(|p| p.state));
            assert_eq!(snapshot(), before, "assessment must not change the tree");
            observed
        };
        assert_eq!(read_only().unwrap(), None);
        let (journal, _) = scope.prepare(&edit, NOW).unwrap();
        let (_, record, _) = stored_pending(&scope);
        assert_eq!(
            read_only().unwrap(),
            Some(PendingState::BeforeWithoutJournal)
        );
        atomic_replace(&target, &edit.after).unwrap();
        assert_eq!(read_only().unwrap(), Some(PendingState::AfterNeedsJournal));
        assert!(!journal.exists());
        write_atomic_no_clobber(&journal, &record.encode().unwrap()).unwrap();
        assert_eq!(read_only().unwrap(), Some(PendingState::AfterWithJournal));
        assert!(scope.marker().exists());
        fs::write(&journal, b"not the inspected journal").unwrap();
        assert!(matches!(
            read_only(),
            Err(EditError::Diverged("final journal conflict"))
        ));
        let fault = snapshot();
        assert!(matches!(
            recover(&guard, &target),
            Err(EditError::Diverged("final journal conflict"))
        ));
        assert_eq!(
            snapshot(),
            fault,
            "an earlier good observation must not authorize recovery"
        );
        release(guard);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn does_not_publish_after_target_returns_to_before_image() {
        reject_changed_evidence_before_publish("source");
    }

    #[test]
    fn does_not_publish_after_pending_record_changes() {
        reject_changed_evidence_before_publish("marker");
    }

    #[test]
    fn does_not_publish_after_backup_changes() {
        reject_changed_evidence_before_publish("backup");
    }

    #[test]
    fn late_journal_occupancy_is_preserved_without_confirmation() {
        let (root, edit) = fixture();
        let target = root.join("a.ioc");
        let guard = acquire(&root);
        let scope = Scope::new(&guard, &target).unwrap();
        let (journal, marker) = scope.prepare(&edit, NOW).unwrap();
        atomic_replace(&target, &edit.after).unwrap();
        let existing = b"late conflicting journal";
        let result = scope.settle_observed(
            || write_atomic_no_clobber(&journal, existing).unwrap(),
            || panic!("late conflict must not be confirmed"),
        );
        assert!(matches!(
            result,
            Err(EditError::Diverged("journal changed during settlement"))
        ));
        assert_eq!(fs::read(&journal).unwrap(), existing);
        assert_eq!(fs::read(scope.marker()).unwrap(), marker);
        assert_eq!(fs::read(target).unwrap(), edit.after);
        release(guard);
        fs::remove_dir_all(root).unwrap();
    }

    fn reject_changed_evidence_before_publish(case: &str) {
        let (root, edit) = fixture();
        let target = root.join("a.ioc");
        let guard = acquire(&root);
        let scope = Scope::new(&guard, &target).unwrap();
        let (journal, _) = scope.prepare(&edit, NOW).unwrap();
        let (_, record, _) = stored_pending(&scope);
        let marker = scope.marker();
        let backup = find_backup_by_id(&scope.storage, &record.backup_id)
            .unwrap()
            .unwrap();
        atomic_replace(&target, &edit.after).unwrap();
        let evidence = || {
            [
                fs::read(&target).unwrap(),
                fs::read(&marker).unwrap(),
                fs::read(&backup).unwrap(),
            ]
        };
        let mut fault = None;
        let result = scope.settle_observed(
            || {
                assert!(!journal.exists());
                match case {
                    "source" => fs::write(&target, &edit.before).unwrap(),
                    "marker" => fs::write(&marker, b"unreadable transaction evidence").unwrap(),
                    "backup" => fs::write(&backup, image("300")).unwrap(),
                    _ => unreachable!(),
                }
                fault = Some(evidence());
            },
            || {},
        );
        assert!(
            matches!(result, Err(EditError::Diverged(_))),
            "{case}: {result:?}"
        );
        assert_eq!(evidence(), fault.unwrap());
        assert!(
            !journal.exists(),
            "{case}: stale evidence published a final journal"
        );
        release(guard);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn commit_replaces_bytes_and_confirms_the_actual_journal_and_backup() {
        let (root, edit) = fixture();
        let target = root.join("a.ioc");
        let guard = acquire(&root);
        let id = commit(&guard, &target, &edit, NOW).unwrap();
        let scope = Scope::new(&guard, &target).unwrap();
        let record = read_journal(&scope.storage, &id).unwrap();
        assert_eq!(record.in_path, scope.path_text);
        assert_eq!(record.out_path, scope.path_text);
        assert_eq!(record.changes, edit.changes);
        assert_eq!(
            scope.backup(&record, &sha256_hex(&edit.before)).unwrap(),
            edit.before
        );
        assert_eq!(fs::read(&target).unwrap(), edit.after);
        assert!(!pending_exists(&scope.workdir).unwrap());
        assert_eq!(recover(&guard, &target).unwrap(), Recovery::NoPending);
        release(guard);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn recovery_never_replays_a_prepared_but_unapplied_edit() {
        let (root, edit) = fixture();
        let target = root.join("a.ioc");
        let guard = acquire(&root);
        let scope = Scope::new(&guard, &target).unwrap();
        scope.prepare(&edit, NOW).unwrap();
        let (_, _, final_path) = stored_pending(&scope);
        assert!(matches!(
            commit(&guard, &target, &edit, NOW),
            Err(EditError::Pending)
        ));
        release(guard);
        let next = acquire(&root);
        assert_eq!(recover(&next, &target).unwrap(), Recovery::BeforeUnchanged);
        assert_eq!(fs::read(&target).unwrap(), edit.before);
        assert!(!final_path.exists());
        assert_eq!(recover(&next, &target).unwrap(), Recovery::NoPending);
        release(next);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn real_win32_replace_failure_keeps_before_and_pending_until_reconciliation() {
        use std::os::windows::fs::OpenOptionsExt;

        let (root, edit) = fixture();
        let target = root.join("a.ioc");
        let guard = acquire(&root);
        let reader = fs::OpenOptions::new()
            .read(true)
            .share_mode(3)
            .open(&target)
            .unwrap();
        let Err(EditError::Atomic(error)) = commit(&guard, &target, &edit, NOW) else {
            panic!("replacement did not fail on real delete-share denial");
        };
        assert!(matches!(error.raw_os_error(), Some(5 | 32 | 33)));
        let scope = Scope::new(&guard, &target).unwrap();
        let (_, _, leaf) = stored_pending(&scope);
        assert!(!leaf.exists());
        assert_eq!(fs::read(&target).unwrap(), edit.before);
        drop(reader);
        assert_eq!(recover(&guard, &target).unwrap(), Recovery::BeforeUnchanged);
        assert!(!scope.marker().exists());
        assert!(!leaf.exists());
        assert_eq!(fs::read(&target).unwrap(), edit.before);
        release(guard);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn recovery_confirms_the_same_id_before_or_after_final_publication() {
        for journal_already_present in [false, true] {
            let (root, edit) = fixture();
            let target = root.join("a.ioc");
            let guard = acquire(&root);
            let scope = Scope::new(&guard, &target).unwrap();
            scope.prepare(&edit, NOW).unwrap();
            let (_, record, leaf) = stored_pending(&scope);
            atomic_replace(&target, &edit.after).unwrap();
            if journal_already_present {
                write_atomic_no_clobber(&leaf, &record.encode().unwrap()).unwrap();
            }
            release(guard);
            let next = acquire(&root);
            assert_eq!(
                recover(&next, &target).unwrap(),
                Recovery::JournalConfirmed(record.journal_id.clone())
            );
            assert_eq!(fs::read(&leaf).unwrap(), record.encode().unwrap());
            assert_eq!(fs::read(&target).unwrap(), edit.after);
            assert_eq!(recover(&next, &target).unwrap(), Recovery::NoPending);
            release(next);
            fs::remove_dir_all(root).unwrap();
        }
    }

    #[test]
    fn cleanup_preserves_pending_when_a_confirmed_journal_disappears() {
        cleanup_artifact_fault("missing_journal");
    }

    #[test]
    fn cleanup_preserves_pending_when_a_confirmed_journal_changes() {
        cleanup_artifact_fault("changed_journal");
    }

    #[test]
    fn cleanup_preserves_pending_when_the_backup_changes() {
        cleanup_artifact_fault("changed_backup");
    }

    fn cleanup_artifact_fault(scenario: &str) {
        let (root, edit) = fixture();
        let target = root.join("a.ioc");
        let guard = acquire(&root);
        let scope = Scope::new(&guard, &target).unwrap();
        let (journal, raw_pending) = scope.prepare(&edit, NOW).unwrap();
        let (_, record, _) = stored_pending(&scope);
        let backup = find_backup_by_id(&scope.storage, &record.backup_id)
            .unwrap()
            .unwrap();
        let expected_journal = record.encode().unwrap();
        atomic_replace(&target, &edit.after).unwrap();
        let result = scope.settle(|| {
            // Simulate an artifact fault only after a real journal has
            // been published and read back in this isolated test case.
            assert_eq!(fs::read(&journal).unwrap(), expected_journal);
            match scenario {
                "missing_journal" => fs::remove_file(&journal).unwrap(),
                "changed_journal" => fs::write(&journal, b"record changed").unwrap(),
                "changed_backup" => fs::write(&backup, image("300")).unwrap(),
                _ => unreachable!(),
            }
        });
        assert!(
            matches!(result, Err(EditError::Diverged(_))),
            "{scenario}: {result:?}"
        );
        assert_eq!(fs::read(scope.marker()).unwrap(), raw_pending);
        assert_eq!(fs::read(&target).unwrap(), edit.after);
        match scenario {
            "missing_journal" => assert!(!journal.exists()),
            "changed_journal" => assert_eq!(fs::read(&journal).unwrap(), b"record changed"),
            "changed_backup" => assert_eq!(fs::read(&backup).unwrap(), image("300")),
            _ => unreachable!(),
        }
        // Explicit fixture repair; the product neither overwrites a
        // conflicting record nor replays the edit to make recovery work.
        if scenario == "changed_journal" {
            fs::write(&journal, &expected_journal).unwrap();
        } else if scenario == "changed_backup" {
            fs::write(&backup, &edit.before).unwrap();
        }
        assert_eq!(
            recover(&guard, &target).unwrap(),
            Recovery::JournalConfirmed(record.journal_id)
        );
        assert_eq!(fs::read(&journal).unwrap(), expected_journal);
        assert_eq!(fs::read(&target).unwrap(), edit.after);
        assert_eq!(recover(&guard, &target).unwrap(), Recovery::NoPending);
        release(guard);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn conflicting_evidence_is_preserved_and_no_target_is_replaced() {
        for scenario in [
            "third",
            "wrong_journal",
            "journal_before",
            "wrong_backup",
            "wrong_marker",
        ] {
            let (root, edit) = fixture();
            let target = root.join("a.ioc");
            let guard = acquire(&root);
            let scope = Scope::new(&guard, &target).unwrap();
            scope.prepare(&edit, NOW).unwrap();
            let (mut pending, record, leaf) = stored_pending(&scope);
            match scenario {
                "third" => fs::write(&target, image("300")).unwrap(),
                "wrong_journal" => {
                    atomic_replace(&target, &edit.after).unwrap();
                    fs::write(&leaf, b"foreign journal").unwrap();
                }
                "journal_before" => fs::write(&leaf, record.encode().unwrap()).unwrap(),
                "wrong_backup" => {
                    let p = find_backup_by_id(&scope.storage, &record.backup_id)
                        .unwrap()
                        .unwrap();
                    fs::write(p, image("300")).unwrap();
                }
                "wrong_marker" => {
                    pending.after_sha256 = sha256_hex(&image("300"));
                    fs::write(scope.marker(), serde_json::to_vec(&pending).unwrap()).unwrap();
                }
                _ => unreachable!(),
            }
            let expected = (
                fs::read(&target).unwrap(),
                fs::read(scope.marker()).unwrap(),
                fs::read(&leaf).ok(),
            );
            assert!(recover(&guard, &target).is_err(), "{scenario}");
            assert_eq!(
                (
                    fs::read(&target).unwrap(),
                    fs::read(scope.marker()).unwrap(),
                    fs::read(&leaf).ok()
                ),
                expected,
                "{scenario}"
            );
            release(guard);
            fs::remove_dir_all(root).unwrap();
        }
    }

    #[test]
    fn occupied_case_alias_and_exhausted_id_refuse_before_replacement() {
        for name in [
            "J-20260101-0001.JSON",
            "j-20260101-4294967295.json",
            "20260101T000000Z-4294967295-a.ioc",
        ] {
            let (root, edit) = fixture();
            let target = root.join("a.ioc");
            let guard = acquire(&root);
            let scope = Scope::new(&guard, &target).unwrap();
            fs::create_dir(&scope.storage).unwrap();
            let path = scope.storage.join(name);
            fs::write(&path, b"existing immutable record").unwrap();
            assert!(commit(&guard, &target, &edit, NOW).is_err());
            assert_eq!(fs::read(&path).unwrap(), b"existing immutable record");
            assert_eq!(fs::read(&target).unwrap(), edit.before);
            assert!(!scope.marker().exists());
            release(guard);
            fs::remove_dir_all(root).unwrap();
        }
    }

    #[test]
    fn duplicate_nested_fields_cannot_be_folded_into_valid_pending() {
        let (root, edit) = fixture();
        let target = root.join("a.ioc");
        let guard = acquire(&root);
        let scope = Scope::new(&guard, &target).unwrap();
        let (journal, pending) = scope.prepare(&edit, NOW).unwrap();
        let bad = String::from_utf8(pending)
            .unwrap()
            .replace("\"after\":\"200\"", "\"after\":\"wrong\",\"after\":\"200\"");
        assert!(bad.contains("wrong"));
        fs::write(scope.marker(), bad.as_bytes()).unwrap();
        atomic_replace(&target, &edit.after).unwrap();
        assert!(matches!(
            recover(&guard, &target),
            Err(EditError::Diverged("pending record is not canonical"))
        ));
        assert_eq!(fs::read(scope.marker()).unwrap(), bad.as_bytes());
        assert!(!journal.exists());
        assert_eq!(fs::read(&target).unwrap(), edit.after);
        release(guard);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn missing_ownership_or_wrong_project_cannot_prepare() {
        let (root, edit) = fixture();
        let (other, _) = fixture();
        let guard = acquire(&root);
        let target = root.join("a.ioc");
        assert!(matches!(
            commit(&guard, &other.join("a.ioc"), &edit, NOW),
            Err(EditError::Lock(_))
        ));
        fs::write(guard.path(), b"{\"token\":\"different\"}").unwrap();
        assert!(matches!(
            commit(&guard, &target, &edit, NOW),
            Err(EditError::Lock(_))
        ));
        assert!(!root.join(".iocmcp").join(PENDING_NAME).exists());
        assert!(!root.join(".iocmcp").join(BACKUP_DIR_NAME).exists());
        assert_eq!(fs::read(target).unwrap(), edit.before);
        assert_eq!(guard.release().unwrap(), ReleaseOutcome::NotOwned);
        fs::remove_dir_all(root).unwrap();
        fs::remove_dir_all(other).unwrap();
    }
}
