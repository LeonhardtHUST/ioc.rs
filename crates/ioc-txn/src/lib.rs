//! `ioc-txn` —— 写盘事务能力（B5 / R5，FR-P0-12 / C5 / C6）。
//!
//! `addr` provides pure identifiers: plan hashes sorted compact JSON (12 hex),
//! receipt hashes original bytes and NUL-separated controlled versions (64 hex),
//! journal names use an explicit UTC date and a read-only directory snapshot.
//! Locks, allocation and filesystem writes belong to the transaction layer.

pub mod addr;
pub mod atomic;
pub mod backup;
pub mod edit;
pub mod journal;
pub mod lock;
pub mod plan;
pub mod plan_store;
pub mod plan_store_write;
pub mod receipt;

pub use atomic::{AtomicError, atomic_replace, publish_no_clobber, write_atomic_no_clobber};
pub use backup::{ArtifactError, Backup, ReceiptWrite, backup_id_of, find_backup_by_id};
pub use journal::{
    JOURNAL_FIELDS, JournalChange, JournalError, JournalId, JournalRecord, JournalScan, JournalWrite,
    STATUS_APPLIED, read_journal, same_in_path, scan_journals, scan_journals_for, write_journal,
};
pub use receipt::{Receipt, ReceiptError, ReceiptStore, SelfcheckItem, SelfcheckReport};
