//! The usage log: one record per request, ids and counts only, never content.
//!
//! Records are kept in memory (newest last, capped) and appended to `usage.jsonl` in the data
//! folder; each receipt and its check steps go to `receipts/<request id>.json` (hashes and
//! signatures only). Session totals reset when the app starts.

use std::collections::VecDeque;
use std::io::Write;
use std::path::PathBuf;
use std::sync::Mutex;

use serde_json::Value;

use crate::types::{SessionTotals, UsageRecord};

const KEEP: usize = 5000;

#[derive(Debug)]
pub struct UsageLog {
    file: PathBuf,
    receipts_dir: PathBuf,
    /// Write records and receipts to disk. Off in reseller mode: one file line and one receipt
    /// file per request would grow without end on a server; counts stay in memory and the logs.
    persist: bool,
    inner: Mutex<Inner>,
}

#[derive(Debug, Default)]
struct Inner {
    records: VecDeque<UsageRecord>,
    session: SessionTotals,
}

pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or_default()
}

impl UsageLog {
    pub fn open(data_dir: &std::path::Path) -> Self {
        let file = data_dir.join("usage.jsonl");
        let receipts_dir = data_dir.join("receipts");
        let mut records = VecDeque::new();
        if let Ok(text) = std::fs::read_to_string(&file) {
            for line in text.lines() {
                if let Ok(r) = serde_json::from_str::<UsageRecord>(line) {
                    records.push_back(r);
                    if records.len() > KEEP {
                        records.pop_front();
                    }
                }
            }
        }
        let session = SessionTotals {
            since_ms: now_ms(),
            ..Default::default()
        };
        Self {
            file,
            receipts_dir,
            persist: true,
            inner: Mutex::new(Inner { records, session }),
        }
    }

    /// A log that writes nothing to disk (reseller mode): the newest records and the session
    /// totals live in memory only; receipts are not kept (each answer carries its receipt id,
    /// and a whole answer its receipt, to the caller).
    pub fn in_memory() -> Self {
        Self {
            file: PathBuf::new(),
            receipts_dir: PathBuf::new(),
            persist: false,
            inner: Mutex::new(Inner {
                records: VecDeque::new(),
                session: SessionTotals {
                    since_ms: now_ms(),
                    ..Default::default()
                },
            }),
        }
    }

    pub fn record(&self, r: UsageRecord) {
        if self.persist
            && let Ok(mut f) = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&self.file)
            && let Ok(line) = serde_json::to_string(&r)
        {
            let _ = writeln!(f, "{line}");
        }
        let Ok(mut inner) = self.inner.lock() else {
            return;
        };
        let s = &mut inner.session;
        s.requests += 1;
        s.prompt_tokens += r.prompt_tokens;
        s.completion_tokens += r.completion_tokens;
        if r.status != "ok" {
            s.errors += 1;
        }
        inner.records.push_back(r);
        if inner.records.len() > KEEP {
            inner.records.pop_front();
        }
    }

    /// Keeps a request's receipt as the box signed it, for the detail panel (never checked here).
    pub fn keep_receipt(&self, id: &str, receipt: &Value) {
        if !self.persist {
            return;
        }
        if !id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        {
            return;
        }
        let _ = std::fs::create_dir_all(&self.receipts_dir);
        let body = serde_json::json!({ "receipt": receipt });
        let _ = std::fs::write(
            self.receipts_dir.join(format!("{id}.json")),
            body.to_string(),
        );
    }

    pub fn receipt(&self, id: &str) -> Option<Value> {
        if !self.persist {
            return None;
        }
        if !id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        {
            return None;
        }
        let text = std::fs::read_to_string(self.receipts_dir.join(format!("{id}.json"))).ok()?;
        serde_json::from_str(&text).ok()
    }

    /// Newest first.
    pub fn list(&self, limit: usize, before_ms: Option<u64>) -> Vec<UsageRecord> {
        let Ok(inner) = self.inner.lock() else {
            return vec![];
        };
        inner
            .records
            .iter()
            .rev()
            .filter(|r| before_ms.is_none_or(|b| r.at_ms < b))
            .take(limit)
            .cloned()
            .collect()
    }

    pub fn session(&self) -> SessionTotals {
        self.inner
            .lock()
            .map(|i| i.session.clone())
            .unwrap_or_default()
    }

    pub fn clear(&self) -> std::io::Result<()> {
        if let Ok(mut inner) = self.inner.lock() {
            inner.records.clear();
        }
        if !self.persist {
            return Ok(());
        }
        let _ = std::fs::remove_dir_all(&self.receipts_dir);
        match std::fs::remove_file(&self.file) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        }
    }

    pub fn export(&self, path: &std::path::Path, format: &str) -> anyhow::Result<()> {
        if path.exists() {
            anyhow::bail!("{} already exists; choose another name", path.display());
        }
        let records: Vec<UsageRecord> = self.list(usize::MAX, None).into_iter().rev().collect();
        let body = match format {
            "json" => serde_json::to_vec_pretty(&records)?,
            _ => to_csv(&records).into_bytes(),
        };
        std::fs::write(path, body)?;
        Ok(())
    }
}

/// One CSV cell. A cell a spreadsheet would run as a formula (starting `= + - @`, tab or CR) gets
/// a leading `'` so it opens as text (OWASP CSV injection); `, " \n \r` are quoted.
fn csv_cell(text: &str) -> String {
    let text = if text.starts_with(['=', '+', '-', '@', '\t', '\r']) {
        format!("'{text}")
    } else {
        text.to_owned()
    };
    if text.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", text.replace('"', "\"\""))
    } else {
        text
    }
}

pub fn to_csv(records: &[UsageRecord]) -> String {
    let mut out = String::from(
        "id,time_ms,agent,model,box,stream,prompt_tokens,completion_tokens,latency_ms,status,error,trust,receipt_id\n",
    );
    for r in records {
        let row = [
            r.id.clone(),
            r.at_ms.to_string(),
            r.agent.clone(),
            r.model.clone(),
            r.box_id.clone(),
            r.stream.to_string(),
            r.prompt_tokens.to_string(),
            r.completion_tokens.to_string(),
            r.latency_ms.to_string(),
            r.status.clone(),
            r.error_code.clone().unwrap_or_default(),
            r.trust.clone().unwrap_or_default(),
            r.receipt_id.clone().unwrap_or_default(),
        ];
        out.push_str(
            &row.iter()
                .map(|c| csv_cell(c))
                .collect::<Vec<_>>()
                .join(","),
        );
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_in_memory_log_counts_but_writes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let cwd_files = std::fs::read_dir(dir.path()).unwrap().count();
        let log = UsageLog::in_memory();
        log.record(rec("req-1", 1));
        log.keep_receipt("req-1", &serde_json::json!({"receipt_id": "r"}));
        assert_eq!(log.session().requests, 1);
        assert_eq!(log.list(10, None).len(), 1);
        assert!(log.receipt("req-1").is_none(), "receipts are not kept");
        assert!(log.clear().is_ok());
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), cwd_files);
        assert!(!std::path::Path::new("usage.jsonl").exists());
        assert!(!std::path::Path::new("receipts").exists());
    }

    fn rec(id: &str, at: u64) -> UsageRecord {
        UsageRecord {
            id: id.into(),
            at_ms: at,
            agent: "default".into(),
            model: "m,1".into(),
            box_id: "box".into(),
            stream: false,
            prompt_tokens: 3,
            completion_tokens: 4,
            latency_ms: 10,
            status: "ok".into(),
            error_code: None,
            trust: None,
            receipt_id: None,
        }
    }

    #[test]
    fn a_cell_a_spreadsheet_would_run_as_a_formula_is_kept_as_text() {
        for (raw, cell) in [
            ("=HYPERLINK(\"x\")", "\"'=HYPERLINK(\"\"x\"\")\""),
            ("+1", "'+1"),
            ("-1", "'-1"),
            ("@SUM(A1)", "'@SUM(A1)"),
            ("\tagent", "'\tagent"),
            ("\ragent", "\"'\ragent\""),
            ("plain", "plain"),
            ("", ""),
        ] {
            assert_eq!(csv_cell(raw), cell, "{raw:?}");
        }
    }

    #[test]
    fn a_carriage_return_is_quoted() {
        assert_eq!(csv_cell("a\rb"), "\"a\rb\"");
    }

    #[test]
    fn the_csv_export_carries_each_rows_receipt_id() {
        let mut with = rec("a", 1);
        with.receipt_id = Some("rcpt-01".into());
        let csv = to_csv(&[with, rec("b", 2)]);
        let mut lines = csv.lines();
        assert!(lines.next().unwrap().ends_with(",trust,receipt_id"));
        assert!(lines.next().unwrap().ends_with(",rcpt-01"));
        assert!(
            lines.next().unwrap().ends_with(','),
            "no receipt id: an empty cell"
        );
    }

    #[test]
    fn records_persist_and_list_newest_first() {
        let dir = tempfile::tempdir().unwrap();
        let log = UsageLog::open(dir.path());
        log.record(rec("a", 1));
        log.record(rec("b", 2));
        assert_eq!(
            log.list(10, None)
                .iter()
                .map(|r| r.id.as_str())
                .collect::<Vec<_>>(),
            ["b", "a"]
        );
        assert_eq!(log.session().requests, 2);
        let again = UsageLog::open(dir.path());
        assert_eq!(again.list(10, None).len(), 2);
        assert_eq!(again.session().requests, 0, "session totals restart");
        let csv = to_csv(&again.list(10, None));
        assert!(csv.contains("\"m,1\""));
        let out = dir.path().join("x.csv");
        again.export(&out, "csv").unwrap();
        assert!(again.export(&out, "csv").is_err(), "never overwrites");
    }
}
