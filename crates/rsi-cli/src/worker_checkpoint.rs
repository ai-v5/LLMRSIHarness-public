//! Full history checks for Worker restart, separate from the lossy prompt summary.

use anyhow::{ensure, Context, Result};
use serde::Deserialize;
use serde_json::Value;
use std::fs::{File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::Path;
use std::time::SystemTime;

const MAX_RECORD: usize = 1024 * 1024;
const MAX_SCORE: u64 = 256 * 1024;

// Validate unneeded values without materializing large subtrees. Serde's
// IgnoredAny can skip a malformed number or an unpaired Unicode surrogate.
struct Checked;

impl<'de> Deserialize<'de> for Checked {
    fn deserialize<D: serde::Deserializer<'de>>(input: D) -> Result<Self, D::Error> {
        input.deserialize_any(Self)
    }
}

impl<'de> serde::de::Visitor<'de> for Checked {
    type Value = Self;

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a valid JSON value")
    }

    fn visit_unit<E>(self) -> Result<Self, E> {
        Ok(self)
    }
    fn visit_bool<E>(self, _: bool) -> Result<Self, E> {
        Ok(self)
    }
    fn visit_i64<E>(self, _: i64) -> Result<Self, E> {
        Ok(self)
    }
    fn visit_u64<E>(self, _: u64) -> Result<Self, E> {
        Ok(self)
    }
    fn visit_f64<E>(self, _: f64) -> Result<Self, E> {
        Ok(self)
    }
    fn visit_str<E>(self, _: &str) -> Result<Self, E> {
        Ok(self)
    }

    fn visit_seq<S: serde::de::SeqAccess<'de>>(self, mut input: S) -> Result<Self, S::Error> {
        while input.next_element::<Self>()?.is_some() {}
        Ok(self)
    }

    fn visit_map<M: serde::de::MapAccess<'de>>(self, mut input: M) -> Result<Self, M::Error> {
        while input.next_entry::<Self, Self>()?.is_some() {}
        Ok(self)
    }
}

struct SelfReport;

struct Score(Value);

impl<'de> Deserialize<'de> for Score {
    fn deserialize<D: serde::Deserializer<'de>>(input: D) -> Result<Self, D::Error> {
        input.deserialize_map(SelfReport).map(Self)
    }
}

impl<'de> serde::de::Visitor<'de> for SelfReport {
    type Value = Value;

    fn expecting(&self, fmt: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        fmt.write_str("a Worker JSON object")
    }

    fn visit_map<M: serde::de::MapAccess<'de>>(self, mut input: M) -> Result<Value, M::Error> {
        let mut fields = serde_json::Map::new();
        while let Some((name, value)) = input.next_entry()? {
            if fields.insert(name, value).is_some() {
                return Err(serde::de::Error::custom("duplicate Worker record key"));
            }
        }
        Ok(Value::Object(fields))
    }
}

pub(super) fn self_score(path: &Path) -> Result<Option<Value>> {
    let Some(before) = stamp(path)? else {
        return Ok(None);
    };
    ensure!(
        before.len <= MAX_SCORE,
        "Worker self-report exceeds 256 KiB"
    );
    // Parse one level inside an envelope, just as the self-report will be
    // nested in a receipt. Excessive nesting invalidates the report alone.
    let mut bytes = vec![b'['];
    File::open(path)?
        .take(before.len + 1)
        .read_to_end(&mut bytes)?;
    ensure!(
        before.len + 1 == bytes.len() as u64 && stamp(path)? == Some(before),
        "Worker self-report changed"
    );
    bytes.push(b']');
    let [Score(report)] = serde_json::from_slice::<[Score; 1]>(&bytes)?;
    Ok(Some(report))
}

#[derive(Default)]
struct Receipt {
    round: u64,
    run_key: Option<String>,
    slug: Option<String>,
    attempt_id: Option<String>,
    session_id: Option<String>,
    round_ok: Option<bool>,
    finish_reason: Option<String>,
}

impl<'de> Deserialize<'de> for Receipt {
    fn deserialize<D: serde::Deserializer<'de>>(input: D) -> Result<Self, D::Error> {
        input.deserialize_map(Self::default())
    }
}

impl<'de> serde::de::Visitor<'de> for Receipt {
    type Value = Self;

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a Worker receipt object")
    }

    fn visit_map<M: serde::de::MapAccess<'de>>(mut self, mut input: M) -> Result<Self, M::Error> {
        let mut seen = std::collections::BTreeSet::new();
        while let Some(name) = input.next_key::<String>()? {
            match name.as_str() {
                "round" => self.round = input.next_value()?,
                "slug" => self.slug = input.next_value()?,
                "run_key" => self.run_key = input.next_value()?,
                "session_id" => self.session_id = input.next_value()?,
                "attempt_id" => self.attempt_id = input.next_value()?,
                "round_ok" => self.round_ok = input.next_value()?,
                "finish_reason" => self.finish_reason = input.next_value()?,
                _ => {
                    input.next_value::<Checked>()?;
                }
            }
            if !seen.insert(name) {
                return Err(serde::de::Error::custom("duplicate Worker receipt key"));
            }
        }
        if self.round == 0 {
            return Err(serde::de::Error::custom("expected a positive Worker round"));
        }
        Ok(self)
    }
}

// A missing file is a new Worker. A read error, directory, redirect or
// truncated receipt must never silently turn a restart into round one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Stamp {
    len: u64,
    modified: SystemTime,
}

fn stamp(path: &Path) -> Result<Option<Stamp>> {
    match path.symlink_metadata() {
        Ok(info) => {
            ensure!(info.is_file(), "not a regular Worker history");
            Ok(Some(Stamp {
                len: info.len(),
                modified: info.modified()?,
            }))
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

pub(super) struct History {
    last: Option<Receipt>,
    stamp: Option<Stamp>,
    needs_newline: bool,
}

impl History {
    pub(super) fn load(path: &Path) -> Result<Self> {
        let mut history = Self {
            last: None,
            stamp: stamp(path)?,
            needs_newline: false,
        };
        if let Some(before) = history.stamp {
            let mut reader = BufReader::with_capacity(32 * 1024, File::open(path)?);
            let mut bytes = Vec::new();
            let mut total = 0;
            let mut line = 0u64;
            loop {
                bytes.clear();
                let size = reader
                    .by_ref()
                    .take(MAX_RECORD as u64 + 1)
                    .read_until(b'\n', &mut bytes)?;
                if size == 0 {
                    break;
                }
                line += 1;
                total += size as u64;
                history.needs_newline = !bytes.ends_with(b"\n");
                ensure!(
                    size + usize::from(history.needs_newline) <= MAX_RECORD,
                    "Worker history line {line} exceeds 1 MiB"
                );
                let raw = std::str::from_utf8(&bytes)
                    .with_context(|| format!("invalid Worker history encoding on line {line}"))?;
                if raw.trim().is_empty() {
                    continue;
                }
                let current = serde_json::from_str::<Receipt>(raw)
                    .map_err(|_| anyhow::anyhow!("invalid Worker receipt on line {line}"))?;
                ensure!(
                    current.round >= history.next_round()?,
                    "duplicate or regressed Worker round on line {line}"
                );
                history.last = Some(current);
            }
            ensure!(
                total == before.len,
                "Worker history length changed while reading"
            );
            ensure!(
                history.last.is_some(),
                "existing Worker history has no receipts"
            );
            history.verify(path)?;
            history.next_round()?;
        }
        Ok(history)
    }

    pub(super) fn next_round(&self) -> Result<u64> {
        self.last
            .as_ref()
            .map_or(0, |row| row.round)
            .checked_add(1)
            .context("Worker round overflow")
    }

    pub(super) fn verifies(&self, worker: &str, slug: &str, session: &str) -> bool {
        self.last.as_ref().is_some_and(|row| {
            let prefix = format!("att_{worker}_r{}_", row.round);
            row.slug.as_deref() == Some(slug)
                && !session.trim().is_empty()
                && session.trim() == session
                && row.session_id.as_deref() == Some(session)
                && row.run_key.as_deref() == Some(&format!("w_{worker}_r{}", row.round))
                && row
                    .attempt_id
                    .as_deref()
                    .and_then(|s| s.strip_prefix(&prefix))
                    .is_some_and(|id| !id.is_empty())
                && super::worker_round_succeeded(
                    row.round_ok == Some(true),
                    row.finish_reason.as_deref(),
                )
        })
    }

    pub(super) fn verify(&self, path: &Path) -> Result<()> {
        ensure!(self.stamp == stamp(path)?, "Worker history changed");
        Ok(())
    }

    // Keep the original bytes intact when importing a complete final JSON
    // object without a line break. Never append to an incomplete object.
    pub(super) fn append(&mut self, path: &Path, row: &Value) -> Result<()> {
        let mut bytes = Vec::new();
        if self.needs_newline {
            bytes.push(b'\n');
        }
        serde_json::to_writer(&mut bytes, row)?;
        bytes.push(b'\n');
        ensure!(
            bytes.len() - usize::from(self.needs_newline) <= MAX_RECORD,
            "Worker receipt exceeds 1 MiB"
        );
        let receipt: Receipt = serde_json::from_slice(&bytes).context("invalid Worker receipt")?;
        ensure!(
            receipt.round >= self.next_round()?,
            "Worker round already recorded"
        );
        self.verify(path)?;
        let previous = self.stamp.map_or(0, |s| s.len);
        let mut file = OpenOptions::new()
            .create_new(self.stamp.is_none())
            .append(true)
            .open(path)?;
        ensure!(
            file.metadata()?.len() == previous,
            "Worker history changed before append"
        );
        file.write_all(&bytes)?;
        file.sync_all()?;
        drop(file);
        let after = stamp(path)?.context("Worker history missing after append")?;
        ensure!(
            after.len == previous + bytes.len() as u64,
            "unexpected Worker history length after append"
        );
        self.stamp = Some(after);
        self.last = Some(receipt);
        self.needs_newline = false;
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Handoff {
    task_id: String,
    worker_id: String,
    slug: String,
    session_id: String,
    attempt_id: String,
    next_round: u64,
}

fn component(value: &str, prefix: &str) -> bool {
    value.strip_prefix(prefix).is_some_and(|suffix| {
        !suffix.is_empty()
            && suffix
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    })
}

/// A read-only compatibility proof, never a permit to stop or start a process.
/// The deployment controller checks live ownership, approvals and pending work separately.
pub(super) fn check_handoff(root: &Path, input: impl Read) -> Result<u64> {
    let mut bytes = Vec::new();
    input.take(16385).read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= 16384, "oversized Worker history request");
    ensure!(
        bytes.iter().find(|b| !b.is_ascii_whitespace()) == Some(&b'{'),
        "expected Worker history object"
    );
    let proof: Handoff = serde_json::from_slice(&bytes)?;
    ensure!(
        component(&proof.task_id, "TASK-")
            && component(&proof.worker_id, "mses_")
            && !proof.slug.trim().is_empty(),
        "invalid Worker history identity"
    );
    let mut dir = root.to_path_buf();
    for name in ["rsi-tasks", &proof.task_id, "workers", &proof.worker_id] {
        dir.push(name);
        let meta = dir.symlink_metadata()?;
        ensure!(meta.is_dir(), "unexpected Worker directory");
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            ensure!(
                meta.file_attributes() & 0x400 == 0,
                "redirected Worker directory"
            );
        }
    }
    let path = dir.join("experiment_history.jsonl");
    let history = History::load(&path)?;
    let next = history.next_round()?;
    ensure!(
        next == proof.next_round
            && history.verifies(&proof.worker_id, &proof.slug, &proof.session_id)
            && history.last.as_ref().and_then(|r| r.attempt_id.as_ref()) == Some(&proof.attempt_id),
        "Worker history binding mismatch"
    );
    history.verify(&path)?;
    Ok(next)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn record(n: u64) -> Value {
        json!({
            "round":n,"slug":"one","run_key":format!("w_w_r{n}"),
            "attempt_id":format!("att_w_r{n}_x"),"session_id":"dsh",
            "round_ok":true,"finish_reason":"completed"
        })
    }

    #[test]
    fn self_reports_are_bounded_objects_with_unique_top_level_fields() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("score");
        assert!(self_score(&path).unwrap().is_none());
        assert!(self_score(dir.path()).is_err());
        for bad in [
            r#"{"round":1,"round":2}"#,
            r#"{"slug":"a","\u0073lug":"b"}"#,
            r#"{"attempt_id":"old","attempt_id":"new"}"#,
            r#"{"decision":"reverted","decision":"kept"}"#,
            "{} {}",
            "{},{}",
            "[]",
            "null",
            "{",
        ] {
            std::fs::write(&path, bad).unwrap();
            assert!(self_score(&path).is_err());
        }
        let value = json!({"round":4,"notes":["记录",{"metric":1.5}]});
        let mut bytes = serde_json::to_vec(&value).unwrap();
        bytes.resize(MAX_SCORE as usize, b' ');
        std::fs::write(&path, &bytes).unwrap();
        assert_eq!(self_score(&path).unwrap(), Some(value));
        bytes.push(b' ');
        std::fs::write(&path, &bytes).unwrap();
        assert!(self_score(&path).is_err());
    }

    #[test]
    fn deeply_nested_self_report_reserves_space_for_its_history_envelope() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("score");
        let nested = |n| format!(r#"{{"notes":{}0{}}}"#, "[".repeat(n), "]".repeat(n));
        let limit = nested(126);
        assert!(serde_json::from_str::<Value>(&limit).is_ok());
        std::fs::write(&path, limit).unwrap();
        assert!(self_score(&path).is_err());
        std::fs::write(&path, nested(125)).unwrap();
        let good = self_score(&path).unwrap().unwrap();
        let row = format!(r#"{{"round":1,"self_score":{good}}}"#);
        assert!(serde_json::from_str::<Receipt>(&row).is_ok());
    }

    #[test]
    fn append_preserves_complete_unterminated_tail_and_sparse_history() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("history");
        let raw = format!("{}\r\n\r\n{}", record(1), record(4));
        std::fs::write(&path, &raw).unwrap();
        let mut history = History::load(&path).unwrap();
        assert_eq!(history.next_round().unwrap(), 5);
        assert!(history.verifies("w", "one", "dsh"));
        history.append(&path, &record(5)).unwrap();
        history.append(&path, &record(6)).unwrap();
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            format!("{raw}\n{}\n{}\n", record(5), record(6))
        );
        assert_eq!(History::load(&path).unwrap().next_round().unwrap(), 7);
    }

    #[test]
    fn new_file_is_distinct_from_an_unreadable_or_ambiguous_history() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("history");
        assert!(History::load(dir.path()).is_err());
        let mut history = History::load(&path).unwrap();
        assert_eq!(history.next_round().unwrap(), 1);
        history.append(&path, &record(1)).unwrap();
        assert_eq!(History::load(&path).unwrap().next_round().unwrap(), 2);
        for raw in [
            &b""[..],
            b" \r\n",
            b"{\"round\":1}\n{\"round\":",
            b"{\"round\":2}\nnot-json\n{\"round\":4}\n",
            b"{\"round\":1,\"note\":\"\xff\"}\n",
            b"{\"round\":1,\"round\":2}",
            b"{\"round\":2,\"run_key\":\"a\",\"run_key\":\"b\"}",
            b"{\"round\":1}\n{\"round\":1}\n",
            b"{\"round\":3}\n{\"round\":1}\n",
            b"{\"round\":0}",
            b"{\"round\":true}",
            b"{\"round\":1.0}",
            b"{}",
            b"[1,null,null,null,null,null,null]",
            b"{\"round\":18446744073709551615}",
        ] {
            std::fs::write(&path, raw).unwrap();
            assert!(History::load(&path).is_err());
            assert_eq!(std::fs::read(&path).unwrap(), raw);
        }
    }

    #[test]
    fn invalid_extra_fields_cannot_authorize_reuse_or_hide_in_an_older_record() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("history");
        let valid = record(1).to_string();
        for suffix in [
            r#""extra":1e9999"#,
            r#""note":"\uD800""#,
            r#""extra":[{"note":"\uDC00"}]"#,
            r#""extra":1,"extra":2"#,
        ] {
            let row = format!("{},{suffix}}}", valid.strip_suffix('}').unwrap());
            for data in [format!("{row}\n"), format!("{row}\n{}\n", record(2))] {
                std::fs::write(&path, data).unwrap();
                assert!(History::load(&path).is_err());
            }
        }
    }

    #[test]
    fn only_the_exact_successful_latest_attempt_can_verify_a_session() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("history");
        for (key, value) in [
            ("attempt_id", json!("att_w_r1_old")),
            ("attempt_id", json!("att_w_r2_")),
            ("attempt_id", json!("att_other_r2_x")),
            ("run_key", json!("w_w_r1")),
            ("run_key", Value::Null),
            ("session_id", json!("other")),
            ("round_ok", json!(false)),
            ("finish_reason", json!("error")),
            ("slug", json!("two")),
        ] {
            let mut last = record(2);
            last[key] = value;
            std::fs::write(&path, format!("{}\n{last}\n", record(1))).unwrap();
            assert!(!History::load(&path).unwrap().verifies("w", "one", "dsh"));
        }
    }

    #[test]
    fn changed_history_is_not_extended_or_recreated() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("history");
        let mut original = History::load(&path).unwrap();
        let mut other = History::load(&path).unwrap();
        other.append(&path, &record(1)).unwrap();
        assert!(original.verify(&path).is_err());
        assert!(original.append(&path, &record(1)).is_err());
        assert!(other.append(&path, &record(1)).is_err());
        let mut stale = History::load(&path).unwrap();
        other.append(&path, &record(2)).unwrap();
        assert!(stale.append(&path, &record(2)).is_err());
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            format!("{}\n{}\n", record(1), record(2))
        );
        std::fs::remove_file(&path).unwrap();
        assert!(other.append(&path, &record(3)).is_err());
        assert!(!path.exists());
    }

    #[test]
    fn record_cap_is_per_line_and_includes_the_final_delimiter() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("history");
        let mut history = History::load(&path).unwrap();
        for n in 1..=2 {
            let mut row = record(n);
            row["note"] = json!("");
            let limit = MAX_RECORD - row.to_string().len() - 1;
            row["note"] = json!("a".repeat(limit + 1));
            assert!(history.append(&path, &row).is_err());
            row["note"] = json!("a".repeat(limit));
            history.append(&path, &row).unwrap();
        }
        assert_eq!(
            std::fs::metadata(&path).unwrap().len(),
            2 * MAX_RECORD as u64
        );
        assert_eq!(History::load(&path).unwrap().next_round().unwrap(), 3);
        std::fs::write(&path, format!("{}{}\n", record(1), " ".repeat(MAX_RECORD))).unwrap();
        assert!(History::load(&path).is_err());
    }
}
