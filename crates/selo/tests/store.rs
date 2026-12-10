use std::{
    collections::BTreeMap,
    fmt::Debug,
    fs,
    path::{Path, PathBuf},
};

use selo::{
    Algorithm, CheckError, Digest, Entry, FormatProblem, Lockfile, LockfileError, Meta, Reason,
    Record, RecordError, RelPath, RemoveError, Report, Status, Store, Timestamp, Values,
};
use serde::{Deserialize, Serialize};
use tempfile::TempDir;

fn rel(path: &str) -> RelPath {
    RelPath::new(path).unwrap()
}

fn sha(bytes: &str) -> Digest {
    Algorithm::Sha256.digest(bytes)
}

struct Fixture {
    dir: TempDir,
}

impl Fixture {
    fn new() -> Self {
        Self {
            dir: TempDir::new().unwrap(),
        }
    }

    fn root(&self) -> &Path {
        self.dir.path()
    }

    fn write(&self, path: &str, contents: &str) {
        let full = self.root().join(path);
        fs::create_dir_all(full.parent().unwrap()).unwrap();
        fs::write(full, contents).unwrap();
    }

    fn remove(&self, path: &str) {
        fs::remove_file(self.root().join(path)).unwrap();
    }

    fn store<M: Meta>(&self) -> Store<M> {
        Store::new(self.root(), rel("selo.lock"))
    }

    fn lockfile_path(&self) -> PathBuf {
        self.root().join("selo.lock")
    }

    fn lockfile_text(&self) -> String {
        fs::read_to_string(self.lockfile_path()).unwrap()
    }
}

fn record<M: Meta>(store: &Store<M>, meta: M, outputs: &[&str], sources: &[&str]) {
    let mut record = Record::new(meta);
    record.outputs = outputs.iter().map(|path| rel(path)).collect();
    record.sources = sources.iter().map(|path| rel(path)).collect();
    store.record(record).unwrap();
}

fn check<M: Meta>(store: &Store<M>) -> Report<M> {
    store.check(|_| None).unwrap().unwrap()
}

fn status<M>(report: &Report<M>, path: &str) -> Status {
    report.get(path).unwrap().status
}

fn reasons<M>(report: &Report<M>, path: &str) -> Vec<Reason> {
    report.get(path).unwrap().reasons.clone()
}

/// Metadata shaped like texv's.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct BuildMeta {
    git_rev: String,
    dirty: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    command: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    note: Option<String>,
}

impl Meta for BuildMeta {
    fn tainted(&self) -> bool {
        self.dirty
    }
}

impl BuildMeta {
    fn clean() -> Self {
        Self {
            git_rev: "a".repeat(40),
            dirty: false,
            command: None,
            note: None,
        }
    }

    fn dirty() -> Self {
        Self {
            dirty: true,
            ..Self::clean()
        }
    }
}

/// Metadata shaped like a task runner's, with its own schema version and
/// nested data.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct JobMeta {
    schema: u32,
    heading: String,
    params: BTreeMap<String, String>,
}

impl Meta for JobMeta {}

#[test]
fn round_trip_writes_a_deterministic_sorted_lockfile() {
    let fx = Fixture::new();
    fx.write("figures/b.pdf", "b");
    fx.write("figures/a.pdf", "a");
    fx.write("z.py", "z");
    fx.write("a.csv", "a,b");
    let store = fx
        .store::<BuildMeta>()
        .with_header("Managed by texv; do not edit by hand.");

    let mut meta = BuildMeta::clean();
    meta.command = Some("python plot.py".into());
    store
        .record(
            Record::new(meta)
                .output(rel("figures/b.pdf"))
                .output(rel("figures/a.pdf"))
                .source(rel("z.py"))
                .source(rel("a.csv"))
                .value("script", sha("python plot.py"))
                .value("params", sha("n=3")),
        )
        .unwrap();

    let text = fx.lockfile_text();
    let generated_at = store
        .load()
        .unwrap()
        .unwrap()
        .get("figures/a.pdf")
        .unwrap()
        .generated_at;
    let entry = |output: &str, digest: Digest| {
        format!(
            "\n[outputs.\"{output}\"]\n\
             digest = \"{digest}\"\n\
             generated_at = \"{generated_at}\"\n\
             \n[outputs.\"{output}\".sources]\n\
             \"a.csv\" = \"{a_csv}\"\n\
             \"z.py\" = \"{z_py}\"\n\
             \n[outputs.\"{output}\".values]\n\
             params = \"{params}\"\n\
             script = \"{script}\"\n\
             \n[outputs.\"{output}\".meta]\n\
             git_rev = \"{rev}\"\n\
             dirty = false\n\
             command = \"python plot.py\"\n",
            a_csv = sha("a,b"),
            z_py = sha("z"),
            params = sha("n=3"),
            script = sha("python plot.py"),
            rev = "a".repeat(40),
        )
    };
    let entries = format!(
        "{}{}",
        entry("figures/a.pdf", sha("a")),
        entry("figures/b.pdf", sha("b"))
    );
    let expected = format!("# Managed by texv; do not edit by hand.\nversion = 1\n{entries}");
    assert_eq!(text, expected);

    let loaded = store.load().unwrap().unwrap();
    let paths: Vec<&str> = loaded.entries().keys().map(RelPath::as_str).collect();
    assert_eq!(paths, ["figures/a.pdf", "figures/b.pdf"]);
    let a = loaded.get("figures/a.pdf").unwrap();
    assert_eq!(a.digest, sha("a"));
    assert_eq!(a.meta.command.as_deref(), Some("python plot.py"));
    assert_eq!(a.values["script"], sha("python plot.py"));

    // Recording an unrelated output keeps the other entries byte for byte.
    fx.write("c.txt", "c");
    record(&store, BuildMeta::clean(), &["c.txt"], &[]);
    let rewritten = fx.lockfile_text();
    assert!(rewritten.ends_with(&entries), "{rewritten}");
}

#[test]
fn rejects_invalid_lockfiles() {
    let fx = Fixture::new();
    let store = fx.store::<()>();
    let zero = format!("sha256:{}", "0".repeat(64));
    let entry = |key: &str, extra: &str| {
        format!(
            "version = 1\n[outputs.\"{key}\"]\ndigest = \"{zero}\"\ngenerated_at = \"2026-12-09T14:30:00Z\"\n{extra}"
        )
    };
    let cases = [
        ("version = 1\n[outputs\n".to_owned(), "Parse"),
        (entry("selo.lock", ""), "TracksItself"),
        (
            entry(
                "a.pdf",
                &format!("[outputs.\"a.pdf\".sources]\n\"selo.lock\" = \"{zero}\"\n"),
            ),
            "TracksItself",
        ),
        (entry("../escape.pdf", ""), "Parse"),
        (entry("/abs.pdf", ""), "Parse"),
        (entry("a//b.pdf", ""), "Parse"),
        (entry("a/./b.pdf", ""), "Parse"),
        (entry("a.pdf", "").replace(&zero, "sha256:bad"), "Parse"),
        (entry("a.pdf", "").replace(&zero, &"0".repeat(64)), "Parse"),
        (entry("a.pdf", "").replace("sha256:", "md5:"), "Parse"),
        (
            entry("a.pdf", "").replace("2026-12-09T14:30:00Z", "not-a-timestamp"),
            "Parse",
        ),
        (entry("a.pdf", "unknown = 1\n"), "Parse"),
        ("version = 1\noutputs = 3\n".to_owned(), "Parse"),
    ];
    for (bad, kind) in cases {
        fs::write(fx.lockfile_path(), &bad).unwrap();
        let error = store.load().unwrap_err();
        let matches = match kind {
            "TracksItself" => matches!(error, LockfileError::TracksItself { .. }),
            _ => matches!(error, LockfileError::Parse { .. }),
        };
        assert!(matches, "expected {kind} for:\n{bad}\ngot {error:?}");
    }
}

#[test]
fn tells_other_formats_from_corruption() {
    let fx = Fixture::new();
    let store = fx.store::<()>();
    let format_problem = |contents: &str| {
        fs::write(fx.lockfile_path(), contents).unwrap();
        match store.load().unwrap_err() {
            LockfileError::Format { path, problem } => {
                assert_eq!(path, fx.lockfile_path());
                problem
            }
            error => panic!("expected a format error for:\n{contents}\ngot {error:?}"),
        }
    };

    // texv 0.4 wrote `version = 1` with an `[[artifact]]` array.
    let legacy = include_str!("fixtures/texv-legacy.lock");
    assert_eq!(
        format_problem(legacy),
        FormatProblem::UnknownKey("artifact".into())
    );
    assert_eq!(format_problem(""), FormatProblem::MissingVersion);
    assert_eq!(
        format_problem("version = \"1\"\n"),
        FormatProblem::MissingVersion
    );
    assert_eq!(
        format_problem("[package]\nname = \"x\"\n"),
        FormatProblem::MissingVersion
    );
    assert_eq!(
        format_problem("version = 2\n"),
        FormatProblem::UnsupportedVersion(2)
    );
    // The version is checked first, so a newer format reports it.
    assert_eq!(
        format_problem("version = 2\n[[artifact]]\npath = \"a\"\n"),
        FormatProblem::UnsupportedVersion(2)
    );
    assert_eq!(
        format_problem("version = 1\nextra = 1\n"),
        FormatProblem::UnknownKey("extra".into())
    );

    fs::write(fx.lockfile_path(), legacy).unwrap();
    let message = store.load().unwrap_err().to_string();
    assert!(
        message.ends_with("selo.lock' is not a selo lockfile of format version 1"),
        "{message}"
    );
    assert!(matches!(
        store.check(|_| None),
        Err(CheckError::Lockfile(LockfileError::Format { .. }))
    ));
    fx.write("out.txt", "out");
    let error = store
        .record(Record::new(()).output(rel("out.txt")))
        .unwrap_err();
    assert!(
        matches!(error, RecordError::Lockfile(LockfileError::Format { .. })),
        "{error:?}"
    );
    assert_eq!(fx.lockfile_text(), legacy);
}

#[test]
fn check_classifies_fresh_stale_drifted_and_missing() {
    let fx = Fixture::new();
    fx.write("figures/fig.pdf", "fig-v1");
    fx.write("scripts/plot.py", "print(1)");
    let store = fx.store::<()>();
    assert!(store.check(|_| None).unwrap().is_none());

    record(&store, (), &["figures/fig.pdf"], &["scripts/plot.py"]);
    let report = check(&store);
    assert_eq!(status(&report, "figures/fig.pdf"), Status::Fresh);
    assert!(report.is_fresh());
    assert_eq!(report.rebuild_order, Vec::<RelPath>::new());

    fx.write("scripts/plot.py", "print(2)");
    let report = check(&store);
    assert_eq!(status(&report, "figures/fig.pdf"), Status::Stale);
    assert_eq!(
        reasons(&report, "figures/fig.pdf"),
        [Reason::SourceModified {
            path: rel("scripts/plot.py")
        }]
    );
    assert_eq!(report.counts.stale, 1);
    assert_eq!(report.rebuild_order, [rel("figures/fig.pdf")]);

    fx.write("figures/fig.pdf", "fig-v2");
    let report = check(&store);
    assert_eq!(status(&report, "figures/fig.pdf"), Status::Drifted);
    assert_eq!(reasons(&report, "figures/fig.pdf").len(), 1);

    fx.remove("figures/fig.pdf");
    let report = check(&store);
    assert_eq!(status(&report, "figures/fig.pdf"), Status::Missing);
    assert_eq!(report.counts.missing, 1);

    fx.write("figures/fig.pdf", "fig-v1");
    fx.remove("scripts/plot.py");
    let report = check(&store);
    assert_eq!(status(&report, "figures/fig.pdf"), Status::Stale);
    assert_eq!(
        reasons(&report, "figures/fig.pdf"),
        [Reason::SourceMissing {
            path: rel("scripts/plot.py")
        }]
    );
}

#[test]
fn rejects_cycles_on_load_and_on_record() {
    let fx = Fixture::new();
    let store = fx.store::<()>();
    let zero = format!("sha256:{}", "0".repeat(64));
    let entry = |output: &str, source: &str| {
        format!(
            "[outputs.\"{output}\"]\ndigest = \"{zero}\"\ngenerated_at = \"2026-12-09T14:30:00Z\"\n\
             [outputs.\"{output}\".sources]\n\"{source}\" = \"{zero}\"\n"
        )
    };

    fs::write(
        fx.lockfile_path(),
        format!("version = 1\n{}", entry("figures/a.pdf", "figures/a.pdf")),
    )
    .unwrap();
    let error = store.load().unwrap_err();
    let LockfileError::Cycle { source, .. } = &error else {
        panic!("{error:?}");
    };
    assert_eq!(
        source.to_string(),
        "output 'figures/a.pdf' lists itself as a source"
    );

    fs::write(
        fx.lockfile_path(),
        format!(
            "version = 1\n{}{}{}",
            entry("a.csv", "b.csv"),
            entry("b.csv", "c.csv"),
            entry("c.csv", "a.csv")
        ),
    )
    .unwrap();
    let error = store.load().unwrap_err();
    let LockfileError::Cycle { source, .. } = &error else {
        panic!("{error:?}");
    };
    assert_eq!(
        source.to_string(),
        "dependency cycle: c.csv -> b.csv -> a.csv -> c.csv"
    );
    assert_eq!(source.cycle().len(), 4);
    assert!(matches!(
        store.check(|_| None),
        Err(CheckError::Lockfile(_))
    ));

    fs::remove_file(fx.lockfile_path()).unwrap();
    fx.write("a.csv", "a");
    fx.write("b.csv", "b");
    record(&store, (), &["a.csv"], &["b.csv"]);
    let before = fx.lockfile_text();
    let error = store
        .record(Record::new(()).output(rel("b.csv")).source(rel("a.csv")))
        .unwrap_err();
    let RecordError::Cycle(cycle) = &error else {
        panic!("{error:?}");
    };
    assert_eq!(
        cycle.to_string(),
        "dependency cycle: b.csv -> a.csv -> b.csv"
    );
    assert_eq!(fx.lockfile_text(), before);

    let error = store
        .record(Record::new(()).output(rel("a.csv")).source(rel("a.csv")))
        .unwrap_err();
    assert!(matches!(error, RecordError::Cycle(_)), "{error:?}");
}

#[test]
fn validate_checks_a_prospective_record_without_files() {
    let fx = Fixture::new();
    let store = fx.store::<()>();
    let prospective = |output: &str, sources: &[&str]| {
        let mut record = Record::new(()).output(rel(output));
        record.sources = sources.iter().map(|path| rel(path)).collect();
        record
    };

    // Without a lockfile, only the record itself can be wrong.
    store.validate(&prospective("a.csv", &["b.csv"])).unwrap();
    assert!(matches!(
        store.validate(&prospective("a.csv", &["a.csv"])),
        Err(RecordError::Cycle(_))
    ));
    assert!(matches!(
        store.validate(&Record::new(())),
        Err(RecordError::NoOutputs)
    ));
    assert!(matches!(
        store.validate(&prospective("a.csv", &["selo.lock"])),
        Err(RecordError::TracksLockfile(_))
    ));
    assert!(!fx.lockfile_path().exists());

    fx.write("a.csv", "a");
    fx.write("b.csv", "b");
    fx.write("c.csv", "c");
    record(&store, (), &["a.csv"], &["b.csv"]);
    record(&store, (), &["b.csv"], &["c.csv"]);
    let before = fx.lockfile_text();

    // `missing.csv` does not exist; a cycle through it is still found.
    let error = store
        .validate(&prospective("c.csv", &["missing.csv", "a.csv"]))
        .unwrap_err();
    let RecordError::Cycle(cycle) = &error else {
        panic!("{error:?}");
    };
    assert_eq!(
        cycle.to_string(),
        "dependency cycle: c.csv -> b.csv -> a.csv -> c.csv"
    );
    store
        .validate(&prospective("new.pdf", &["a.csv", "missing.csv"]))
        .unwrap();
    // Re-recording `b.csv` without sources replaces the edge that would
    // close the cycle.
    store.validate(&prospective("b.csv", &[])).unwrap();

    let lockfile = store.load().unwrap().unwrap();
    assert!(matches!(
        lockfile.check_record(&prospective("c.csv", &["a.csv"])),
        Err(RecordError::Cycle(_))
    ));
    lockfile
        .check_record(&prospective("selo.lock", &[]))
        .unwrap();
    assert_eq!(fx.lockfile_text(), before);

    // The metadata is not used, so a store with real metadata can check a
    // record whose metadata is not known yet.
    let typed = fx.store::<Option<BuildMeta>>();
    assert!(matches!(
        typed.validate(&prospective("c.csv", &["a.csv"])),
        Err(RecordError::Cycle(_))
    ));

    fs::write(
        fx.lockfile_path(),
        include_str!("fixtures/texv-legacy.lock"),
    )
    .unwrap();
    assert!(matches!(
        store.validate(&prospective("new.pdf", &[])),
        Err(RecordError::Lockfile(LockfileError::Format { .. }))
    ));
}

#[test]
fn protect_sources_refuses_to_drop_recorded_sources() {
    let fx = Fixture::new();
    for name in ["x.csv", "y.csv", "z.csv", "out.txt", "other.txt"] {
        fx.write(name, name);
    }
    let store = fx.store::<()>();
    record(&store, (), &["out.txt"], &["x.csv", "y.csv"]);
    let before = fx.lockfile_text();
    let protected = |outputs: &[&str], sources: &[&str]| {
        let mut record = Record::new(()).protect_sources();
        record.outputs = outputs.iter().map(|path| rel(path)).collect();
        record.sources = sources.iter().map(|path| rel(path)).collect();
        record
    };
    let dropped = |error: RecordError| match error {
        RecordError::DropsSources { output, dropped } => (output, dropped),
        error => panic!("{error:?}"),
    };

    let error = store
        .record(protected(&["other.txt", "out.txt"], &[]))
        .unwrap_err();
    assert_eq!(
        error.to_string(),
        "recording 'out.txt' would drop 2 of its recorded sources"
    );
    assert_eq!(
        dropped(error),
        (rel("out.txt"), vec![rel("x.csv"), rel("y.csv")])
    );
    let error = store
        .record(protected(&["out.txt"], &["x.csv", "z.csv"]))
        .unwrap_err();
    assert_eq!(dropped(error), (rel("out.txt"), vec![rel("y.csv")]));
    assert_eq!(fx.lockfile_text(), before);

    // The same check applies before the outputs exist.
    let error = store
        .validate(&protected(&["out.txt"], &["missing.csv"]))
        .unwrap_err();
    assert_eq!(
        dropped(error),
        (rel("out.txt"), vec![rel("x.csv"), rel("y.csv")])
    );

    // New outputs and supersets of the recorded sources are fine.
    store.record(protected(&["other.txt"], &[])).unwrap();
    store
        .record(protected(&["out.txt"], &["x.csv", "y.csv", "z.csv"]))
        .unwrap();
    let sources = |store: &Store<()>| -> Vec<String> {
        let lockfile = store.load().unwrap().unwrap();
        let entry = lockfile.get("out.txt").unwrap();
        entry.sources.keys().map(ToString::to_string).collect()
    };
    assert_eq!(sources(&store), ["x.csv", "y.csv", "z.csv"]);

    // Without the option, an entry is replaced whole.
    record(&store, (), &["out.txt"], &[]);
    assert_eq!(sources(&store), Vec::<String>::new());
}

#[test]
fn check_lockfile_reuses_a_loaded_lockfile() {
    let fx = Fixture::new();
    fx.write("in.txt", "in");
    fx.write("out.txt", "out");
    let store = fx.store::<()>();
    record(&store, (), &["out.txt"], &["in.txt"]);
    fx.write("in.txt", "in-2");

    let lockfile = store.load().unwrap().unwrap();
    // The lockfile on disk is not read again.
    fs::remove_file(fx.lockfile_path()).unwrap();
    let report = store.check_lockfile(lockfile.clone(), |_| None).unwrap();
    assert_eq!(status(&report, "out.txt"), Status::Stale);
    assert_eq!(
        &report.get("out.txt").unwrap().recorded,
        lockfile.get("out.txt").unwrap()
    );

    // A lockfile built in memory may not track the store's own lockfile.
    let mut entries = lockfile.into_entries();
    entries.insert(
        rel("selo.lock"),
        Entry::new(sha("lock"), Timestamp::UNIX_EPOCH, ()),
    );
    let tracking = Lockfile::from_entries(entries).unwrap();
    assert!(matches!(
        store.check_lockfile(tracking, |_| None),
        Err(CheckError::Lockfile(LockfileError::TracksItself { .. }))
    ));
}

#[test]
fn staleness_propagates_and_rebuild_order_is_topological() {
    let fx = Fixture::new();
    fx.write("scripts/sim.py", "sim-v1");
    fx.write("z_summary.csv", "summary-v1");
    fx.write("a_plot.pdf", "plot-v1");
    let store = fx.store::<()>();
    record(&store, (), &["z_summary.csv"], &["scripts/sim.py"]);
    record(&store, (), &["a_plot.pdf"], &["z_summary.csv"]);

    let report = check(&store);
    assert_eq!(report.counts.fresh, 2);
    assert_eq!(report.rebuild_order, Vec::<RelPath>::new());
    assert!(!report.rebuild_dependencies);

    fx.write("scripts/sim.py", "sim-v2");
    let report = check(&store);
    assert_eq!(report.counts.stale, 2);
    assert_eq!(
        report.rebuild_order,
        [rel("z_summary.csv"), rel("a_plot.pdf")]
    );
    assert!(report.rebuild_dependencies);
    assert_eq!(
        reasons(&report, "a_plot.pdf"),
        [Reason::UpstreamStale {
            path: rel("z_summary.csv")
        }]
    );

    // A missing upstream output makes its dependents stale.
    fx.write("scripts/sim.py", "sim-v1");
    fx.remove("z_summary.csv");
    let report = check(&store);
    assert_eq!(status(&report, "z_summary.csv"), Status::Missing);
    assert_eq!(status(&report, "a_plot.pdf"), Status::Stale);
    assert_eq!(
        report.rebuild_order,
        [rel("z_summary.csv"), rel("a_plot.pdf")]
    );
}

#[test]
fn taint_and_drift_propagate_through_a_diamond() {
    let fx = Fixture::new();
    fx.write("data/raw.csv", "raw-v1");
    fx.write("left.csv", "left-v1");
    fx.write("right.csv", "right-v1");
    fx.write("combined.pdf", "combined-v1");
    let store = fx.store::<BuildMeta>();
    record(&store, BuildMeta::dirty(), &["left.csv"], &["data/raw.csv"]);
    record(
        &store,
        BuildMeta::clean(),
        &["right.csv"],
        &["data/raw.csv"],
    );
    record(
        &store,
        BuildMeta::clean(),
        &["combined.pdf"],
        &["left.csv", "right.csv"],
    );

    let report = check(&store);
    assert_eq!(report.counts.fresh, 1);
    assert_eq!(report.counts.tainted, 2);
    assert_eq!(report.rebuild_order, [rel("left.csv"), rel("combined.pdf")]);
    assert_eq!(status(&report, "combined.pdf"), Status::Tainted);
    assert_eq!(
        reasons(&report, "combined.pdf"),
        [Reason::UpstreamTainted {
            path: rel("left.csv")
        }]
    );
    assert!(report.get("left.csv").unwrap().recorded.meta.dirty);

    // An upstream that drifted makes its dependents stale, even when they
    // were recorded against the drifted bytes.
    record(&store, BuildMeta::clean(), &["left.csv"], &["data/raw.csv"]);
    fx.write("left.csv", "left-drifted");
    let store_text = fx.lockfile_text();
    let drifted_left = sha("left-drifted").to_string();
    let original_left = sha("left-v1").to_string();
    let combined_section = store_text
        .find("[outputs.\"combined.pdf\".sources]")
        .unwrap();
    let (head, tail) = store_text.split_at(combined_section);
    fs::write(
        fx.lockfile_path(),
        format!("{head}{}", tail.replacen(&original_left, &drifted_left, 1)),
    )
    .unwrap();

    let report = check(&store);
    assert_eq!(status(&report, "left.csv"), Status::Drifted);
    assert_eq!(status(&report, "combined.pdf"), Status::Stale);
    assert_eq!(
        reasons(&report, "combined.pdf"),
        [Reason::UpstreamDrifted {
            path: rel("left.csv")
        }]
    );
    assert_eq!(report.rebuild_order, [rel("left.csv"), rel("combined.pdf")]);
}

fn assert_meta_round_trips<M: Meta + PartialEq + Debug>(meta: &M) {
    let fx = Fixture::new();
    fx.write("in.txt", "in");
    fx.write("out.txt", "out");
    let store = fx.store::<M>();
    record(&store, meta.clone(), &["out.txt"], &["in.txt"]);
    let loaded = store.load().unwrap().unwrap();
    assert_eq!(&loaded.get("out.txt").unwrap().meta, meta);
    let report = check(&store);
    assert_eq!(&report.get("out.txt").unwrap().recorded.meta, meta);
}

#[test]
fn different_meta_types_round_trip() {
    assert_meta_round_trips(&BuildMeta {
        note: Some("draft".into()),
        ..BuildMeta::dirty()
    });
    assert_meta_round_trips(&JobMeta {
        schema: 3,
        heading: "figure-2".into(),
        params: BTreeMap::from([("seed".into(), "42".into()), ("n".into(), "100".into())]),
    });
    assert_meta_round_trips(&Some(BuildMeta::clean()));
    assert_meta_round_trips(&None::<BuildMeta>);
}

#[test]
fn unit_meta_writes_no_meta_table() {
    let fx = Fixture::new();
    fx.write("out.txt", "out");
    let store = fx.store::<()>();
    record(&store, (), &["out.txt"], &[]);
    let text = fx.lockfile_text();
    assert!(!text.contains("meta"), "{text}");
    assert!(!text.contains("sources"), "{text}");
    assert_eq!(check(&store).counts.fresh, 1);

    // A store with required metadata refuses entries without it.
    let error = fx.store::<BuildMeta>().load().unwrap_err();
    assert!(
        matches!(error, LockfileError::MissingMeta { .. }),
        "{error:?}"
    );
}

#[test]
fn nested_unit_meta_fails_to_record_and_keeps_the_lockfile() {
    #[derive(Clone, Debug, Serialize, Deserialize)]
    struct Marked {
        #[serde(default)]
        marker: (),
    }
    impl Meta for Marked {}

    let fx = Fixture::new();
    fx.write("out.txt", "out");
    fx.write("other.txt", "other");
    record(&fx.store::<()>(), (), &["out.txt"], &[]);
    let before = fx.lockfile_text();

    let error = fx
        .store::<Marked>()
        .record(Record::new(Marked { marker: () }).output(rel("other.txt")))
        .unwrap_err();
    assert!(
        matches!(
            error,
            RecordError::Lockfile(LockfileError::SerializeMeta { .. })
        ),
        "{error:?}"
    );
    assert_eq!(fx.lockfile_text(), before);
}

#[test]
fn value_changes_make_an_entry_stale() {
    let fx = Fixture::new();
    fx.write("out.txt", "out");
    fx.write("other.txt", "other");
    let store = fx.store::<()>();
    let recorded = Values::from([
        ("params".to_owned(), sha("n=1")),
        ("script".to_owned(), sha("echo 1")),
    ]);
    let mut job = Record::new(()).output(rel("out.txt"));
    job.values = recorded.clone();
    store.record(job).unwrap();
    record(&store, (), &["other.txt"], &["out.txt"]);

    let same = store
        .check(|path| (path.as_str() == "out.txt").then(|| recorded.clone()))
        .unwrap()
        .unwrap();
    assert!(same.is_fresh());

    let mut changed = recorded.clone();
    changed.insert("script".into(), sha("echo 2"));
    changed.remove("params");
    changed.insert("cpus".into(), sha("4"));
    let report = store
        .check(|path| (path.as_str() == "out.txt").then(|| changed.clone()))
        .unwrap()
        .unwrap();
    assert_eq!(status(&report, "out.txt"), Status::Stale);
    assert_eq!(
        reasons(&report, "out.txt"),
        ["cpus", "params", "script"].map(|name| Reason::ValueChanged { name: name.into() })
    );
    assert_eq!(status(&report, "other.txt"), Status::Stale);
    assert_eq!(
        reasons(&report, "other.txt"),
        [Reason::UpstreamStale {
            path: rel("out.txt")
        }]
    );

    // `None` skips the comparison.
    assert!(check(&store).is_fresh());
}

#[test]
fn status_precedence_is_missing_drifted_stale_tainted_fresh() {
    let fx = Fixture::new();
    fx.write("in.txt", "in");
    fx.write("out.txt", "out");
    let store = fx.store::<BuildMeta>();
    record(&store, BuildMeta::dirty(), &["out.txt"], &["in.txt"]);
    let at = |expected: Status| {
        let report = check(&store);
        assert_eq!(status(&report, "out.txt"), expected);
        assert_eq!(report.counts.get(expected), 1);
    };

    at(Status::Tainted);
    fx.write("in.txt", "in-2");
    at(Status::Stale);
    fx.write("out.txt", "out-2");
    at(Status::Drifted);
    fx.remove("out.txt");
    at(Status::Missing);
    fx.write("out.txt", "out");
    at(Status::Stale);
    fx.write("in.txt", "in");
    at(Status::Tainted);
}

#[test]
fn status_order_is_precedence() {
    let ascending = [
        Status::Fresh,
        Status::Tainted,
        Status::Stale,
        Status::Drifted,
        Status::Missing,
    ];
    assert!(ascending.windows(2).all(|pair| pair[0] < pair[1]));
    let mut shuffled = [
        Status::Stale,
        Status::Missing,
        Status::Fresh,
        Status::Drifted,
        Status::Tainted,
    ];
    shuffled.sort();
    assert_eq!(shuffled, ascending);
}

#[test]
fn failed_record_leaves_the_lockfile_untouched() {
    let fx = Fixture::new();
    fx.write("in.txt", "in");
    fx.write("out.txt", "out");
    let store = fx.store::<()>();
    record(&store, (), &["out.txt"], &["in.txt"]);
    let before = fx.lockfile_text();

    let failures = [
        Record::new(()),
        Record::new(()).output(rel("selo.lock")),
        Record::new(())
            .output(rel("out.txt"))
            .source(rel("selo.lock")),
        Record::new(()).output(rel("missing.txt")),
        Record::new(())
            .output(rel("out.txt"))
            .source(rel("missing.txt")),
        Record::new(()).output(rel("in.txt")).source(rel("out.txt")),
    ];
    for failure in failures {
        let error = store.record(failure).unwrap_err();
        assert_eq!(fx.lockfile_text(), before, "{error:?}");
    }

    fs::create_dir(fx.root().join("dir")).unwrap();
    let error = store
        .record(Record::new(()).output(rel("dir")))
        .unwrap_err();
    assert!(matches!(error, RecordError::NotAFile(_)), "{error:?}");
    assert_eq!(fx.lockfile_text(), before);
}

#[test]
fn record_writes_atomically_without_leftover_files() {
    let fx = Fixture::new();
    fx.write("out/a.txt", "a");
    let store: Store = Store::new(fx.root(), rel("state/provenance.lock"));
    for _ in 0..3 {
        record(&store, (), &["out/a.txt"], &[]);
    }
    let names: Vec<String> = fs::read_dir(fx.root().join("state"))
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    assert_eq!(names, ["provenance.lock"]);
}

#[test]
fn remove_and_prune() {
    let fx = Fixture::new();
    let store = fx.store::<()>();
    assert_eq!(store.remove(&[], true).unwrap(), Vec::<RelPath>::new());
    assert!(matches!(
        store.remove(&[rel("a.txt")], false),
        Err(RemoveError::NotRecorded(_))
    ));

    for name in ["a.txt", "b.txt", "c.txt"] {
        fx.write(name, name);
    }
    record(&store, (), &["a.txt", "b.txt", "c.txt"], &[]);
    let before = fx.lockfile_text();
    assert!(matches!(
        store.remove(&[rel("a.txt"), rel("nope.txt")], false),
        Err(RemoveError::NotRecorded(path)) if path.as_str() == "nope.txt"
    ));
    assert_eq!(fx.lockfile_text(), before);

    fx.remove("c.txt");
    assert_eq!(
        store.remove(&[rel("b.txt"), rel("b.txt")], true).unwrap(),
        [rel("b.txt"), rel("c.txt")]
    );
    let left: Vec<String> = store
        .load()
        .unwrap()
        .unwrap()
        .entries()
        .keys()
        .map(ToString::to_string)
        .collect();
    assert_eq!(left, ["a.txt"]);
}

/// Entries shaped like texv's migration from its legacy format: recorded
/// digests and times are kept, not recomputed.
fn imported_entries() -> BTreeMap<RelPath, Entry<BuildMeta>> {
    let at = |time: &str| time.parse::<Timestamp>().unwrap();
    let mut a_meta = BuildMeta::clean();
    a_meta.command = Some("python plot.py".into());
    let mut a = Entry::new(sha("fig"), at("2026-12-09T14:30:00Z"), a_meta);
    a.sources = BTreeMap::from([
        (rel("scripts/plot.py"), sha("print(1)")),
        (rel("paper/figures/b.pdf"), sha("fig")),
    ]);
    let mut b_meta = BuildMeta::dirty();
    b_meta.note = Some("draft".into());
    let b = Entry::new(sha("fig"), at("2026-12-09T14:31:00Z"), b_meta);
    BTreeMap::from([
        (rel("paper/figures/b.pdf"), b),
        (rel("paper/figures/a.pdf"), a),
    ])
}

#[test]
fn saves_a_lockfile_built_from_entries() {
    let fx = Fixture::new();
    let store = fx
        .store::<BuildMeta>()
        .with_header("Managed by texv; do not edit by hand.");
    let lockfile = Lockfile::from_entries(imported_entries()).unwrap();
    store.save(&lockfile).unwrap();

    let rev = "a".repeat(40);
    let expected = format!(
        "\
# Managed by texv; do not edit by hand.
version = 1

[outputs.\"paper/figures/a.pdf\"]
digest = \"{fig}\"
generated_at = \"2026-12-09T14:30:00Z\"

[outputs.\"paper/figures/a.pdf\".sources]
\"paper/figures/b.pdf\" = \"{fig}\"
\"scripts/plot.py\" = \"{script}\"

[outputs.\"paper/figures/a.pdf\".meta]
git_rev = \"{rev}\"
dirty = false
command = \"python plot.py\"

[outputs.\"paper/figures/b.pdf\"]
digest = \"{fig}\"
generated_at = \"2026-12-09T14:31:00Z\"

[outputs.\"paper/figures/b.pdf\".meta]
git_rev = \"{rev}\"
dirty = true
note = \"draft\"
",
        fig = sha("fig"),
        script = sha("print(1)"),
    );
    assert_eq!(fx.lockfile_text(), expected);
    assert_eq!(store.render(&lockfile).unwrap(), expected);
    assert_eq!(store.load().unwrap(), Some(lockfile.clone()));

    fx.write("scripts/plot.py", "print(1)");
    fx.write("paper/figures/a.pdf", "fig");
    fx.write("paper/figures/b.pdf", "fig");
    let report = check(&store);
    assert_eq!(report.counts.tainted, 2);
    assert_eq!(
        reasons(&report, "paper/figures/a.pdf"),
        [Reason::UpstreamTainted {
            path: rel("paper/figures/b.pdf")
        }]
    );

    // Entries round-trip through `into_entries`, and an empty lockfile
    // writes only the version.
    let mut entries = lockfile.into_entries();
    entries.remove("paper/figures/a.pdf");
    store
        .save(&Lockfile::from_entries(entries).unwrap())
        .unwrap();
    assert_eq!(store.load().unwrap().unwrap().len(), 1);
    store.save(&Lockfile::default()).unwrap();
    assert!(fx.lockfile_text().ends_with("version = 1\n"));
}

#[test]
fn refuses_to_build_or_save_invalid_lockfiles() {
    let fx = Fixture::new();
    let store = fx.store::<BuildMeta>();

    let mut cyclic = imported_entries();
    cyclic
        .get_mut("paper/figures/b.pdf")
        .unwrap()
        .sources
        .insert(rel("paper/figures/a.pdf"), sha("fig"));
    let cycle = Lockfile::from_entries(cyclic).unwrap_err();
    let paths: Vec<&str> = cycle.cycle().iter().map(RelPath::as_str).collect();
    assert!(
        matches!(paths.as_slice(), [first, _, last] if first == last),
        "{paths:?}"
    );

    let mut tracking = imported_entries();
    tracking
        .get_mut("paper/figures/b.pdf")
        .unwrap()
        .sources
        .insert(rel("selo.lock"), sha("lock"));
    let tracking = Lockfile::from_entries(tracking).unwrap();
    assert!(matches!(
        store.save(&tracking),
        Err(LockfileError::TracksItself { .. })
    ));
    assert!(matches!(
        store.render(&tracking),
        Err(LockfileError::TracksItself { .. })
    ));
    assert!(!fx.lockfile_path().exists());
}

#[test]
fn readme_lockfile_example_loads() {
    #[derive(Clone, Debug, Serialize, Deserialize)]
    struct Job {
        #[serde(default)]
        command: Option<String>,
        #[serde(default)]
        dirty: bool,
    }
    impl Meta for Job {}

    let readme = include_str!("../README.md");
    let start = readme.find("```toml\n").unwrap() + "```toml\n".len();
    let end = start + readme[start..].find("```").unwrap();
    let fx = Fixture::new();
    fs::write(fx.lockfile_path(), &readme[start..end]).unwrap();
    let lockfile = fx.store::<Job>().load().unwrap().unwrap();
    assert_eq!(lockfile.len(), 2);
    let plot = lockfile.get("figures/plot.pdf").unwrap();
    assert!(plot.values.contains_key("script"));
    assert_eq!(
        plot.meta.command.as_deref(),
        Some("python plot.py data/summary.csv")
    );
}
