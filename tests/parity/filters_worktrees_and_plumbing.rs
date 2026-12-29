//! Diff filters, date windows, rev-list/shortlog, PCRE2, linked worktrees, pure copies, and config edge cases.

use std::{
    fs,
    path::Path,
    process::{Command, Stdio},
    sync::{Arc, Barrier},
    time::{Duration, Instant},
};

use super::harness::{TempRepo, stock_git, zgit_bin};

#[test]
fn diff_filter_date_window_skip_and_merges_acceleration() {
    use std::os::unix::fs::PermissionsExt;

    let r = TempRepo::new("df-dates-skip");
    let commit_at = |r: &TempRepo, msg: &str, author: &str, ts: u64| {
        let ts_str = format!("@{ts} +0000");
        let out = Command::new(stock_git())
            .current_dir(&r.root)
            .env("GIT_COMMITTER_DATE", &ts_str)
            .env("GIT_AUTHOR_DATE", &ts_str)
            .args(["commit", "-q", "-m", msg, &format!("--author={author}")])
            .output()
            .expect("commit_at");
        assert!(
            out.status.success(),
            "commit_at({msg}) failed: stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    };

    let mut ts = 1_710_000_000u64; // 2024-03-09T16:00:00Z
    r.write_file("src/base.rs", b"pub fn base() -> usize { 0 }\n");
    r.write_file("src/ doomed.rs", b"will be deleted later\n");
    assert!(r.git(&["add", "-A"]).status.success());
    commit_at(&r, "c0-root", "Alice <alice@example.com>", ts);

    for i in 1..=90 {
        ts += 3600;
        let author = if i % 5 == 0 {
            "Alex <alex@example.com>"
        } else {
            "Alice <alice@example.com>"
        };
        r.write_file(
            "src/base.rs",
            format!("pub fn base() -> usize {{ {i} }}\n").as_bytes(),
        );
        assert!(r.git(&["add", "src/base.rs"]).status.success());
        commit_at(&r, &format!("iter-{i}"), author, ts);
    }

    //Add src/created.rs
    ts += 3600;
    r.write_file(
        "src/created.rs",
        b"line1\nline2-rename-payload-abcdef\nline3\n",
    );
    assert!(r.git(&["add", "src/created.rs"]).status.success());
    commit_at(&r, "add-created", "Alex <alex@example.com>", ts);

    //Modify src/created.rs + mode change 100644 -> 100755
    ts += 3600;
    let cp = r.root.join("src/created.rs");
    fs::set_permissions(&cp, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(r.git(&["add", "src/created.rs"]).status.success());
    commit_at(&r, "chmod-created", "Alice <alice@example.com>", ts);

    //Rename src/created.rs -> src/renamed.rs (inexact)
    ts += 3600;
    assert!(
        r.git(&["mv", "src/created.rs", "src/renamed.rs"])
            .status
            .success()
    );
    r.write_file(
        "src/renamed.rs",
        b"line1\nline2-rename-payload-abcdef\nline3-tweaked\n",
    );
    assert!(r.git(&["add", "-A"]).status.success());
    commit_at(&r, "rename-created", "Alex <alex@example.com>", ts);

    //Symlink typechange on src/renamed.rs + copy into src/copied.rs
    ts += 3600;
    fs::remove_file(r.root.join("src/renamed.rs")).unwrap();
    std::os::unix::fs::symlink("base.rs", r.root.join("src/renamed.rs")).unwrap();
    r.write_file(
        "src/copied.rs",
        b"line1\nline2-rename-payload-abcdef\nline3-tweaked\n",
    );
    assert!(r.git(&["add", "-A"]).status.success());
    commit_at(&r, "typechange-and-copy", "Alice <alice@example.com>", ts);

    //Delete file
    ts += 3600;
    assert!(r.git(&["rm", "-q", "src/ doomed.rs"]).status.success());
    commit_at(&r, "delete-doomed", "Alex <alex@example.com>", ts);

    //Side branch adds src/side_only.rs, merge modifies src/side_only.rs (tests TREESAME vs diff-filter=A!)
    assert!(
        r.git(&["checkout", "-q", "-b", "side-feat"])
            .status
            .success()
    );
    ts += 3600;
    r.write_file("src/side_only.rs", b"side-v1\n");
    assert!(r.git(&["add", "src/side_only.rs"]).status.success());
    commit_at(&r, "side-add-file", "Alex <alex@example.com>", ts);

    assert!(r.git(&["checkout", "-q", "-"]).status.success());
    ts += 3600;
    r.write_file("src/main_extra.rs", b"main-extra\n");
    assert!(r.git(&["add", "src/main_extra.rs"]).status.success());
    commit_at(&r, "main-advance-and-add", "Alice <alice@example.com>", ts);

    ts += 3600;
    assert!(
        r.git(&["merge", "--no-ff", "--no-commit", "-q", "side-feat"])
            .status
            .success()
    );
    r.write_file("src/side_only.rs", b"side-v2-evil-merge-mod\n");
    assert!(r.git(&["add", "src/side_only.rs"]).status.success());
    commit_at(&r, "merge-side-feat", "Alex <alex@example.com>", ts);

    for i in 91..=140 {
        ts += 3600;
        r.write_file(
            "src/base.rs",
            format!("pub fn base() -> usize {{ {i} }}\n").as_bytes(),
        );
        assert!(r.git(&["add", "src/base.rs"]).status.success());
        commit_at(&r, &format!("tail-{i}"), "Alice <alice@example.com>", ts);
    }

    assert!(r.zgit(&["--rebuild-index"]).status.success());

    let mid_lo = 1_710_000_000u64 + 85 * 3600;
    let mid_hi = 1_710_000_000u64 + 100 * 3600;
    let since_at = format!("--since=@{mid_lo}");
    let until_at = format!("--until=@{mid_hi}");
    let since_hi = format!("--since=@{mid_hi}");

    let cases: Vec<Vec<&str>> = vec![
        vec!["log", "--oneline", "--diff-filter=A"],
        vec!["log", "--oneline", "--diff-filter=D"],
        vec!["log", "--oneline", "--diff-filter=M", "-n", "10"],
        vec!["log", "--oneline", "--diff-filter=R", "--name-status"],
        vec!["log", "--oneline", "--diff-filter=T", "--name-status"],
        vec!["log", "--oneline", "--diff-filter=C", "--name-status"],
        vec!["log", "--oneline", "--diff-filter=AD"],
        vec!["log", "--oneline", "--diff-filter", "D"],
        vec![
            "log",
            "--oneline",
            "--diff-filter=D",
            "--diff-filter=",
            "-n",
            "5",
        ],
        vec![
            "log",
            "--oneline",
            "--diff-filter=D",
            "--diff-filter=",
            "--author=Alex",
        ],
        vec!["log", "--oneline", "--diff-filter=", "--author=Alex"],
        vec![
            "log",
            "--oneline",
            "--diff-filter=d",
            "--diff-filter=D",
            "--author=Alex",
        ],
        vec![
            "log",
            "--oneline",
            "--diff-filter=dD",
            "--diff-filter=D",
            "--author=Alex",
        ],
        vec!["log", "--oneline", "--diff-filter=d", "--diff-filter=A"],
        vec!["log", "--oneline", "--diff-filter=D*"],
        vec!["log", "--oneline", "--diff-filter=*"],
        vec!["log", "--oneline", "--diff-filter=*d"],
        vec![
            "log",
            "--oneline",
            "--diff-filter=d",
            "-S",
            "rename-payload",
        ],
        vec!["log", "--oneline", "--diff-filter=Z"],
        vec![
            "log",
            "--oneline",
            "--diff-filter=A",
            "--",
            "src/side_only.rs",
        ],
        vec![
            "log",
            "--oneline",
            "--full-diff",
            "--diff-filter=A",
            "--",
            "src/base.rs",
        ],
        vec![
            "-C",
            "src",
            "log",
            "--oneline",
            "--diff-filter=A",
            "--",
            "created.rs",
        ],
        vec!["log", "--oneline", "--first-parent", "--diff-filter=A"],
        vec!["log", "--oneline", "-m", "--diff-filter=A"],
        vec!["log", "--oneline", "-c", "--diff-filter=M"],
        vec!["log", "--oneline", &since_at, &until_at],
        vec!["log", "--oneline", &since_hi, &since_at, &until_at], // last --since wins!
        vec!["log", "--oneline", "2024-03-09T00:00:00Z..HEAD"],    // invalid rev check
        vec![
            "log",
            "--oneline",
            "--since=2024-03-12T00:00:00Z",
            "--until=2024-03-15T00:00:00Z",
            "--",
            "src/base.rs",
        ],
        vec![
            "log",
            "--oneline",
            "--since=2024-03-12",
            "--until=2024-03-15",
            "--author=Alex",
        ],
        vec![
            "log",
            "--oneline",
            "--fixed-strings",
            "--author",
            "Alex",
            &since_at,
            "--format=%H %s",
            "-n",
            "3",
            "--skip=2",
        ],
        vec!["log", "--oneline", "--author=Alex", "--skip=50", "-n", "5"],
        vec![
            "log",
            "--oneline",
            "--skip=3",
            "-n",
            "4",
            "--",
            "src/base.rs",
        ],
        vec![
            "log",
            "--oneline",
            "-S",
            "rename-payload",
            "--skip=1",
            "-n",
            "2",
        ],
        vec!["log", "--oneline", "--diff-filter=A", "--skip=2", "-n", "3"],
        vec![
            "log",
            "--oneline",
            "--reverse",
            "--author=Alex",
            "--skip=1",
            "-n",
            "3",
        ],
        vec!["log", "--oneline", "--merges"],
        vec!["log", "--oneline", "--merges", "--no-merges"],
    ];
    for q in &cases {
        r.assert_parity(q);
    }

    for accel_q in [
        &["--verify", "log", "--oneline", "--diff-filter=D"][..],
        &[
            "--verify",
            "log",
            "--oneline",
            "--diff-filter=A",
            "--",
            "src/side_only.rs",
        ],
        &["--verify", "log", "--oneline", "--merges"],
        &["--verify", "log", "--oneline", &since_at, &until_at],
        &[
            "--verify",
            "log",
            "--oneline",
            "--fixed-strings",
            "--author",
            "Alex",
            &since_at,
            "-n",
            "10",
            "--skip=2",
        ],
    ] {
        let v = String::from_utf8_lossy(&r.zgit(accel_q).stdout).into_owned();
        assert!(
            v.contains("accelerated-log"),
            "expected accelerated-log for {accel_q:?}, got:\n{v}"
        );
    }

    //Clock-skewed repository: child commit timestamp OLDER than parent commit timestamp!
    let skew = TempRepo::new("clock-skew");
    skew.write_file("f.txt", b"v1\n");
    assert!(skew.git(&["add", "f.txt"]).status.success());
    commit_at(
        &skew,
        "parent-future",
        "Alex <alex@example.com>",
        1_720_000_000,
    );
    for k in 0..8 {
        skew.write_file("f.txt", format!("v-old-{k}\n").as_bytes());
        assert!(skew.git(&["add", "f.txt"]).status.success());
        commit_at(
            &skew,
            &format!("child-old-{k}"),
            "Alice <alice@example.com>",
            1_710_000_000 + k * 60,
        );
    }
    assert!(skew.zgit(&["--rebuild-index"]).status.success());
    skew.assert_parity(&["log", "--oneline", "--since=@1715000000", "--author=Alex"]);
    skew.assert_parity(&["log", "--oneline", "--until=@1715000000", "--author=Alice"]);
}

#[test]
fn autowarm_cold_scoped_and_status_ls_files_singleflight() {
    let r = TempRepo::new("autowarm-sf");
    for i in 0..80 {
        r.write_file(
            "src/lib.rs",
            format!("pub const N: usize = {i};\n").as_bytes(),
        );
        r.write_file(
            "src/other.rs",
            format!("pub const M: usize = {i};\n").as_bytes(),
        );
        r.commit_all(&format!("c-{i}"));
    }

    //Cold scoped query triggers background auto-warm while returning immediately
    let out1 = Command::new(zgit_bin())
        .current_dir(&r.root)
        .env("ZGIT_GIT_BIN", stock_git())
        .env("ZGIT_CACHE_DIR", &r.cache)
        .args(["log", "-n", "10", "--oneline", "--", "src/lib.rs"])
        .output()
        .expect("cold-scoped call");
    assert_eq!(
        out1.stdout,
        r.git(&["log", "-n", "10", "--oneline", "--", "src/lib.rs"])
            .stdout
    );

    let deadline = Instant::now() + Duration::from_secs(5);
    let mut warmed = false;
    while Instant::now() < deadline {
        if fs::read_dir(&r.cache)
            .ok()
            .into_iter()
            .flatten()
            .flatten()
            .any(|e| e.path().extension().is_some_and(|x| x == "zgidx"))
        {
            warmed = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    assert!(
        warmed,
        "expected background auto-warmer to materialize .zgidx within 5s"
    );

    let v = String::from_utf8_lossy(
        &r.zgit(&[
            "--verify",
            "log",
            "-n",
            "10",
            "--oneline",
            "--",
            "src/lib.rs",
        ])
        .stdout,
    )
    .into_owned();
    assert!(
        v.contains("accelerated-log"),
        "expected warm accelerated-log after auto-warm, got:\n{v}"
    );

    //Plain `git status` + `git ls-files` singleflight + `.gitignore` invalidation
    assert!(r.zgit(&["--stats", "--enable"]).status.success());
    r.write_file("build.tmp", b"ignored-soon\n");
    let exp_st = r.git(&["status"]).stdout;
    let exp_ls = r
        .git(&["ls-files", "-co", "--exclude-standard", "-z"])
        .stdout;

    let bar = Arc::new(Barrier::new(10));
    std::thread::scope(|s| {
        let mut hs = Vec::new();
        for k in 0..10 {
            let b = Arc::clone(&bar);
            let r_ref = &r;
            hs.push(s.spawn(move || {
                b.wait();
                if k % 2 == 0 {
                    (true, r_ref.zgit(&["status"]))
                } else {
                    (
                        false,
                        r_ref.zgit(&["ls-files", "-co", "--exclude-standard", "-z"]),
                    )
                }
            }));
        }
        for h in hs {
            let (is_st, o) = h.join().unwrap();
            assert!(o.status.success());
            assert_eq!(o.stdout, if is_st { &exp_st } else { &exp_ls }[..]);
        }
    });

    //Adding `.gitignore` must immediately invalidate both `status` and `ls-files` singleflight keys!
    r.write_file(".gitignore", b"*.tmp\n");
    r.assert_parity(&["status"]);
    r.assert_parity(&["ls-files", "-co", "--exclude-standard", "-z"]);

    //`-C <dir>` fast plumbing (`rev-parse`, `cat-file -t`, `show -s`)
    let root_s = r.root.to_str().unwrap();
    for plumb in [
        &["-C", root_s, "rev-parse", "HEAD"][..],
        &["-C", root_s, "cat-file", "-t", "HEAD"],
        &["-C", root_s, "show", "-s", "--oneline", "HEAD"],
    ] {
        let zo = r.zgit(plumb);
        let go = r.git(&plumb[2..]);
        assert_eq!(zo.status.code(), go.status.code());
        assert_eq!(zo.stdout, go.stdout);
    }

    let stats_json = String::from_utf8_lossy(&r.zgit(&["--stats", "--json"]).stdout).into_owned();
    assert!(
        stats_json.contains("\"latency\":{")
            && stats_json.contains("\"recent_events\":[")
            && stats_json.contains("\"total_calls\":"),
        "expected latency + recent_events + total_calls in --stats --json:\n{stats_json}"
    );
}

#[test]
fn rev_list_shortlog_invert_grep_and_cache_cli() {
    use std::io::Write;
    use std::time::{Duration, Instant};

    let r = TempRepo::new("revlist-shortlog-cache");
    r.write_file(
        ".mailmap",
        b"Mapped Alice <mapped.alice@example.com> OldAlice <old.alice@example.com>\n",
    );
    let mut fi = String::with_capacity(64_000);
    fi.push_str(
        "commit refs/heads/main\nmark :1\nauthor OldAlice <old.alice@example.com> 1700000100 +0000\ncommitter Alex <alex@example.com> 1700000100 +0000\ndata 20\ninit sym_alpha base\nM 100644 inline .mailmap\ndata 73\nMapped Alice <mapped.alice@example.com> OldAlice <old.alice@example.com>\n\nM 100644 inline src/engine.rs\ndata 22\npub fn sym_alpha() {}\n\n",
    );
    let mut prev = 1usize;
    let mut mark = 1usize;
    for i in 1..=80usize {
        mark += 1;
        let ts = 1700000100u64 + (i as u64) * 3600;
        let (aname, aemail) = if i == 42 {
            ("RareMaintainer", "rare@example.com")
        } else if i % 3 == 0 {
            ("Alex", "alex@example.com")
        } else if i % 3 == 1 {
            ("OldAlice", "old.alice@example.com")
        } else {
            ("Bob", "bob@example.com")
        };
        let (cname, cemail) = if i % 2 == 0 {
            ("Alex", "alex@example.com")
        } else {
            ("ReleaseBot", "bot@example.com")
        };
        let msg = if i % 5 == 0 {
            format!("WIP draft step {i} ticket_{i}")
        } else {
            format!("ship feature {i} ticket_{i}")
        };
        let path = if i % 4 == 0 {
            "src/engine.rs"
        } else {
            "src/other.rs"
        };
        let body = if i % 7 == 0 {
            format!("pub fn sym_alpha() {{ let v = {i}; }}\n")
        } else {
            format!("pub fn helper_{i}() {{}}\n")
        };
        fi.push_str(&format!(
            "commit refs/heads/main\nmark :{mark}\nauthor {aname} <{aemail}> {ts} +0000\ncommitter {cname} <{cemail}> {ts} +0000\ndata {}\n{msg}\nfrom :{prev}\nM 100644 inline {path}\ndata {}\n{body}\n",
            msg.len(),
            body.len()
        ));
        prev = mark;
        if i == 30 {
            fi.push_str(&format!("reset refs/heads/v1\nfrom :{mark}\n"));
        }
        if i == 50 {
            let side = mark + 1;
            let merge = mark + 2;
            let side_msg = "mergeable side fix sym_alpha";
            let side_body = "pub fn sym_alpha_side() {}\n";
            fi.push_str(&format!(
                "commit refs/heads/side\nmark :{side}\nauthor Alex <alex@example.com> {} +0000\ncommitter Alex <alex@example.com> {} +0000\ndata {}\n{side_msg}\nfrom :30\nM 100644 inline src/side.rs\ndata {}\n{side_body}\n",
                ts + 60,
                ts + 60,
                side_msg.len(),
                side_body.len()
            ));
            let mmsg = "Merge branch 'side' into main";
            fi.push_str(&format!(
                "commit refs/heads/main\nmark :{merge}\nauthor Alex <alex@example.com> {} +0000\ncommitter Alex <alex@example.com> {} +0000\ndata {}\n{mmsg}\nfrom :{prev}\nmerge :{side}\nM 100644 inline src/side.rs\ndata {}\n{side_body}\n",
                ts + 120,
                ts + 120,
                mmsg.len(),
                side_body.len()
            ));
            mark = merge;
            prev = merge;
        }
    }
    let stock_git_buf = stock_git();
    let stock_git = stock_git_buf.as_path();
    let mut child = Command::new(stock_git)
        .arg("-C")
        .arg(&r.root)
        .args(["fast-import", "--quiet"])
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(fi.as_bytes())
        .unwrap();
    assert!(child.wait().unwrap().success());
    assert!(r.git(&["checkout", "-f", "main"]).status.success());
    assert!(
        r.git(&["notes", "add", "-m", "note_only_marker", "HEAD"])
            .status
            .success()
    );

    // 1.BDAT (`commit-graph --changed-paths`) repo STILL spawns background auto-warm on cold path query!
    assert!(
        r.git(&["commit-graph", "write", "--reachable", "--changed-paths"])
            .status
            .success()
    );
    let cold_bdat = r.zgit(&["log", "-n", "5", "--oneline", "--", "src/engine.rs"]);
    assert_eq!(
        cold_bdat.stdout,
        r.git(&["log", "-n", "5", "--oneline", "--", "src/engine.rs"])
            .stdout
    );
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut has_idx_and_meta = false;
    while Instant::now() < deadline {
        let mut saw_idx = false;
        let mut saw_meta = false;
        if let Ok(rd) = fs::read_dir(&r.cache) {
            for e in rd.flatten() {
                let ext = e
                    .path()
                    .extension()
                    .and_then(|x| x.to_str())
                    .unwrap_or("")
                    .to_string();
                saw_idx |= ext == "zgidx";
                saw_meta |= ext == "zgmeta";
            }
        }
        if saw_idx && saw_meta {
            has_idx_and_meta = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    assert!(
        has_idx_and_meta,
        "expected BDAT repo cold query to auto-warm both .zgidx and .zgmeta within 5s"
    );

    // 2.`--invert-grep` bugfix + positive acceleration (`-S` + `--invert-grep`, `--author` + `--invert-grep`, path + `--invert-grep`)
    for q in [
        &[
            "log",
            "--oneline",
            "-S",
            "sym_alpha",
            "--grep=WIP",
            "--invert-grep",
        ][..],
        &[
            "log",
            "--oneline",
            "--author=Alex",
            "--grep=WIP",
            "--invert-grep",
        ],
        &[
            "log",
            "--oneline",
            "--grep=WIP",
            "--invert-grep",
            "--",
            "src/engine.rs",
        ],
        &["log", "--oneline", "--grep=WIP", "--invert-grep"],
        &["log", "-1", "--format=%H %s"],
        &["log", "-n", "5", "--oneline"],
    ] {
        r.assert_parity(q);
    }
    let inv_verify = String::from_utf8_lossy(
        &r.zgit(&[
            "--verify",
            "log",
            "--oneline",
            "--no-use-mailmap",
            "--author=RareMaintainer",
            "--grep=WIP",
            "--invert-grep",
        ])
        .stdout,
    )
    .into_owned();
    assert!(
        inv_verify.contains("accelerated-log"),
        "expected --author + --invert-grep to take accelerated-log route:\n{inv_verify}"
    );
    let pickaxe_inv_verify = String::from_utf8_lossy(
        &r.zgit(&[
            "--verify",
            "log",
            "--oneline",
            "-S",
            "sym_alpha",
            "--grep=WIP",
            "--invert-grep",
        ])
        .stdout,
    )
    .into_owned();
    assert!(
        pickaxe_inv_verify.contains("accelerated-log"),
        "expected -S + --invert-grep to take accelerated-log route:\n{pickaxe_inv_verify}"
    );

    // 3.`git rev-list` parity + acceleration across flags, mailmap/notes, zero-hit, and error codes
    for q in [
        &["rev-list", "--count", "--grep=ship feature", "HEAD"][..],
        &[
            "rev-list",
            "--count",
            "--grep=NONEXISTENT_TOKEN_XYZ",
            "HEAD",
        ],
        &["rev-list", "--grep=NONEXISTENT_TOKEN_XYZ", "HEAD"],
        &["rev-list", "--grep=note_only_marker", "HEAD"],
        &["rev-list", "--author=OldAlice", "HEAD"],
        &["rev-list", "--author=Mapped Alice", "HEAD"],
        &[
            "rev-list",
            "--committer=ReleaseBot",
            "--grep=WIP",
            "--invert-grep",
            "HEAD",
        ],
        &["rev-list", "--count", "v1..HEAD", "--", "src/engine.rs"],
        &["rev-list", "--oneline", "--merges", "HEAD"],
        &[
            "rev-list",
            "--header",
            "-z",
            "-n",
            "3",
            "--grep=ticket_",
            "HEAD",
        ],
        &[
            "rev-list",
            "--timestamp",
            "--reverse",
            "--skip=2",
            "-n",
            "4",
            "--grep=ship",
            "HEAD",
        ],
        &[
            "rev-list",
            "--since=@1700050000",
            "--until=@1700200000",
            "--author=Alex",
            "HEAD",
        ],
        &[
            "rev-list",
            "--first-parent",
            "--no-merges",
            "--grep=ticket_",
            "HEAD",
        ],
        &["rev-list", "--parents", "-n", "5", "HEAD"],
        &["rev-list"],
        &["rev-list", "--use-mailmap", "HEAD"],
        &["rev-list", "--grep=[unclosed", "HEAD"],
    ] {
        r.assert_parity(q);
    }
    let rl_verify = String::from_utf8_lossy(
        &r.zgit(&[
            "--verify",
            "rev-list",
            "--count",
            "--grep=ticket_40",
            "HEAD",
        ])
        .stdout,
    )
    .into_owned();
    assert!(
        rl_verify.contains("accelerated-log"),
        "expected rev-list --count --grep to take accelerated-log route:\n{rl_verify}"
    );

    // 4.`git shortlog` parity + acceleration + `.mailmap` + `log.mailmap=false` + piped stdin mode!
    assert!(r.git(&["config", "log.mailmap", "false"]).status.success());
    for q in [
        &["shortlog", "-sn", "--grep=ship feature", "HEAD"][..],
        &["shortlog", "-sne", "--author=OldAlice", "HEAD"],
        &["shortlog", "-sne", "--author=Mapped Alice", "HEAD"],
        &["shortlog", "-snc", "--grep=WIP", "--invert-grep", "HEAD"],
        &[
            "shortlog",
            "--committer",
            "-sn",
            "v1..HEAD",
            "--",
            "src/engine.rs",
        ],
        &["shortlog", "--group=committer", "-sn", "--merges", "HEAD"],
        &[
            "shortlog",
            "-sn",
            "--skip=1",
            "--max-count=3",
            "--grep=ticket_",
            "HEAD",
        ],
        &["shortlog", "-sn", "-2", "--author=Alex", "HEAD"],
        &["shortlog", "-sn", "--grep=NONEXISTENT_TOKEN_XYZ", "HEAD"],
        &["shortlog", "--committer=Alex", "HEAD"],
        &["shortlog", "-n5", "HEAD"],
        &["shortlog", "--use-mailmap", "HEAD"],
    ] {
        r.assert_parity(q);
    }
    let sl_verify = String::from_utf8_lossy(
        &r.zgit(&["--verify", "shortlog", "-sne", "--grep=ticket_40", "HEAD"])
            .stdout,
    )
    .into_owned();
    assert!(
        sl_verify.contains("accelerated-log"),
        "expected shortlog -sne --grep to take accelerated-log route:\n{sl_verify}"
    );

    //Piped stdin mode: `git log HEAD | zgit shortlog -sn` must read stdin untouched!
    let log_raw = r.git(&["log", "-n", "15", "HEAD"]).stdout;
    let run_piped = |bin: &Path| -> std::process::Output {
        let mut c = Command::new(bin);
        c.current_dir(&r.root)
            .env("ZGIT_CACHE_DIR", &r.cache)
            .env("ZGIT_GIT_BIN", stock_git)
            .args(["shortlog", "-sne"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut ch = c.spawn().unwrap();
        ch.stdin.as_mut().unwrap().write_all(&log_raw).unwrap();
        ch.wait_with_output().unwrap()
    };
    let z_pipe = run_piped(&zgit_bin());
    let g_pipe = run_piped(stock_git);
    assert_eq!(z_pipe.status.code(), g_pipe.status.code());
    assert_eq!(z_pipe.stdout, g_pipe.stdout);
    assert!(!z_pipe.stdout.is_empty());

    // 5.`zgit --cache` (`--warm`, `--status`, `--json`, `--gc` orphan cleanup)
    let ws = r.root.parent().unwrap().join("ws-warm-suite");
    let sub_a = ws.join("repo-alpha");
    let sub_b = ws.join("repo-ephemeral");
    for d in [&sub_a, &sub_b] {
        fs::create_dir_all(d).unwrap();
        assert!(
            Command::new(stock_git)
                .arg("-C")
                .arg(d)
                .args(["init", "-q"])
                .status()
                .unwrap()
                .success()
        );
        assert!(
            Command::new(stock_git)
                .arg("-C")
                .arg(d)
                .args(["config", "user.name", "T"])
                .status()
                .unwrap()
                .success()
        );
        assert!(
            Command::new(stock_git)
                .arg("-C")
                .arg(d)
                .args(["config", "user.email", "t@t"])
                .status()
                .unwrap()
                .success()
        );
        fs::write(d.join("hello.rs"), b"pub fn hi() {}\n").unwrap();
        assert!(
            Command::new(stock_git)
                .arg("-C")
                .arg(d)
                .args(["add", "."])
                .status()
                .unwrap()
                .success()
        );
        assert!(
            Command::new(stock_git)
                .arg("-C")
                .arg(d)
                .args(["commit", "-qm", "init"])
                .status()
                .unwrap()
                .success()
        );
    }
    let warm_out = r.zgit(&["--cache", "--warm", ws.to_str().unwrap()]);
    assert!(
        warm_out.status.success(),
        "warm stderr: {}",
        String::from_utf8_lossy(&warm_out.stderr)
    );
    let status_json = String::from_utf8_lossy(&r.zgit(&["--cache", "--json"]).stdout).into_owned();
    assert!(
        status_json.contains("\"repo\":\"repo-alpha\"")
            && status_json.contains("\"repo\":\"repo-ephemeral\""),
        "expected warmed repos in --cache --json:\n{status_json}"
    );
    fs::remove_dir_all(&sub_b).unwrap();
    let status_after_rm = String::from_utf8_lossy(&r.zgit(&["--cache"]).stdout).into_owned();
    assert!(
        status_after_rm.contains("orphaned-repo"),
        "expected deleted repo to show orphaned-repo:\n{status_after_rm}"
    );
    let gc_out = r.zgit(&["--cache", "--gc"]);
    assert!(gc_out.status.success());
    let status_after_gc =
        String::from_utf8_lossy(&r.zgit(&["--cache", "--json"]).stdout).into_owned();
    assert!(
        status_after_gc.contains("\"repo\":\"repo-alpha\"")
            && !status_after_gc.contains("\"repo\":\"repo-ephemeral\""),
        "expected --cache --gc to prune deleted repo-ephemeral while keeping repo-alpha:\n{status_after_gc}"
    );
}

#[test]
fn ancestry_pcre_shallow_reftable_follow_blame_and_grep() {
    let stock_git_buf = stock_git();
    let stock_git = stock_git_buf.as_path();
    let r = TempRepo::new("ancestry-pcre-follow");

    //Seed commit 1: `ancient.rs` + `old_ren.rs` + Unicode long-s commit message (`ſecret_long_s_token`)
    fs::write(
        r.root.join("ancient.rs"),
        b"pub fn ancient_fn() -> u32 {\n    let ancient_tok = 42;\n    ancient_tok\n}\n",
    )
    .unwrap();
    fs::write(
        r.root.join("old_ren.rs"),
        b"pub fn pre_rename() {\n    let pre_rename_secret = 777;\n}\n",
    )
    .unwrap();
    r.git(&["add", "."]);
    r.git(&[
        "commit",
        "-qm",
        "c1: add ancient and \u{017F}ecret_long_s_token",
    ]);
    r.git(&["tag", "t0"]);

    //Commit 2: second edit to `ancient.rs`, annotated tag `v1.0`
    fs::write(
        r.root.join("ancient.rs"),
        b"pub fn ancient_fn() -> u32 {\n    let ancient_tok = 99;\n    ancient_tok + 1\n}\n",
    )
    .unwrap();
    r.git(&["add", "ancient.rs"]);
    r.git(&[
        "commit",
        "-qm",
        "c2: update ancient_fn magic_42 literal foo+bar   123",
    ]);
    r.git(&["tag", "-a", "v1.0", "-m", "release 1.0"]);
    r.git(&["tag", "t1"]);

    //Commit 3: rename `old_ren.rs` -> `new_ren.rs` without mentioning `pre_rename_secret`
    r.git(&["mv", "old_ren.rs", "new_ren.rs"]);
    r.git(&["commit", "-qm", "c3: rename old_ren to new_ren"]);
    r.git(&["tag", "t2"]);

    //Side branch `feat` from `v1.0` with conflict on `conflict.txt`
    r.git(&["checkout", "-qb", "feat", "v1.0"]);
    fs::write(
        r.root.join("conflict.txt"),
        b"feat side line\nRARE_FEAT_TOKEN_881\n",
    )
    .unwrap();
    r.git(&["add", "conflict.txt"]);
    r.git(&["commit", "-qm", "feat1: alpha_two side change"]);
    r.git(&["tag", "t_feat"]);

    //Back to `main`: conflicting `conflict.txt`, then evil/conflict-resolved merge of `feat`!
    r.git(&["checkout", "-q", "main"]);
    fs::write(r.root.join("conflict.txt"), b"main side line\n").unwrap();
    r.git(&["add", "conflict.txt"]);
    r.git(&["commit", "-qm", "c4: main conflict prep"]);
    r.git(&["tag", "t3"]);

    let merge_out = r.git(&["merge", "--no-commit", "feat"]);
    assert!(
        !merge_out.status.success(),
        "expected merge conflict on conflict.txt"
    );
    fs::write(
        r.root.join("conflict.txt"),
        b"resolved header\nEVIL_MERGE_ONLY_TOKEN_992\n",
    )
    .unwrap();
    r.git(&["add", "conflict.txt"]);
    r.git(&["commit", "-qm", "c5: resolved merge"]);
    r.git(&["tag", "t4"]);

    //Add 20 commits touching only `churn.txt` (leaving `ancient.rs` untouched for 22+ commits!)
    for k in 0..20 {
        fs::write(
            r.root.join("churn.txt"),
            format!("churn_step_{k}\nmagic_\x34\x32_{k}\n"),
        )
        .unwrap();
        r.git(&["add", "churn.txt"]);
        r.git(&["commit", "-qm", &format!("churn commit {k}")]);
        if k % 4 == 0 {
            r.git(&["tag", &format!("t_ch_{k}")]);
        }
    }
    r.git(&["tag", "v2.0"]);

    //Orphan branch to test disjoint `merge-base` exit code `1`
    r.git(&["checkout", "--orphan", "orphan_br"]);
    r.git(&["rm", "-rf", "-q", "."]);
    fs::write(r.root.join("orphan.txt"), b"isolated root\n").unwrap();
    r.git(&["add", "orphan.txt"]);
    r.git(&["commit", "-qm", "orphan root"]);
    r.git(&["checkout", "-q", "main"]);

    //Warm ZGITIDX1 v23 on `r`
    assert!(
        r.zgit(&["--cache", "--warm", r.root.to_str().unwrap()])
            .status
            .success()
    );

    // 1.Storm coalescing & broad read-only supervision routes vs mutating direct-exec
    for ro_probe in [
        (&["--verify", "diff", "HEAD~2"][..], "singleflight-diff"),
        (
            &["--verify", "diff", "--stat", "v1.0", "HEAD"][..],
            "singleflight-diff",
        ),
        (&["--verify", "show", "HEAD"][..], "guarded-passthrough"),
        (
            &["--verify", "grep", "churn_step_19"][..],
            "singleflight-diff",
        ),
        (&["--verify", "worktree", "list"][..], "guarded-passthrough"),
        (&["--verify", "ls-tree", "HEAD"][..], "accelerated-log"),
        (
            &["--verify", "ls-tree", "-l", "HEAD"][..],
            "guarded-passthrough",
        ),
        (&["--verify", "branch", "-a"][..], "guarded-passthrough"),
        (&["--verify", "tag", "-l"][..], "guarded-passthrough"),
        (
            &["--verify", "reflog", "-n", "3"][..],
            "guarded-passthrough",
        ),
        (&["--verify", "config", "--list"][..], "guarded-passthrough"),
    ] {
        let out = String::from_utf8_lossy(&r.zgit(ro_probe.0).stdout).into_owned();
        assert!(
            out.contains(ro_probe.1),
            "route mismatch for {:?}: expected {}, got:\n{out}",
            ro_probe.0,
            ro_probe.1
        );
    }
    for mut_probe in [
        &["--verify", "branch", "new_mutating_branch"][..],
        &["--verify", "tag", "new_mutating_tag"],
    ] {
        let res = r.zgit(mut_probe);
        assert_eq!(res.status.code(), Some(2));
        assert!(String::from_utf8_lossy(&res.stderr).contains("only accepts read-only commands"));
    }

    // 2.Instant DAG ancestry, containment, & pure `rev-list --count`
    for q in [
        &["merge-base", "main", "feat"][..],
        &["merge-base", "--all", "main", "feat"],
        &["merge-base", "--is-ancestor", "v1.0", "HEAD"],
        &["merge-base", "--is-ancestor", "HEAD", "v1.0"],
        &["merge-base", "main", "orphan_br"],
        &["tag", "--contains", "HEAD"],
        &["tag", "--contains", "v1.0"],
        &["tag", "-n1", "--contains", "HEAD"],
        &["tag", "--contains", "orphan_br"],
        &["branch", "--contains", "HEAD"],
        &["branch", "-a", "--contains", "v1.0"],
        &["branch", "--contains", "orphan_br"],
        &["rev-list", "--count", "HEAD"],
        &["rev-list", "--count", "v1.0..HEAD"],
        &["rev-list", "--count", "--no-merges", "HEAD"],
        &["rev-list", "--count", "--merges", "HEAD"],
        &["rev-list", "--count", "--skip=3", "-n", "5", "HEAD"],
    ] {
        r.assert_parity(q);
    }
    for accel_q in [
        &["--verify", "merge-base", "main", "feat"][..],
        &["--verify", "merge-base", "--is-ancestor", "v1.0", "HEAD"],
        &["--verify", "tag", "--contains", "HEAD"],
        &["--verify", "rev-list", "--count", "v1.0..HEAD"],
    ] {
        let v = String::from_utf8_lossy(&r.zgit(accel_q).stdout).into_owned();
        assert!(
            v.contains("accelerated-log"),
            "expected accelerated-log for {accel_q:?}:\n{v}"
        );
    }

    // 3.PCRE2 (`-P` / `--perl-regexp`) including inline `(?i)` + Unicode U+017F `'ſ'` & malformed syntax!
    for pq in [
        &[
            "log",
            "--oneline",
            "-P",
            "--grep=(?i)secret_long_s_token",
            "HEAD",
        ][..],
        &[
            "log",
            "--oneline",
            "-P",
            "-i",
            "--grep=secret_long_s_token",
            "HEAD",
        ],
        &[
            "log",
            "--oneline",
            "-P",
            "--grep=\\Qfoo+bar\\E\\s+\\d+",
            "HEAD",
        ],
        &[
            "log",
            "--oneline",
            "-P",
            "-G",
            "RARE_(?:FEAT|NONE)_TOKEN_\\d+",
            "HEAD",
        ],
        &[
            "log",
            "--oneline",
            "-P",
            "--pickaxe-regex",
            "-S",
            "magic_\\x34\\x32_15",
            "HEAD",
        ],
        &[
            "log",
            "--oneline",
            "-P",
            "--grep=nonexistent_pcre_literal_999",
            "HEAD",
        ],
        &[
            "log",
            "--oneline",
            "-P",
            "--grep=valid_lit(?BAD_PCRE_GROUP",
            "HEAD",
        ],
    ] {
        r.assert_parity(pq);
    }

    // 4.`blame`, `log -L`, & `log --follow` (including rename preservation on `new_ren.rs`!)
    for bq in [
        &["blame", "HEAD", "--", "ancient.rs"][..],
        &["blame", "-L", "1,2", "HEAD", "--", "ancient.rs"],
        &["blame", "--line-porcelain", "HEAD", "--", "ancient.rs"],
        &["log", "-L", "1,3:ancient.rs"],
        &["log", "-L", ":ancient_fn:ancient.rs", "HEAD"],
        &["log", "-L", "1,2:ancient.rs", "t4..HEAD"],
        &["log", "-L", "1,2:ancient.rs", "v2.0..v2.0"],
        &["log", "-L", "999,1005:ancient.rs", "HEAD"],
        &["log", "--follow", "--oneline", "--", "ancient.rs"],
        &[
            "log",
            "--follow",
            "-p",
            "-S",
            "ancient_tok",
            "--",
            "ancient.rs",
        ],
        &["log", "--follow", "--oneline", "--", "new_ren.rs"],
        &[
            "log",
            "--follow",
            "-p",
            "-S",
            "pre_rename_secret",
            "--",
            "new_ren.rs",
        ],
        &[
            "log",
            "--follow",
            "--oneline",
            "--",
            "ancient.rs",
            "new_ren.rs",
        ],
    ] {
        r.assert_parity(bq);
    }
    for accel_b in [
        &["--verify", "blame", "HEAD", "--", "ancient.rs"][..],
        &["--verify", "log", "-L", "1,2:ancient.rs", "HEAD"],
        &[
            "--verify",
            "log",
            "--follow",
            "--oneline",
            "--",
            "ancient.rs",
        ],
    ] {
        let v = String::from_utf8_lossy(&r.zgit(accel_b).stdout).into_owned();
        assert!(
            v.contains("accelerated-log"),
            "expected accelerated-log for {accel_b:?}:\n{v}"
        );
    }

    // 5.Historical multi-revision `git grep` (including conflict-resolved merge token & 0-hit validation!)
    for gq in [
        &[
            "grep",
            "-n",
            "EVIL_MERGE_ONLY_TOKEN_992",
            "t0",
            "t1",
            "t2",
            "t3",
            "t4",
            "v2.0",
        ][..],
        &[
            "grep",
            "-l",
            "RARE_FEAT_TOKEN_881",
            "t0",
            "t1",
            "t_feat",
            "t3",
            "t4",
        ],
        &[
            "grep",
            "-c",
            "ancient_tok",
            "t0",
            "t1",
            "v2.0",
            "--",
            "ancient.rs",
        ],
        &[
            "grep",
            "COMPLETELY_ABSENT_SNAPSHOT_99999",
            "t0",
            "t1",
            "t2",
            "t3",
            "t4",
            "v2.0",
        ],
        &[
            "grep",
            "-P",
            "(?i)evil_merge_only_token_\\d+",
            "t0",
            "t1",
            "t3",
            "t4",
        ],
        &["grep", "-E", "[unclosed_bracket_err", "t0", "t1"],
    ] {
        r.assert_parity(gq);
    }
    let grep_v = String::from_utf8_lossy(
        &r.zgit(&[
            "--verify",
            "grep",
            "EVIL_MERGE_ONLY_TOKEN_992",
            "t0",
            "t1",
            "t2",
            "t3",
            "t4",
        ])
        .stdout,
    )
    .into_owned();
    assert!(
        grep_v.contains("accelerated-log"),
        "expected accelerated-log on historical grep:\n{grep_v}"
    );

    // 6.Shallow clone (`--depth=4`) + depth deepening (`fetch --depth=8`)!
    let shallow_dir = r.root.parent().unwrap().join("shallow-clone");
    let file_url = format!("file://{}", r.root.display());
    assert!(
        Command::new(stock_git)
            .args([
                "clone",
                "-q",
                "--depth=4",
                &file_url,
                shallow_dir.to_str().unwrap()
            ])
            .status()
            .unwrap()
            .success()
    );
    let sr = TempRepo {
        root: shallow_dir,
        cache: r.cache.clone(),
    };
    assert!(
        sr.zgit(&["--cache", "--warm", sr.root.to_str().unwrap()])
            .status
            .success()
    );
    for sq in [
        &["log", "--oneline", "-S", "churn_step_18", "HEAD"][..],
        &["log", "--oneline", "-S", "churn_step_16", "HEAD"],
        &["log", "--oneline", "-S", "ancient_tok", "HEAD"],
        &["rev-list", "--count", "HEAD"],
    ] {
        sr.assert_parity(sq);
    }
    let sv = String::from_utf8_lossy(
        &sr.zgit(&[
            "--verify",
            "log",
            "--oneline",
            "-S",
            "completely_missing_shallow_xyz",
            "HEAD",
        ])
        .stdout,
    )
    .into_owned();
    assert!(
        sv.contains("accelerated-log"),
        "expected shallow clone to accelerate:\n{sv}"
    );
    assert!(
        sr.git(&["fetch", "-q", "--depth=10", "origin"])
            .status
            .success()
    );
    sr.assert_parity(&["log", "--oneline", "-S", "churn_step_12", "HEAD"]);
    sr.assert_parity(&["rev-list", "--count", "HEAD"]);

    // 7.Git 2.45+ `reftable` reference backend (`--ref-format=reftable`)!
    let rt_dir = r.root.parent().unwrap().join("reftable-repo");
    fs::create_dir_all(&rt_dir).unwrap();
    if Command::new(stock_git)
        .arg("-C")
        .arg(&rt_dir)
        .args(["init", "-q", "--ref-format=reftable", "-b", "main"])
        .status()
        .is_ok_and(|s| s.success())
    {
        let rt = TempRepo {
            root: rt_dir,
            cache: r.cache.clone(),
        };
        rt.git(&["config", "user.name", "RT"]);
        rt.git(&["config", "user.email", "rt@zengit.dev"]);
        for k in 0..8 {
            fs::write(rt.root.join("rt.txt"), format!("reftable_payload_{k}\n")).unwrap();
            rt.git(&["add", "rt.txt"]);
            rt.git(&["commit", "-qm", &format!("rt commit {k}")]);
            if k == 2 {
                rt.git(&["tag", "-a", "rt-v1", "-m", "annotated rt tag"]);
            }
        }
        assert!(
            rt.zgit(&["--cache", "--warm", rt.root.to_str().unwrap()])
                .status
                .success()
        );
        for rq in [
            &["log", "--oneline", "-S", "reftable_payload_5", "HEAD"][..],
            &["log", "--oneline", "-S", "missing_rt_999", "HEAD"],
            &["merge-base", "--is-ancestor", "rt-v1", "HEAD"],
            &["tag", "--contains", "rt-v1"],
            &["rev-list", "--count", "rt-v1..HEAD"],
            &["grep", "reftable_payload_2", "rt-v1", "HEAD"],
        ] {
            rt.assert_parity(rq);
        }
        let rtv = String::from_utf8_lossy(
            &rt.zgit(&[
                "--verify",
                "log",
                "--oneline",
                "-S",
                "missing_rt_999",
                "HEAD",
            ])
            .stdout,
        )
        .into_owned();
        assert!(
            rtv.contains("accelerated-log"),
            "expected reftable repo to accelerate:\n{rtv}"
        );
        let rtv_mb = String::from_utf8_lossy(
            &rt.zgit(&["--verify", "merge-base", "--is-ancestor", "rt-v1", "HEAD"])
                .stdout,
        )
        .into_owned();
        assert!(
            rtv_mb.contains("accelerated-log"),
            "expected reftable merge-base to accelerate:\n{rtv_mb}"
        );
    }
}

#[test]
fn linked_worktrees_blob_show_dates_all_refs_and_diff_storms() {
    use std::os::unix::fs::symlink;

    let r = TempRepo::new("worktrees-dates-refs");
    let stock_git_buf = stock_git();
    let stock_git = stock_git_buf.as_path();

    //Build rich commit DAG: dated commits, deletes, symlink, binary blob, tags, remote ref,
    //unmerged side branch, merged feature branch with evil conflict token, and untouched p0 run.
    r.write_file("sub/deep.rs", b"pub fn alpha_fn() -> u32 {\n    101\n}\n");
    r.write_file("ephemeral.txt", b"temporary_file_to_delete\n");
    r.write_file("bin.dat", b"\x00\x01\x02RAW_BIN_PAYLOAD\xff\x00");
    symlink("sub/deep.rs", r.root.join("link.sym")).unwrap();
    let c0_env = [
        ("GIT_AUTHOR_DATE", "2025-02-10T12:00:00Z"),
        ("GIT_COMMITTER_DATE", "2025-02-10T12:00:00Z"),
    ];
    assert!(r.git(&["add", "."]).status.success());
    let mut cmd0 = Command::new(stock_git);
    cmd0.arg("-C")
        .arg(&r.root)
        .args(["commit", "-qm", "c0 base"]);
    for (k, v) in c0_env {
        cmd0.env(k, v);
    }
    assert!(cmd0.status().unwrap().success());
    assert!(
        r.git(&["tag", "-a", "v1.0", "-m", "release v1.0"])
            .status
            .success()
    );

    //Delete `ephemeral.txt` so `--diff-filter=d` vs `--diff-filter=D` are sharply distinguished!
    fs::remove_file(r.root.join("ephemeral.txt")).unwrap();
    assert!(r.git(&["add", "-A"]).status.success());
    let mut cmd_del = Command::new(stock_git);
    cmd_del
        .arg("-C")
        .arg(&r.root)
        .args(["commit", "-qm", "delete ephemeral"])
        .env("GIT_AUTHOR_DATE", "2025-06-15T15:30:00Z")
        .env("GIT_COMMITTER_DATE", "2025-06-15T15:30:00Z");
    assert!(cmd_del.status().unwrap().success());

    //Unmerged side branch with a branch-exclusive token (reachable ONLY via `--all` / `--branches` / `--remotes`).
    assert!(
        r.git(&["checkout", "-q", "-b", "unmerged-side"])
            .status
            .success()
    );
    r.write_file(
        "side_only.rs",
        b"pub const UNMERGED_SIDE_SECRET_808: u64 = 808;\n",
    );
    r.commit_all("unmerged side commit");
    let side_tip = String::from_utf8(r.git(&["rev-parse", "HEAD"]).stdout)
        .unwrap()
        .trim()
        .to_string();
    assert!(
        r.git(&["update-ref", "refs/remotes/origin/unmerged-side", &side_tip])
            .status
            .success()
    );
    assert!(r.git(&["tag", "side-tag", "HEAD"]).status.success());

    //Back to `main`: create a merged feature branch + conflict merge + long untouched `p0` run for `last-modified`.
    assert!(r.git(&["checkout", "-q", "main"]).status.success());
    assert!(
        r.git(&["checkout", "-q", "-b", "merged-feat"])
            .status
            .success()
    );
    r.write_file("conflict.txt", b"feat_side_conflict_val\n");
    r.write_file(
        "feat_mod.rs",
        b"pub const MERGED_FEAT_TOK_404: u32 = 404;\n",
    );
    r.commit_all("merged feat commit");
    assert!(r.git(&["checkout", "-q", "main"]).status.success());
    r.write_file("conflict.txt", b"main_side_conflict_val\n");
    r.commit_all("main conflict commit");
    let _ = r.git(&["merge", "--no-commit", "merged-feat"]);
    r.write_file("conflict.txt", b"EVIL_DIFF_PAIR_TOKEN_777\n");
    assert!(r.git(&["add", "conflict.txt"]).status.success());
    assert!(
        r.git(&["commit", "-qm", "evil merge resolution"])
            .status
            .success()
    );

    //Update `sub/deep.rs` once, then add 25 commits touching ONLY `noise.txt` (exercising `last-modified` p0 jumps).
    r.write_file(
        "sub/deep.rs",
        b"pub fn alpha_fn() -> u32 {\n    202\n}\npub fn beta_fn() {}\n",
    );
    r.commit_all("touch sub/deep.rs");
    for i in 0..25 {
        r.write_file("noise.txt", format!("noise_step_{i}\n").as_bytes());
        r.commit_all(&format!("noise {i}"));
    }

    //-------------------------------------------------------------------------
    // Cold ODB before warming `.zgidx`: `show <rev>:<path>` & `cat-file`
    //-------------------------------------------------------------------------
    let head_full = String::from_utf8(r.git(&["rev-parse", "HEAD"]).stdout)
        .unwrap()
        .trim()
        .to_string();
    let head_short7 = &head_full[..7];
    let deep_blob_oid = String::from_utf8(r.git(&["rev-parse", "HEAD:sub/deep.rs"]).stdout)
        .unwrap()
        .trim()
        .to_string();

    for cold_show in [
        vec!["show", "HEAD:sub/deep.rs"],
        vec!["show", &format!("{head_short7}:sub/deep.rs")],
        vec!["show", "v1.0:sub/deep.rs"],
        vec!["show", "HEAD:bin.dat"],
        vec!["show", "HEAD:link.sym"],
        vec!["show", "HEAD:sub"],
        vec!["show", "HEAD:nonexistent_file.rs"],
        vec!["-C", "sub", "show", "HEAD:./deep.rs"],
        vec!["cat-file", "-p", "HEAD:sub/deep.rs"],
        vec!["cat-file", "blob", "HEAD:sub/deep.rs"],
        vec!["cat-file", "blob", &deep_blob_oid],
    ] {
        r.assert_parity(&cold_show);
    }
    let cold_verify =
        String::from_utf8_lossy(&r.zgit(&["--verify", "show", "HEAD:sub/deep.rs"]).stdout)
            .into_owned();
    assert!(
        cold_verify.contains("accelerated-log"),
        "expected cold blob show to accelerate:\n{cold_verify}"
    );

    //Pack repository (`git gc --quiet`) + warm `.zgidx`, then re-verify packed + MIDX blob reads!
    assert!(r.git(&["gc", "--quiet"]).status.success());
    assert!(
        r.zgit(&["--cache", "--warm", r.root.to_str().unwrap()])
            .status
            .success()
    );

    for packed_show in [
        vec!["show", "HEAD:sub/deep.rs"],
        vec!["show", &format!("{head_short7}:sub/deep.rs")],
        vec!["show", "v1.0:sub/deep.rs"],
        vec!["show", "HEAD~5:bin.dat"],
        vec!["show", "HEAD:link.sym"],
        vec!["cat-file", "-p", "v1.0:sub/deep.rs"],
        vec!["cat-file", "blob", &deep_blob_oid],
    ] {
        r.assert_parity(&packed_show);
        let mut vargs = vec!["--verify"];
        vargs.extend(packed_show);
        let v = String::from_utf8_lossy(&r.zgit(&vargs).stdout).into_owned();
        assert!(
            v.contains("accelerated-log"),
            "expected packed blob read to accelerate for {vargs:?}:\n{v}"
        );
    }

    //-------------------------------------------------------------------------
    // Linked worktrees (`git worktree add` on same-HEAD and diverged branch)
    //-------------------------------------------------------------------------
    let wt_same_dir = r.root.parent().unwrap().join("wt-same-head");
    let wt_feat_dir = r.root.parent().unwrap().join("wt-diverged");
    assert!(
        r.git(&[
            "worktree",
            "add",
            "-q",
            "--detach",
            wt_same_dir.to_str().unwrap(),
            "HEAD"
        ])
        .status
        .success()
    );
    assert!(
        r.git(&[
            "worktree",
            "add",
            "-q",
            "-b",
            "wt-branch",
            wt_feat_dir.to_str().unwrap(),
            "HEAD~3"
        ])
        .status
        .success()
    );

    let wt_same = TempRepo {
        root: wt_same_dir,
        cache: r.cache.clone(),
    };
    let wt_feat = TempRepo {
        root: wt_feat_dir,
        cache: r.cache.clone(),
    };
    fs::write(
        wt_feat.root.join("sub/deep.rs"),
        b"pub fn alpha_fn() -> u32 {\n    909\n}\npub fn beta_fn() {}\n",
    )
    .unwrap();
    assert!(wt_feat.git(&["add", "sub/deep.rs"]).status.success());
    assert!(
        wt_feat
            .git(&["commit", "-qm", "wt diverged commit"])
            .status
            .success()
    );
    assert!(
        wt_feat
            .git(&["mv", "feat_mod.rs", "feat_renamed.rs"])
            .status
            .success()
    );
    assert!(
        wt_feat
            .git(&["commit", "-qm", "wt rename"])
            .status
            .success()
    );
    for k in 0..5 {
        fs::write(
            wt_feat.root.join("noise.txt"),
            format!("wt_noise_{k}\n").as_bytes(),
        )
        .unwrap();
        assert!(wt_feat.git(&["add", "noise.txt"]).status.success());
        assert!(
            wt_feat
                .git(&["commit", "-qm", &format!("wt noise {k}")])
                .status
                .success()
        );
    }
    //Refresh shared `.zgidx` (still rooted at `main`'s `HEAD`, while `wt_feat` is on diverged `wt-branch`!).
    assert!(
        r.zgit(&["--cache", "--warm", r.root.to_str().unwrap()])
            .status
            .success()
    );

    for wt in [&wt_same, &wt_feat] {
        for wq in [
            &["log", "--oneline", "--", "sub/deep.rs"][..],
            &["log", "--oneline", "-S", "alpha_fn", "--", "sub/deep.rs"],
            &[
                "log",
                "--oneline",
                "-S",
                "completely_missing_wt_999",
                "--",
                "sub/deep.rs",
            ],
            &["blame", "HEAD", "--", "sub/deep.rs"],
            &["log", "-L", "1,2:sub/deep.rs", "HEAD"],
            &["log", "--follow", "--oneline", "--", "sub/deep.rs"],
            &["grep", "-n", "beta_fn", "HEAD", "v1.0", "--", "sub/deep.rs"],
            &["-C", "sub", "log", "--oneline", "--", "deep.rs"],
            &["show", "HEAD:sub/deep.rs"],
        ] {
            wt.assert_parity(wq);
        }
        for w_accel in [
            &["--verify", "log", "--oneline", "--", "sub/deep.rs"][..],
            &["--verify", "blame", "HEAD", "--", "sub/deep.rs"],
            &["--verify", "log", "-L", "1,2:sub/deep.rs", "HEAD"],
            &[
                "--verify",
                "grep",
                "beta_fn",
                "HEAD",
                "v1.0",
                "--",
                "sub/deep.rs",
            ],
        ] {
            let v = String::from_utf8_lossy(&wt.zgit(w_accel).stdout).into_owned();
            assert!(
                v.contains("accelerated-log"),
                "expected linked worktree {:?} to accelerate {w_accel:?}:\n{v}",
                wt.root
            );
        }
    }
    wt_feat.assert_parity(&["log", "--follow", "--oneline", "--", "feat_renamed.rs"]);

    //-------------------------------------------------------------------------
    // Flexible/relative dates, standalone `--after`/`--since`, `--all`/`--branches`/`--tags`/`--remotes`/`--full-history`, & `--diff-filter=d`
    //-------------------------------------------------------------------------
    for dq in [
        &["log", "--oneline", "--after=2025-05-01"][..],
        &["log", "--oneline", "--after=2099-01-01", "--no-merges"],
        &["log", "--oneline", "--since=7 days ago"],
        &["log", "--oneline", "--until=yesterday"],
        &["log", "--oneline", "--since=2 weeks 3 days ago"],
        &[
            "log",
            "--oneline",
            "--after=2025/05/01",
            "--before=2025.12.31",
        ],
        &[
            "log",
            "--oneline",
            "--after=2025-06-01 12:00:00",
            "--before=2025-07-01 12:00:00",
        ],
        &["log", "--oneline", "--diff-filter=d"],
        &["log", "--oneline", "--diff-filter=D"],
        &["log", "--oneline", "--diff-filter=Ad"],
        &["log", "--oneline", "--all"],
        &["log", "--oneline", "--branches"],
        &["log", "--oneline", "--tags"],
        &["log", "--oneline", "--remotes"],
        &["log", "--oneline", "--all", "--not", "v1.0"],
        &[
            "log",
            "--oneline",
            "--all",
            "-S",
            "UNMERGED_SIDE_SECRET_808",
        ],
        &[
            "log",
            "--oneline",
            "--all",
            "-S",
            "COMPLETELY_MISSING_ALL_REF_999",
        ],
        &["log", "--oneline", "--full-history", "--", "sub/deep.rs"],
        &["rev-list", "--count", "--all"],
        &["rev-list", "--count", "--branches", "--not", "--tags"],
    ] {
        r.assert_parity(dq);
    }
    for d_accel in [
        &[
            "--verify",
            "log",
            "--oneline",
            "--after=2099-01-01",
            "--no-merges",
        ][..],
        &[
            "--verify",
            "log",
            "--oneline",
            "--since=7 days ago",
            "-S",
            "COMPLETELY_MISSING_ALL_REF_999",
        ],
        &[
            "--verify",
            "log",
            "--oneline",
            "--all",
            "-S",
            "COMPLETELY_MISSING_ALL_REF_999",
        ],
        &["--verify", "rev-list", "--count", "--all"],
        &[
            "--verify",
            "log",
            "--oneline",
            "--diff-filter=d",
            "-S",
            "COMPLETELY_MISSING_ALL_REF_999",
        ],
    ] {
        let v = String::from_utf8_lossy(&r.zgit(d_accel).stdout).into_owned();
        assert!(
            v.contains("accelerated-log"),
            "expected {d_accel:?} to accelerate:\n{v}"
        );
    }

    //Tagless repository `--tags` empty generator check!
    let tagless = TempRepo::new("tagless-repo");
    tagless.write_file("a.txt", b"hello\n");
    tagless.commit_all("c1");
    assert!(
        tagless
            .zgit(&["--cache", "--warm", tagless.root.to_str().unwrap()])
            .status
            .success()
    );
    tagless.assert_parity(&["log", "--oneline", "--tags"]);
    tagless.assert_parity(&["rev-list", "--count", "--tags"]);

    //-------------------------------------------------------------------------
    // Git 2.52+ `last-modified`, `--merged`/`--no-merged`/`--no-contains`, & `symbolic-ref`
    //-------------------------------------------------------------------------
    if r.git(&["last-modified", "--", "sub"]).status.success() {
        for lmq in [
            &["last-modified", "--", "sub"][..],
            &["last-modified", "-r", "--", "sub"],
            &["last-modified", "v1.0..HEAD", "--", "sub"],
            &["last-modified", "HEAD", "--", "sub/deep.rs"],
        ] {
            r.assert_parity(lmq);
            let mut vargs = vec!["--verify"];
            vargs.extend_from_slice(lmq);
            let v = String::from_utf8_lossy(&r.zgit(&vargs).stdout).into_owned();
            assert!(
                v.contains("accelerated-log"),
                "expected {lmq:?} to accelerate:\n{v}"
            );
        }
    }

    for rfq in [
        &["tag", "--contains", "v1.0"][..],
        &["tag", "--no-contains", "side-tag"],
        &["tag", "--merged", "HEAD"],
        &["tag", "--no-merged", "HEAD"],
        &["branch", "--merged", "HEAD"],
        &["branch", "--no-merged", "HEAD"],
        &["branch", "-a", "--no-contains", "side-tag"],
        &["for-each-ref", "--merged=HEAD", "refs/heads", "refs/tags"],
        &[
            "for-each-ref",
            "--no-merged=HEAD",
            "--format=%(refname:short)",
            "refs/heads",
            "refs/tags",
        ],
        &[
            "for-each-ref",
            "--contains=v1.0",
            "--format=%(refname:short)",
            "refs/tags",
        ],
        &[
            "for-each-ref",
            "--no-contains=side-tag",
            "--format=%(refname:short)",
            "refs/heads",
        ],
    ] {
        r.assert_parity(rfq);
        let mut vargs = vec!["--verify"];
        vargs.extend_from_slice(rfq);
        let v = String::from_utf8_lossy(&r.zgit(&vargs).stdout).into_owned();
        assert!(
            v.contains("accelerated-log"),
            "expected {rfq:?} to accelerate:\n{v}"
        );
    }

    r.assert_parity(&["symbolic-ref", "HEAD"]);
    assert!(
        r.zgit(&["symbolic-ref", "refs/heads/sym-main", "refs/heads/main"])
            .status
            .success()
    );
    r.assert_parity(&["symbolic-ref", "refs/heads/sym-main"]);
    assert!(
        r.zgit(&["symbolic-ref", "-d", "refs/heads/sym-main"])
            .status
            .success()
    );

    //-------------------------------------------------------------------------
    // Commit-pair `diff` / `diff-tree` `-S`/`-G` pickaxe pruning & `diff <A> <B>` storm coalescing
    //-------------------------------------------------------------------------
    //Stock `rev-list` rejects `-S` with exit code 129: verify exact parity!
    assert_eq!(
        r.git(&["rev-list", "-S", "alpha_fn", "HEAD"]).status.code(),
        Some(129)
    );
    assert_eq!(
        r.zgit(&["rev-list", "-S", "alpha_fn", "HEAD"])
            .status
            .code(),
        Some(129)
    );

    for dpq in [
        &["diff", "-S", "EVIL_DIFF_PAIR_TOKEN_777", "v1.0", "HEAD"][..],
        &[
            "diff",
            "-S",
            "UNMERGED_SIDE_SECRET_808",
            "HEAD",
            "unmerged-side",
        ],
        &["diff", "-G", "EVIL_DIFF_PAIR_TOKEN_[0-9]+", "v1.0..HEAD"],
        &[
            "diff",
            "-S",
            "UNMERGED_SIDE_SECRET_808",
            "HEAD...unmerged-side",
        ],
        &[
            "diff",
            "--stat",
            "-S",
            "COMPLETELY_ABSENT_DIFF_PAIR_999",
            "v1.0",
            "HEAD",
        ],
        &[
            "diff",
            "-G",
            "COMPLETELY_ABSENT_REGEX_999",
            "HEAD",
            "unmerged-side",
        ],
        &[
            "diff-tree",
            "-r",
            "-S",
            "EVIL_DIFF_PAIR_TOKEN_777",
            "v1.0",
            "HEAD",
        ],
        &[
            "diff-tree",
            "-r",
            "-S",
            "COMPLETELY_ABSENT_DIFF_PAIR_999",
            "v1.0",
            "HEAD",
        ],
    ] {
        r.assert_parity(dpq);
    }
    for dp_zero in [
        &[
            "--verify",
            "diff",
            "-S",
            "COMPLETELY_ABSENT_DIFF_PAIR_999",
            "v1.0",
            "HEAD",
        ][..],
        &[
            "--verify",
            "diff",
            "-S",
            "COMPLETELY_ABSENT_DIFF_PAIR_999",
            "HEAD...unmerged-side",
        ],
        &[
            "--verify",
            "diff-tree",
            "-r",
            "-S",
            "COMPLETELY_ABSENT_DIFF_PAIR_999",
            "v1.0",
            "HEAD",
        ],
    ] {
        let v = String::from_utf8_lossy(&r.zgit(dp_zero).stdout).into_owned();
        assert!(
            v.contains("accelerated-log"),
            "expected 0-hit diff pickaxe {dp_zero:?} to fast-exit:\n{v}"
        );
    }

    //12-way commit-pair `git diff v1.0 HEAD` storm coalescing!
    let expected_pair_diff = r.git(&["diff", "v1.0", "HEAD"]).stdout;
    let verify_sf =
        String::from_utf8_lossy(&r.zgit(&["--verify", "diff", "v1.0", "HEAD"]).stdout).into_owned();
    assert!(
        verify_sf.contains("singleflight-diff"),
        "expected commit-pair diff to use singleflight-diff:\n{verify_sf}"
    );
    std::thread::scope(|s| {
        let mut handles = Vec::new();
        for _ in 0..12 {
            let r_ref = &r;
            handles.push(s.spawn(move || r_ref.zgit(&["diff", "v1.0", "HEAD"])));
        }
        for h in handles {
            let out = h.join().unwrap();
            assert!(out.status.success());
            assert_eq!(out.stdout, expected_pair_diff);
        }
    });
}

#[test]
fn merge_retention_and_plumbing_edge_cases() {
    use std::io::Write;
    let r = TempRepo::new("merge-retention-edge");
    r.write_file("src/lib.rs", b"pub fn alpha() -> i32 { 1 }\n");
    r.write_file(
        "src/sub/mod.rs",
        b"pub const MAGIC_TOKEN_1: &str = \"needle_one\";\n",
    );
    r.write_file(
        "ancient.txt",
        "line1\nline2\nCafé naïve Ümlaut\n".as_bytes(),
    );
    r.write_file("HEAD:literal", b"literal colon file\n");
    r.commit_all("root commit needle_msg");
    let c_root = String::from_utf8(r.git(&["rev-parse", "HEAD"]).stdout)
        .unwrap()
        .trim()
        .to_string();
    assert!(r.git(&["tag", "v0.1.0"]).status.success());
    assert!(
        r.git(&["tag", "-a", "v0.1.0-ann", "-m", "annotated tag 1"])
            .status
            .success()
    );

    //Side branch 1 merged normally
    assert!(r.git(&["checkout", "-qb", "feat/side1"]).status.success());
    r.write_file(
        "src/side1.rs",
        b"pub fn side_one_fn() { /* unique_side1 */ }\n",
    );
    r.write_file(
        "src/lib.rs",
        b"pub fn alpha() -> i32 { 1 }\npub fn beta_from_side1() {}\n",
    );
    r.commit_all("side1 commit");
    let c_side1 = String::from_utf8(r.git(&["rev-parse", "HEAD"]).stdout)
        .unwrap()
        .trim()
        .to_string();

    assert!(r.git(&["checkout", "-q", "main"]).status.success());
    r.write_file("src/main_only.rs", b"pub fn main_fn() { /* main_tok */ }\n");
    r.commit_all("main advance 1");
    assert!(
        r.git(&["merge", "-q", "--no-ff", "feat/side1", "-m", "merge side1"])
            .status
            .success()
    );

    //Side branch 2 merged with `-s ours` (discards side branch token!)
    assert!(
        r.git(&["checkout", "-qb", "feat/ours_discard"])
            .status
            .success()
    );
    r.write_file(
        "src/ours_file.rs",
        b"pub fn discarded_ours_secret_token() {}\n",
    );
    r.write_file(
        "ancient.txt",
        "line1\nline2\nCafé naïve Ümlaut\nours_side_line\n".as_bytes(),
    );
    r.commit_all("ours branch commit");
    assert!(r.git(&["checkout", "-q", "main"]).status.success());
    assert!(
        r.git(&[
            "merge",
            "-q",
            "-s",
            "ours",
            "feat/ours_discard",
            "-m",
            "merge ours discard"
        ])
        .status
        .success()
    );
    let c_ours_merge = String::from_utf8(r.git(&["rev-parse", "HEAD"]).stdout)
        .unwrap()
        .trim()
        .to_string();

    //Moved-line commit (`diff -G` matches, `diff -S` does not!)
    r.write_file(
        "src/moved.rs",
        b"fn a() {\n    MOVED_UNIQUE_TOKEN();\n}\nfn b() {\n}\n",
    );
    r.commit_all("add moved");
    let c_before_move = String::from_utf8(r.git(&["rev-parse", "HEAD"]).stdout)
        .unwrap()
        .trim()
        .to_string();
    r.write_file(
        "src/moved.rs",
        b"fn a() {\n}\nfn b() {\n    MOVED_UNIQUE_TOKEN();\n}\n",
    );
    r.commit_all("move token across functions");
    let c_after_move = String::from_utf8(r.git(&["rev-parse", "HEAD"]).stdout)
        .unwrap()
        .trim()
        .to_string();

    for k in 0..8 {
        r.write_file("src/sub/mod.rs", format!("pub const MAGIC_TOKEN_1: &str = \"needle_one\";\npub const STEP_{k}: usize = {k};\n").as_bytes());
        r.commit_all(&format!("step {k}"));
    }

    //Pack refs (`# pack-refs with: peeled fully-peeled sorted`) + create ambiguous ref `dup`
    assert!(r.git(&["pack-refs", "--all"]).status.success());
    assert!(r.git(&["branch", "dup", &c_root]).status.success());
    assert!(r.git(&["tag", "dup", &c_side1]).status.success());

    //Linked worktrees: one ahead on branch, one detached HEAD with orphan commit
    let wt_ahead_dir = r.root.parent().unwrap().join("wt-audit-ahead");
    let wt_det_dir = r.root.parent().unwrap().join("wt-audit-detached");
    assert!(
        r.git(&[
            "worktree",
            "add",
            "-q",
            "-b",
            "wt-audit-br",
            wt_ahead_dir.to_str().unwrap(),
            "HEAD"
        ])
        .status
        .success()
    );
    let wt_ahead = TempRepo {
        root: wt_ahead_dir,
        cache: r.cache.clone(),
    };
    wt_ahead.write_file("wt_only.txt", b"UNIQUE_WT_AHEAD_TOKEN\n");
    wt_ahead.commit_all("wt ahead commit");

    assert!(
        r.git(&[
            "worktree",
            "add",
            "-q",
            "--detach",
            wt_det_dir.to_str().unwrap(),
            &c_before_move
        ])
        .status
        .success()
    );
    let wt_det = TempRepo {
        root: wt_det_dir,
        cache: r.cache.clone(),
    };
    wt_det.write_file("det_only.txt", b"DETACHED_ORPHAN_TOK\n");
    wt_det.commit_all("detached orphan commit");

    // Ensure wall-clock second advances past the most recent commit timestamp so Git's
    // `approxidate("a day ago")` (which evaluates to `time(NULL)`) cannot straddle a 1-second
    // boundary between `git` and `zgit` invocations on slower CI runners.
    std::thread::sleep(std::time::Duration::from_millis(1200));
    assert!(r.zgit(&["--rebuild-index"]).status.success());

    let ours_p0 = format!("{c_ours_merge}^1");
    let not_side1 = format!("^{c_side1}");
    let range_root_side1 = format!("{c_root}..{c_side1}");
    let range_root_head = format!("{c_root}..HEAD");

    for q in [
        &[
            "diff",
            "-S",
            "discarded_ours_secret_token",
            &ours_p0,
            &c_ours_merge,
        ][..],
        &[
            "diff",
            "-G",
            "MOVED_UNIQUE_TOKEN",
            &c_before_move,
            &c_after_move,
        ],
        &[
            "diff",
            "-S",
            "MOVED_UNIQUE_TOKEN",
            &c_before_move,
            &c_after_move,
        ],
        &["diff", "-P", "-G", r"\d+", &c_root, "HEAD"],
        &[
            "diff",
            "--bogus-flag-xyz",
            "-S",
            "needle_one",
            &c_root,
            "HEAD",
        ],
        &["log", "--oneline", "--since=1 mon ago"],
        &["log", "--oneline", "--since=a day ago"],
        &["log", "--oneline", "--since=2 weeks ago"],
        &["log", "--oneline", "--after=2100-03-01"],
        &["log", "--oneline", "--not", &not_side1],
        &["log", "--oneline", "--not", &range_root_side1],
        &["rev-list", "--count", "--not", &not_side1],
        &["rev-list", "--count", "--not", &range_root_side1],
        &["log", "--all", "--oneline"],
        &["tag", "--contains"],
        &[
            "for-each-ref",
            "--format=%(refname) %(objecttype)",
            "refs/tags",
            "refs/tags/v0.1*",
        ],
        &["log", "--full-history", "--oneline", "--", "ancient.txt"],
        &[
            "log",
            "--full-history",
            "-S",
            "ours_side_line",
            "--oneline",
            "--",
            "ancient.txt",
        ],
        &["log", "--follow", "--oneline", "--", "ancient.txt"],
        &[
            "log",
            "--diff-filter=A",
            "--oneline",
            "--",
            "nonexistent_xyz.rs",
        ],
        &["blame", "HEAD", "--", "nonexistent_xyz.rs"],
        &["blame", "--since=2020-01-01", "HEAD", "--", "ancient.txt"],
        &["blame", "-L", "1,2", "HEAD", "--", "ancient.txt"],
        &["log", "~1", "--oneline"],
        &["show", "dup:src/lib.rs"],
        &["show", "HEAD:literal"],
        &["show", "HEAD:src/lib.rs"],
        &[
            "-c",
            "grep.ignoreCase=true",
            "-c",
            "grep.ignoreCase=false",
            "log",
            "--grep=NEEDLE_MSG",
            "--oneline",
        ],
        &["log", "-i", "--grep=café", "--oneline"],
        &["log", "-P", "-i", "-G", "café", "--oneline"],
        &["log", "-P", "-G", r"(a)\1", "--oneline"],
        &["log", "-P", "-G", r"a{,2}b", "--oneline"],
    ] {
        r.assert_parity(q);
    }

    if r.git(&["last-modified", "--", "src"]).status.success() {
        r.assert_parity(&["last-modified", "-t", "HEAD", "--", "src"]);
        r.assert_parity(&["last-modified", &range_root_head, "--", "src"]);
    }

    //Linked + detached worktree `--all` and `branch --contains`
    wt_ahead.assert_parity(&["log", "--all", "--oneline"]);
    wt_det.assert_parity(&["log", "--all", "--oneline"]);
    wt_det.assert_parity(&["branch", "--contains", "HEAD"]);
    wt_det.assert_parity(&["branch", "-a", "--contains"]);

    //`grep -f -` stdin pattern preservation (must NOT route into stdin-closing singleflight!)
    let mut g_stdin = Command::new(stock_git())
        .args(["grep", "-f", "-", "HEAD"])
        .current_dir(&r.root)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    g_stdin
        .stdin
        .take()
        .unwrap()
        .write_all(b"needle_one\n")
        .unwrap();
    let g_out = g_stdin.wait_with_output().unwrap();

    let mut z_stdin = Command::new(zgit_bin())
        .args(["grep", "-f", "-", "HEAD"])
        .current_dir(&r.root)
        .env("ZGIT_GIT_BIN", stock_git())
        .env("ZGIT_CACHE_DIR", &r.cache)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    z_stdin
        .stdin
        .take()
        .unwrap()
        .write_all(b"needle_one\n")
        .unwrap();
    let z_out = z_stdin.wait_with_output().unwrap();
    assert_eq!(g_out.status.code(), z_out.status.code());
    assert_eq!(g_out.stdout, z_out.stdout);
    assert_eq!(g_out.stderr, z_out.stderr);

    //FIFO argument on `diff --no-index` must never block or enter singleflight!
    #[cfg(unix)]
    {
        let fifo_path = r.root.parent().unwrap().join("audit_pipe.fifo");
        let c_fifo = std::ffi::CString::new(fifo_path.to_str().unwrap()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) }, 0);
        let fifo_clone = fifo_path.clone();
        let writer = std::thread::spawn(move || {
            if let Ok(mut f) = fs::OpenOptions::new().write(true).open(&fifo_clone) {
                let _ = f.write_all(b"fifo_payload_line\n");
            }
        });
        let ancient_p = r.root.join("ancient.txt");
        let d_out = r.zgit(&[
            "diff",
            "--no-index",
            fifo_path.to_str().unwrap(),
            ancient_p.to_str().unwrap(),
        ]);
        // Unblock writer if an older Git (<2.42) rejected FIFO `--no-index` before opening it:
        unsafe {
            let rfd = libc::open(c_fifo.as_ptr(), libc::O_RDONLY | libc::O_NONBLOCK);
            if rfd >= 0 {
                libc::close(rfd);
            }
        }
        writer.join().unwrap();
        assert_eq!(d_out.status.code(), Some(1));
        assert!(
            String::from_utf8_lossy(&d_out.stdout).contains("fifo_payload_line"),
            "FIFO diff lost payload: {:?}",
            String::from_utf8_lossy(&d_out.stdout)
        );
    }

    //Stale-HEAD resilience (`open_any_valid_index`): advance `HEAD` without rebuilding index and
    //verify commit-addressed queries (`merge-base`, `tag --contains`, `blame`, `rev-list --count v0.1.0`)
    //remain accelerated AND byte-identical!
    r.write_file(
        "src/unindexed_tip.rs",
        b"pub const UNINDEXED_TIP: usize = 1;\n",
    );
    r.commit_all("unindexed tip advance");
    for stale_q in [
        &["merge-base", "v0.1.0", "feat/side1"][..],
        &["tag", "--contains", "v0.1.0"],
        &["blame", "v0.1.0", "--", "ancient.txt"],
        &["rev-list", "--count", "v0.1.0"],
        &["log", "--oneline", "-S", "UNINDEXED_TIP"],
    ] {
        r.assert_parity(stale_q);
    }
    for stale_accel in [
        &["--verify", "merge-base", "v0.1.0", "feat/side1"][..],
        &["--verify", "tag", "--contains", "v0.1.0"],
        &["--verify", "rev-list", "--count", "v0.1.0"],
    ] {
        let v = String::from_utf8_lossy(&r.zgit(stale_accel).stdout).into_owned();
        assert!(
            v.contains("accelerated-log"),
            "expected stale-HEAD {stale_accel:?} to stay accelerated:\n{v}"
        );
    }
}

#[test]
fn pure_copies_octopus_skew_pcre_octal_and_shallow_invalidation() {
    let r = TempRepo::new("pure-copies-octopus");

    // 1.Base files + tag `refs/tags/foo-refs/replace/bar` (must NOT falsely disable index!).
    r.write_file(
        "orig.rs",
        b"pub fn alpha() -> usize {\n    let x = \"word here\";\n    x.len()\n}\n",
    );
    r.write_file("other.txt", b"line 1\nline 2\nline 3\n");
    r.commit_all("root commit");
    let root_hex = String::from_utf8(r.git(&["rev-parse", "HEAD"]).stdout)
        .unwrap()
        .trim()
        .to_string();
    assert!(r.git(&["tag", "foo-refs/replace/bar"]).status.success());

    // 2.Pure file copy (`orig.rs` -> `copy.rs`) without modifying or deleting `orig.rs` .
    let orig_bytes = fs::read(r.root.join("orig.rs")).unwrap();
    r.write_file("copy.rs", &orig_bytes);
    r.commit_all("pure copy orig.rs to copy.rs");

    // 3.Path-scoped merge + 3-parent octopus merge with clock-skewed P3 .
    assert!(r.git(&["checkout", "-b", "oct_b1"]).status.success());
    r.write_file("other.txt", b"line 1 b1\nline 2\nline 3\n");
    r.commit_all("oct b1 change");

    assert!(r.git(&["checkout", "main"]).status.success());
    assert!(r.git(&["checkout", "-b", "oct_b2"]).status.success());
    //Give `skew_anc` a LATE committer timestamp, then its child `oct_b2` an EARLIER committer timestamp!
    r.write_file("skew.txt", b"skew ancestor\n");
    assert!(
        Command::new(stock_git())
            .args(["add", "-A"])
            .current_dir(&r.root)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new(stock_git())
            .args(["commit", "-m", "late ancestor on P3"])
            .current_dir(&r.root)
            .env("GIT_AUTHOR_NAME", "T")
            .env("GIT_AUTHOR_EMAIL", "t@example.com")
            .env("GIT_COMMITTER_NAME", "T")
            .env("GIT_COMMITTER_EMAIL", "t@example.com")
            .env("GIT_AUTHOR_DATE", "2000000000 +0000")
            .env("GIT_COMMITTER_DATE", "2000000000 +0000")
            .status()
            .unwrap()
            .success()
    );
    let skew_anc = String::from_utf8(r.git(&["rev-parse", "HEAD"]).stdout)
        .unwrap()
        .trim()
        .to_string();
    r.write_file("skew.txt", b"skew child\n");
    assert!(
        Command::new(stock_git())
            .args(["add", "-A"])
            .current_dir(&r.root)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new(stock_git())
            .args(["commit", "-m", "early child on P3"])
            .current_dir(&r.root)
            .env("GIT_AUTHOR_NAME", "T")
            .env("GIT_AUTHOR_EMAIL", "t@example.com")
            .env("GIT_COMMITTER_NAME", "T")
            .env("GIT_COMMITTER_EMAIL", "t@example.com")
            .env("GIT_AUTHOR_DATE", "1700000100 +0000")
            .env("GIT_COMMITTER_DATE", "1700000100 +0000")
            .status()
            .unwrap()
            .success()
    );

    assert!(r.git(&["checkout", "main"]).status.success());
    r.write_file("other.txt", b"line 1 main\nline 2\nline 3\n");
    r.commit_all("main side before merge");

    //2-parent merge with conflict resolution on `other.txt` (exercises `-m`, `-c`, `--cc`, `--merges -- path`).
    let _ = r.git(&["merge", "--no-commit", "oct_b1"]);
    r.write_file("other.txt", b"line 1 merged\nline 2\nline 3\n");
    r.commit_all("merged oct_b1 into main");

    //3-parent octopus merge bringing `oct_b1` and `oct_b2` (`P3` = `oct_b2`!).
    assert!(
        r.git(&["checkout", "-b", "oct_b3", &root_hex])
            .status
            .success()
    );
    r.write_file("b3.txt", b"b3\n");
    r.commit_all("b3 commit");
    assert!(r.git(&["checkout", "main"]).status.success());
    assert!(
        Command::new(stock_git())
            .args(["merge", "--no-edit", "oct_b3", "oct_b2"])
            .current_dir(&r.root)
            .env("GIT_AUTHOR_NAME", "T")
            .env("GIT_AUTHOR_EMAIL", "t@example.com")
            .env("GIT_COMMITTER_NAME", "T")
            .env("GIT_COMMITTER_EMAIL", "t@example.com")
            .env("GIT_AUTHOR_DATE", "1700000200 +0000")
            .env("GIT_COMMITTER_DATE", "1700000200 +0000")
            .status()
            .unwrap()
            .success()
    );
    assert!(r.git(&["pack-refs", "--all"]).status.success());
    assert_eq!(r.zgit(&["--rebuild-index"]).status.code(), Some(0));

    //Verify `foo-refs/replace/bar` did NOT disable acceleration!
    let v_route =
        String::from_utf8_lossy(&r.zgit(&["--verify", "log", "-S", "alpha"]).stdout).into_owned();
    assert!(
        v_route.contains("accelerated-log"),
        "expected accelerated-log with foo-refs/replace/bar tag:\n{v_route}"
    );

    for q in [
        // path-scoped merge retention in render & verify
        &["log", "-m", "--oneline", "--", "other.txt"][..],
        &["log", "-c", "--oneline", "--", "other.txt"],
        &["log", "--cc", "--oneline", "--", "other.txt"],
        &["log", "--merges", "--oneline", "--", "other.txt"],
        &["log", "-m", "-p", "--", "other.txt"],
        &["log", "-m", "-S", "merged", "--oneline", "--", "other.txt"],
        &["shortlog", "-s", "-n", "-m", "HEAD", "--", "other.txt"],
        // octopus P3 clock skew ancestry
        &["merge-base", "--is-ancestor", &skew_anc, "HEAD"],
        &["branch", "--contains", &skew_anc],
        &["tag", "--no-contains", &skew_anc],
        // `log --follow -C` pure copy & `--follow --full-diff`
        &["log", "--follow", "-C", "--oneline", "--", "copy.rs"],
        &["log", "--follow", "-C", "-C", "--oneline", "--", "copy.rs"],
        &["log", "--follow", "--full-diff", "--stat", "--", "copy.rs"],
        // PCRE2 `\040` octal escape
        &["log", "-P", "-G", r"word\040here", "--oneline"],
        &["log", "-P", "-G", r"word\040missing", "--oneline"],
        // `-i` on `tag` / `branch` / `for-each-ref`, and `column.ui=always` + `column.tag=never`
        &["tag", "-i", "--contains", &root_hex],
        &["branch", "-i", "--contains", &root_hex],
        &[
            "for-each-ref",
            "--ignore-case",
            "--contains",
            &root_hex,
            "refs/tags",
        ],
        &[
            "-c",
            "column.ui=always",
            "-c",
            "column.tag=never",
            "tag",
            "--contains",
            &root_hex,
        ],
        &["-c", "column.ui=always", "tag", "--contains", &root_hex],
        // `log -L` with `^/re:gex/`, `--source`, `--no-walk`
        &["log", "-L", "^/line 1/,+1:other.txt", "--oneline"],
        &["log", "-L", "1,1:orig.rs", "--source", "-s"],
        &["log", "-L", "1,1:orig.rs", "--no-walk", "HEAD", "-s"],
        // multi-rev `git grep` with magic pathspec `:(exclude)`
        &[
            "grep",
            "alpha",
            "HEAD",
            &root_hex,
            "--",
            ":(exclude)copy.rs",
        ],
    ] {
        r.assert_parity(q);
    }

    // 4. `symbolic-ref -qd` and `reflog drop` must execute as mutations, not read-only!
    assert!(
        r.git(&["symbolic-ref", "refs/TMP_SYM", "refs/heads/main"])
            .status
            .success()
    );
    assert_eq!(
        r.zgit(&["symbolic-ref", "-qd", "refs/TMP_SYM"])
            .status
            .code(),
        Some(0)
    );
    assert!(!r.git(&["symbolic-ref", "refs/TMP_SYM"]).status.success());

    // 5. Non-stalling singleflight leader when leader's downstream pipe pauses!
    //Create a ~512 KiB tracked diff so stock `git diff` exceeds standard 64 KiB Linux pipe capacity.
    r.write_file("big_diff.txt", b"seed\n");
    r.commit_all("seed big_diff.txt");
    let big_blob: Vec<u8> = (0..12_000)
        .flat_map(|i| format!("diff_payload_line_{i:06}_abcdefghijklmnopqrstuvwxyz\n").into_bytes())
        .collect();
    r.write_file("big_diff.txt", &big_blob);
    let slow_leader = Command::new(zgit_bin())
        .args(["diff", "--", "big_diff.txt"])
        .current_dir(&r.root)
        .env("ZGIT_GIT_BIN", stock_git())
        .env("ZGIT_CACHE_DIR", &r.cache)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    std::thread::sleep(std::time::Duration::from_millis(35));
    let t_fast = std::time::Instant::now();
    let fast_follower = r.zgit(&["diff", "--", "big_diff.txt"]);
    let fast_elapsed = t_fast.elapsed();
    assert_eq!(fast_follower.status.code(), Some(0));
    assert!(
        fast_follower.stdout.len() > 400_000,
        "follower got truncated diff ({} bytes)",
        fast_follower.stdout.len()
    );
    assert!(
        fast_elapsed < std::time::Duration::from_millis(500),
        "fast follower stalled behind paused leader ({fast_elapsed:?})"
    );
    //Now let the slow leader wait 600ms before draining and verify leader also gets identical output!
    std::thread::sleep(std::time::Duration::from_millis(600));
    let leader_out = slow_leader.wait_with_output().unwrap();
    assert_eq!(leader_out.status.code(), Some(0));
    assert_eq!(leader_out.stdout, fast_follower.stdout);
    assert!(r.git(&["checkout", "--", "big_diff.txt"]).status.success());

    // 6. `.git/shallow` creation & removal invalidates stale index immediately
    //AND forces full parent/diff re-indexing upon unshallowing!
    let head_hex = String::from_utf8(r.git(&["rev-parse", "HEAD"]).stdout)
        .unwrap()
        .trim()
        .to_string();
    fs::write(r.root.join(".git/shallow"), format!("{head_hex}\n")).unwrap();
    for sq in [
        &["rev-list", "--count", "HEAD"][..],
        &["merge-base", "--is-ancestor", &root_hex, "HEAD"],
        &["tag", "--contains", &root_hex],
        &["log", "--oneline"],
        &["blame", "HEAD", "--", "orig.rs"],
    ] {
        r.assert_parity(sq);
    }
    //Rebuild while shallow (index now records grafted `HEAD` with `p0 = NONE_CID`), then unshallow!
    assert_eq!(r.zgit(&["--rebuild-index"]).status.code(), Some(0));
    fs::remove_file(r.root.join(".git/shallow")).unwrap();
    //Even BEFORE `--rebuild-index`, unshallowed repo must match stock `git` immediately!
    for uq in [
        &["rev-list", "--count", "HEAD"][..],
        &["merge-base", "--is-ancestor", &root_hex, "HEAD"],
        &["log", "--oneline"],
    ] {
        r.assert_parity(uq);
    }
    //And AFTER `--rebuild-index`, formerly shallow `HEAD` must re-index its true parent edges!
    assert_eq!(r.zgit(&["--rebuild-index"]).status.code(), Some(0));
    for uq2 in [
        &["rev-list", "--count", "HEAD"][..],
        &["merge-base", "--is-ancestor", &root_hex, "HEAD"],
        &["tag", "--contains", &root_hex],
        &["log", "-S", "alpha", "--oneline"],
    ] {
        r.assert_parity(uq2);
    }

    // 7.Structural-first `COMMIT_FLAG_CONTENT_SAT` mega-commit test (>2.5 MiB blob):
    //`.zgidx` must stay compact (<64 KiB, not 512 KiB!) while preserving exact path pruning AND content parity!
    let mut mega_blob: Vec<u8> = (0..60_000)
        .flat_map(|i| {
            format!("mega_payload_row_{i:06}_0123456789abcdef0123456789abcdef\n").into_bytes()
        })
        .collect();
    mega_blob.extend_from_slice(b"UNIQUE_MEGA_BLOB_NEEDLE_4242\n");
    r.write_file("vendor/mega_dump.json", &mega_blob);
    r.commit_all("check in 3.3 MiB vendor dump");
    assert_eq!(r.zgit(&["--rebuild-index"]).status.code(), Some(0));
    let zgidx_bytes: u64 = fs::read_dir(&r.cache)
        .unwrap()
        .flatten()
        .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some("zgidx"))
        .map(|e| e.metadata().unwrap().len())
        .sum();
    assert!(
        zgidx_bytes < 65_536,
        "expected structural-only COMMIT_FLAG_CONTENT_SAT to keep .zgidx < 64 KiB, got {zgidx_bytes} B"
    );
    for mq in [
        &["log", "--oneline", "--", "orig.rs"][..],
        &["log", "--oneline", "--", "vendor/mega_dump.json"],
        &["log", "-S", "UNIQUE_MEGA_BLOB_NEEDLE_4242", "--oneline"],
        &[
            "log",
            "-S",
            "UNIQUE_MEGA_BLOB_NEEDLE_4242",
            "--oneline",
            "--",
            "orig.rs",
        ],
        &[
            "log",
            "--author=NonExistentAuthor999",
            "-S",
            "UNIQUE_MEGA_BLOB_NEEDLE_4242",
            "--oneline",
        ],
        &["blame", "HEAD", "--", "orig.rs"],
        &["grep", "UNIQUE_MEGA_BLOB_NEEDLE_4242", "HEAD", &root_hex],
    ] {
        r.assert_parity(mq);
    }

    // 8. `packed-refs` duplicate keys (`last-entry-wins`) & CRLF fallback!
    let pr_path = r.root.join(".git/packed-refs");
    let dup_pr = format!(
        "# pack-refs with: peeled fully-peeled sorted \n{root_hex} refs/tags/dup_pr\n{head_hex} refs/tags/dup_pr\n"
    );
    fs::write(&pr_path, dup_pr.as_bytes()).unwrap();
    r.assert_parity(&["show", "dup_pr:other.txt"]);
    r.assert_parity(&["rev-list", "--count", "dup_pr"]);

    let crlf_pr = format!(
        "# pack-refs with: peeled fully-peeled sorted \r\n{head_hex} refs/tags/crlf_pr\r\n"
    );
    fs::write(&pr_path, crlf_pr.as_bytes()).unwrap();
    r.assert_parity(&["log", "--oneline"]);
}

#[test]
fn regex_validation_singleflight_and_config_edge_cases() {
    let r = TempRepo::new("regex-singleflight-cfg");

    //Seed >=130 commits so stage-1 Bloom acceleration is unconditionally active (`num_commits >= 128`).
    r.write_file(
        "src/core.rs",
        b"fn init() { let x = foo(bar); }\nalpha_tok_111\nbeta_tok_222\n",
    );
    r.write_file("src/other.rs", b"pub fn other() {}\n");
    r.commit_all("fix(core): initial setup");
    let root_hex = String::from_utf8(r.git(&["rev-parse", "HEAD"]).stdout)
        .unwrap()
        .trim()
        .to_string();

    r.write_file(
        "src/core.rs",
        b"fn init() { let x = foo(bar); }\nalpha_tok_111\n",
    );
    r.commit_all("feat(ui): drop beta\n\nDetailed body line\nSecond body line");
    let drop_beta_hex = String::from_utf8(r.git(&["rev-parse", "HEAD"]).stdout)
        .unwrap()
        .trim()
        .to_string();

    //Side branch touching `src/other.rs` and merged before trailing untouched commits (for `last-modified A..B`).
    assert!(r.git(&["checkout", "-q", "-b", "side_r3"]).status.success());
    r.write_file("src/other.rs", b"pub fn other_side() {}\n");
    r.commit_all("chore(side): update other.rs");
    let side_hex = String::from_utf8(r.git(&["rev-parse", "HEAD"]).stdout)
        .unwrap()
        .trim()
        .to_string();

    assert!(r.git(&["checkout", "-q", "-"]).status.success());
    r.write_file(
        "src/core.rs",
        b"fn init() { let x = foo(bar) + 1; }\nalpha_tok_111\nctrl_anchor_end\n",
    );
    r.commit_all("fix(search): add anchor");
    assert!(
        r.git(&[
            "merge",
            "--no-ff",
            "-m",
            "merge(side): bring side_r3",
            "side_r3"
        ])
        .status
        .success()
    );
    let merge_base_hex = drop_beta_hex.clone();

    for i in 0..130 {
        r.write_file("src/filler.txt", format!("filler_step_{i:04}\n").as_bytes());
        r.commit_all(&format!("chore: filler commit {i:04}"));
    }
    let head_hex = String::from_utf8(r.git(&["rev-parse", "HEAD"]).stdout)
        .unwrap()
        .trim()
        .to_string();
    assert_eq!(r.zgit(&["--rebuild-index"]).status.code(), Some(0));

    // 1.BRE vs ERE parentheses, braces, quantifiers, and alternation in `--grep`, `--author`, and `git grep`
    for q in [
        &["log", "--grep=fix(core)", "--oneline"][..],
        &["log", "--grep=fix(search)", "--oneline"],
        &["log", "--grep=feat(ui)", "--oneline"],
        &["log", r"--grep=abcd(x\|fix)", "--oneline"],
        &["log", r"--grep=zzzz{x\|fix", "--oneline"],
        &["log", "-E", r"--grep=fix\(core\)", "--oneline"],
        &["log", "-E", r"--grep=abcd\(x|fix\)", "--oneline"],
        &["log", "-E", "--grep=zzzz{x|fix", "--oneline"],
        &[
            "log",
            "--grep=Detailed body line\nSecond body line",
            "--oneline",
        ],
        &[
            "log",
            "-F",
            "--grep=Detailed body line\nSecond body line",
            "--oneline",
        ],
        &["grep", "foo(bar)", "HEAD", &root_hex],
        &["grep", "-E", r"foo\(bar\)", "HEAD", &root_hex],
    ] {
        r.assert_parity(q);
    }

    // 2.`rev-list` and `shortlog` ignore `grep.patternType` and `grep.extendedRegexp` (only `log` & `grep` read them)
    for cfg_q in [
        &[
            "-c",
            "grep.patternType=fixed",
            "rev-list",
            "--grep=fix.*setup",
            "HEAD",
        ][..],
        &[
            "-c",
            "grep.patternType=extended",
            "rev-list",
            "--grep=fix|zzzz",
            "HEAD",
        ],
        &[
            "-c",
            "grep.extendedRegexp=true",
            "rev-list",
            "--grep=fix|zzzz",
            "HEAD",
        ],
        &[
            "-c",
            "grep.patternType=fixed",
            "shortlog",
            "-s",
            "--grep=fix.*setup",
            "HEAD",
        ],
        &[
            "-c",
            "grep.patternType=fixed",
            "log",
            "--grep=fix.*setup",
            "--oneline",
            "HEAD",
        ],
        &[
            "-c",
            "grep.patternType=extended",
            "log",
            "--grep=fix|zzzz",
            "--oneline",
            "HEAD",
        ],
    ] {
        r.assert_parity(cfg_q);
    }

    // 3.`git grep --all-match` across multiple commits + positional invalid regex stderr ("command line")
    r.assert_parity(&[
        "grep",
        "--all-match",
        "-e",
        "alpha_tok_111",
        "-e",
        "beta_tok_222",
        "HEAD",
        &root_hex,
    ]);
    r.assert_parity(&[
        "grep",
        "--all-match",
        "-e",
        "alpha_tok_111",
        "-e",
        "nonexistent_999",
        "HEAD",
        &root_hex,
    ]);
    r.assert_parity(&["grep", "-P", "[[.a.]]lpha", "HEAD", &root_hex]);

    // 4.`PcreParser`: `\N` before `<`/`'`, `(?# [ )` comments, and `[\c]]` control escapes
    for pq in [
        &["log", "-P", "-G", r"init\(\)\N<foo", "--oneline"][..],
        &["log", "-P", "--grep", r"fix\N(core)", "--oneline"],
        &[
            "log",
            "-P",
            "-G",
            r"(?# unclosed [ in comment )ctrl_anchor_end",
            "--oneline",
        ],
        &["log", "-P", "-G", r"[\c]]ctrl_anchor_end", "--oneline"],
    ] {
        r.assert_parity(pq);
    }

    // 5.`diff` / `diff-tree` mutually exclusive `--name-only --name-status` error on 0-hit `-S` + `diff.orderFile`
    r.assert_parity(&[
        "diff",
        "--name-only",
        "--name-status",
        "-S",
        "nonexistent_pickaxe_999",
        &root_hex,
        "HEAD",
    ]);
    let order_file = r.root.join("custom_order.txt");
    fs::write(&order_file, b"src/other.rs\nsrc/core.rs\n").unwrap();
    let order_cfg = format!("diff.orderFile={}", order_file.display());
    r.assert_parity(&["-c", &order_cfg, "log", "--stat", "-n", "5"]);

    // 6.`cat-file blob <40-hex>` when a branch literally named `<40-hex>` exists (preserve ambiguity warning!)
    let blob_hex = String::from_utf8(r.git(&["rev-parse", "HEAD:src/core.rs"]).stdout)
        .unwrap()
        .trim()
        .to_string();
    assert!(r.git(&["branch", &blob_hex, "HEAD"]).status.success());
    r.assert_parity(&["cat-file", "blob", &blob_hex]);
    assert!(r.git(&["branch", "-D", &blob_hex]).status.success());

    // 7.Bounded `last-modified A..B` with side-branch merge touching `src/other.rs`
    if r.git(&["last-modified", "--", "src/other.rs"])
        .status
        .success()
    {
        let range_spec = format!("{merge_base_hex}..{head_hex}");
        r.assert_parity(&["last-modified", &range_spec, "--", "src/other.rs"]);
    }

    // 8.Duplicate keys in `packed-refs` on `branch --contains` & `tag --contains`
    let pr_path = r.root.join(".git/packed-refs");
    let dup_pr = format!(
        "# pack-refs with: peeled fully-peeled sorted \n{root_hex} refs/heads/dup_br\n{side_hex} refs/heads/dup_br\n"
    );
    fs::write(&pr_path, dup_pr.as_bytes()).unwrap();
    r.assert_parity(&["branch", "--contains", &side_hex]);
    r.assert_parity(&["show", "dup_br:src/other.rs"]);
}

#[test]
fn grep_config_pcre_quantifiers_and_packed_ref_duplicates() {
    let r = TempRepo::new("grep-pcre-packed-refs");

    r.write_file(
        "src/core.rs",
        b"abccdefgh token one\nmsg abc world\nabdef\na\nhello\nquux\n",
    );
    r.write_file("src/untouched.rs", b"line_one\nline_two\n");
    r.commit_all("abccdefgh token one\n\nmsg abc world\nabdef\na gamma\ncquux\ncdefgh");
    let root_hex = String::from_utf8(r.git(&["rev-parse", "HEAD"]).stdout)
        .unwrap()
        .trim()
        .to_string();

    //Clock-skew commit + merge so `REPO_FLAG_CLOCK_SKEW` is exercised with `^exclude` ranges
    assert!(
        r.git(&["checkout", "-q", "-b", "skew_side"])
            .status
            .success()
    );
    r.write_file("src/side.txt", b"beta_only\n");
    assert!(r.git(&["add", "."]).status.success());
    let mut skew_c = Command::new(stock_git());
    skew_c
        .args(["commit", "-q", "-m", "commit beta_only"])
        .current_dir(&r.root)
        .env("GIT_AUTHOR_NAME", "Alice")
        .env("GIT_AUTHOR_EMAIL", "alice@example.com")
        .env("GIT_COMMITTER_NAME", "Alice")
        .env("GIT_COMMITTER_EMAIL", "alice@example.com")
        .env("GIT_AUTHOR_DATE", "2000000000 +0000")
        .env("GIT_COMMITTER_DATE", "2000000000 +0000");
    assert!(skew_c.status().unwrap().success());
    let skew_hex = String::from_utf8(r.git(&["rev-parse", "HEAD"]).stdout)
        .unwrap()
        .trim()
        .to_string();

    assert!(r.git(&["checkout", "-q", "-"]).status.success());
    r.write_file("src/main_step.txt", b"alpha_only\n");
    assert!(r.git(&["add", "."]).status.success());
    let mut old_m = Command::new(stock_git());
    old_m
        .args(["commit", "-q", "-m", "commit alpha_only"])
        .current_dir(&r.root)
        .env("GIT_AUTHOR_NAME", "Bob")
        .env("GIT_AUTHOR_EMAIL", "bob@example.com")
        .env("GIT_COMMITTER_NAME", "Bob")
        .env("GIT_COMMITTER_EMAIL", "bob@example.com")
        .env("GIT_AUTHOR_DATE", "1700000100 +0000")
        .env("GIT_COMMITTER_DATE", "1700000100 +0000");
    assert!(old_m.status().unwrap().success());

    let mut merge_c = Command::new(stock_git());
    merge_c
        .args(["merge", "--no-ff", "-m", "merge skew_side", "skew_side"])
        .current_dir(&r.root)
        .env("GIT_AUTHOR_NAME", "Alice")
        .env("GIT_AUTHOR_EMAIL", "alice@example.com")
        .env("GIT_COMMITTER_NAME", "Alice")
        .env("GIT_COMMITTER_EMAIL", "alice@example.com")
        .env("GIT_AUTHOR_DATE", "1700000200 +0000")
        .env("GIT_COMMITTER_DATE", "1700000200 +0000");
    assert!(merge_c.status().unwrap().success());

    for i in 0..130 {
        r.write_file("src/filler.txt", format!("r4_step_{i:04}\n").as_bytes());
        r.commit_all(&format!("chore: r4 step {i:04}"));
    }
    let head_hex = String::from_utf8(r.git(&["rev-parse", "HEAD"]).stdout)
        .unwrap()
        .trim()
        .to_string();
    assert_eq!(r.zgit(&["--rebuild-index"]).status.code(), Some(0));

    // 1. `grep.patternType=default` + `grep.extendedRegexp=true`
    for q in [
        &[
            "-c",
            "grep.patternType=default",
            "-c",
            "grep.extendedRegexp=true",
            "log",
            "--grep=alpha_only|beta_only",
            "--oneline",
        ][..],
        &[
            "-c",
            "grep.patternType=default",
            "-c",
            "grep.extendedRegexp=true",
            "log",
            "--author=Alice|Bob",
            "--oneline",
        ],
        &[
            "-c",
            "grep.patternType=default",
            "-c",
            "grep.extendedRegexp=true",
            "grep",
            "alpha_only|beta_only",
            "HEAD",
            &root_hex,
        ],
        &[
            "-c",
            "grep.extendedRegexp=true",
            "grep",
            "-G",
            "alpha_only|beta_only",
            "HEAD",
            &root_hex,
        ],
    ] {
        r.assert_parity(q);
    }

    // 2. a-d + PCRE2 spaced `{1, 3}`, lexical no-ops, callouts, and char classes
    for pq in [
        &["log", "-P", "--grep=abc{1, 3}defgh", "--oneline"][..],
        &["grep", "-P", "abc{1, 3}defgh", "HEAD", &root_hex],
        &["log", "-P", "--grep=abcd(?#hi)?", "--oneline"],
        &["log", "-P", r"--grep=abcd\Q\E?", "--oneline"],
        &["log", "-P", r"--grep=abcd\E?", "--oneline"],
        &["log", "-P", "--grep=abc(?#c)?def", "--oneline"],
        &[
            "log",
            "-P",
            r#"--grep=(?!(?C")")hello(?!(?C"(")))"#,
            "--oneline",
        ],
        &["log", "-P", "--grep=[[:a]|beta:]]gamma", "--oneline"],
        &["log", "-P", "--grep=[[:]foo|bar[:]x]quux", "--oneline"],
        &["log", "-P", r"--grep=[\Q\E]hello|world]", "--oneline"],
        &["log", "-P", r"--grep=[\E]c]cdefgh", "--oneline"],
        &["log", "-P", "--grep=[[:<:]]token[[:>:]]", "--oneline"],
        &["grep", "-P", "[[:<:]]token[[:>:]]", "HEAD", &root_hex],
        &["log", "-P", r"--grep=[\E^]foo]cquux", "--oneline"],
        &["log", "-P", r"--grep=[\Q\E^]foo]cquux", "--oneline"],
        &[
            "log",
            "-P",
            "--grep=token (?(?=b)(*ACCEPT))zzzzqq",
            "--oneline",
        ],
    ] {
        r.assert_parity(pq);
    }

    //Bare `--pretty` with `log -L`
    r.assert_parity(&[
        "log",
        "-L",
        "1,1:src/untouched.rs",
        "--pretty",
        "HEAD~3..HEAD",
    ]);

    // 3. b: stray `.git/topic` root ref + packed `REL_HEAD` tag ambiguity + branch named `config`
    assert!(r.git(&["branch", "config", "HEAD~5"]).status.success());
    r.assert_parity(&["rev-list", "--count", "config"]);
    assert!(r.git(&["branch", "topic", "HEAD~40"]).status.success());
    assert!(r.git(&["update-ref", "topic", "HEAD~10"]).status.success());
    r.assert_parity(&["rev-list", "--count", "topic"]);
    r.assert_parity(&["show", "topic:src/filler.txt"]);
    let wt_r4_dir = r.root.parent().unwrap().join("wt_r4_detached");
    assert!(
        r.git(&[
            "worktree",
            "add",
            "-q",
            "--detach",
            wt_r4_dir.to_str().unwrap(),
            "HEAD"
        ])
        .status
        .success()
    );
    let wt_r4 = TempRepo {
        root: wt_r4_dir.clone(),
        cache: r.cache.clone(),
    };
    wt_r4.assert_parity(&["rev-list", "--count", "topic"]);
    wt_r4.assert_parity(&["show", "topic:src/filler.txt"]);
    std::mem::forget(wt_r4);
    let _ = fs::remove_dir_all(&wt_r4_dir);
    assert!(r.git(&["worktree", "prune"]).status.success());
    fs::remove_file(r.root.join(".git/topic")).unwrap();

    assert!(r.git(&["tag", "REL_HEAD", "HEAD~50"]).status.success());
    assert!(r.git(&["pack-refs", "--all"]).status.success());
    assert!(r.git(&["branch", "REL_HEAD", "HEAD~10"]).status.success());
    r.assert_parity(&["rev-list", "--count", "REL_HEAD"]);
    r.assert_parity(&["show", "REL_HEAD:src/filler.txt"]);

    // 4. `-L` invalid option validation + invalid config passthrough (`diff.algorithm=bogus`, `core.quotePath=bogus`)
    r.assert_parity(&[
        "log",
        "-L",
        "1,1:src/untouched.rs",
        "--date=bogus_fmt",
        "HEAD~3..HEAD",
    ]);
    r.assert_parity(&[
        "log",
        "-L",
        "1,1:src/untouched.rs",
        "--pretty=bogus_fmt",
        "HEAD~3..HEAD",
    ]);
    r.assert_parity(&[
        "log",
        "-L",
        "1,1:src/untouched.rs",
        "--color=bogus_val",
        "HEAD~3..HEAD",
    ]);
    r.assert_parity(&["-c", "diff.algorithm=bogus", "show", "HEAD:src/core.rs"]);
    r.assert_parity(&["-c", "core.quotePath=bogus", "show", "HEAD:src/core.rs"]);
    r.assert_parity(&[
        "-c",
        "grep.patternType=bogus",
        "log",
        "--grep=alpha",
        "--oneline",
    ]);

    // 5. exclusion range under `REPO_FLAG_CLOCK_SKEW`
    let neg_head = format!("^{head_hex}");
    r.assert_parity(&["rev-list", "--count", &skew_hex, &neg_head]);

    // 6. duplicate `refs/heads/HEAD` and `refs/heads/<blob_oid>` in sorted `packed-refs`
    let blob_hex = String::from_utf8(r.git(&["rev-parse", "HEAD:src/core.rs"]).stdout)
        .unwrap()
        .trim()
        .to_string();
    let pr_path = r.root.join(".git/packed-refs");
    let dup_sorted = format!(
        "# pack-refs with: peeled fully-peeled sorted \n{root_hex} refs/heads/{blob_hex}\n{head_hex} refs/heads/{blob_hex}\n{root_hex} refs/heads/HEAD\n{head_hex} refs/heads/HEAD\n"
    );
    fs::write(&pr_path, dup_sorted.as_bytes()).unwrap();
    r.assert_parity(&["show", "HEAD:src/core.rs"]);
    r.assert_parity(&["cat-file", "blob", &blob_hex]);
}
