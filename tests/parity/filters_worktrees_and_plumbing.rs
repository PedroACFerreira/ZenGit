//! Diff filters, date windows, rev-list/shortlog, PCRE2, linked worktrees, pure copies, and config edge cases.

use std::{
    fs,
    io::Write,
    path::Path,
    process::{Command, Stdio},
    sync::{Arc, Barrier},
    time::{Duration, Instant},
};

use super::harness::{TempRepo, find_ext, init_git_repo, stock_git, zgit_bin};

#[test]
fn diff_filter_date_window_skip_and_merges_acceleration() {
    use std::os::unix::fs::PermissionsExt;

    let r = TempRepo::new("df-dates-skip");
    let commit_at = |r: &TempRepo, msg: &str, author: &str, ts: u64| {
        let ts_str = format!("@{ts} +0000");
        r.commit_dated(msg, &ts_str, &[&format!("--author={author}")], &[]);
    };

    let mut ts = 1_710_000_000u64;
    r.write_file("src/base.rs", b"pub fn base() -> usize { 0 }\n");
    r.write_file("src/ doomed.rs", b"will be deleted later\n");
    r.git_ok(&["add", "-A"]);
    commit_at(&r, "c0-root", "Alice <alice@example.com>", ts);

    for i in 1..=90 {
        ts += 3600;
        let author =
            if i % 5 == 0 { "Alex <alex@example.com>" } else { "Alice <alice@example.com>" };
        r.write_file("src/base.rs", format!("pub fn base() -> usize {{ {i} }}\n").as_bytes());
        r.git_ok(&["add", "src/base.rs"]);
        commit_at(&r, &format!("iter-{i}"), author, ts);
    }

    ts += 3600;
    r.write_file("src/created.rs", b"line1\nline2-rename-payload-abcdef\nline3\n");
    r.git_ok(&["add", "src/created.rs"]);
    commit_at(&r, "add-created", "Alex <alex@example.com>", ts);

    ts += 3600;
    fs::set_permissions(r.root.join("src/created.rs"), fs::Permissions::from_mode(0o755)).unwrap();
    r.git_ok(&["add", "src/created.rs"]);
    commit_at(&r, "chmod-created", "Alice <alice@example.com>", ts);

    ts += 3600;
    r.git_ok(&["mv", "src/created.rs", "src/renamed.rs"]);
    r.write_file("src/renamed.rs", b"line1\nline2-rename-payload-abcdef\nline3-tweaked\n");
    r.git_ok(&["add", "-A"]);
    commit_at(&r, "rename-created", "Alex <alex@example.com>", ts);

    ts += 3600;
    fs::remove_file(r.root.join("src/renamed.rs")).unwrap();
    std::os::unix::fs::symlink("base.rs", r.root.join("src/renamed.rs")).unwrap();
    r.write_file("src/copied.rs", b"line1\nline2-rename-payload-abcdef\nline3-tweaked\n");
    r.git_ok(&["add", "-A"]);
    commit_at(&r, "typechange-and-copy", "Alice <alice@example.com>", ts);

    ts += 3600;
    r.git_ok(&["rm", "-q", "src/ doomed.rs"]);
    commit_at(&r, "delete-doomed", "Alex <alex@example.com>", ts);

    r.git_ok(&["checkout", "-q", "-b", "side-feat"]);
    ts += 3600;
    r.write_file("src/side_only.rs", b"side-v1\n");
    r.git_ok(&["add", "src/side_only.rs"]);
    commit_at(&r, "side-add-file", "Alex <alex@example.com>", ts);

    r.git_ok(&["checkout", "-q", "-"]);
    ts += 3600;
    r.write_file("src/main_extra.rs", b"main-extra\n");
    r.git_ok(&["add", "src/main_extra.rs"]);
    commit_at(&r, "main-advance-and-add", "Alice <alice@example.com>", ts);

    ts += 3600;
    r.git_ok(&["merge", "--no-ff", "--no-commit", "-q", "side-feat"]);
    r.write_file("src/side_only.rs", b"side-v2-evil-merge-mod\n");
    r.git_ok(&["add", "src/side_only.rs"]);
    commit_at(&r, "merge-side-feat", "Alex <alex@example.com>", ts);

    for i in 91..=140 {
        ts += 3600;
        r.write_file("src/base.rs", format!("pub fn base() -> usize {{ {i} }}\n").as_bytes());
        r.git_ok(&["add", "src/base.rs"]);
        commit_at(&r, &format!("tail-{i}"), "Alice <alice@example.com>", ts);
    }
    r.rebuild();

    let (mid_lo, mid_hi) = (1_710_000_000u64 + 85 * 3600, 1_710_000_000u64 + 100 * 3600);
    let (since_at, until_at, since_hi) =
        (format!("--since=@{mid_lo}"), format!("--until=@{mid_hi}"), format!("--since=@{mid_hi}"));

    r.par_all(&[
        &["log", "--oneline", "--diff-filter=A"],
        &["log", "--oneline", "--diff-filter=D"],
        &["log", "--oneline", "--diff-filter=M", "-n", "10"],
        &["log", "--oneline", "--diff-filter=R", "--name-status"],
        &["log", "--oneline", "--diff-filter=T", "--name-status"],
        &["log", "--oneline", "--diff-filter=C", "--name-status"],
        &["log", "--oneline", "--diff-filter=AD"],
        &["log", "--oneline", "--diff-filter", "D"],
        &["log", "--oneline", "--diff-filter=D", "--diff-filter=", "-n", "5"],
        &["log", "--oneline", "--diff-filter=D", "--diff-filter=", "--author=Alex"],
        &["log", "--oneline", "--diff-filter=", "--author=Alex"],
        &["log", "--oneline", "--diff-filter=d", "--diff-filter=D", "--author=Alex"],
        &["log", "--oneline", "--diff-filter=dD", "--diff-filter=D", "--author=Alex"],
        &["log", "--oneline", "--diff-filter=d", "--diff-filter=A"],
        &["log", "--oneline", "--diff-filter=D*"],
        &["log", "--oneline", "--diff-filter=*"],
        &["log", "--oneline", "--diff-filter=*d"],
        &["log", "--oneline", "--diff-filter=d", "-S", "rename-payload"],
        &["log", "--oneline", "--diff-filter=Z"],
        &["log", "--oneline", "--diff-filter=A", "--", "src/side_only.rs"],
        &["log", "--oneline", "--full-diff", "--diff-filter=A", "--", "src/base.rs"],
        &["-C", "src", "log", "--oneline", "--diff-filter=A", "--", "created.rs"],
        &["log", "--oneline", "--first-parent", "--diff-filter=A"],
        &["log", "--oneline", "-m", "--diff-filter=A"],
        &["log", "--oneline", "-c", "--diff-filter=M"],
        &["log", "--oneline", &since_at, &until_at],
        &["log", "--oneline", &since_hi, &since_at, &until_at],
        &["log", "--oneline", "2024-03-09T00:00:00Z..HEAD"],
        &[
            "log",
            "--oneline",
            "--since=2024-03-12T00:00:00Z",
            "--until=2024-03-15T00:00:00Z",
            "--",
            "src/base.rs",
        ],
        &["log", "--oneline", "--since=2024-03-12", "--until=2024-03-15", "--author=Alex"],
        &[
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
        &["log", "--oneline", "--author=Alex", "--skip=50", "-n", "5"],
        &["log", "--oneline", "--skip=3", "-n", "4", "--", "src/base.rs"],
        &["log", "--oneline", "-S", "rename-payload", "--skip=1", "-n", "2"],
        &["log", "--oneline", "--diff-filter=A", "--skip=2", "-n", "3"],
        &["log", "--oneline", "--reverse", "--author=Alex", "--skip=1", "-n", "3"],
        &["log", "--oneline", "--merges"],
        &["log", "--oneline", "--merges", "--no-merges"],
    ]);

    for accel_q in [
        &["log", "--oneline", "--diff-filter=D"][..],
        &["log", "--oneline", "--diff-filter=A", "--", "src/side_only.rs"],
        &["log", "--oneline", "--merges"],
        &["log", "--oneline", &since_at, &until_at],
        &[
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
        r.assert_route(accel_q, "accelerated-log");
    }

    let skew = TempRepo::new("clock-skew");
    skew.write_file("f.txt", b"v1\n");
    skew.git_ok(&["add", "f.txt"]);
    commit_at(&skew, "parent-future", "Alex <alex@example.com>", 1_720_000_000);
    for k in 0..8 {
        skew.write_file("f.txt", format!("v-old-{k}\n").as_bytes());
        skew.git_ok(&["add", "f.txt"]);
        commit_at(
            &skew,
            &format!("child-old-{k}"),
            "Alice <alice@example.com>",
            1_710_000_000 + k * 60,
        );
    }
    skew.rebuild();
    skew.par(&["log", "--oneline", "--since=@1715000000", "--author=Alex"]);
    skew.par(&["log", "--oneline", "--until=@1715000000", "--author=Alice"]);
}

#[test]
fn autowarm_cold_scoped_and_status_ls_files_singleflight() {
    let r = TempRepo::new("autowarm-sf");
    for i in 0..80 {
        r.write_file("src/lib.rs", format!("pub const N: usize = {i};\n").as_bytes());
        r.write_file("src/other.rs", format!("pub const M: usize = {i};\n").as_bytes());
        r.commit_all(&format!("c-{i}"));
    }

    let out1 = Command::new(zgit_bin())
        .current_dir(&r.root)
        .env("ZGIT_GIT_BIN", stock_git())
        .env("ZGIT_CACHE_DIR", &r.cache)
        .args(["log", "-n", "10", "--oneline", "--", "src/lib.rs"])
        .output()
        .expect("cold-scoped call");
    assert_eq!(out1.stdout, r.git(&["log", "-n", "10", "--oneline", "--", "src/lib.rs"]).stdout);

    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline && find_ext(&r.cache, "zgidx").is_none() {
        std::thread::sleep(Duration::from_millis(25));
    }
    assert!(
        find_ext(&r.cache, "zgidx").is_some(),
        "expected background auto-warmer to materialize .zgidx"
    );
    r.assert_route(&["log", "-n", "10", "--oneline", "--", "src/lib.rs"], "accelerated-log");

    r.zgit_ok(&["--stats", "--enable"]);
    r.write_file("build.tmp", b"ignored-soon\n");
    let exp_st = r.git(&["status"]).stdout;
    let exp_ls = r.git(&["ls-files", "-co", "--exclude-standard", "-z"]).stdout;

    let bar = Arc::new(Barrier::new(10));
    std::thread::scope(|s| {
        let hs: Vec<_> = (0..10)
            .map(|k| {
                let (b, r_ref) = (Arc::clone(&bar), &r);
                s.spawn(move || {
                    b.wait();
                    if k % 2 == 0 {
                        (true, r_ref.zgit(&["status"]))
                    } else {
                        (false, r_ref.zgit(&["ls-files", "-co", "--exclude-standard", "-z"]))
                    }
                })
            })
            .collect();
        for h in hs {
            let (is_st, o) = h.join().unwrap();
            assert!(o.status.success() && o.stdout == if is_st { &exp_st } else { &exp_ls }[..]);
        }
    });

    r.write_file(".gitignore", b"*.tmp\n");
    r.par(&["status"]);
    r.par(&["ls-files", "-co", "--exclude-standard", "-z"]);

    let root_s = r.root.to_str().unwrap();
    for plumb in [
        &["-C", root_s, "rev-parse", "HEAD"][..],
        &["-C", root_s, "cat-file", "-t", "HEAD"],
        &["-C", root_s, "show", "-s", "--oneline", "HEAD"],
    ] {
        let (zo, go) = (r.zgit(plumb), r.git(&plumb[2..]));
        assert_eq!((zo.status.code(), zo.stdout), (go.status.code(), go.stdout));
    }

    let stats_json = r.zgit_stdout(&["--stats", "--json"]);
    assert!(
        stats_json.contains("\"latency\":{")
            && stats_json.contains("\"recent_events\":[")
            && stats_json.contains("\"total_calls\":")
    );
}

#[test]
fn rev_list_shortlog_invert_grep_and_cache_cli() {
    let r = TempRepo::new("revlist-shortlog-cache");
    r.write_file(
        ".mailmap",
        b"Mapped Alice <mapped.alice@example.com> OldAlice <old.alice@example.com>\n",
    );
    let mut fi = String::with_capacity(64_000);
    fi.push_str(
        "commit refs/heads/main\nmark :1\nauthor OldAlice <old.alice@example.com> 1700000100 +0000\ncommitter Alex <alex@example.com> 1700000100 +0000\ndata 20\ninit sym_alpha base\nM 100644 inline .mailmap\ndata 73\nMapped Alice <mapped.alice@example.com> OldAlice <old.alice@example.com>\n\nM 100644 inline src/engine.rs\ndata 22\npub fn sym_alpha() {}\n\n",
    );
    let (mut prev, mut mark) = (1usize, 1usize);
    for i in 1..=80usize {
        mark += 1;
        let ts = 1_700_000_100u64 + (i as u64) * 3600;
        let (aname, aemail) = match i {
            42 => ("RareMaintainer", "rare@example.com"),
            _ if i % 3 == 0 => ("Alex", "alex@example.com"),
            _ if i % 3 == 1 => ("OldAlice", "old.alice@example.com"),
            _ => ("Bob", "bob@example.com"),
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
        let path = if i % 4 == 0 { "src/engine.rs" } else { "src/other.rs" };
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
            let (side, merge) = (mark + 1, mark + 2);
            let (side_msg, side_body, mmsg) = (
                "mergeable side fix sym_alpha",
                "pub fn sym_alpha_side() {}\n",
                "Merge branch 'side' into main",
            );
            fi.push_str(&format!(
                "commit refs/heads/side\nmark :{side}\nauthor Alex <alex@example.com> {} +0000\ncommitter Alex <alex@example.com> {} +0000\ndata {}\n{side_msg}\nfrom :30\nM 100644 inline src/side.rs\ndata {}\n{side_body}\n\
                 commit refs/heads/main\nmark :{merge}\nauthor Alex <alex@example.com> {} +0000\ncommitter Alex <alex@example.com> {} +0000\ndata {}\n{mmsg}\nfrom :{prev}\nmerge :{side}\nM 100644 inline src/side.rs\ndata {}\n{side_body}\n",
                ts + 60, ts + 60, side_msg.len(), side_body.len(),
                ts + 120, ts + 120, mmsg.len(), side_body.len()
            ));
            mark = merge;
            prev = merge;
        }
    }
    r.fast_import(fi.as_bytes());
    r.git_ok(&["checkout", "-f", "main"]);
    r.git_ok(&["notes", "add", "-m", "note_only_marker", "HEAD"]);

    r.git_ok(&["commit-graph", "write", "--reachable", "--changed-paths"]);
    let cold_bdat = r.zgit(&["log", "-n", "5", "--oneline", "--", "src/engine.rs"]);
    assert_eq!(
        cold_bdat.stdout,
        r.git(&["log", "-n", "5", "--oneline", "--", "src/engine.rs"]).stdout
    );
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline
        && (find_ext(&r.cache, "zgidx").is_none() || find_ext(&r.cache, "zgmeta").is_none())
    {
        std::thread::sleep(Duration::from_millis(25));
    }
    assert!(find_ext(&r.cache, "zgidx").is_some() && find_ext(&r.cache, "zgmeta").is_some());

    r.par_all(&[
        &["log", "--oneline", "-S", "sym_alpha", "--grep=WIP", "--invert-grep"],
        &["log", "--oneline", "--author=Alex", "--grep=WIP", "--invert-grep"],
        &["log", "--oneline", "--grep=WIP", "--invert-grep", "--", "src/engine.rs"],
        &["log", "--oneline", "--grep=WIP", "--invert-grep"],
        &["log", "-1", "--format=%H %s"],
        &["log", "-n", "5", "--oneline"],
    ]);
    r.assert_route(
        &[
            "log",
            "--oneline",
            "--no-use-mailmap",
            "--author=RareMaintainer",
            "--grep=WIP",
            "--invert-grep",
        ],
        "accelerated-log",
    );
    r.assert_route(
        &["log", "--oneline", "-S", "sym_alpha", "--grep=WIP", "--invert-grep"],
        "accelerated-log",
    );

    r.par_all(&[
        &["rev-list", "--count", "--grep=ship feature", "HEAD"],
        &["rev-list", "--count", "--grep=NONEXISTENT_TOKEN_XYZ", "HEAD"],
        &["rev-list", "--grep=NONEXISTENT_TOKEN_XYZ", "HEAD"],
        &["rev-list", "--grep=note_only_marker", "HEAD"],
        &["rev-list", "--author=OldAlice", "HEAD"],
        &["rev-list", "--author=Mapped Alice", "HEAD"],
        &["rev-list", "--committer=ReleaseBot", "--grep=WIP", "--invert-grep", "HEAD"],
        &["rev-list", "--count", "v1..HEAD", "--", "src/engine.rs"],
        &["rev-list", "--oneline", "--merges", "HEAD"],
        &["rev-list", "--header", "-z", "-n", "3", "--grep=ticket_", "HEAD"],
        &["rev-list", "--timestamp", "--reverse", "--skip=2", "-n", "4", "--grep=ship", "HEAD"],
        &["rev-list", "--since=@1700050000", "--until=@1700200000", "--author=Alex", "HEAD"],
        &["rev-list", "--first-parent", "--no-merges", "--grep=ticket_", "HEAD"],
        &["rev-list", "--parents", "-n", "5", "HEAD"],
        &["rev-list"],
        &["rev-list", "--use-mailmap", "HEAD"],
        &["rev-list", "--grep=[unclosed", "HEAD"],
    ]);
    r.assert_route(&["rev-list", "--count", "--grep=ticket_40", "HEAD"], "accelerated-log");

    r.git_ok(&["config", "log.mailmap", "false"]);
    r.par_all(&[
        &["shortlog", "-sn", "--grep=ship feature", "HEAD"],
        &["shortlog", "-sne", "--author=OldAlice", "HEAD"],
        &["shortlog", "-sne", "--author=Mapped Alice", "HEAD"],
        &["shortlog", "-snc", "--grep=WIP", "--invert-grep", "HEAD"],
        &["shortlog", "--committer", "-sn", "v1..HEAD", "--", "src/engine.rs"],
        &["shortlog", "--group=committer", "-sn", "--merges", "HEAD"],
        &["shortlog", "-sn", "--skip=1", "--max-count=3", "--grep=ticket_", "HEAD"],
        &["shortlog", "-sn", "-2", "--author=Alex", "HEAD"],
        &["shortlog", "-sn", "--grep=NONEXISTENT_TOKEN_XYZ", "HEAD"],
        &["shortlog", "--committer=Alex", "HEAD"],
        &["shortlog", "-n5", "HEAD"],
        &["shortlog", "--use-mailmap", "HEAD"],
    ]);
    r.assert_route(&["shortlog", "-sne", "--grep=ticket_40", "HEAD"], "accelerated-log");

    let log_raw = r.git(&["log", "-n", "15", "HEAD"]).stdout;
    let run_piped = |bin: &Path| {
        let mut ch = Command::new(bin)
            .current_dir(&r.root)
            .env("ZGIT_CACHE_DIR", &r.cache)
            .env("ZGIT_GIT_BIN", stock_git())
            .args(["shortlog", "-sne"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        ch.stdin.as_mut().unwrap().write_all(&log_raw).unwrap();
        ch.wait_with_output().unwrap()
    };
    let (z_pipe, g_pipe) = (run_piped(&zgit_bin()), run_piped(&stock_git()));
    assert_eq!((z_pipe.status.code(), &z_pipe.stdout), (g_pipe.status.code(), &g_pipe.stdout));
    assert!(!z_pipe.stdout.is_empty());

    let ws = r.root.parent().unwrap().join("ws-warm-suite");
    let (sub_a, sub_b) = (ws.join("repo-alpha"), ws.join("repo-ephemeral"));
    for d in [&sub_a, &sub_b] {
        init_git_repo(d, Some(("hello.rs", b"pub fn hi() {}\n")));
    }
    r.zgit_ok(&["--cache", "--warm", ws.to_str().unwrap()]);
    let status_json = r.zgit_stdout(&["--cache", "--json"]);
    assert!(
        status_json.contains("\"repo\":\"repo-alpha\"")
            && status_json.contains("\"repo\":\"repo-ephemeral\"")
    );
    fs::remove_dir_all(&sub_b).unwrap();
    assert!(r.zgit_stdout(&["--cache"]).contains("orphaned-repo"));
    r.zgit_ok(&["--cache", "--gc"]);
    let status_after_gc = r.zgit_stdout(&["--cache", "--json"]);
    assert!(
        status_after_gc.contains("\"repo\":\"repo-alpha\"")
            && !status_after_gc.contains("\"repo\":\"repo-ephemeral\"")
    );
}

#[test]
fn ancestry_pcre_shallow_reftable_follow_blame_and_grep() {
    let r = TempRepo::new("ancestry-pcre-follow");

    r.write_file(
        "ancient.rs",
        b"pub fn ancient_fn() -> u32 {\n    let ancient_tok = 42;\n    ancient_tok\n}\n",
    );
    r.write_file("old_ren.rs", b"pub fn pre_rename() {\n    let pre_rename_secret = 777;\n}\n");
    r.commit_all("c1: add ancient and \u{017F}ecret_long_s_token");
    r.git_ok(&["tag", "t0"]);

    r.write_file(
        "ancient.rs",
        b"pub fn ancient_fn() -> u32 {\n    let ancient_tok = 99;\n    ancient_tok + 1\n}\n",
    );
    r.commit_all("c2: update ancient_fn magic_42 literal foo+bar   123");
    r.git_ok(&["tag", "-a", "v1.0", "-m", "release 1.0"]);
    r.git_ok(&["tag", "t1"]);

    r.git_ok(&["mv", "old_ren.rs", "new_ren.rs"]);
    r.git_ok(&["commit", "-qm", "c3: rename old_ren to new_ren"]);
    r.git_ok(&["tag", "t2"]);

    r.git_ok(&["checkout", "-qb", "feat", "v1.0"]);
    r.write_file("conflict.txt", b"feat side line\nRARE_FEAT_TOKEN_881\n");
    r.commit_all("feat1: alpha_two side change");
    r.git_ok(&["tag", "t_feat"]);

    r.git_ok(&["checkout", "-q", "main"]);
    r.write_file("conflict.txt", b"main side line\n");
    r.commit_all("c4: main conflict prep");
    r.git_ok(&["tag", "t3"]);

    assert!(!r.git(&["merge", "--no-commit", "feat"]).status.success());
    r.write_file("conflict.txt", b"resolved header\nEVIL_MERGE_ONLY_TOKEN_992\n");
    r.commit_all("c5: resolved merge");
    r.git_ok(&["tag", "t4"]);

    for k in 0..20 {
        r.write_file("churn.txt", format!("churn_step_{k}\nmagic_\x34\x32_{k}\n").as_bytes());
        r.commit_all(&format!("churn commit {k}"));
        if k % 4 == 0 {
            r.git_ok(&["tag", &format!("t_ch_{k}")]);
        }
    }
    r.git_ok(&["tag", "v2.0"]);

    r.git_ok(&["checkout", "--orphan", "orphan_br"]);
    r.git_ok(&["rm", "-rf", "-q", "."]);
    r.write_file("orphan.txt", b"isolated root\n");
    r.commit_all("orphan root");
    r.git_ok(&["checkout", "-q", "main"]);

    r.zgit_ok(&["--cache", "--warm", r.root.to_str().unwrap()]);

    for (args, route) in [
        (&["diff", "HEAD~2"][..], "singleflight-diff"),
        (&["diff", "--stat", "v1.0", "HEAD"], "singleflight-diff"),
        (&["show", "HEAD"], "guarded-passthrough"),
        (&["grep", "churn_step_19"], "singleflight-diff"),
        (&["worktree", "list"], "guarded-passthrough"),
        (&["ls-tree", "HEAD"], "accelerated-log"),
        (&["ls-tree", "-l", "HEAD"], "guarded-passthrough"),
        (&["branch", "-a"], "guarded-passthrough"),
        (&["tag", "-l"], "guarded-passthrough"),
        (&["reflog", "-n", "3"], "guarded-passthrough"),
        (&["config", "--list"], "guarded-passthrough"),
    ] {
        r.assert_route(args, route);
    }
    for mut_probe in [
        &["--verify", "branch", "new_mutating_branch"][..],
        &["--verify", "tag", "new_mutating_tag"],
    ] {
        let res = r.zgit(mut_probe);
        assert_eq!(res.status.code(), Some(2));
        assert!(String::from_utf8_lossy(&res.stderr).contains("only accepts read-only commands"));
    }

    r.par_all(&[
        &["merge-base", "main", "feat"],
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
        &["log", "--oneline", "-P", "--grep=(?i)secret_long_s_token", "HEAD"],
        &["log", "--oneline", "-P", "-i", "--grep=secret_long_s_token", "HEAD"],
        &["log", "--oneline", "-P", "--grep=\\Qfoo+bar\\E\\s+\\d+", "HEAD"],
        &["log", "--oneline", "-P", "-G", "RARE_(?:FEAT|NONE)_TOKEN_\\d+", "HEAD"],
        &["log", "--oneline", "-P", "--pickaxe-regex", "-S", "magic_\\x34\\x32_15", "HEAD"],
        &["log", "--oneline", "-P", "--grep=nonexistent_pcre_literal_999", "HEAD"],
        &["log", "--oneline", "-P", "--grep=valid_lit(?BAD_PCRE_GROUP", "HEAD"],
        &["blame", "HEAD", "--", "ancient.rs"],
        &["blame", "-L", "1,2", "HEAD", "--", "ancient.rs"],
        &["blame", "--line-porcelain", "HEAD", "--", "ancient.rs"],
        &["log", "-L", "1,3:ancient.rs"],
        &["log", "-L", ":ancient_fn:ancient.rs", "HEAD"],
        &["log", "-L", "1,2:ancient.rs", "t4..HEAD"],
        &["log", "-L", "1,2:ancient.rs", "v2.0..v2.0"],
        &["log", "-L", "999,1005:ancient.rs", "HEAD"],
        &["log", "--follow", "--oneline", "--", "ancient.rs"],
        &["log", "--follow", "-p", "-S", "ancient_tok", "--", "ancient.rs"],
        &["log", "--follow", "--oneline", "--", "new_ren.rs"],
        &["log", "--follow", "-p", "-S", "pre_rename_secret", "--", "new_ren.rs"],
        &["log", "--follow", "--oneline", "--", "ancient.rs", "new_ren.rs"],
        &["grep", "-n", "EVIL_MERGE_ONLY_TOKEN_992", "t0", "t1", "t2", "t3", "t4", "v2.0"],
        &["grep", "-l", "RARE_FEAT_TOKEN_881", "t0", "t1", "t_feat", "t3", "t4"],
        &["grep", "-c", "ancient_tok", "t0", "t1", "v2.0", "--", "ancient.rs"],
        &["grep", "COMPLETELY_ABSENT_SNAPSHOT_99999", "t0", "t1", "t2", "t3", "t4", "v2.0"],
        &["grep", "-P", "(?i)evil_merge_only_token_\\d+", "t0", "t1", "t3", "t4"],
        &["grep", "-E", "[unclosed_bracket_err", "t0", "t1"],
    ]);

    for accel_q in [
        &["merge-base", "main", "feat"][..],
        &["merge-base", "--is-ancestor", "v1.0", "HEAD"],
        &["tag", "--contains", "HEAD"],
        &["rev-list", "--count", "v1.0..HEAD"],
        &["blame", "HEAD", "--", "ancient.rs"],
        &["log", "-L", "1,2:ancient.rs", "HEAD"],
        &["log", "--follow", "--oneline", "--", "ancient.rs"],
        &["grep", "EVIL_MERGE_ONLY_TOKEN_992", "t0", "t1", "t2", "t3", "t4"],
    ] {
        r.assert_route(accel_q, "accelerated-log");
    }

    let shallow_dir = r.root.parent().unwrap().join("shallow-clone");
    let file_url = format!("file://{}", r.root.display());
    assert!(
        Command::new(stock_git())
            .args(["clone", "-q", "--depth=4", &file_url, shallow_dir.to_str().unwrap()])
            .status()
            .unwrap()
            .success()
    );
    let sr = TempRepo { root: shallow_dir, cache: r.cache.clone() };
    sr.zgit_ok(&["--cache", "--warm", sr.root.to_str().unwrap()]);
    sr.par_all(&[
        &["log", "--oneline", "-S", "churn_step_18", "HEAD"],
        &["log", "--oneline", "-S", "churn_step_16", "HEAD"],
        &["log", "--oneline", "-S", "ancient_tok", "HEAD"],
        &["rev-list", "--count", "HEAD"],
    ]);
    sr.assert_route(
        &["log", "--oneline", "-S", "completely_missing_shallow_xyz", "HEAD"],
        "accelerated-log",
    );
    sr.git_ok(&["fetch", "-q", "--depth=10", "origin"]);
    sr.par(&["log", "--oneline", "-S", "churn_step_12", "HEAD"]);
    sr.par(&["rev-list", "--count", "HEAD"]);

    let rt_dir = r.root.parent().unwrap().join("reftable-repo");
    fs::create_dir_all(&rt_dir).unwrap();
    if Command::new(stock_git())
        .arg("-C")
        .arg(&rt_dir)
        .args(["init", "-q", "--ref-format=reftable", "-b", "main"])
        .status()
        .is_ok_and(|s| s.success())
    {
        let rt = TempRepo { root: rt_dir, cache: r.cache.clone() };
        rt.git_ok(&["config", "user.name", "RT"]);
        rt.git_ok(&["config", "user.email", "rt@zengit.dev"]);
        for k in 0..8 {
            rt.write_file("rt.txt", format!("reftable_payload_{k}\n").as_bytes());
            rt.commit_all(&format!("rt commit {k}"));
            if k == 2 {
                rt.git_ok(&["tag", "-a", "rt-v1", "-m", "annotated rt tag"]);
            }
        }
        rt.zgit_ok(&["--cache", "--warm", rt.root.to_str().unwrap()]);
        rt.par_all(&[
            &["log", "--oneline", "-S", "reftable_payload_5", "HEAD"],
            &["log", "--oneline", "-S", "missing_rt_999", "HEAD"],
            &["merge-base", "--is-ancestor", "rt-v1", "HEAD"],
            &["tag", "--contains", "rt-v1"],
            &["rev-list", "--count", "rt-v1..HEAD"],
            &["grep", "reftable_payload_2", "rt-v1", "HEAD"],
        ]);
        rt.assert_route(&["log", "--oneline", "-S", "missing_rt_999", "HEAD"], "accelerated-log");
        rt.assert_route(&["merge-base", "--is-ancestor", "rt-v1", "HEAD"], "accelerated-log");
    }
}

#[test]
fn linked_worktrees_blob_show_dates_all_refs_and_diff_storms() {
    use std::os::unix::fs::symlink;

    let r = TempRepo::new("worktrees-dates-refs");
    r.write_file("sub/deep.rs", b"pub fn alpha_fn() -> u32 {\n    101\n}\n");
    r.write_file("ephemeral.txt", b"temporary_file_to_delete\n");
    r.write_file("bin.dat", b"\x00\x01\x02RAW_BIN_PAYLOAD\xff\x00");
    symlink("sub/deep.rs", r.root.join("link.sym")).unwrap();
    r.git_ok(&["add", "."]);
    r.commit_dated("c0 base", "2025-02-10T12:00:00Z", &[], &[]);
    r.git_ok(&["tag", "-a", "v1.0", "-m", "release v1.0"]);

    fs::remove_file(r.root.join("ephemeral.txt")).unwrap();
    r.git_ok(&["add", "-A"]);
    r.commit_dated("delete ephemeral", "2025-06-15T15:30:00Z", &[], &[]);

    r.git_ok(&["checkout", "-q", "-b", "unmerged-side"]);
    r.write_file("side_only.rs", b"pub const UNMERGED_SIDE_SECRET_808: u64 = 808;\n");
    r.commit_all("unmerged side commit");
    let side_tip = r.git_stdout(&["rev-parse", "HEAD"]);
    r.git_ok(&["update-ref", "refs/remotes/origin/unmerged-side", &side_tip]);
    r.git_ok(&["tag", "side-tag", "HEAD"]);

    r.git_ok(&["checkout", "-q", "main"]);
    r.git_ok(&["checkout", "-q", "-b", "merged-feat"]);
    r.write_file("conflict.txt", b"feat_side_conflict_val\n");
    r.write_file("feat_mod.rs", b"pub const MERGED_FEAT_TOK_404: u32 = 404;\n");
    r.commit_all("merged feat commit");
    r.git_ok(&["checkout", "-q", "main"]);
    r.write_file("conflict.txt", b"main_side_conflict_val\n");
    r.commit_all("main conflict commit");
    let _ = r.git(&["merge", "--no-commit", "merged-feat"]);
    r.write_file("conflict.txt", b"EVIL_DIFF_PAIR_TOKEN_777\n");
    r.commit_all("evil merge resolution");

    r.write_file("sub/deep.rs", b"pub fn alpha_fn() -> u32 {\n    202\n}\npub fn beta_fn() {}\n");
    r.commit_all("touch sub/deep.rs");
    for i in 0..25 {
        r.write_file("noise.txt", format!("noise_step_{i}\n").as_bytes());
        r.commit_all(&format!("noise {i}"));
    }

    let head_full = r.git_stdout(&["rev-parse", "HEAD"]);
    let short_spec = format!("{}:sub/deep.rs", &head_full[..7]);
    let deep_blob_oid = r.git_stdout(&["rev-parse", "HEAD:sub/deep.rs"]);

    r.par_all(&[
        &["show", "HEAD:sub/deep.rs"],
        &["show", &short_spec],
        &["show", "v1.0:sub/deep.rs"],
        &["show", "HEAD:bin.dat"],
        &["show", "HEAD:link.sym"],
        &["show", "HEAD:sub"],
        &["show", "HEAD:nonexistent_file.rs"],
        &["-C", "sub", "show", "HEAD:./deep.rs"],
        &["cat-file", "-p", "HEAD:sub/deep.rs"],
        &["cat-file", "blob", "HEAD:sub/deep.rs"],
        &["cat-file", "blob", &deep_blob_oid],
    ]);
    r.assert_route(&["show", "HEAD:sub/deep.rs"], "accelerated-log");

    r.git_ok(&["gc", "--quiet"]);
    r.zgit_ok(&["--cache", "--warm", r.root.to_str().unwrap()]);
    for packed_show in [
        &["show", "HEAD:sub/deep.rs"][..],
        &["show", &short_spec],
        &["show", "v1.0:sub/deep.rs"],
        &["show", "HEAD~5:bin.dat"],
        &["show", "HEAD:link.sym"],
        &["cat-file", "-p", "v1.0:sub/deep.rs"],
        &["cat-file", "blob", &deep_blob_oid],
    ] {
        r.par(packed_show);
        r.assert_route(packed_show, "accelerated-log");
    }

    let (wt_same_dir, wt_feat_dir) = (
        r.root.parent().unwrap().join("wt-same-head"),
        r.root.parent().unwrap().join("wt-diverged"),
    );
    r.git_ok(&["worktree", "add", "-q", "--detach", wt_same_dir.to_str().unwrap(), "HEAD"]);
    r.git_ok(&[
        "worktree",
        "add",
        "-q",
        "-b",
        "wt-branch",
        wt_feat_dir.to_str().unwrap(),
        "HEAD~3",
    ]);

    let wt_same = TempRepo { root: wt_same_dir, cache: r.cache.clone() };
    let wt_feat = TempRepo { root: wt_feat_dir, cache: r.cache.clone() };
    wt_feat.write_file(
        "sub/deep.rs",
        b"pub fn alpha_fn() -> u32 {\n    909\n}\npub fn beta_fn() {}\n",
    );
    wt_feat.commit_all("wt diverged commit");
    wt_feat.git_ok(&["mv", "feat_mod.rs", "feat_renamed.rs"]);
    wt_feat.git_ok(&["commit", "-qm", "wt rename"]);
    for k in 0..5 {
        wt_feat.write_file("noise.txt", format!("wt_noise_{k}\n").as_bytes());
        wt_feat.commit_all(&format!("wt noise {k}"));
    }
    r.zgit_ok(&["--cache", "--warm", r.root.to_str().unwrap()]);

    for wt in [&wt_same, &wt_feat] {
        wt.par_all(&[
            &["log", "--oneline", "--", "sub/deep.rs"],
            &["log", "--oneline", "-S", "alpha_fn", "--", "sub/deep.rs"],
            &["log", "--oneline", "-S", "completely_missing_wt_999", "--", "sub/deep.rs"],
            &["blame", "HEAD", "--", "sub/deep.rs"],
            &["log", "-L", "1,2:sub/deep.rs", "HEAD"],
            &["log", "--follow", "--oneline", "--", "sub/deep.rs"],
            &["grep", "-n", "beta_fn", "HEAD", "v1.0", "--", "sub/deep.rs"],
            &["-C", "sub", "log", "--oneline", "--", "deep.rs"],
            &["show", "HEAD:sub/deep.rs"],
        ]);
        for w_accel in [
            &["log", "--oneline", "--", "sub/deep.rs"][..],
            &["blame", "HEAD", "--", "sub/deep.rs"],
            &["log", "-L", "1,2:sub/deep.rs", "HEAD"],
            &["grep", "beta_fn", "HEAD", "v1.0", "--", "sub/deep.rs"],
        ] {
            wt.assert_route(w_accel, "accelerated-log");
        }
    }
    wt_feat.par(&["log", "--follow", "--oneline", "--", "feat_renamed.rs"]);

    r.par_all(&[
        &["log", "--oneline", "--after=2025-05-01"],
        &["log", "--oneline", "--after=2099-01-01", "--no-merges"],
        &["log", "--oneline", "--since=7 days ago"],
        &["log", "--oneline", "--until=yesterday"],
        &["log", "--oneline", "--since=2 weeks 3 days ago"],
        &["log", "--oneline", "--after=2025/05/01", "--before=2025.12.31"],
        &["log", "--oneline", "--after=2025-06-01 12:00:00", "--before=2025-07-01 12:00:00"],
        &["log", "--oneline", "--diff-filter=d"],
        &["log", "--oneline", "--diff-filter=D"],
        &["log", "--oneline", "--diff-filter=Ad"],
        &["log", "--oneline", "--all"],
        &["log", "--oneline", "--branches"],
        &["log", "--oneline", "--tags"],
        &["log", "--oneline", "--remotes"],
        &["log", "--oneline", "--all", "--not", "v1.0"],
        &["log", "--oneline", "--all", "-S", "UNMERGED_SIDE_SECRET_808"],
        &["log", "--oneline", "--all", "-S", "COMPLETELY_MISSING_ALL_REF_999"],
        &["log", "--oneline", "--full-history", "--", "sub/deep.rs"],
        &["rev-list", "--count", "--all"],
        &["rev-list", "--count", "--branches", "--not", "--tags"],
    ]);
    for d_accel in [
        &["log", "--oneline", "--after=2099-01-01", "--no-merges"][..],
        &["log", "--oneline", "--since=7 days ago", "-S", "COMPLETELY_MISSING_ALL_REF_999"],
        &["log", "--oneline", "--all", "-S", "COMPLETELY_MISSING_ALL_REF_999"],
        &["rev-list", "--count", "--all"],
        &["log", "--oneline", "--diff-filter=d", "-S", "COMPLETELY_MISSING_ALL_REF_999"],
    ] {
        r.assert_route(d_accel, "accelerated-log");
    }

    let tagless = TempRepo::new("tagless-repo");
    tagless.write_file("a.txt", b"hello\n");
    tagless.commit_all("c1");
    tagless.zgit_ok(&["--cache", "--warm", tagless.root.to_str().unwrap()]);
    tagless.par(&["log", "--oneline", "--tags"]);
    tagless.par(&["rev-list", "--count", "--tags"]);

    if r.git(&["last-modified", "--", "sub"]).status.success() {
        for lmq in [
            &["last-modified", "--", "sub"][..],
            &["last-modified", "-r", "--", "sub"],
            &["last-modified", "v1.0..HEAD", "--", "sub"],
            &["last-modified", "HEAD", "--", "sub/deep.rs"],
        ] {
            r.par(lmq);
            r.assert_route(lmq, "accelerated-log");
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
        &["for-each-ref", "--contains=v1.0", "--format=%(refname:short)", "refs/tags"],
        &["for-each-ref", "--no-contains=side-tag", "--format=%(refname:short)", "refs/heads"],
    ] {
        r.par(rfq);
        r.assert_route(rfq, "accelerated-log");
    }

    r.par(&["symbolic-ref", "HEAD"]);
    r.zgit_ok(&["symbolic-ref", "refs/heads/sym-main", "refs/heads/main"]);
    r.par(&["symbolic-ref", "refs/heads/sym-main"]);
    r.zgit_ok(&["symbolic-ref", "-d", "refs/heads/sym-main"]);

    assert_eq!(r.git(&["rev-list", "-S", "alpha_fn", "HEAD"]).status.code(), Some(129));
    assert_eq!(r.zgit(&["rev-list", "-S", "alpha_fn", "HEAD"]).status.code(), Some(129));

    r.par_all(&[
        &["diff", "-S", "EVIL_DIFF_PAIR_TOKEN_777", "v1.0", "HEAD"],
        &["diff", "-S", "UNMERGED_SIDE_SECRET_808", "HEAD", "unmerged-side"],
        &["diff", "-G", "EVIL_DIFF_PAIR_TOKEN_[0-9]+", "v1.0..HEAD"],
        &["diff", "-S", "UNMERGED_SIDE_SECRET_808", "HEAD...unmerged-side"],
        &["diff", "--stat", "-S", "COMPLETELY_ABSENT_DIFF_PAIR_999", "v1.0", "HEAD"],
        &["diff", "-G", "COMPLETELY_ABSENT_REGEX_999", "HEAD", "unmerged-side"],
        &["diff-tree", "-r", "-S", "EVIL_DIFF_PAIR_TOKEN_777", "v1.0", "HEAD"],
        &["diff-tree", "-r", "-S", "COMPLETELY_ABSENT_DIFF_PAIR_999", "v1.0", "HEAD"],
    ]);
    for dp_zero in [
        &["diff", "-S", "COMPLETELY_ABSENT_DIFF_PAIR_999", "v1.0", "HEAD"][..],
        &["diff", "-S", "COMPLETELY_ABSENT_DIFF_PAIR_999", "HEAD...unmerged-side"],
        &["diff-tree", "-r", "-S", "COMPLETELY_ABSENT_DIFF_PAIR_999", "v1.0", "HEAD"],
    ] {
        r.assert_route(dp_zero, "accelerated-log");
    }

    let expected_pair_diff = r.git(&["diff", "v1.0", "HEAD"]).stdout;
    r.assert_route(&["diff", "v1.0", "HEAD"], "singleflight-diff");
    std::thread::scope(|s| {
        let handles: Vec<_> =
            (0..12).map(|_| s.spawn(|| r.zgit(&["diff", "v1.0", "HEAD"]))).collect();
        for h in handles {
            let out = h.join().unwrap();
            assert!(out.status.success() && out.stdout == expected_pair_diff);
        }
    });
}

#[test]
fn merge_retention_and_plumbing_edge_cases() {
    let r = TempRepo::new("merge-retention-edge");
    r.write_file("src/lib.rs", b"pub fn alpha() -> i32 { 1 }\n");
    r.write_file("src/sub/mod.rs", b"pub const MAGIC_TOKEN_1: &str = \"needle_one\";\n");
    r.write_file("ancient.txt", "line1\nline2\nCafé naïve Ümlaut\n".as_bytes());
    r.write_file("HEAD:literal", b"literal colon file\n");
    r.commit_all("root commit needle_msg");
    let c_root = r.git_stdout(&["rev-parse", "HEAD"]);
    r.git_ok(&["tag", "v0.1.0"]);
    r.git_ok(&["tag", "-a", "v0.1.0-ann", "-m", "annotated tag 1"]);

    r.git_ok(&["checkout", "-qb", "feat/side1"]);
    r.write_file("src/side1.rs", b"pub fn side_one_fn() { /* unique_side1 */ }\n");
    r.write_file("src/lib.rs", b"pub fn alpha() -> i32 { 1 }\npub fn beta_from_side1() {}\n");
    r.commit_all("side1 commit");
    let c_side1 = r.git_stdout(&["rev-parse", "HEAD"]);

    r.git_ok(&["checkout", "-q", "main"]);
    r.write_file("src/main_only.rs", b"pub fn main_fn() { /* main_tok */ }\n");
    r.commit_all("main advance 1");
    r.git_ok(&["merge", "-q", "--no-ff", "feat/side1", "-m", "merge side1"]);

    r.git_ok(&["checkout", "-qb", "feat/ours_discard"]);
    r.write_file("src/ours_file.rs", b"pub fn discarded_ours_secret_token() {}\n");
    r.write_file("ancient.txt", "line1\nline2\nCafé naïve Ümlaut\nours_side_line\n".as_bytes());
    r.commit_all("ours branch commit");
    r.git_ok(&["checkout", "-q", "main"]);
    r.git_ok(&["merge", "-q", "-s", "ours", "feat/ours_discard", "-m", "merge ours discard"]);
    let c_ours_merge = r.git_stdout(&["rev-parse", "HEAD"]);

    r.write_file("src/moved.rs", b"fn a() {\n    MOVED_UNIQUE_TOKEN();\n}\nfn b() {\n}\n");
    r.commit_all("add moved");
    let c_before_move = r.git_stdout(&["rev-parse", "HEAD"]);
    r.write_file("src/moved.rs", b"fn a() {\n}\nfn b() {\n    MOVED_UNIQUE_TOKEN();\n}\n");
    r.commit_all("move token across functions");
    let c_after_move = r.git_stdout(&["rev-parse", "HEAD"]);

    for k in 0..8 {
        r.write_file(
            "src/sub/mod.rs",
            format!("pub const MAGIC_TOKEN_1: &str = \"needle_one\";\npub const STEP_{k}: usize = {k};\n").as_bytes(),
        );
        r.commit_all(&format!("step {k}"));
    }

    r.git_ok(&["pack-refs", "--all"]);
    r.git_ok(&["branch", "dup", &c_root]);
    r.git_ok(&["tag", "dup", &c_side1]);

    let (wt_ahead_dir, wt_det_dir) =
        (r.root.parent().unwrap().join("wt-ahead"), r.root.parent().unwrap().join("wt-detached"));
    r.git_ok(&[
        "worktree",
        "add",
        "-q",
        "-b",
        "wt-ahead-br",
        wt_ahead_dir.to_str().unwrap(),
        "HEAD",
    ]);
    let wt_ahead = TempRepo { root: wt_ahead_dir, cache: r.cache.clone() };
    wt_ahead.write_file("wt_only.txt", b"UNIQUE_WT_AHEAD_TOKEN\n");
    wt_ahead.commit_all("wt ahead commit");

    r.git_ok(&["worktree", "add", "-q", "--detach", wt_det_dir.to_str().unwrap(), &c_before_move]);
    let wt_det = TempRepo { root: wt_det_dir, cache: r.cache.clone() };
    wt_det.write_file("det_only.txt", b"DETACHED_ORPHAN_TOK\n");
    wt_det.commit_all("detached orphan commit");

    std::thread::sleep(Duration::from_millis(1200));
    r.rebuild();

    let (ours_first_parent, not_side1, range_root_side1, range_root_head) = (
        format!("{c_ours_merge}^1"),
        format!("^{c_side1}"),
        format!("{c_root}..{c_side1}"),
        format!("{c_root}..HEAD"),
    );

    r.par_all(&[
        &["diff", "-S", "discarded_ours_secret_token", &ours_first_parent, &c_ours_merge],
        &["diff", "-G", "MOVED_UNIQUE_TOKEN", &c_before_move, &c_after_move],
        &["diff", "-S", "MOVED_UNIQUE_TOKEN", &c_before_move, &c_after_move],
        &["diff", "-P", "-G", r"\d+", &c_root, "HEAD"],
        &["diff", "--bogus-flag-xyz", "-S", "needle_one", &c_root, "HEAD"],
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
        &["for-each-ref", "--format=%(refname) %(objecttype)", "refs/tags", "refs/tags/v0.1*"],
        &["log", "--full-history", "--oneline", "--", "ancient.txt"],
        &["log", "--full-history", "-S", "ours_side_line", "--oneline", "--", "ancient.txt"],
        &["log", "--follow", "--oneline", "--", "ancient.txt"],
        &["log", "--diff-filter=A", "--oneline", "--", "nonexistent_xyz.rs"],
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
    ]);

    if r.git(&["last-modified", "--", "src"]).status.success() {
        r.par(&["last-modified", "-t", "HEAD", "--", "src"]);
        r.par(&["last-modified", &range_root_head, "--", "src"]);
    }

    wt_ahead.par(&["log", "--all", "--oneline"]);
    wt_det.par(&["log", "--all", "--oneline"]);
    wt_det.par(&["branch", "--contains", "HEAD"]);
    wt_det.par(&["branch", "-a", "--contains"]);

    let run_stdin_grep = |bin: &Path| {
        let mut ch = Command::new(bin)
            .args(["grep", "-f", "-", "HEAD"])
            .current_dir(&r.root)
            .env("ZGIT_GIT_BIN", stock_git())
            .env("ZGIT_CACHE_DIR", &r.cache)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        ch.stdin.take().unwrap().write_all(b"needle_one\n").unwrap();
        ch.wait_with_output().unwrap()
    };
    let (g_out, z_out) = (run_stdin_grep(&stock_git()), run_stdin_grep(&zgit_bin()));
    assert_eq!(
        (g_out.status.code(), g_out.stdout, g_out.stderr),
        (z_out.status.code(), z_out.stdout, z_out.stderr)
    );

    #[cfg(unix)]
    {
        let fifo_path = r.root.parent().unwrap().join("diff_pipe.fifo");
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
        unsafe {
            let rfd = libc::open(c_fifo.as_ptr(), libc::O_RDONLY | libc::O_NONBLOCK);
            if rfd >= 0 {
                libc::close(rfd);
            }
        }
        writer.join().unwrap();
        assert_eq!(d_out.status.code(), Some(1));
        assert!(String::from_utf8_lossy(&d_out.stdout).contains("fifo_payload_line"));
    }

    r.write_file("src/unindexed_tip.rs", b"pub const UNINDEXED_TIP: usize = 1;\n");
    r.commit_all("unindexed tip advance");
    r.par_all(&[
        &["merge-base", "v0.1.0", "feat/side1"],
        &["tag", "--contains", "v0.1.0"],
        &["blame", "v0.1.0", "--", "ancient.txt"],
        &["rev-list", "--count", "v0.1.0"],
        &["log", "--oneline", "-S", "UNINDEXED_TIP"],
    ]);
    for stale_accel in [
        &["merge-base", "v0.1.0", "feat/side1"][..],
        &["tag", "--contains", "v0.1.0"],
        &["rev-list", "--count", "v0.1.0"],
    ] {
        r.assert_route(stale_accel, "accelerated-log");
    }
}

#[test]
fn pure_copies_multi_parent_skew_pcre_octal_and_shallow_invalidation() {
    let r = TempRepo::new("pure-copies-multi-parent");

    r.write_file(
        "orig.rs",
        b"pub fn alpha() -> usize {\n    let x = \"word here\";\n    x.len()\n}\n",
    );
    r.write_file("other.txt", b"line 1\nline 2\nline 3\n");
    r.commit_all("root commit");
    let root_hex = r.git_stdout(&["rev-parse", "HEAD"]);
    r.git_ok(&["tag", "foo-refs/replace/bar"]);

    let orig_bytes = fs::read(r.root.join("orig.rs")).unwrap();
    r.write_file("copy.rs", &orig_bytes);
    r.commit_all("pure copy orig.rs to copy.rs");

    r.git_ok(&["checkout", "-b", "mp_b1"]);
    r.write_file("other.txt", b"line 1 b1\nline 2\nline 3\n");
    r.commit_all("mp b1 change");

    r.git_ok(&["checkout", "main"]);
    r.git_ok(&["checkout", "-b", "mp_b2"]);
    r.write_file("skew.txt", b"skew ancestor\n");
    r.git_ok(&["add", "-A"]);
    r.commit_dated("late ancestor on third parent", "2000000000 +0000", &[], &[]);
    let skew_anc = r.git_stdout(&["rev-parse", "HEAD"]);
    r.write_file("skew.txt", b"skew child\n");
    r.git_ok(&["add", "-A"]);
    r.commit_dated("early child on third parent", "1700000100 +0000", &[], &[]);

    r.git_ok(&["checkout", "main"]);
    r.write_file("other.txt", b"line 1 main\nline 2\nline 3\n");
    r.commit_all("main side before merge");

    let _ = r.git(&["merge", "--no-commit", "mp_b1"]);
    r.write_file("other.txt", b"line 1 merged\nline 2\nline 3\n");
    r.commit_all("merged mp_b1 into main");

    r.git_ok(&["checkout", "-b", "mp_b3", &root_hex]);
    r.write_file("b3.txt", b"b3\n");
    r.commit_all("b3 commit");
    r.git_ok(&["checkout", "main"]);
    assert!(
        Command::new(stock_git())
            .args(["merge", "-m", "merge mp_b3 and mp_b2", "mp_b3", "mp_b2"])
            .current_dir(&r.root)
            .env("GIT_AUTHOR_DATE", "1700000200 +0000")
            .env("GIT_COMMITTER_DATE", "1700000200 +0000")
            .status()
            .unwrap()
            .success()
    );
    r.git_ok(&["pack-refs", "--all"]);
    r.rebuild();

    r.assert_route(&["log", "-S", "alpha"], "accelerated-log");
    r.par_all(&[
        &["log", "-m", "--oneline", "--", "other.txt"],
        &["log", "-c", "--oneline", "--", "other.txt"],
        &["log", "--cc", "--oneline", "--", "other.txt"],
        &["log", "--merges", "--oneline", "--", "other.txt"],
        &["log", "-m", "-p", "--", "other.txt"],
        &["log", "-m", "-S", "merged", "--oneline", "--", "other.txt"],
        &["shortlog", "-s", "-n", "-m", "HEAD", "--", "other.txt"],
        &["merge-base", "--is-ancestor", &skew_anc, "HEAD"],
        &["branch", "--contains", &skew_anc],
        &["tag", "--no-contains", &skew_anc],
        &["log", "--follow", "-C", "--oneline", "--", "copy.rs"],
        &["log", "--follow", "-C", "-C", "--oneline", "--", "copy.rs"],
        &["log", "--follow", "--full-diff", "--stat", "--", "copy.rs"],
        &["log", "-P", "-G", r"word\040here", "--oneline"],
        &["log", "-P", "-G", r"word\040missing", "--oneline"],
        &["tag", "-i", "--contains", &root_hex],
        &["branch", "-i", "--contains", &root_hex],
        &["for-each-ref", "--ignore-case", "--contains", &root_hex, "refs/tags"],
        &["-c", "column.ui=always", "-c", "column.tag=never", "tag", "--contains", &root_hex],
        &["-c", "column.ui=always", "tag", "--contains", &root_hex],
        &["log", "-L", "^/line 1/,+1:other.txt", "--oneline"],
        &["log", "-L", "1,1:orig.rs", "--source", "-s"],
        &["log", "-L", "1,1:orig.rs", "--no-walk", "HEAD", "-s"],
        &["grep", "alpha", "HEAD", &root_hex, "--", ":(exclude)copy.rs"],
    ]);

    r.git_ok(&["symbolic-ref", "refs/TMP_SYM", "refs/heads/main"]);
    r.zgit_ok(&["symbolic-ref", "-qd", "refs/TMP_SYM"]);
    assert!(!r.git(&["symbolic-ref", "refs/TMP_SYM"]).status.success());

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
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    std::thread::sleep(Duration::from_millis(35));
    let t_fast = Instant::now();
    let fast_follower = r.zgit(&["diff", "--", "big_diff.txt"]);
    let fast_elapsed = t_fast.elapsed();
    assert!(fast_follower.status.success() && fast_follower.stdout.len() > 400_000);
    assert!(fast_elapsed < Duration::from_millis(500), "follower stalled: {fast_elapsed:?}");
    std::thread::sleep(Duration::from_millis(600));
    let leader_out = slow_leader.wait_with_output().unwrap();
    assert!(leader_out.status.success() && leader_out.stdout == fast_follower.stdout);
    r.git_ok(&["checkout", "--", "big_diff.txt"]);

    let head_hex = r.git_stdout(&["rev-parse", "HEAD"]);
    fs::write(r.root.join(".git/shallow"), format!("{head_hex}\n")).unwrap();
    r.par_all(&[
        &["rev-list", "--count", "HEAD"],
        &["merge-base", "--is-ancestor", &root_hex, "HEAD"],
        &["tag", "--contains", &root_hex],
        &["log", "--oneline"],
        &["blame", "HEAD", "--", "orig.rs"],
    ]);
    r.rebuild();
    fs::remove_file(r.root.join(".git/shallow")).unwrap();
    r.par_all(&[
        &["rev-list", "--count", "HEAD"],
        &["merge-base", "--is-ancestor", &root_hex, "HEAD"],
        &["log", "--oneline"],
    ]);
    r.rebuild();
    r.par_all(&[
        &["rev-list", "--count", "HEAD"],
        &["merge-base", "--is-ancestor", &root_hex, "HEAD"],
        &["tag", "--contains", &root_hex],
        &["log", "-S", "alpha", "--oneline"],
    ]);

    let mut mega_blob: Vec<u8> = (0..60_000)
        .flat_map(|i| {
            format!("mega_payload_row_{i:06}_0123456789abcdef0123456789abcdef\n").into_bytes()
        })
        .collect();
    mega_blob.extend_from_slice(b"UNIQUE_MEGA_BLOB_NEEDLE_4242\n");
    r.write_file("vendor/mega_dump.json", &mega_blob);
    r.commit_all("check in 3.3 MiB vendor dump");
    r.rebuild();
    let zgidx_bytes: u64 = fs::read_dir(&r.cache)
        .unwrap()
        .flatten()
        .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some("zgidx"))
        .map(|e| e.metadata().unwrap().len())
        .sum();
    assert!(zgidx_bytes < 65_536, "expected .zgidx < 64 KiB, got {zgidx_bytes} B");
    r.par_all(&[
        &["log", "--oneline", "--", "orig.rs"],
        &["log", "--oneline", "--", "vendor/mega_dump.json"],
        &["log", "-S", "UNIQUE_MEGA_BLOB_NEEDLE_4242", "--oneline"],
        &["log", "-S", "UNIQUE_MEGA_BLOB_NEEDLE_4242", "--oneline", "--", "orig.rs"],
        &[
            "log",
            "--author=NonExistentAuthor999",
            "-S",
            "UNIQUE_MEGA_BLOB_NEEDLE_4242",
            "--oneline",
        ],
        &["blame", "HEAD", "--", "orig.rs"],
        &["grep", "UNIQUE_MEGA_BLOB_NEEDLE_4242", "HEAD", &root_hex],
    ]);

    let pr_path = r.root.join(".git/packed-refs");
    fs::write(
        &pr_path,
        format!("# pack-refs with: peeled fully-peeled sorted \n{root_hex} refs/tags/dup_pr\n{head_hex} refs/tags/dup_pr\n"),
    )
    .unwrap();
    r.par(&["show", "dup_pr:other.txt"]);
    r.par(&["rev-list", "--count", "dup_pr"]);

    fs::write(
        &pr_path,
        format!(
            "# pack-refs with: peeled fully-peeled sorted \r\n{head_hex} refs/tags/crlf_pr\r\n"
        ),
    )
    .unwrap();
    r.par(&["log", "--oneline"]);
}

#[test]
fn regex_validation_singleflight_and_config_edge_cases() {
    let r = TempRepo::new("regex-singleflight-cfg");

    r.write_file("src/core.rs", b"fn init() { let x = foo(bar); }\nalpha_tok_111\nbeta_tok_222\n");
    r.write_file("src/other.rs", b"pub fn other() {}\n");
    r.commit_all("fix(core): initial setup");
    let root_hex = r.git_stdout(&["rev-parse", "HEAD"]);

    r.write_file("src/core.rs", b"fn init() { let x = foo(bar); }\nalpha_tok_111\n");
    r.commit_all("feat(ui): drop beta\n\nDetailed body line\nSecond body line");
    let drop_beta_hex = r.git_stdout(&["rev-parse", "HEAD"]);

    r.git_ok(&["checkout", "-q", "-b", "side_br"]);
    r.write_file("src/other.rs", b"pub fn other_side() {}\n");
    r.commit_all("chore(side): update other.rs");
    let side_hex = r.git_stdout(&["rev-parse", "HEAD"]);

    r.git_ok(&["checkout", "-q", "-"]);
    r.write_file(
        "src/core.rs",
        b"fn init() { let x = foo(bar) + 1; }\nalpha_tok_111\nctrl_anchor_end\n",
    );
    r.commit_all("fix(search): add anchor");
    r.git_ok(&["merge", "--no-ff", "-m", "merge(side): bring side_br", "side_br"]);

    for i in 0..130 {
        r.write_file("src/filler.txt", format!("filler_step_{i:04}\n").as_bytes());
        r.commit_all(&format!("chore: filler commit {i:04}"));
    }
    let head_hex = r.git_stdout(&["rev-parse", "HEAD"]);
    r.rebuild();

    r.par_all(&[
        &["log", "--grep=fix(core)", "--oneline"],
        &["log", "--grep=fix(search)", "--oneline"],
        &["log", "--grep=feat(ui)", "--oneline"],
        &["log", r"--grep=abcd(x\|fix)", "--oneline"],
        &["log", r"--grep=zzzz{x\|fix", "--oneline"],
        &["log", "-E", r"--grep=fix\(core\)", "--oneline"],
        &["log", "-E", r"--grep=abcd\(x|fix\)", "--oneline"],
        &["log", "-E", "--grep=zzzz{x|fix", "--oneline"],
        &["log", "--grep=Detailed body line\nSecond body line", "--oneline"],
        &["log", "-F", "--grep=Detailed body line\nSecond body line", "--oneline"],
        &["grep", "foo(bar)", "HEAD", &root_hex],
        &["grep", "-E", r"foo\(bar\)", "HEAD", &root_hex],
        &["-c", "grep.patternType=fixed", "rev-list", "--grep=fix.*setup", "HEAD"],
        &["-c", "grep.patternType=extended", "rev-list", "--grep=fix|zzzz", "HEAD"],
        &["-c", "grep.extendedRegexp=true", "rev-list", "--grep=fix|zzzz", "HEAD"],
        &["-c", "grep.patternType=fixed", "shortlog", "-s", "--grep=fix.*setup", "HEAD"],
        &["-c", "grep.patternType=fixed", "log", "--grep=fix.*setup", "--oneline", "HEAD"],
        &["-c", "grep.patternType=extended", "log", "--grep=fix|zzzz", "--oneline", "HEAD"],
        &["grep", "--all-match", "-e", "alpha_tok_111", "-e", "beta_tok_222", "HEAD", &root_hex],
        &["grep", "--all-match", "-e", "alpha_tok_111", "-e", "nonexistent_999", "HEAD", &root_hex],
        &["grep", "-P", "[[.a.]]lpha", "HEAD", &root_hex],
        &["log", "-P", "-G", r"init\(\)\N<foo", "--oneline"],
        &["log", "-P", "--grep", r"fix\N(core)", "--oneline"],
        &["log", "-P", "-G", r"(?# unclosed [ in comment )ctrl_anchor_end", "--oneline"],
        &["log", "-P", "-G", r"[\c]]ctrl_anchor_end", "--oneline"],
        &[
            "diff",
            "--name-only",
            "--name-status",
            "-S",
            "nonexistent_pickaxe_999",
            &root_hex,
            "HEAD",
        ],
    ]);

    let order_file = r.root.join("custom_order.txt");
    fs::write(&order_file, b"src/other.rs\nsrc/core.rs\n").unwrap();
    r.par(&["-c", &format!("diff.orderFile={}", order_file.display()), "log", "--stat", "-n", "5"]);

    let blob_hex = r.git_stdout(&["rev-parse", "HEAD:src/core.rs"]);
    r.git_ok(&["branch", &blob_hex, "HEAD"]);
    r.par(&["cat-file", "blob", &blob_hex]);
    r.git_ok(&["branch", "-D", &blob_hex]);

    if r.git(&["last-modified", "--", "src/other.rs"]).status.success() {
        r.par(&["last-modified", &format!("{drop_beta_hex}..{head_hex}"), "--", "src/other.rs"]);
    }

    fs::write(
        r.root.join(".git/packed-refs"),
        format!("# pack-refs with: peeled fully-peeled sorted \n{root_hex} refs/heads/dup_br\n{side_hex} refs/heads/dup_br\n"),
    )
    .unwrap();
    r.par(&["branch", "--contains", &side_hex]);
    r.par(&["show", "dup_br:src/other.rs"]);
}

#[test]
fn grep_config_pcre_quantifiers_and_packed_ref_duplicates() {
    let r = TempRepo::new("grep-pcre-packed-refs");

    r.write_file("src/core.rs", b"abccdefgh token one\nmsg abc world\nabdef\na\nhello\nquux\n");
    r.write_file("src/untouched.rs", b"line_one\nline_two\n");
    r.commit_all("abccdefgh token one\n\nmsg abc world\nabdef\na gamma\ncquux\ncdefgh");
    let root_hex = r.git_stdout(&["rev-parse", "HEAD"]);

    r.git_ok(&["checkout", "-q", "-b", "skew_side"]);
    r.write_file("src/side.txt", b"beta_only\n");
    r.git_ok(&["add", "."]);
    r.commit_dated(
        "commit beta_only",
        "2000000000 +0000",
        &[],
        &[
            ("GIT_AUTHOR_NAME", "Alice"),
            ("GIT_AUTHOR_EMAIL", "alice@example.com"),
            ("GIT_COMMITTER_NAME", "Alice"),
            ("GIT_COMMITTER_EMAIL", "alice@example.com"),
        ],
    );
    let skew_hex = r.git_stdout(&["rev-parse", "HEAD"]);

    r.git_ok(&["checkout", "-q", "-"]);
    r.write_file("src/main_step.txt", b"alpha_only\n");
    r.git_ok(&["add", "."]);
    r.commit_dated(
        "commit alpha_only",
        "1700000100 +0000",
        &[],
        &[
            ("GIT_AUTHOR_NAME", "Bob"),
            ("GIT_AUTHOR_EMAIL", "bob@example.com"),
            ("GIT_COMMITTER_NAME", "Bob"),
            ("GIT_COMMITTER_EMAIL", "bob@example.com"),
        ],
    );

    assert!(
        Command::new(stock_git())
            .args(["merge", "--no-ff", "-m", "merge skew_side", "skew_side"])
            .current_dir(&r.root)
            .env("GIT_AUTHOR_NAME", "Alice")
            .env("GIT_AUTHOR_EMAIL", "alice@example.com")
            .env("GIT_COMMITTER_NAME", "Alice")
            .env("GIT_COMMITTER_EMAIL", "alice@example.com")
            .env("GIT_AUTHOR_DATE", "1700000200 +0000")
            .env("GIT_COMMITTER_DATE", "1700000200 +0000")
            .status()
            .unwrap()
            .success()
    );

    for i in 0..130 {
        r.write_file("src/filler.txt", format!("fill_step_{i:04}\n").as_bytes());
        r.commit_all(&format!("chore: fill step {i:04}"));
    }
    let head_hex = r.git_stdout(&["rev-parse", "HEAD"]);
    r.rebuild();

    r.par_all(&[
        &[
            "-c",
            "grep.patternType=default",
            "-c",
            "grep.extendedRegexp=true",
            "log",
            "--grep=alpha_only|beta_only",
            "--oneline",
        ],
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
        &["log", "-P", "--grep=abc{1, 3}defgh", "--oneline"],
        &["grep", "-P", "abc{1, 3}defgh", "HEAD", &root_hex],
        &["log", "-P", "--grep=abcd(?#hi)?", "--oneline"],
        &["log", "-P", r"--grep=abcd\Q\E?", "--oneline"],
        &["log", "-P", r"--grep=abcd\E?", "--oneline"],
        &["log", "-P", "--grep=abc(?#c)?def", "--oneline"],
        &["log", "-P", r#"--grep=(?!(?C")")hello(?!(?C"(")))"#, "--oneline"],
        &["log", "-P", "--grep=[[:a]|beta:]]gamma", "--oneline"],
        &["log", "-P", "--grep=[[:]foo|bar[:]x]quux", "--oneline"],
        &["log", "-P", r"--grep=[\Q\E]hello|world]", "--oneline"],
        &["log", "-P", r"--grep=[\E]c]cdefgh", "--oneline"],
        &["log", "-P", "--grep=[[:<:]]token[[:>:]]", "--oneline"],
        &["grep", "-P", "[[:<:]]token[[:>:]]", "HEAD", &root_hex],
        &["log", "-P", r"--grep=[\E^]foo]cquux", "--oneline"],
        &["log", "-P", r"--grep=[\Q\E^]foo]cquux", "--oneline"],
        &["log", "-P", "--grep=token (?(?=b)(*ACCEPT))zzzzqq", "--oneline"],
        &["log", "-L", "1,1:src/untouched.rs", "--pretty", "HEAD~3..HEAD"],
    ]);

    r.git_ok(&["branch", "config", "HEAD~5"]);
    r.par(&["rev-list", "--count", "config"]);
    r.git_ok(&["branch", "topic", "HEAD~40"]);
    r.git_ok(&["update-ref", "topic", "HEAD~10"]);
    r.par(&["rev-list", "--count", "topic"]);
    r.par(&["show", "topic:src/filler.txt"]);

    let wt_det_dir = r.root.parent().unwrap().join("wt_topic_detached");
    r.git_ok(&["worktree", "add", "-q", "--detach", wt_det_dir.to_str().unwrap(), "HEAD"]);
    let wt_det = TempRepo { root: wt_det_dir.clone(), cache: r.cache.clone() };
    wt_det.par(&["rev-list", "--count", "topic"]);
    wt_det.par(&["show", "topic:src/filler.txt"]);
    let _ = fs::remove_dir_all(&wt_det_dir);
    r.git_ok(&["worktree", "prune"]);
    fs::remove_file(r.root.join(".git/topic")).unwrap();

    r.git_ok(&["tag", "REL_HEAD", "HEAD~50"]);
    r.git_ok(&["pack-refs", "--all"]);
    r.git_ok(&["branch", "REL_HEAD", "HEAD~10"]);
    r.par(&["rev-list", "--count", "REL_HEAD"]);
    r.par(&["show", "REL_HEAD:src/filler.txt"]);

    r.par_all(&[
        &["log", "-L", "1,1:src/untouched.rs", "--date=bogus_fmt", "HEAD~3..HEAD"],
        &["log", "-L", "1,1:src/untouched.rs", "--pretty=bogus_fmt", "HEAD~3..HEAD"],
        &["log", "-L", "1,1:src/untouched.rs", "--color=bogus_val", "HEAD~3..HEAD"],
        &["-c", "diff.algorithm=bogus", "show", "HEAD:src/core.rs"],
        &["-c", "core.quotePath=bogus", "show", "HEAD:src/core.rs"],
        &["-c", "grep.patternType=bogus", "log", "--grep=alpha", "--oneline"],
        &["rev-list", "--count", &skew_hex, &format!("^{head_hex}")],
    ]);

    let blob_hex = r.git_stdout(&["rev-parse", "HEAD:src/core.rs"]);
    fs::write(
        r.root.join(".git/packed-refs"),
        format!(
            "# pack-refs with: peeled fully-peeled sorted \n{root_hex} refs/heads/{blob_hex}\n{head_hex} refs/heads/{blob_hex}\n{root_hex} refs/heads/HEAD\n{head_hex} refs/heads/HEAD\n"
        ),
    )
    .unwrap();
    r.par(&["show", "HEAD:src/core.rs"]);
    r.par(&["cat-file", "blob", &blob_hex]);
}
