//! Regression parity and fast-path verification across merge `--follow`, bare mailmap, `pack-refs` races,
//! pruned OIDs, criss-cross/clock-skew generation numbers, range boundary merges, and batch leader signals.

use std::{
    fs,
    io::Write,
    process::{Command, Stdio},
    thread,
    time::Duration,
};

use super::harness::{
    TempRepo, assert_dir_parity, git_in, git_in_ok, scratch_dir, stock_git, utf8_locale, zgit_bin,
    zgit_in,
};

#[test]
fn follow_across_merges_bare_mailmap_and_pack_refs_race_parity() {
    for first_parent_side in ["main", "side"] {
        let r = TempRepo::new(&format!("follow_merge_{first_parent_side}"));
        let body: String = (0..30).map(|i| format!("line {i} shared_body_payload\n")).collect();
        r.write_file("new.txt", body.as_bytes());
        r.commit_all("root adds new.txt");
        r.git_ok(&["checkout", "-q", "-b", "side"]);
        r.write_file("old.txt", b"tiny_side_only_tok\n");
        r.commit_all("side adds old.txt");
        fs::remove_file(r.root.join("new.txt")).unwrap();
        r.write_file("old.txt", body.as_bytes());
        r.commit_all("side moves new.txt body to old.txt");
        r.git_ok(&["checkout", "-q", "main"]);

        if first_parent_side == "main" {
            r.git_ok(&["merge", "-q", "--no-ff", "-s", "ours", "-m", "merge ours", "side"]);
        } else {
            r.git_ok(&["checkout", "-q", "side"]);
            r.write_file("z.txt", b"z\n");
            r.commit_all("side z");
            let main_tree = r.git_stdout(&["rev-parse", "main^{tree}"]);
            let merged_cid = r.git_stdout(&[
                "commit-tree",
                &main_tree,
                "-p",
                "side",
                "-p",
                "main",
                "-m",
                "merge takes main",
            ]);
            r.git_ok(&["checkout", "-q", "main"]);
            r.git_ok(&["reset", "-q", "--hard", &merged_cid]);
        }

        for i in 0..70 {
            r.write_file("fill.txt", format!("fill_{i}\n").as_bytes());
            r.commit_all(&format!("fill {i}"));
        }
        r.write_file("new.txt", format!("{body}tail_line\n").as_bytes());
        r.commit_all("edit new.txt");
        r.rebuild();

        r.par_all(&[
            &["log", "--follow", "--oneline", "--", "new.txt"],
            &["log", "--follow", "--oneline", "--name-status", "--", "new.txt"],
            &["log", "--follow", "--oneline", "--no-merges", "--", "new.txt"],
            &["log", "--follow", "--oneline", "--first-parent", "--", "new.txt"],
            &["log", "--follow", "--oneline", "-S", "tiny_side_only_tok", "--", "new.txt"],
            &["log", "--follow", "--oneline", "-3", "--", "new.txt"],
            &["log", "--oneline", "-m", "--name-status", "--follow", "--", "new.txt"],
            &["log", "-R", "--follow", "--oneline", "--", "new.txt"],
        ]);
        r.assert_route(
            &["log", "--follow", "--oneline", "-S", "ABSENT_FOLLOW_MERGE_TOK_991", "--", "new.txt"],
            "accelerated-log",
        );
    }

    // Bare repository default `mailmap.blob = HEAD:.mailmap`.
    {
        let src = TempRepo::new("bare_mailmap_src");
        src.git_ok(&["config", "user.name", "OldAuthorName"]);
        src.git_ok(&["config", "user.email", "old@example.com"]);
        for i in 0..70 {
            src.write_file("app.txt", format!("entry_{i}\n").as_bytes());
            src.commit_all(&format!("c{i}"));
        }
        src.write_file(
            ".mailmap",
            b"MappedAuthorName <mapped@example.com> OldAuthorName <old@example.com>\n",
        );
        src.commit_all("add mailmap");

        let bare_base = scratch_dir("bare_mailmap_clone");
        let (bare_dir, bare_cache) = (bare_base.join("bare.git"), bare_base.join("cache"));
        fs::create_dir_all(&bare_cache).unwrap();
        git_in_ok(
            &src.root,
            &["clone", "-q", "--bare", src.root.to_str().unwrap(), bare_dir.to_str().unwrap()],
        );
        assert!(zgit_in(&bare_dir, &bare_cache, &["--rebuild-index"], &[]).status.success());
        for q in [
            &["log", "--oneline", "--author=MappedAuthorName"][..],
            &["log", "--format=%aN <%aE>", "--author=MappedAuthorName", "-S", "entry_5"],
            &["log", "--oneline", "--author=OldAuthorName"],
        ] {
            assert_dir_parity(&bare_dir, &bare_cache, q, &[]);
        }
        let _ = fs::remove_dir_all(&bare_base);
    }

    // Concurrent `git pack-refs --all --prune` race stress test.
    {
        let r = TempRepo::new("pack_refs_race");
        for i in 0..70 {
            r.write_file("a.txt", format!("v_{i}\n").as_bytes());
            r.commit_all(&format!("m{i}"));
        }
        r.git_ok(&["checkout", "-q", "-b", "tmp_side"]);
        r.write_file("side.txt", b"side_pack_race_token_77\n");
        r.commit_all("side tip");
        let side_tip = r.git_stdout(&["rev-parse", "HEAD"]);
        r.git_ok(&["checkout", "-q", "main"]);
        r.git_ok(&["branch", "-q", "-D", "tmp_side"]);
        r.git_ok(&["pack-refs", "--all", "--prune"]);
        r.git_ok(&["update-ref", "refs/heads/side", &side_tip]);
        r.rebuild();

        for stale in [false, true] {
            for _ in 0..8 {
                let _ = r.git(&["update-ref", "-d", "refs/heads/side"]);
                if stale {
                    r.git_ok(&["update-ref", "refs/heads/side", "main~3"]);
                    r.git_ok(&["pack-refs", "--all", "--prune"]);
                }
                r.git_ok(&["update-ref", "refs/heads/side", &side_tip]);
                let exp = r.git(&["log", "--all", "--oneline", "-S", "side_pack_race_token_77"]);
                let child = Command::new(zgit_bin())
                    .args(["log", "--all", "--oneline", "-S", "side_pack_race_token_77"])
                    .current_dir(&r.root)
                    .env("ZGIT_GIT_BIN", stock_git())
                    .env("ZGIT_CACHE_DIR", &r.cache)
                    .env("GIT_PAGER", "cat")
                    .env("LC_ALL", utf8_locale())
                    .stdin(Stdio::null())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped())
                    .spawn()
                    .unwrap();
                thread::sleep(Duration::from_micros(250));
                let _ = r.git(&["pack-refs", "--all", "--prune"]);
                let out = child.wait_with_output().unwrap();
                assert_eq!((out.status.code(), out.stdout), (exp.status.code(), exp.stdout));
            }
        }
    }
}

#[test]
fn readonly_config_guard_packed_tags_regex_gaps_and_include_if_parity() {
    let r = TempRepo::new("fastpaths_and_config_guard");
    let mut fi = Vec::new();
    for i in 1..=80usize {
        let ts = 1_700_100_000u64 + (i as u64) * 60;
        let enc_hdr: &[u8] = if i % 5 == 0 { b"encoding ISO-8859-1\n" } else { b"" };
        let msg = format!("commit_{i:03}");
        let content = if i == 25 {
            "tok_48291_end alpha_4b\nmulti_a\nmulti_b\n".to_string()
        } else {
            format!("src_line_{i}_payload\n")
        };
        write!(
            &mut fi,
            "commit refs/heads/main\nmark :{i}\nauthor A <a@x> {ts} +0000\ncommitter A <a@x> {ts} +0000\n"
        )
        .unwrap();
        fi.extend_from_slice(enc_hdr);
        write!(
            &mut fi,
            "data {}\n{msg}\n{}M 100644 inline src/sub/lib.rs\ndata {}\n{content}\n",
            msg.len(),
            if i == 1 { String::new() } else { format!("from :{}\n", i - 1) },
            content.len()
        )
        .unwrap();
    }
    r.fast_import(&fi);
    r.git_ok(&["reset", "-q", "--hard"]);

    r.git_ok(&["tag", "-a", "-m", "release v1.0", "v1.0", "HEAD~15"]);
    let tag_oid = r.git_stdout(&["rev-parse", "refs/tags/v1.0"]);
    r.git_ok(&["repack", "-a", "-d", "-q"]);
    fs::create_dir_all(r.root.join(".git/refs/tags")).unwrap();
    fs::write(r.root.join(".git/refs/tags/v1.0"), format!("{tag_oid}\n")).unwrap();
    r.git_ok(&["branch", "feature_ref", "HEAD~5"]);
    r.git_ok(&["update-ref", "refs/remotes/origin/main", "HEAD~2"]);
    r.rebuild();

    r.assert_route(&["merge-base", "v1.0", "HEAD"], "accelerated-log");
    r.assert_route(&["branch", "--contains", "v1.0"], "accelerated-log");
    r.par_all(&[
        &["merge-base", "v1.0", "HEAD"],
        &["branch", "--contains", "v1.0"],
        &["branch", "-a", "-r", "--contains", "v1.0"],
        &["branch", "-r", "-a", "--contains", "v1.0"],
        &["blame", "--abbrev", "--since=1700102000", "--", "src/sub/lib.rs"],
        &["blame", "--abbrev", "--reverse", "HEAD~5..HEAD", "--", "src/sub/lib.rs"],
        &["log", "-L", "1,1:src/sub/lib.rs", "--date", "short", "-1"],
    ]);

    let before_name = r.git_stdout(&["config", "--get", "user.name"]);
    for mut_cfg in [
        &["--verify", "config", "user.name", "--get"][..],
        &["--verify", "config", "set", "user.name", "pwned"],
    ] {
        assert_eq!(
            r.zgit(mut_cfg).status.code(),
            Some(2),
            "{mut_cfg:?} must be refused by --verify"
        );
    }
    assert_eq!(before_name, r.git_stdout(&["config", "--get", "user.name"]));
    r.par(&["config", "--get", "user.name"]);
    r.par(&["config", "--list", "--local"]);

    for accel_s in [
        &["log", "--oneline", "-S", "qxzj"][..],
        &["log", "--oneline", "-S", "qxzjvw"],
        &["log", "--oneline", "--pickaxe-regex", "-S", "tok_[0-9]+_end"],
        &["log", "--oneline", "--pickaxe-regex", "-S", "absent_[0-9]+_zzz"],
        &["log", "--oneline", "--pickaxe-regex", "-S", "tok_.+_end"],
        &[
            "rev-parse",
            "--show-toplevel",
            "--git-dir",
            "--git-common-dir",
            "--absolute-git-dir",
            "--is-inside-work-tree",
            "--is-bare-repository",
            "--is-shallow-repository",
            "--show-cdup",
        ],
        &["rev-parse", "--short=9", "@"],
        &["rev-parse", "@~2"],
        &["show-ref", "--verify", "HEAD"],
        &["show-ref", "--verify", "-s", "refs/heads/main"],
        &["-c", "color.ui=false", "-c", "core.quotepath=false", "branch", "--show-current"],
        &["-c", "gc.auto=0", "rev-parse", "HEAD"],
    ] {
        r.assert_route(accel_s, "accelerated-log");
    }

    r.par_all(&[
        &["log", "--oneline", "--pickaxe-regex", "-S", "tok_[0-9]+_end"],
        &["log", "--oneline", "--pickaxe-regex", "-S", "multi_a[^z]multi_b"],
        &["log", "--oneline", "--pickaxe-regex", "-S", "multi_a[[:space:]]multi_b"],
        &["log", "--oneline", "--pickaxe-regex", "-S", "alpha_4b"],
        &[
            "rev-parse",
            "--show-toplevel",
            "--git-dir",
            "--git-common-dir",
            "--absolute-git-dir",
            "--is-inside-work-tree",
            "--is-bare-repository",
            "--is-shallow-repository",
            "--show-cdup",
        ],
        &[
            "-C",
            "src/sub",
            "rev-parse",
            "--show-toplevel",
            "--git-dir",
            "--git-common-dir",
            "--absolute-git-dir",
            "--show-cdup",
            "--short=9",
            "@",
        ],
        &["show-ref", "--verify", "HEAD"],
        &["show-ref", "--verify", "-s", "refs/heads/main"],
        &["show-ref", "--verify", "refs/tags/v1.0"],
        &["show-ref", "--verify", "refs/heads/does_not_exist"],
        &["show-ref", "--verify", "-q", "refs/heads/does_not_exist"],
        &["show-ref", "--verify", "main"],
    ]);

    let inc_file = r.root.parent().unwrap().join("extra_safe.gitconfig");
    fs::write(&inc_file, b"[user]\n\tname = IncludedUser\n").unwrap();
    let canon_git_dir = fs::canonicalize(r.root.join(".git")).unwrap();
    let cfg_path = r.root.join(".git/config");
    let mut cfg_bytes = fs::read(&cfg_path).unwrap();
    write!(
        &mut cfg_bytes,
        "\n[includeIf \"gitdir:{}/\"]\n\tpath = {}\n[includeIf \"gitdir:/nonexistent_other_repo/\"]\n\tpath = /nonexistent_bad.cfg\n",
        canon_git_dir.parent().unwrap().display(),
        inc_file.display()
    )
    .unwrap();
    fs::write(&cfg_path, &cfg_bytes).unwrap();
    r.assert_route(&["rev-parse", "HEAD"], "accelerated-log");
    r.par(&["rev-parse", "HEAD"]);
    r.par(&["log", "-1", "--format=%an"]);
}

#[test]
fn merge_rename_follow_pruned_oids_generation_skew_and_parallel_render_parity() {
    let r = TempRepo::new("merge_rename_follow_suite");
    let shared: String = (0..24).map(|i| format!("line {i} origin_tok_ren payload\n")).collect();
    r.write_file("src/orig.rs", shared.as_bytes());
    r.write_file("src/escape.txt", b"literal alpha\\Ebeta and alphaXbeta\n");
    r.commit_all("seed orig.rs and alpha\\Ebeta msg");

    r.git_ok(&["checkout", "-q", "-b", "ren_side"]);
    fs::remove_file(r.root.join("src/orig.rs")).unwrap();
    r.write_file("src/renamed.rs", format!("{shared}// renamed side\n").as_bytes());
    r.commit_all("rename orig.rs -> renamed.rs on branch");

    r.git_ok(&["checkout", "-q", "main"]);
    r.write_file("src/other.rs", b"pub fn other() -> usize { 1 }\n");
    r.commit_all("unrelated commit on main");
    r.git_ok(&["merge", "--no-ff", "-q", "ren_side", "-m", "merge ren_side"]);
    r.write_file(
        "src/renamed.rs",
        format!("{shared}// renamed side\n// post-merge edit\n").as_bytes(),
    );
    r.commit_all("post-merge touch");
    r.rebuild();

    r.par_all(&[
        &["log", "--follow", "--oneline", "--diff-filter=A", "--", "src/renamed.rs"],
        &["log", "--follow", "--oneline", "--diff-filter=R", "--", "src/renamed.rs"],
        &[
            "log",
            "--follow",
            "--oneline",
            "-S",
            "origin_tok_ren",
            "--diff-filter=A",
            "--",
            "src/renamed.rs",
        ],
        &["log", "--oneline", "-F", "--grep=alpha\\Ebeta"],
        &["log", "--oneline", "-P", "--grep=alpha\\\\Ebeta"],
        &["log", "--oneline", "-S", "alpha\\Ebeta"],
        &["grep", "-F", "alpha\\Ebeta", "HEAD"],
    ]);

    // Nested `.gitattributes` `[attr]` macro / `!` warning on 0-hit fast path.
    r.write_file("src/nested/.gitattributes", b"[attr]custom_macro text\n!negated_pat text\n");
    r.par(&["log", "--oneline", "-S", "__zero_hit_never_attr__"]);
    r.par(&["grep", "__zero_hit_never_attr__", "HEAD"]);
    r.commit_all("commit nested warn gitattributes");
    r.par(&["log", "--oneline", "-S", "__zero_hit_never_attr__"]);
    r.par(&["diff", "-S", "__zero_hit_never_attr__", "HEAD~1", "HEAD"]);
    fs::remove_file(r.root.join("src/nested/.gitattributes")).unwrap();
    r.commit_all("remove nested warn gitattributes");
    r.rebuild();

    // `argv[0] = "git"` shim forwards zgit-only flags (`--verify`, `--doctor`, etc.) to stock git.
    #[cfg(unix)]
    {
        let shim_dir = r.root.parent().unwrap().join("git_meta_shim");
        fs::create_dir_all(&shim_dir).unwrap();
        let git_shim = shim_dir.join("git");
        std::os::unix::fs::symlink(zgit_bin(), &git_shim).unwrap();
        for meta_args in [
            &["--verify"][..],
            &["--doctor"],
            &["--bench"],
            &["--stats"],
            &["--cache"],
            &["-C", r.root.to_str().unwrap(), "--verify"],
        ] {
            let g = r.git(meta_args);
            let z = Command::new(&git_shim)
                .args(meta_args)
                .current_dir(&r.root)
                .env("LC_ALL", utf8_locale())
                .env("ZGIT_GIT_BIN", stock_git())
                .env("ZGIT_CACHE_DIR", &r.cache)
                .stdin(Stdio::null())
                .output()
                .unwrap();
            assert_eq!((g.status.code(), g.stderr), (z.status.code(), z.stderr), "{meta_args:?}");
        }
    }

    // Pruned unreachable 40-hex OID still present in `.zgidx` must fail closed like stock git.
    r.git_ok(&["repack", "-a", "-d", "-q"]);
    r.git_ok(&["checkout", "-q", "-b", "doomed_branch"]);
    r.write_file("src/doomed.txt", b"doomed_tok_pruned\n");
    r.commit_all("doomed loose commit");
    let doomed_sha = r.git_stdout(&["rev-parse", "HEAD"]);
    r.rebuild();
    r.git_ok(&["checkout", "-q", "main"]);
    r.git_ok(&["branch", "-D", "-q", "doomed_branch"]);
    r.git_ok(&["reflog", "expire", "--expire=now", "--all"]);
    r.git_ok(&["prune", "--expire=now"]);
    let doomed_range = format!("{doomed_sha}..HEAD");
    r.par_all(&[
        &["rev-list", "--count", &doomed_sha],
        &["rev-list", "--count", &doomed_range],
        &["merge-base", &doomed_sha, "HEAD"],
        &["merge-base", "--is-ancestor", &doomed_sha, "HEAD"],
        &["log", "--oneline", "-S", "__miss_pruned__", &doomed_sha],
        &["diff", "-S", "__miss_pruned__", &doomed_sha, "HEAD"],
        &["branch", "--contains", &doomed_sha],
        &["tag", "--contains", &doomed_sha],
    ]);

    // Generation numbers, criss-cross + clock skew, symmetric diff, diff names, and implicit-HEAD blame.
    let r2 = TempRepo::new("dag_symdiff_and_fastpaths");
    r2.write_file("src/lib.rs", b"pub fn alpha() -> i32 {\n    1\n}\n");
    r2.write_file("src/untouched.rs", b"pub const KEEP: i32 = 7;\n");
    r2.commit_all("base");
    r2.git_ok(&["tag", "v0"]);

    r2.git_ok(&["checkout", "-q", "-b", "br_a"]);
    r2.write_file("src/a.rs", b"symdiff_left_tok\n");
    r2.commit_all("left_a");

    r2.git_ok(&["checkout", "-q", "-b", "br_b", "main"]);
    r2.write_file("src/b.rs", b"symdiff_right_tok\n");
    r2.write_file("src/lib.rs", b"pub fn alpha() -> i32 {\n    2\n}\n");
    r2.commit_all("right_b");

    r2.git_ok(&["checkout", "-q", "-b", "cc_1", "br_a"]);
    r2.git_ok(&["merge", "--no-ff", "-q", "br_b", "-m", "cc_1 merge"]);
    r2.git_ok(&["checkout", "-q", "-b", "cc_2", "br_b"]);
    r2.git_ok(&["merge", "--no-ff", "-q", "br_a", "-m", "cc_2 merge"]);
    r2.git_ok(&["checkout", "-q", "main"]);
    r2.git_ok(&["merge", "--no-ff", "-q", "cc_1", "-m", "main merge cc_1"]);
    r2.write_file("src/head_note.rs", b"pub const NOTE: i32 = 42;\n");
    r2.commit_all("linear commit after merge");
    r2.git_ok(&["tag", "v1"]);
    r2.rebuild();

    r2.par_all(&[
        &["merge-base", "cc_1", "cc_2"],
        &["merge-base", "--all", "cc_1", "cc_2"],
        &["merge-base", "--is-ancestor", "br_a", "main"],
        &["merge-base", "--is-ancestor", "cc_2", "cc_1"],
        &["branch", "--merged", "main"],
        &["branch", "--contains", "br_a"],
        &["tag", "--merged", "main"],
        &["tag", "--contains", "br_a"],
        &["rev-list", "--count", "br_a...br_b"],
        &["rev-list", "--left-right", "--count", "br_a...br_b"],
        &["rev-list", "--left-right", "--count", "cc_1...cc_2"],
        &["rev-list", "--left-right", "--count", "v0..main"],
        &["log", "--oneline", "-S", "symdiff_left_tok", "br_a...br_b"],
        &["log", "--oneline", "-G", "symdiff_(left|right)_tok", "br_a...br_b"],
        &["log", "--oneline", "v0..main", "--", "src/lib.rs"],
        &["rev-list", "--count", "v0..main", "--", "src/lib.rs"],
        &["log", "--oneline", "v0..main", "--", "src/untouched.rs"],
        &["diff", "--name-only", "v0", "main"],
        &["diff", "--name-status", "-z", "v0..main"],
        &["diff", "--name-status", "br_a...br_b"],
        &["diff", "--no-renames", "--name-status", "v0", "main"],
        &["blame", "-L", "1,2", "src/lib.rs"],
        &["blame", "--", "src/untouched.rs"],
    ]);

    for verify_args in [
        &["rev-list", "--left-right", "--count", "br_a...br_b"][..],
        &["log", "--oneline", "v0..main", "--", "src/lib.rs"],
        &["diff", "--name-only", "v0..main"],
        &["diff", "--no-renames", "--name-status", "v0..main"],
        &["blame", "-L", "1,1", "src/untouched.rs"],
    ] {
        r2.assert_route(verify_args, "accelerated-log");
    }

    r2.git_ok(&["checkout", "-q", "-b", "ren_diff"]);
    fs::remove_file(r2.root.join("src/untouched.rs")).unwrap();
    r2.write_file("src/moved_untouched.rs", b"pub const KEEP: i32 = 7;\n");
    r2.commit_all("pure rename for diff --name-status");
    r2.par(&["diff", "--name-status", "main", "ren_diff"]);
    r2.par(&["diff", "--no-renames", "--name-status", "main", "ren_diff"]);
    r2.git_ok(&["checkout", "-q", "main"]);

    r2.git_ok(&["checkout", "-q", "-b", "evil_br", "br_a"]);
    r2.git_ok(&["merge", "--no-ff", "--no-commit", "-q", "br_b"]);
    r2.write_file("src/evil_only.rs", b"evil_merge_invented\n");
    r2.commit_all("evil merge inventing file");
    r2.git_ok(&["checkout", "-q", "main"]);
    r2.rebuild();
    r2.par(&["log", "--oneline", "v0..evil_br", "--", "src/evil_only.rs"]);

    r2.git_ok(&["checkout", "-q", "-b", "skew_br", "main"]);
    r2.write_file("src/skew.rs", b"clock_skew_gen\n");
    r2.git_ok(&["add", "-A"]);
    r2.commit_dated("skewed_child", "2001-09-09T01:46:40Z", &[], &[]);
    r2.git_ok(&["checkout", "-q", "main"]);
    r2.git_ok(&["merge", "--no-ff", "-q", "cc_2", "-m", "merge cc_2"]);
    r2.git_ok(&["merge", "--no-ff", "-q", "skew_br", "-m", "merge skew_br"]);
    r2.rebuild();
    r2.assert_route(&["merge-base", "skew_br", "br_b"], "accelerated-log");
    r2.assert_route(&["merge-base", "--is-ancestor", "br_a", "skew_br"], "accelerated-log");
    r2.par_all(&[
        &["merge-base", "skew_br", "cc_2"],
        &["merge-base", "--is-ancestor", "main", "skew_br"],
        &["branch", "--contains", "main"],
        &["rev-list", "--left-right", "--count", "skew_br...cc_2"],
    ]);

    r2.write_file("src/lib.rs", b"pub fn alpha() -> i32 {\n    999\n}\n");
    r2.par(&["blame", "-s", "-L", "1,2", "src/lib.rs"]);
    r2.git_ok(&["add", "src/lib.rs"]);
    r2.par(&["blame", "-s", "-L", "1,2", "src/lib.rs"]);
    r2.git_ok(&["checkout", "-q", "--", "src/lib.rs"]);

    for ent in fs::read_dir(&r2.cache).unwrap().flatten() {
        if ent.path().extension().and_then(|s| s.to_str()) == Some("zgwalk") {
            fs::remove_file(ent.path()).unwrap();
        }
    }
    r2.assert_route(&["log", "--oneline", "-S", "symdiff_left_tok"], "accelerated-log");
    r2.par(&["log", "--oneline", "-S", "symdiff_left_tok"]);

    // Linked worktree rebased onto an older indexed ancestor (`v0`, not `main` HEAD).
    let wt_dir = r2.root.parent().unwrap().join("rebased_wt");
    r2.git_ok(&["worktree", "add", "-q", "-b", "wt_rebased", wt_dir.to_str().unwrap(), "v0"]);
    fs::write(wt_dir.join("src/wt_feat.rs"), b"wt_pending_tok_rebased\n").unwrap();
    git_in_ok(&wt_dir, &["add", "-A"]);
    git_in_ok(&wt_dir, &["commit", "-q", "-m", "wt commit on v0"]);
    let wt_ver = zgit_in(
        &wt_dir,
        &r2.cache,
        &["--verify", "log", "--oneline", "-S", "wt_pending_tok_rebased"],
        &[],
    );
    assert!(String::from_utf8_lossy(&wt_ver.stdout).contains("accelerated-log"));
    assert_eq!(
        git_in(&wt_dir, &["log", "--oneline", "-S", "wt_pending_tok_rebased"], &[]).stdout,
        zgit_in(&wt_dir, &r2.cache, &["log", "--oneline", "-S", "wt_pending_tok_rebased"], &[])
            .stdout,
    );

    // Unindexable `-G` regex on >= 1,500-commit warm repo hits parallel-render fast path.
    let r_big = TempRepo::new("parallel_unindexed_regex");
    let mut fi_stream = Vec::with_capacity(128 * 1024);
    for i in 1..=1_520u32 {
        let (msg, blob) = (format!("c{i}\n"), format!("rec_{i}_val\n"));
        write!(
            &mut fi_stream,
            "commit refs/heads/main\nmark :{i}\ncommitter T <t@e.com> {} +0000\ndata {}\n{msg}{}M 100644 inline f.txt\ndata {}\n{blob}\n",
            1_700_000_000u64 + i as u64,
            msg.len(),
            if i > 1 { format!("from :{}\n", i - 1) } else { String::new() },
            blob.len()
        )
        .unwrap();
    }
    r_big.fast_import(&fi_stream);
    r_big.git_ok(&["checkout", "-q", "-f", "main"]);
    r_big.rebuild();
    r_big.par(&["log", "--oneline", "-G", "^rec_(5|750|1515)_val$"]);
    r_big.assert_route(&["log", "--oneline", "-G", "^rec_(5|750|1515)_val$"], "accelerated-log");
    r_big.par(&["log", "--oneline", "-G", "^rec_151[0-9]_val$"]);
    r_big.par(&["log", "--oneline", "-G", "[0-9]{4}"]);
    if thread::available_parallelism().map(|n| n.get()).unwrap_or(1) >= 2 {
        r_big.assert_route(&["log", "--oneline", "-G", "[0-9]{4}"], "parallel-render");
    }

    // Contended batch leader receiving SIGTERM on silent child exits promptly.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        use std::time::Instant;

        let mock_git = scratch_dir("sigterm_batch_leader").join("silent_git.sh");
        fs::write(
            &mock_git,
            b"#!/bin/sh\nif [ \"$1\" = \"rev-parse\" ]; then exec /usr/bin/git \"$@\"; fi\ntrap 'exit 143' TERM INT\nsleep 10\n",
        )
        .unwrap();
        fs::set_permissions(&mock_git, fs::Permissions::from_mode(0o755)).unwrap();

        let spawn_status = || {
            Command::new(zgit_bin())
                .args(["status", "--porcelain"])
                .current_dir(&r2.root)
                .env("ZGIT_GIT_BIN", &mock_git)
                .env("ZGIT_CACHE_DIR", &r2.cache)
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap()
        };
        let mut leader = spawn_status();
        thread::sleep(Duration::from_millis(80));
        let mut follower = spawn_status();
        thread::sleep(Duration::from_millis(80));

        let t0 = Instant::now();
        let _ = Command::new("kill").args(["-TERM", &leader.id().to_string()]).status();
        let _ = leader.wait();
        let elapsed = t0.elapsed();
        let _ = Command::new("kill").args(["-TERM", &follower.id().to_string()]).status();
        let _ = follower.wait();
        assert!(
            elapsed < Duration::from_secs(3),
            "leader took too long after SIGTERM: {elapsed:?}"
        );
    }
}

#[test]
fn negative_range_boundary_merge_simplification_replace_refs_and_crlf_blame() {
    let rb = TempRepo::new("boundary_merges");
    rb.write_file("f.txt", b"0\n");
    rb.write_file("other.txt", b"0\n");
    rb.commit_all("base");
    for br in ["anc_first", "side_mod", "side_same"] {
        rb.git_ok(&["branch", br]);
    }

    rb.git_ok(&["checkout", "-q", "anc_first"]);
    rb.write_file("other.txt", b"anc\n");
    rb.commit_all("anc_first_c");
    rb.git_ok(&["branch", "neg_bot"]);

    rb.git_ok(&["checkout", "-q", "neg_bot"]);
    rb.write_file("other.txt", b"bot\n");
    rb.commit_all("neg_bot_c");

    rb.git_ok(&["checkout", "-q", "side_mod"]);
    rb.write_file("f.txt", b"1\n");
    rb.commit_all("side_mod_c");

    rb.git_ok(&["checkout", "-q", "side_same"]);
    rb.write_file("other.txt", b"side_same\n");
    rb.commit_all("side_same_c");

    rb.git_ok(&["checkout", "-q", "-B", "m_keep", "anc_first"]);
    rb.git_ok(&["merge", "--no-ff", "-m", "m_keep", "side_mod"]);

    rb.git_ok(&["checkout", "-q", "-B", "m_first_same", "anc_first"]);
    rb.git_ok(&["merge", "--no-ff", "-s", "ours", "-m", "m_first_same", "side_mod"]);

    rb.git_ok(&["checkout", "-q", "-B", "m_bot_first", "neg_bot"]);
    rb.git_ok(&["merge", "--no-ff", "-s", "ours", "-m", "m_bot_first", "side_same"]);

    rb.git_ok(&["checkout", "-q", "-B", "m_both_anc", "anc_first"]);
    rb.git_ok(&["merge", "--no-ff", "-s", "ours", "-m", "m_both_anc", "HEAD~1"]);

    rb.rebuild();
    rb.par_all(&[
        &["log", "--oneline", "neg_bot..m_keep", "--", "f.txt"],
        &["log", "--oneline", "neg_bot..m_first_same", "--", "f.txt"],
        &["log", "--oneline", "--first-parent", "neg_bot..m_first_same", "--", "f.txt"],
        &["log", "--oneline", "neg_bot..m_bot_first", "--", "f.txt"],
        &["log", "--oneline", "neg_bot..m_both_anc", "--", "f.txt"],
        &["rev-list", "--left-right", "--count", "neg_bot...m_keep", "--", "f.txt"],
        &["diff", "--name-only", "..", "--"],
    ]);

    // `refs/replace/*` defers `diff --name-only` and `diff --name-status` to stock `git`.
    let rr = TempRepo::new("replace_diff_names");
    rr.write_file("a.txt", b"v1\n");
    rr.commit_all("c1");
    rr.write_file("a.txt", b"v2\n");
    rr.commit_all("c2");
    rr.write_file("replaced.txt", b"surrogate\n");
    rr.commit_all("c3_surrogate");
    let (c2_hex, c3_hex) =
        (rr.git_stdout(&["rev-parse", "HEAD~1"]), rr.git_stdout(&["rev-parse", "HEAD"]));
    rr.git_ok(&["replace", &c2_hex, &c3_hex]);
    rr.par(&["diff", "--name-only", "HEAD~2", "HEAD~1"]);
    rr.par(&["diff", "--name-status", "HEAD~2", "HEAD~1"]);

    // `.gitattributes` clean conversion CRLF implicit-`HEAD` `blame` parity.
    let rc = TempRepo::new("blame_crlf_attr");
    rc.write_file(".gitattributes", b"* text=auto eol=lf\n");
    rc.write_file("line.txt", b"alpha\nbeta\n");
    rc.commit_all("lf_commit");
    rc.rebuild();
    fs::write(rc.root.join("line.txt"), b"alpha\r\nbeta\r\n").unwrap();
    rc.par(&["blame", "-s", "line.txt"]);

    // `diff --name-status` / `--name-only` with trailing-slash gitlink pathspec `-- submod/`.
    let sub = TempRepo::new("sub_child");
    sub.write_file("s.txt", b"1\n");
    sub.commit_all("s1");
    let sub_h1 = sub.git_stdout(&["rev-parse", "HEAD"]);
    sub.write_file("s.txt", b"2\n");
    sub.commit_all("s2");
    let sub_h2 = sub.git_stdout(&["rev-parse", "HEAD"]);

    let sup = TempRepo::new("sub_super");
    sup.write_file("top.txt", b"a\n");
    sup.git_ok(&["add", "top.txt"]);
    sup.git_ok(&["update-index", "--add", "--cacheinfo", &format!("160000,{sub_h1},submod")]);
    sup.git_ok(&["commit", "-q", "-m", "sup1"]);
    sup.git_ok(&["update-index", "--cacheinfo", &format!("160000,{sub_h2},submod")]);
    sup.git_ok(&["commit", "-q", "-m", "sup2"]);
    sup.par(&["diff", "--name-status", "HEAD~1", "HEAD", "--", "submod/"]);
    sup.par(&["diff", "--name-only", "HEAD~1", "HEAD", "--", "submod/"]);
}
