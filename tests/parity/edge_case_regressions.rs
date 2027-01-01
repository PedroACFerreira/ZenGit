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
    TempRepo, assert_dir_parity, find_ext, git_in, git_in_ok, scratch_dir, stock_git, utf8_locale,
    zgit_bin, zgit_in,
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

#[test]
fn v015_hunk_splitter_binary_copy_oldgit_multi_shim_and_swarm_parity() {
    let r = TempRepo::new("v015_comprehensive");

    // 1. Multi-hunk source file with duplicate blank lines and `}` between hunks across all 4 diff algorithms.
    let make_src = |top_tok: &str, bot_tok: &str| -> String {
        let mut s = String::with_capacity(8192);
        s.push_str(&format!("pub fn top_entry() {{\n    let v = \"{top_tok}\";\n}}\n\n"));
        for i in 0..80 {
            s.push_str(&format!(
                "pub fn unique_anchor_fn_{i:03}() -> usize {{\n    let x = {i};\n    x + 1\n}}\n\n"
            ));
        }
        s.push_str(&format!("pub fn bot_entry() {{\n    let w = \"{bot_tok}\";\n}}\n"));
        s
    };
    r.write_file("crates/core/src/lib.rs", make_src("alpha_top_v1", "omega_bot_v1").as_bytes());
    r.write_file("crates/other/src/unused.rs", b"pub const OTHER: u32 = 1;\n");
    // 2. Binary blob (`\0` in first 8000 bytes) with embedded ASCII + non-ASCII bytes.
    let mut bin1 = vec![0u8, 0x01, 0x02];
    bin1.extend_from_slice(b"BIN_ASCII_OLD_TOKEN_7711\n");
    bin1.extend_from_slice(&[0xff, 0xfe, 0x81, 0x99]);
    r.write_file("assets/payload.bin", &bin1);
    r.commit_all("c1_base");

    r.write_file("crates/core/src/lib.rs", make_src("alpha_top_v2", "omega_bot_v2").as_bytes());
    // 3. Modified copy-source (`DOM_COPY_G4`): copy unchanged body of `lib.rs` into a brand-new file in the same commit!
    r.write_file(
        "crates/core/src/copied_lib.rs",
        make_src("copied_top", "omega_bot_v1").as_bytes(),
    );
    let mut bin2 = vec![0u8, 0x01, 0x02];
    bin2.extend_from_slice(b"BIN_ASCII_NEW_TOKEN_8822\n");
    bin2.extend_from_slice(&[0xff, 0xa3, 0xb4, 0xc5, 0xd6]);
    r.write_file("assets/payload.bin", &bin2);
    r.commit_all("c2_multi_hunk_copy_and_bin");

    // Pure modify commit (`adds == 0`) so `show --name-status` / `diff-tree` accelerate even under `diff.renames=copies`.
    r.write_file("crates/other/src/unused.rs", b"pub const OTHER: u32 = 2;\n");
    r.commit_all("c3_pure_modify");

    r.rebuild();

    for algo in ["myers", "minimal", "patience", "histogram"] {
        let algo_arg = format!("--diff-algorithm={algo}");
        r.par_all(&[
            &["log", "--oneline", &algo_arg, "-S", "alpha_top_v2"],
            &["log", "--oneline", &algo_arg, "-S", "omega_bot_v2"],
            &["log", "--oneline", &algo_arg, "-S", "unique_anchor_fn_040"],
            &["log", "--oneline", &algo_arg, "-S", "let x = 40;\n    x + 1"],
            &["log", "--oneline", &algo_arg, "--pickaxe-regex", "-S", "omega_bot_v[12]"],
            &["log", "--oneline", &algo_arg, "-G", "alpha_top_v2|omega_bot_v2"],
            &["log", "--oneline", &algo_arg, "-G", "unique_anchor_fn_040"],
        ]);
    }

    // Binary ASCII + non-ASCII `-S`, `DOM_COPY_G4` under `diff.renames=copies`, and zero-spawn `diff-tree` / `show`.
    r.par_all(&[
        &["log", "--oneline", "-S", "BIN_ASCII_NEW_TOKEN_8822"],
        &["log", "--oneline", "-S", "BIN_ASCII_NEVER_9999"],
        &["-c", "diff.renames=copies", "log", "--oneline", "-S", "unique_anchor_fn_055"],
        &["-c", "diff.renames=true", "log", "--oneline", "-S", "unique_anchor_fn_055"],
        &["diff-tree", "--no-commit-id", "-r", "--name-only", "HEAD"],
        &["diff-tree", "--no-commit-id", "-r", "--name-status", "-z", "HEAD~1"],
        &["diff-tree", "--no-commit-id", "-r", "--name-only", "HEAD~1", "--", "crates/core"],
        &["-c", "diff.renames=copies", "show", "--name-status", "--format=%H", "HEAD"],
        &["show", "--no-renames", "--name-only", "--format=%H %s", "HEAD~1"],
    ]);

    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::PermissionsExt;

        let non_ascii_needle = std::ffi::OsStr::from_bytes(&[0xa3, 0xb4, 0xc5, 0xd6]);
        let g = Command::new(stock_git())
            .current_dir(&r.root)
            .arg("log")
            .arg("--oneline")
            .arg("-S")
            .arg(non_ascii_needle)
            .output()
            .unwrap();
        let z = Command::new(zgit_bin())
            .current_dir(&r.root)
            .env("ZGIT_GIT_BIN", stock_git())
            .env("ZGIT_CACHE_DIR", &r.cache)
            .arg("log")
            .arg("--oneline")
            .arg("-S")
            .arg(non_ascii_needle)
            .output()
            .unwrap();
        assert_eq!((g.status.code(), g.stdout, g.stderr), (z.status.code(), z.stdout, z.stderr));

        // 4. Older-Git (`git < 2.10` / `< 2.23`) compatibility: reject `--no-show-signature` & `--no-use-mailmap`.
        let old_git_dir = r.root.parent().unwrap().join("old_git_wrap");
        fs::create_dir_all(&old_git_dir).unwrap();
        let old_git = old_git_dir.join("git");
        fs::write(
            &old_git,
            format!(
                "#!/bin/sh\nfor a in \"$@\"; do\n  case \"$a\" in\n    --no-show-signature|--no-use-mailmap)\n      echo \"fatal: unrecognized argument: $a\" >&2; exit 128 ;;\n  esac\ndone\nexec '{}' \"$@\"\n",
                stock_git().display()
            ),
        )
        .unwrap();
        fs::set_permissions(&old_git, fs::Permissions::from_mode(0o755)).unwrap();
        let old_cache = r.root.parent().unwrap().join("old_git_cache");
        fs::create_dir_all(&old_cache).unwrap();
        for args in [
            &["--rebuild-index"][..],
            &["log", "--oneline", "-S", "alpha_top_v2"],
            &["rev-list", "--author=Test", "HEAD"],
        ] {
            let out = Command::new(zgit_bin())
                .current_dir(&r.root)
                .env("ZGIT_GIT_BIN", &old_git)
                .env("ZGIT_CACHE_DIR", &old_cache)
                .args(args)
                .output()
                .unwrap();
            assert!(out.status.success(), "{args:?}: {}", String::from_utf8_lossy(&out.stderr));
        }

        // 5. Multi-install `zgit` shim loop guard: `shim_dir/git` is a SEPARATE copy (different inode!) of `zgit`,
        //    backed by `git.bak-pre-zgit -> stock_git`. Invoking `zgit_bin()` without `ZGIT_GIT_BIN` must skip `shim_dir/git`!
        let multi_dir = r.root.parent().unwrap().join("multi_zgit_shim");
        fs::create_dir_all(&multi_dir).unwrap();
        fs::copy(zgit_bin(), multi_dir.join("git")).unwrap();
        fs::set_permissions(multi_dir.join("git"), fs::Permissions::from_mode(0o755)).unwrap();
        std::os::unix::fs::symlink(stock_git(), multi_dir.join("git.bak-pre-zgit")).unwrap();
        let path_with_shim =
            format!("{}:{}", multi_dir.display(), std::env::var("PATH").unwrap_or_default());
        let mz = Command::new(zgit_bin())
            .current_dir(&r.root)
            .env_remove("ZGIT_GIT_BIN")
            .env("PATH", &path_with_shim)
            .env("ZGIT_CACHE_DIR", &r.cache)
            .args(["log", "--oneline", "-S", "alpha_top_v2"])
            .output()
            .unwrap();
        let mg = r.git(&["log", "--oneline", "-S", "alpha_top_v2"]);
        assert_eq!(
            (mg.status.code(), &mg.stdout, &mg.stderr),
            (mz.status.code(), &mz.stdout, &mz.stderr)
        );

        // 6. Rolling-upgrade `FORMAT_VERSION + 1` `.zgidx` preservation (`is_newer_authentic_zgidx`):
        //    in-place write + restored `mtime` preserves `(dev, ino, len, mtime)` matching `.zgmeta`'s HMAC stamp,
        //    whereas an unauthenticated `mtime` tamper is detected and healed back to `cur_ver`.
        let zgidx = find_ext(&r.cache, "zgidx").unwrap();
        let orig_mtime = fs::metadata(&zgidx).unwrap().modified().unwrap();
        let orig_bytes = fs::read(&zgidx).unwrap();
        let cur_ver = u32::from_le_bytes(orig_bytes[8..12].try_into().unwrap());
        let mut newer_bytes = orig_bytes.clone();
        newer_bytes[8..12].copy_from_slice(&(cur_ver + 1).to_le_bytes());
        {
            let mut f = fs::OpenOptions::new().write(true).open(&zgidx).unwrap();
            f.write_all(&newer_bytes).unwrap();
            f.set_modified(orig_mtime).unwrap();
        }
        let downgrade_out = r.zgit_ok(&["log", "--oneline", "-S", "alpha_top_v2"]);
        assert_eq!(downgrade_out.stdout, mg.stdout);
        let after_bytes = fs::read(&zgidx).unwrap();
        assert_eq!(
            u32::from_le_bytes(after_bytes[8..12].try_into().unwrap()),
            cur_ver + 1,
            "older zgit must preserve authentic newer FORMAT_VERSION .zgidx without ping-pong overwrite"
        );
        // Now tamper without matching `.zgmeta` stamp -> `zgit` must detect tampering and heal on `--rebuild-index` / warm!
        fs::write(&zgidx, &newer_bytes).unwrap();
        r.rebuild();
        let healed_bytes = fs::read(&zgidx).unwrap();
        assert_eq!(u32::from_le_bytes(healed_bytes[8..12].try_into().unwrap()), cur_ver);
    }

    // 7. Concurrent 32-agent swarm stampede with low `diff.renameLimit=1` (`RENAME_HEAVY` + `COPY_HEAVY` warnings).
    let sw = TempRepo::new("v015_swarm_stampede");
    for i in 0..8 {
        sw.write_file(&format!("d/f_{i}.txt"), format!("shared_body_{i}\nline_a\n").as_bytes());
    }
    sw.commit_all("sw_base");
    for i in 0..8 {
        fs::remove_file(sw.root.join(format!("d/f_{i}.txt"))).unwrap();
        sw.write_file(&format!("d/ren_{i}.txt"), format!("shared_body_{i}\nline_b\n").as_bytes());
    }
    sw.commit_all("sw_mass_rename");
    sw.git_ok(&["config", "diff.renames", "copies"]);
    sw.git_ok(&["config", "diff.renameLimit", "1"]);
    sw.rebuild();

    let exp_miss = sw.git(&["log", "--oneline", "-S", "__swarm_never_999__"]);
    let exp_hit = sw.git(&["log", "--oneline", "-S", "line_b"]);
    let exp_dt = sw.git(&["diff-tree", "--no-commit-id", "-r", "--name-only", "HEAD"]);
    assert!(!exp_miss.stderr.is_empty(), "expected stock git renameLimit warning");

    thread::scope(|s| {
        let mut handles = Vec::with_capacity(32);
        for tid in 0..32usize {
            let root = &sw.root;
            let cache = &sw.cache;
            let (em, eh, ed) = (&exp_miss, &exp_hit, &exp_dt);
            handles.push(s.spawn(move || {
                let (args, exp): (&[&str], _) = match tid % 3 {
                    0 => (&["log", "--oneline", "-S", "__swarm_never_999__"], em),
                    1 => (&["log", "--oneline", "-S", "line_b"], eh),
                    _ => (&["diff-tree", "--no-commit-id", "-r", "--name-only", "HEAD"], ed),
                };
                let got = zgit_in(root, cache, args, &[]);
                assert_eq!(
                    (exp.status.code(), &exp.stdout, &exp.stderr),
                    (got.status.code(), &got.stdout, &got.stderr),
                    "swarm worker {tid} mismatch on {args:?}"
                );
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
    });
}

#[test]
fn v015_adversarial_panel_regressions() {
    let r = TempRepo::new("v015_panel_regressions");

    // 1. Opus F1: `xdl_cleanup_records` discards lines unique inside `trimmed_junction_regions`
    //    when those lines occur >= `mlim` times in the common prefix, causing Git `-G` to match `-`/`+`.
    let triplet = "alphaLineX();\nbetaMiddleY();\ngammaLineZ();\n";
    let f1_pre = format!("{}uniq_prefix_line\n", triplet.repeat(8));
    let n1: String = (0..10).map(|i| format!("newtop_{i:02}\n")).collect();
    let n2: String = (0..10).map(|i| format!("newbot_{i:02}\n")).collect();
    let f1_a = format!("{f1_pre}{triplet}uniq_tail\n");
    let f1_b = format!("{f1_pre}{n1}{triplet}{n2}uniq_tail\n");

    r.write_file("f1.txt", f1_a.as_bytes());
    r.write_file("side_root.txt", b"root_v1\n");
    let root_sha = {
        r.commit_all("root_commit_no_body");
        String::from_utf8(r.git(&["rev-parse", "HEAD"]).stdout).unwrap().trim().to_owned()
    };
    r.write_file("f1.txt", f1_b.as_bytes());
    r.commit_all("f1_edit_no_body");

    // 2. Opus F2: Large (>800-line) non-minimal Myers diff (`mxcost = 256` heuristic cutoff)
    //    where file-unique anchors inside the interior are emitted as `-`/`+` under default Myers.
    let (mut f2_a, mut f2_b) = (String::new(), String::new());
    for i in 0..420 {
        f2_a.push_str(&format!("only_left_line_{i:04}\n"));
        f2_b.push_str(&format!("only_right_line_{i:04}\n"));
        if i % 3 == 0 {
            let anc = format!("nonminimal_myers_unique_anchor_{i:04}\n");
            f2_a.push_str(&anc);
            f2_b.push_str(&anc);
        }
    }
    r.write_file("f2.txt", f2_a.as_bytes());
    r.commit_all("f2_base\n\nDetailed commit body text here.");
    r.write_file("f2.txt", f2_b.as_bytes());
    r.commit_all("f2_large_edit\n\nSecond detailed body.");

    r.rebuild();

    // Verify `-G` and `-S` parity on F1 and F2 across default Myers, `--minimal`, and `--histogram`.
    for args in [
        &["log", "--oneline", "-G", "betaMiddleY"][..],
        &["log", "--oneline", "--minimal", "-G", "betaMiddleY"],
        &["log", "--oneline", "--diff-algorithm=patience", "-G", "betaMiddleY"],
        &["log", "--oneline", "--diff-algorithm=histogram", "-G", "betaMiddleY"],
        &["log", "--oneline", "-S", "betaMiddleY"],
        &["log", "--oneline", "-G", "nonminimal_myers_unique_anchor_0210"],
        &["log", "--oneline", "--minimal", "-G", "nonminimal_myers_unique_anchor_0210"],
        &[
            "log",
            "--oneline",
            "--diff-algorithm=histogram",
            "-G",
            "nonminimal_myers_unique_anchor_0210",
        ],
    ] {
        r.assert_parity(args);
    }

    // 3. Opus F3, F4, F5, F6 + DeepSeek CRIT-1 & HIGH-1: `show` and `diff-tree` exact CLI parity!
    for rev in [&root_sha[..], "HEAD~2", "HEAD"] {
        for fmt in [
            "--format=",
            "--format=format:",
            "--format=tformat:",
            "--format=%b",
            "--format=format:%b",
            "--format=tformat:%b",
            "--format=%H",
            "--format=format:%H",
        ] {
            r.assert_parity(&["show", "--name-only", fmt, rev]);
            r.assert_parity(&["-c", "log.showRoot=false", "show", "--name-only", fmt, rev]);
            r.assert_parity(&[
                "-c",
                "log.showRoot=false",
                "show",
                "--root",
                "--name-only",
                fmt,
                rev,
            ]);
        }
    }
    for bad_args in [
        &["show", "-s", "--name-only", "--format=%H", "HEAD"][..],
        &["show", "--no-patch", "--name-status", "--format=%H", "HEAD"],
        &["show", "--name-only", "-s", "--format=%H", "HEAD"],
        &["show", "--no-root", "--name-only", "--format=%H", "HEAD"],
        &["diff-tree", "--no-commit-id", "-r", "--no-root", "--name-only", "HEAD"],
        &["diff-tree", "--no-commit-id", "-rr", "--name-only", "HEAD"],
        &["diff-tree", "--no-commit-id", "-rz", "--name-only", "HEAD"],
        &["diff-tree", "--no-commit-id", "-zr", "--name-only", "HEAD"],
    ] {
        r.assert_parity(bad_args);
    }

    // 4. Neon C1 & L2: Multi-hop symlink + >16 MiB debug-sized `zgit` shim detection.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let hop_dir = r.root.parent().unwrap().join("hop_shim_dir");
        fs::create_dir_all(&hop_dir).unwrap();
        let big_zgit = hop_dir.join("zgit_unstripped_copy");
        let mut bytes = fs::read(zgit_bin()).unwrap();
        if bytes.len() < 18 * 1024 * 1024 {
            bytes.resize(18 * 1024 * 1024, 0u8);
        }
        fs::write(&big_zgit, &bytes).unwrap();
        fs::set_permissions(&big_zgit, fs::Permissions::from_mode(0o755)).unwrap();
        std::os::unix::fs::symlink(&big_zgit, hop_dir.join("hop1")).unwrap();
        std::os::unix::fs::symlink(hop_dir.join("hop1"), hop_dir.join("git")).unwrap();
        std::os::unix::fs::symlink(stock_git(), hop_dir.join("git.bak-pre-zgit")).unwrap();

        let path_env =
            format!("{}:{}", hop_dir.display(), std::env::var("PATH").unwrap_or_default());
        let got = Command::new(zgit_bin())
            .current_dir(&r.root)
            .env_remove("ZGIT_GIT_BIN")
            .env("PATH", &path_env)
            .env("ZGIT_CACHE_DIR", &r.cache)
            .args(["log", "--oneline", "-G", "betaMiddleY"])
            .output()
            .unwrap();
        let exp = r.git(&["log", "--oneline", "-G", "betaMiddleY"]);
        assert_eq!(
            (exp.status.code(), &exp.stdout, &exp.stderr),
            (got.status.code(), &got.stdout, &got.stderr)
        );
    }
}

#[test]
fn v41_ctags_zgfp_copied_autowarm_and_sharded_stats_regressions() {
    let r = TempRepo::new("v41_ceiling_regressions");
    for i in 0..40 {
        let body = format!("fn item_{i}() {{ let _ = \"v41_tok_{i}\"; }}\n");
        r.write_file(&format!("src/m_{}.rs", i % 6), body.as_bytes());
        r.commit_all(&format!("c{i}"));
    }

    // 1. Copied `git` shim (as on Windows `-Mode auto` or hardlinked/copied shims) honors
    //    `ZGIT_AUTOWARM_CHILD=1 --rebuild-index` instead of forwarding to stock `git`.
    let shim_dir = r.root.parent().unwrap().join("copied_git_shim");
    fs::create_dir_all(&shim_dir).unwrap();
    let git_exe_name = if cfg!(windows) { "git.exe" } else { "git" };
    let copied_git = shim_dir.join(git_exe_name);
    fs::copy(zgit_bin(), &copied_git).unwrap();
    let warm = super::harness::exec_output(
        Command::new(&copied_git)
            .arg("-C")
            .arg(&r.root)
            .arg("--rebuild-index")
            .env("ZGIT_GIT_BIN", stock_git())
            .env("ZGIT_CACHE_DIR", &r.cache)
            .env("ZGIT_AUTOWARM_CHILD", "1")
            .env("ZGIT_NO_AUTOWARM", "1"),
    );
    assert!(warm.status.success(), "copied git shim autowarm failed: {warm:?}");

    // 2. `--doctor` reports 9-domain Bloom and warm verified index.
    let doc = r.zgit(&["--doctor"]);
    assert!(doc.status.success());
    let doc_s = String::from_utf8_lossy(&doc.stdout);
    assert!(doc_s.contains("9-domain Bloom"), "unexpected --doctor output: {doc_s}");

    // 3. Post-repack `.zgfp` memoization keeps `open_any_valid_index` queries `O(1)` during
    //    autowarm cooldown, and `load_or_update_index` reuses `.zgfp` when refreshing `.zgidx`.
    r.git_ok(&["repack", "-adq"]);
    let exp_mb = r.git(&["merge-base", "HEAD~5", "HEAD"]);
    for _ in 0..2 {
        let got_mb = zgit_in(
            &r.root,
            &r.cache,
            &["merge-base", "HEAD~5", "HEAD"],
            &[("ZGIT_NO_AUTOWARM", "1")],
        );
        assert_eq!((exp_mb.status.code(), &exp_mb.stdout), (got_mb.status.code(), &got_mb.stdout));
    }
    let has_zgfp = fs::read_dir(&r.cache)
        .unwrap()
        .flatten()
        .any(|e| e.path().extension().is_some_and(|x| x == "zgfp"));
    assert!(has_zgfp, "expected .zgfp reachability sidecar after pack fingerprint change");
    r.assert_parity(&["log", "--oneline", "-S", "v41_tok_17"]);

    // 4. Corrupting a byte inside the `v41` core OID/DAG region (`[80 .. words_off]`) while
    //    preserving `.zgidx` mtime (so `.zgmeta` fast-open skips eager verification!) is caught
    //    lazily by `64 KiB` `ctags` + `checked_oid_at` across `merge-base`, `blame`, `diff`, and `log`.
    r.rebuild();
    let zgidx = fs::read_dir(&r.cache)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .find(|p| p.extension().is_some_and(|x| x == "zgidx"))
        .expect("zgidx");
    let orig_mtime = fs::metadata(&zgidx).unwrap().modified().unwrap();
    let mut raw = fs::read(&zgidx).unwrap();
    raw[84] ^= 0x55;
    {
        let mut f = fs::OpenOptions::new().write(true).open(&zgidx).unwrap();
        std::io::Write::write_all(&mut f, &raw).unwrap();
        let _ = f.set_modified(orig_mtime);
    }
    r.assert_parity(&["merge-base", "HEAD~5", "HEAD"]);
    r.assert_parity(&["blame", "-L", "1,1", "src/m_0.rs"]);
    r.assert_parity(&["diff", "--name-only", "HEAD~5...HEAD"]);
    r.assert_parity(&["log", "--oneline", "-G", "v41_tok", "HEAD~5..HEAD", "--", "src/m_0.rs"]);
    r.assert_parity(&["log", "--oneline", "-S", "v41_tok_17"]);

    // 5. Sharded `stats.bin` sums counters accurately across invocations.
    let stats_cache = r.root.parent().unwrap().join("stats_cache");
    fs::create_dir_all(&stats_cache).unwrap();
    assert!(zgit_in(&r.root, &stats_cache, &["--stats", "--enable"], &[]).status.success());
    for _ in 0..5 {
        let out = Command::new(zgit_bin())
            .current_dir(&r.root)
            .env("ZGIT_GIT_BIN", stock_git())
            .env("ZGIT_CACHE_DIR", &stats_cache)
            .env_remove("ZGIT_NO_STATS")
            .args(["rev-parse", "HEAD"])
            .output()
            .unwrap();
        assert!(out.status.success());
    }
    let st = zgit_in(&r.root, &stats_cache, &["--stats", "--json"], &[]);
    assert!(st.status.success());
    let st_json = String::from_utf8_lossy(&st.stdout);
    assert!(st_json.contains("\"total\":5"), "sharded stats mismatch: {st_json}");

    // 6. GitHub auto-update default-ON policy + offline SHA-256-verified `--update` & copied-shim sync.
    let upd_cfg = r.root.parent().unwrap().join("upd_cfg");
    let upd_bin = r.root.parent().unwrap().join("upd_bin");
    let upd_srv = r.root.parent().unwrap().join("upd_srv");
    fs::create_dir_all(&upd_cfg).unwrap();
    fs::create_dir_all(&upd_bin).unwrap();
    fs::create_dir_all(&upd_srv).unwrap();

    let exe_sfx = std::env::consts::EXE_SUFFIX;
    fs::copy(zgit_bin(), upd_bin.join(format!("zgit{exe_sfx}"))).unwrap();
    fs::copy(zgit_bin(), upd_bin.join(format!("git{exe_sfx}"))).unwrap();

    // A `target/release/` build artifact reports `off (local build output)`, while an installed
    // binary outside `target/` defaults to `on (default; ...)`.
    let build_st = Command::new(zgit_bin())
        .env("ZGIT_CONFIG_DIR", &upd_cfg)
        .args(["--auto-update", "status"])
        .output()
        .unwrap();
    assert!(String::from_utf8_lossy(&build_st.stdout).contains("local build output"));

    let installed_zgit = upd_bin.join(format!("zgit{exe_sfx}"));
    let run_upd = |args: &[&str], extra: &[(&str, &str)]| {
        let mut cmd = Command::new(&installed_zgit);
        cmd.current_dir(&r.root)
            .env("ZGIT_GIT_BIN", stock_git())
            .env("ZGIT_CACHE_DIR", &r.cache)
            .env("ZGIT_CONFIG_DIR", &upd_cfg)
            .env_remove("ZGIT_NO_AUTO_UPDATE")
            .env_remove("ZGIT_AUTO_UPDATE")
            .args(args);
        for &(k, v) in extra {
            cmd.env(k, v);
        }
        super::harness::exec_output(&mut cmd)
    };
    let st_def = run_upd(&["--auto-update", "status"], &[]);
    assert!(st_def.status.success());
    assert!(
        String::from_utf8_lossy(&st_def.stdout).contains("on (default"),
        "unexpected status: {}",
        String::from_utf8_lossy(&st_def.stdout)
    );
    assert!(run_upd(&["--auto-update", "off"], &[]).status.success());
    assert!(String::from_utf8_lossy(&run_upd(&["--auto-update"], &[]).stdout).contains("off"));
    assert!(run_upd(&["--auto-update", "on"], &[]).status.success());
    assert!(String::from_utf8_lossy(&run_upd(&["--auto-update"], &[]).stdout).contains("on"));

    #[cfg(unix)]
    if Command::new("tar").arg("--version").output().is_ok() {
        use std::os::unix::fs::PermissionsExt;
        let tgt = "x86_64-unknown-linux-musl";
        let stem = format!("zengit-99.0.0-{tgt}");
        let pkg_dir = upd_srv.join(&stem);
        fs::create_dir_all(&pkg_dir).unwrap();
        fs::copy(zgit_bin(), pkg_dir.join("zgit")).unwrap();
        fs::set_permissions(pkg_dir.join("zgit"), fs::Permissions::from_mode(0o755)).unwrap();
        let tgz = upd_srv.join(format!("{stem}.tar.gz"));
        assert!(
            Command::new("tar")
                .current_dir(&upd_srv)
                .args(["-czf", tgz.to_str().unwrap(), &stem])
                .status()
                .unwrap()
                .success()
        );

        // Tampered SHA-256 must fail closed without replacing binaries:
        fs::write(upd_srv.join("SHA256SUMS"), format!("{}  {stem}.tar.gz\n", "0".repeat(64)))
            .unwrap();
        let base_url = format!("file://{}", upd_srv.display());
        let bad_u = run_upd(
            &["--update"],
            &[
                ("ZGIT_UPDATE_BASE_URL", &base_url),
                ("ZGIT_UPDATE_LATEST_TAG", "v99.0.0"),
                ("ZGIT_UPDATE_TARGET", tgt),
                ("ZGIT_UPDATE_INSTALL_DIR", upd_bin.to_str().unwrap()),
            ],
        );
        assert!(!bad_u.status.success(), "tampered SHA256SUMS must fail");

        // Compute real SHA-256 via python3/sha256sum/shasum and verify `--update --check` + `--update`:
        if let Ok(sh_out) = Command::new("sha256sum").arg(&tgz).output()
            && sh_out.status.success()
        {
            let real_hex: String =
                String::from_utf8_lossy(&sh_out.stdout).split_whitespace().next().unwrap().into();
            let sums_line = format!("{real_hex}  {stem}.tar.gz\n");
            fs::write(upd_srv.join("SHA256SUMS"), sums_line).unwrap();
            let chk = run_upd(
                &["--update", "--check"],
                &[("ZGIT_UPDATE_BASE_URL", &base_url), ("ZGIT_UPDATE_LATEST_TAG", "v99.0.0")],
            );
            assert!(chk.status.success());
            assert!(String::from_utf8_lossy(&chk.stdout).contains("99.0.0"));

            let ok_u = run_upd(
                &["--update"],
                &[
                    ("ZGIT_UPDATE_BASE_URL", &base_url),
                    ("ZGIT_UPDATE_LATEST_TAG", "v99.0.0"),
                    ("ZGIT_UPDATE_TARGET", tgt),
                    ("ZGIT_UPDATE_INSTALL_DIR", upd_bin.to_str().unwrap()),
                ],
            );
            assert!(ok_u.status.success(), "offline --update failed: {ok_u:?}");
            let ok_msg = String::from_utf8_lossy(&ok_u.stdout);
            assert!(ok_msg.contains("and git"), "copied git shim not refreshed: {ok_msg}");
        }
    }
}

#[test]
fn v017_telemetry_fastpaths_and_round2_parity() {
    let r = TempRepo::new("v017_round2_parity");
    // Enable `index.threads=true` and seed enough tracked files so Git writes an `EOIE` extension
    // into `.git/index`, exercising the O(1) `EOIE` pre-check on both clean and dirty indexes.
    r.git_ok(&["config", "index.threads", "true"]);
    for i in 0..32 {
        r.write_file(&format!("sub/f_{i:02}.txt"), format!("sub_payload_{i}\n").as_bytes());
    }
    for i in 0..4 {
        r.write_file(
            &format!("src/m_{}.rs", i % 3),
            format!("pub const V_{i}: u32 = {i};\n").as_bytes(),
        );
        r.commit_all(&format!("commit_{i}"));
    }
    // Add a merge commit followed by 5 linear commits so both linear `log -5` and
    // merge-crossing `--first-parent` range traversal are exercised.
    r.git_ok(&["checkout", "-q", "-b", "side_fp", "HEAD~2"]);
    r.write_file("src/side.rs", b"pub const SIDE: u32 = 99;\n");
    r.commit_all("side_commit");
    r.git_ok(&["checkout", "-q", "main"]);
    r.git_ok(&["merge", "--no-ff", "-q", "side_fp", "-m", "merge_side_fp"]);
    for i in 4..9 {
        r.write_file(
            &format!("src/m_{}.rs", i % 3),
            format!("pub const V_{i}: u32 = {i};\n").as_bytes(),
        );
        r.commit_all(&format!("linear_tip_{i}"));
    }
    r.rebuild();

    // 1. Clean `git diff --cached` & identical-tree `git diff HEAD HEAD` + conflicting output flags (`rc=128`).
    r.git_ok(&["config", "filter.lfs.clean", "git-lfs clean -- %f"]);
    r.git_ok(&["config", "diff.astextplain.textconv", "astextplain"]);
    for accel_diff in [
        &["diff", "--cached"][..],
        &["diff", "--cached", "--stat"],
        &["diff", "--cached", "--quiet"],
        &["diff", "HEAD", "HEAD"],
    ] {
        r.assert_route(accel_diff, "accelerated-log");
        r.par(accel_diff);
    }
    r.git_ok(&["config", "--unset", "filter.lfs.clean"]);
    r.git_ok(&["config", "--unset", "diff.astextplain.textconv"]);
    for bad_diff in [
        &["diff", "--cached", "--name-only", "--name-status"][..],
        &["diff", "--name-only", "--name-status", "HEAD", "HEAD"],
        &["diff", "--cached", "-s", "--name-only"],
        &["diff", "--cached", "--check", "--name-only"],
    ] {
        assert_eq!(r.git(bad_diff).status.code(), Some(128), "expected rc=128 for {bad_diff:?}");
        r.par(bad_diff);
    }

    // Dirty `git diff --cached` (staged edit -> EOIE fast-bails and defers to stock git).
    r.write_file("src/m_0.rs", b"pub const V_STAGED: u32 = 888;\n");
    r.git_ok(&["add", "src/m_0.rs"]);
    r.par_all(&[
        &["diff", "--cached"],
        &["diff", "--cached", "--stat"],
        &["diff", "--cached", "--quiet"],
        &["diff", "--cached", "--name-only", "--name-status"],
    ]);
    r.git_ok(&["reset", "-q", "HEAD", "--", "src/m_0.rs"]);
    r.git_ok(&["checkout", "-q", "--", "src/m_0.rs"]);

    // 2. `rev-parse` `--path-format=absolute` (accelerated) vs `--path-format=relative` (`../.git` parity).
    r.assert_route(
        &[
            "-C",
            "sub",
            "rev-parse",
            "--path-format=absolute",
            "--git-dir",
            "--git-common-dir",
            "--show-toplevel",
        ],
        "accelerated-log",
    );
    r.par_all(&[
        &[
            "-C",
            "sub",
            "rev-parse",
            "--path-format=absolute",
            "--git-dir",
            "--git-common-dir",
            "--show-toplevel",
        ],
        &[
            "-C",
            "sub",
            "rev-parse",
            "--git-dir",
            "--git-common-dir",
            "--show-toplevel",
            "--path-format=absolute",
        ],
        &[
            "-C",
            "sub",
            "rev-parse",
            "--path-format=relative",
            "--git-dir",
            "--git-common-dir",
            "--show-toplevel",
        ],
        &[
            "-C",
            "sub",
            "rev-parse",
            "--git-dir",
            "--git-common-dir",
            "--show-toplevel",
            "--path-format=relative",
        ],
    ]);
    let rel_out = r.zgit_stdout(&["-C", "sub", "rev-parse", "--path-format=relative", "--git-dir"]);
    assert_eq!(rel_out.trim(), "../.git");

    // 3. `rev-parse --short`, empty `core.abbrev=` (40-hex!), multi-rev, and `HEAD:<path>`.
    for accel_rp in [
        &["rev-parse", "--short", "HEAD"][..],
        &["rev-parse", "HEAD", "HEAD~1"],
        &["rev-parse", "HEAD:src/m_0.rs"],
    ] {
        r.assert_route(accel_rp, "accelerated-log");
        r.par(accel_rp);
    }
    r.par(&["-c", "core.abbrev=", "rev-parse", "--short", "HEAD"]);
    let empty_abbrev = r.zgit_stdout(&["-c", "core.abbrev=", "rev-parse", "--short", "HEAD"]);
    assert_eq!(empty_abbrev.trim().len(), 40, "empty core.abbrev= must yield full 40-hex OID");

    // 4. `show :path` (including with LFS/astextplain configured), `show ':!bang'`, and relative `GIT_INDEX_FILE`.
    r.git_ok(&["config", "filter.lfs.clean", "git-lfs clean -- %f"]);
    r.git_ok(&["config", "diff.astextplain.textconv", "astextplain"]);
    r.assert_route(&["show", ":src/m_0.rs"], "accelerated-log");
    r.par(&["show", ":src/m_0.rs"]);
    r.git_ok(&["config", "--unset", "filter.lfs.clean"]);
    r.git_ok(&["config", "--unset", "diff.astextplain.textconv"]);
    r.assert_env_parity(&["-C", "src", "show", ":src/m_0.rs"], &[("GIT_INDEX_FILE", ".git/index")]);

    // Prove relative `GIT_INDEX_FILE` resolves against pre-`-C` `orig_cwd`, not post-`-C` `src/`.
    let alt_idx_root = r.root.join("alt_root.idx");
    fs::copy(r.root.join(".git/index"), &alt_idx_root).unwrap();
    r.write_file("src/m_0.rs", b"pub const V_ALT_SRC: u32 = 1234;\n");
    r.git_ok(&["add", "src/m_0.rs"]);
    fs::copy(r.root.join(".git/index"), r.root.join("src/alt_root.idx")).unwrap();
    r.git_ok(&["reset", "-q", "HEAD", "--", "src/m_0.rs"]);
    r.git_ok(&["checkout", "-q", "--", "src/m_0.rs"]);
    r.assert_env_parity(
        &["-C", "src", "show", ":src/m_0.rs"],
        &[("GIT_INDEX_FILE", "alt_root.idx")],
    );
    let _ = fs::remove_file(&alt_idx_root);
    let _ = fs::remove_file(r.root.join("src/alt_root.idx"));

    // `:!bang` and `:^caret` ambiguity fallback when `!bang` is in index and `bang` exists on disk.
    r.write_file("!bang", b"index_bang_blob\n");
    r.write_file("bang", b"disk_bang_file\n");
    r.git_ok(&["add", "!bang"]);
    r.par(&["show", ":!bang"]);
    r.par(&["show", ":0:!bang"]);
    r.git_ok(&["reset", "-q", "HEAD", "--", "!bang"]);
    let _ = fs::remove_file(r.root.join("!bang"));
    let _ = fs::remove_file(r.root.join("bang"));

    // 5. `log` fast paths: `--oneline`, `GIT_PAGER_IN_USE=1` + `log.decorate=auto`, `--format`, ranges.
    for accel_log in [
        &["log", "-5", "--oneline"][..],
        &["log", "-5", "--format=%h|%t|%p|%ai|%aI|%ci|%cI"],
        &["log", "HEAD~4..HEAD", "--oneline", "--first-parent"],
        &["log", "HEAD~6..HEAD", "--oneline", "--first-parent"],
        &["log", "HEAD..HEAD", "--oneline"],
    ] {
        r.assert_route(accel_log, "accelerated-log");
        r.par(accel_log);
    }
    r.par(&["log", "-8", "--oneline"]);
    r.assert_env_parity(
        &["-c", "log.decorate=auto", "log", "-2", "--oneline"],
        &[("GIT_PAGER_IN_USE", "1")],
    );

    // 6. `ls-files`, `ls-files -z`, and deleted-dir `.gitattributes` edit before `git diff --cached`.
    r.par_all(&[&["ls-files"], &["ls-files", "-z"]]);

    r.write_file("attr_dir/.gitattributes", b"*.dat text\n");
    r.write_file("attr_dir/sample.dat", b"row1\nrow2\n");
    r.commit_all("add attr_dir gitattributes");
    r.par(&["diff", "--cached"]);
    // Edit `.gitattributes` with warn syntax, then delete the directory from the working tree.
    r.write_file("attr_dir/.gitattributes", b"[attr]custom_macro text\n!bad_pat text\n");
    r.par(&["diff", "--cached"]);
    fs::remove_dir_all(r.root.join("attr_dir")).unwrap();
    r.par(&["diff", "--cached"]);
    r.par(&["diff", "--cached", "--stat"]);
    r.git_ok(&["add", "-A", "attr_dir"]);
    r.par(&["diff", "--cached"]);
    r.par(&["diff", "--cached", "--stat"]);
}

#[test]
fn wave2_telemetry_fastpaths_and_audit_regressions() {
    let r = TempRepo::new("wave2_audit_parity");
    // Enable `extensions.worktreeConfig=true` in a v0 repo (without bumping `repositoryformatversion`).
    r.git_ok(&["config", "extensions.worktreeConfig", "true"]);
    fs::write(r.root.join(".git/config.worktree"), b"[status]\n\tshowUntrackedFiles = normal\n")
        .unwrap();

    let backdate = |rel: &str| {
        if let Ok(f) = fs::File::options().write(true).open(r.root.join(rel)) {
            let _ = f.set_modified(std::time::SystemTime::now() - Duration::from_secs(5));
        }
    };
    for i in 0..12 {
        let rel = format!("sub/item_{i:02}.txt");
        r.write_file(&rel, format!("payload_{i}\n").as_bytes());
        backdate(&rel);
        r.git_ok(&["add", "-A"]);
        let ts = format!("{} +0200", 1_700_000_000 + i * 10);
        r.commit_dated(&format!("r_{i}"), &ts, &[], &[]);
    }

    // Create side branch + merge + post-merge commit BEFORE building `.zgidx` (cold-cache path!).
    r.git_ok(&["checkout", "-q", "-b", "side_w2", "HEAD~3"]);
    r.write_file("sub/side_w2.txt", b"side_branch_work\n");
    backdate("sub/side_w2.txt");
    r.git_ok(&["add", "-A"]);
    r.commit_dated("side_w2_c1", "1700000300 -0500", &[], &[]);
    r.git_ok(&["checkout", "-q", "main"]);
    let m_out = git_in(
        &r.root,
        &["merge", "--no-ff", "-q", "side_w2", "-m", "merge_side_w2"],
        &[("GIT_AUTHOR_DATE", "1700000400 -0000"), ("GIT_COMMITTER_DATE", "1700000400 -0000")],
    );
    assert!(m_out.status.success());
    backdate("sub/side_w2.txt");
    r.write_file("sub/post_merge.txt", b"post_merge_payload\n");
    backdate("sub/post_merge.txt");
    r.git_ok(&["add", "-A"]);
    r.commit_dated("post_merge_tip", "1700000500 +0530", &[], &[]);

    // 1. Cold-cache (no `.zgidx`, across graphless, single-file `commit-graph`, AND split chain):
    //    mixed `rev-parse`, `merge-base`, `rev-list --count`, merge `log`, and `%ad/%aD/%as/%e`.
    for cg_step in 0..3u8 {
        match cg_step {
            1 => r.git_ok(&["commit-graph", "write", "--reachable"]),
            2 => {
                r.write_file("sub/split_layer.txt", b"split_cg_layer\n");
                backdate("sub/split_layer.txt");
                r.git_ok(&["add", "-A"]);
                r.commit_dated("split_cg_tip", "1700000550 +0100", &[], &[]);
                r.git_ok(&["commit-graph", "write", "--reachable", "--split=no-merge"]);
            }
            _ => {}
        }
        for q in [
            &["rev-parse", "--is-inside-work-tree", "--show-toplevel", "--abbrev-ref", "HEAD"][..],
            &["merge-base", "HEAD", "side_w2"],
            &["merge-base", "--all", "HEAD", "side_w2"],
            &["merge-base", "--is-ancestor", "side_w2", "HEAD"],
            &["rev-list", "--count", "HEAD"],
            &["rev-list", "--count", "HEAD~4..HEAD"],
            &["rev-list", "--left-right", "--count", "side_w2...HEAD"],
            &["rev-list", "--left-right", "--first-parent", "--count", "side_w2...HEAD"],
            &["log", "--oneline", "--decorate=no", "HEAD~5..HEAD"],
            &["show", "-s", "--format=%H|%ad|%aD|%as|%cd|%cD|%cs|%e", "HEAD"],
            &["show", "-s", "--date=raw", "--format=%ad|%cd", "HEAD~1"],
            &["log", "-3", "--date=short", "--format=%h|%ad|%cd|%s"],
            &["log", "-3", "--date=rfc", "--format=%h|%ad|%cd"],
            &["log", "-3", "--date=iso-strict", "--format=%h|%ad|%cd"],
            &["log", "-3", "--date=unix", "--format=%h|%ad|%cd"],
        ] {
            r.assert_route(q, "accelerated-log");
            r.par(q);
        }
        // Non-ancestor exit code 1 parity.
        r.par(&["merge-base", "--is-ancestor", "HEAD", "HEAD~2"]);
    }

    // Partial output before failing ref in mixed `rev-parse` must match stock `git` byte-for-byte.
    r.par(&["rev-parse", "--is-inside-work-tree", "--show-toplevel", "definitely_not_a_ref_w2"]);

    // `-0001` unknown-timezone sentinel in `Normal` date mode + same-second smudged index with
    // `diff.autoRefreshIndex=false` must match stock `git` byte-for-byte.
    r.write_file("sub/tz_neg0001.txt", b"neg0001\n");
    r.git_ok(&["add", "-A"]);
    r.commit_dated("tz_neg0001_c", "1700000590 -0001", &[], &[]);
    r.par(&["show", "-s", "--format=%ad|%aD|%as", "HEAD"]);
    r.par(&["-c", "diff.autoRefreshIndex=false", "diff", "--name-only"]);
    backdate("sub/tz_neg0001.txt");
    r.git_ok(&["status", "-s"]);

    // 2. `GIT_CEILING_DIRECTORIES` discovery semantics from `-C sub`.
    let repo_canon = fs::canonicalize(&r.root).unwrap();
    let parent_canon = repo_canon.parent().unwrap().to_path_buf();
    let sub_canon = repo_canon.join("sub");
    for ceil in
        [parent_canon.to_str().unwrap(), repo_canon.to_str().unwrap(), sub_canon.to_str().unwrap()]
    {
        r.assert_env_parity(
            &["-C", "sub", "rev-parse", "--show-toplevel"],
            &[("GIT_CEILING_DIRECTORIES", ceil)],
        );
    }

    // 3. Clean unstaged `git diff` & `git diff HEAD` zero-spawn + dirty/singleflight invalidation.
    r.git_ok(&["status", "-s"]);
    #[cfg(unix)]
    for clean_diff in [&["diff"][..], &["diff", "HEAD"], &["diff", "--stat", "HEAD"]] {
        r.assert_route(clean_diff, "accelerated-log");
        r.par(clean_diff);
    }
    #[cfg(not(unix))]
    r.par_all(&[&["diff"], &["diff", "HEAD"], &["diff", "--stat", "HEAD"]]);

    // Same-size edit on tracked file must NOT look clean and must invalidate unstaged diff stamps.
    r.write_file("sub/item_00.txt", b"PAYLOAD_0\n");
    r.par(&["diff"]);
    r.par(&["diff", "--stat"]);
    r.par(&["diff", "--stat"]);
    r.write_file("sub/item_00.txt", b"CHANGED_0\n");
    r.par(&["diff", "--stat"]);
    r.par(&["diff", "--numstat", "HEAD"]);
    r.par(&["diff", "--numstat", "HEAD"]);
    r.git_ok(&["checkout", "-q", "--", "sub/item_00.txt"]);
    r.par_all(&[
        &["diff", "HEAD~2", "HEAD"],
        &["diff", "HEAD~2..HEAD"],
        &["diff", "side_w2...HEAD"],
    ]);

    // 4. Opus P1-1 regression: clock-skewed excluded ancestor (`S` at T-9000 with parent `feat` at T+5000)
    //    must NOT leak already-merged `feat` into `git log --oneline skew_main..skew_feat`!
    r.git_ok(&["checkout", "-q", "-b", "skew_feat", "main"]);
    r.write_file("sub/skew_feat.txt", b"skew_feat\n");
    r.git_ok(&["add", "-A"]);
    r.commit_dated("skew_feat_c", "1700005500 +0000", &[], &[]);
    r.git_ok(&["checkout", "-q", "-b", "skew_old", "skew_feat"]);
    r.write_file("sub/skew_old.txt", b"skew_old\n");
    r.git_ok(&["add", "-A"]);
    r.commit_dated("skew_old_c", "1699991000 +0000", &[], &[]);
    r.git_ok(&["checkout", "-q", "-b", "skew_main", "main"]);
    let sm = git_in(
        &r.root,
        &["merge", "--no-ff", "-q", "skew_old", "-m", "merge_skew_old"],
        &[("GIT_AUTHOR_DATE", "1700006500 +0000"), ("GIT_COMMITTER_DATE", "1700006500 +0000")],
    );
    assert!(sm.status.success());
    assert_eq!(r.git_stdout(&["log", "--oneline", "skew_main..skew_feat"]), "");
    r.par(&["log", "--oneline", "skew_main..skew_feat"]);
    r.git_ok(&["commit-graph", "write", "--reachable"]);
    r.par(&["log", "--oneline", "skew_main..skew_feat"]);
    r.git_ok(&["checkout", "-q", "main"]);

    // 5. Opus P1-2 regression: linked worktree in a `reftable` repo after `git reset --soft HEAD~1`.
    let rt_dir = scratch_dir("wave2_reftable_wt");
    let rt_main = rt_dir.join("main_repo");
    let rt_wt = rt_dir.join("linked_wt");
    let rt_cache = rt_dir.join("cache");
    fs::create_dir_all(&rt_main).unwrap();
    fs::create_dir_all(&rt_cache).unwrap();
    if git_in(&rt_main, &["init", "-q", "--ref-format=reftable", "-b", "main"], &[])
        .status
        .success()
    {
        git_in_ok(&rt_main, &["config", "user.name", "ZenGit Test"]);
        git_in_ok(&rt_main, &["config", "user.email", "test@zengit.dev"]);
        git_in_ok(&rt_main, &["config", "commit.gpgsign", "false"]);
        for k in 0..2 {
            fs::write(rt_main.join("f.txt"), format!("v{k}\n")).unwrap();
            git_in_ok(&rt_main, &["add", "f.txt"]);
            git_in_ok(&rt_main, &["commit", "-q", "-m", &format!("c{k}")]);
        }
        git_in_ok(&rt_main, &["worktree", "add", "-q", "--detach", rt_wt.to_str().unwrap()]);
        fs::write(rt_wt.join("f.txt"), b"dirty_in_wt\n").unwrap();
        assert_dir_parity(&rt_wt, &rt_cache, &["diff", "HEAD"], &[]);
        assert_dir_parity(&rt_wt, &rt_cache, &["diff", "HEAD"], &[]);
        git_in_ok(&rt_wt, &["reset", "-q", "--soft", "HEAD~1"]);
        assert_dir_parity(&rt_wt, &rt_cache, &["diff", "HEAD"], &[]);
        assert_dir_parity(&rt_wt, &rt_cache, &["status", "--short"], &[]);
    }
    let _ = fs::remove_dir_all(&rt_dir);
}

#[test]
fn round3_whole_repo_audit_regressions() {
    // 1. Bare `show` / `--no-pager show` parity: populated repo, fresh unborn repo, and non-repo.
    //    Stock `git` exits 128 in the last two cases; a 134 (SIGABRT) is the P0 index OOB crash.
    {
        let r = TempRepo::new("r3_show_populated");
        r.write_file("f.txt", b"1\n2\n3\n4\n5\n");
        r.commit_all("root");
        r.write_file("f.txt", b"1\n2\n3\n4\n5\nsix\n");
        r.commit_all("second");
        r.rebuild();
        r.par_all(&[
            &["show"],
            &["--no-pager", "show"],
            &["show", "HEAD"],
            &["--no-pager", "show", "-s", "--format=%H|%s", "HEAD"],
        ]);

        let unborn = scratch_dir("r3_show_unborn");
        git_in_ok(&unborn, &["init", "-q", "-b", "main"]);
        let ucache = unborn.join("_cache");
        fs::create_dir_all(&ucache).unwrap();
        for q in [&["show"][..], &["--no-pager", "show"]] {
            assert_eq!(git_in(&unborn, q, &[]).status.code(), Some(128), "stock git {q:?}");
            assert_dir_parity(&unborn, &ucache, q, &[]);
        }

        let nonrepo = scratch_dir("r3_show_nonrepo");
        for q in [&["show"][..], &["--no-pager", "show"]] {
            assert_eq!(git_in(&nonrepo, q, &[]).status.code(), Some(128), "stock git {q:?}");
            assert_dir_parity(&nonrepo, &ucache, q, &[]);
        }
        let _ = fs::remove_dir_all(&unborn);
        let _ = fs::remove_dir_all(&nonrepo);
    }

    // 2. Opus P1-1: `log -L` topological order across criss-crossing merges.
    {
        let r = TempRepo::new("r3_log_l_crisscross");
        r.write_file("f.txt", b"1\n2\n3\n4\n5\n");
        r.git_ok(&["add", "-A"]);
        r.commit_dated("T", "1700000000 +0000", &[], &[]);

        r.git_ok(&["checkout", "-q", "-b", "br_a"]);
        r.write_file("f.txt", b"1\n2\n3\n4\na1\n");
        r.git_ok(&["add", "-A"]);
        r.commit_dated("a1", "1700000010 +0000", &[], &[]);

        r.git_ok(&["checkout", "-q", "main"]);
        r.write_file("f.txt", b"m1\n2\n3\n4\n5\n");
        r.git_ok(&["add", "-A"]);
        r.commit_dated("m1", "1700000020 +0000", &[], &[]);
        let m1 = git_in(
            &r.root,
            &["merge", "-q", "--no-ff", "br_a", "-m", "M1"],
            &[("GIT_AUTHOR_DATE", "1700000030 +0000"), ("GIT_COMMITTER_DATE", "1700000030 +0000")],
        );
        assert!(m1.status.success(), "M1 merge failed: {}", String::from_utf8_lossy(&m1.stderr));

        r.git_ok(&["checkout", "-q", "-b", "br_b", "br_a"]);
        r.write_file("other.txt", b"b1\n");
        r.git_ok(&["add", "-A"]);
        r.commit_dated("b1", "1700000040 +0000", &[], &[]);
        let mb = git_in(
            &r.root,
            &["merge", "-q", "--no-ff", "main", "-m", "M_b"],
            &[("GIT_AUTHOR_DATE", "1700000050 +0000"), ("GIT_COMMITTER_DATE", "1700000050 +0000")],
        );
        assert!(mb.status.success(), "M_b merge failed: {}", String::from_utf8_lossy(&mb.stderr));

        r.git_ok(&["checkout", "-q", "main"]);
        let m2 = git_in(
            &r.root,
            &["merge", "-q", "--no-ff", "br_b", "-m", "M2"],
            &[("GIT_AUTHOR_DATE", "1700000060 +0000"), ("GIT_COMMITTER_DATE", "1700000060 +0000")],
        );
        assert!(m2.status.success(), "M2 merge failed: {}", String::from_utf8_lossy(&m2.stderr));

        r.rebuild();
        // Limit the walk to the first-parent line so `-2` is a meaningful truncation.
        let full = r.git_stdout(&["log", "-L1,5:f.txt", "-s", "--format=%s"]);
        assert!(!full.trim().is_empty(), "log -L should report history");
        r.par(&["log", "-L1,5:f.txt", "-s", "--format=%s", "-2"]);
        r.par(&["log", "-L1,5:f.txt", "-s", "--format=%s"]);
        r.par(&["log", "-L1,5:f.txt", "--format=%H|%s", "-1"]);
    }

    // 3. Opus P1-2: `reftable` root ref `FOO_HEAD` vs branch `FOO_HEAD` (ambiguous refname).
    {
        let rt = scratch_dir("r3_reftable_foo_head");
        let repo = rt.join("repo");
        let cache = rt.join("cache");
        fs::create_dir_all(&repo).unwrap();
        fs::create_dir_all(&cache).unwrap();
        let init = git_in(&repo, &["init", "-q", "--ref-format=reftable", "-b", "main"], &[]);
        if init.status.success() {
            git_in_ok(&repo, &["config", "user.name", "ZenGit Test"]);
            git_in_ok(&repo, &["config", "user.email", "test@zengit.dev"]);
            git_in_ok(&repo, &["config", "commit.gpgsign", "false"]);
            for k in 0..3 {
                fs::write(repo.join("f.txt"), format!("v{k}\n")).unwrap();
                git_in_ok(&repo, &["add", "f.txt"]);
                git_in_ok(&repo, &["commit", "-q", "-m", &format!("c{k}")]);
            }
            git_in_ok(&repo, &["tag", "-a", "rt_v1", "-m", "annotated v1", "HEAD~1"]);
            git_in_ok(&repo, &["branch", "clean_br", "HEAD~2"]);
            git_in_ok(&repo, &["update-ref", "FOO_HEAD", "HEAD~1"]);
            git_in_ok(&repo, &["branch", "FOO_HEAD", "HEAD~2"]);
            git_in_ok(&repo, &["update-ref", "config", "HEAD~1"]);
            git_in_ok(&repo, &["branch", "config", "HEAD~2"]);
            git_in_ok(&repo, &["branch", "dangling_br", "HEAD~1"]);
            git_in_ok(
                &repo,
                &["symbolic-ref", "refs/remotes/dangling_br/HEAD", "refs/remotes/dangling_br/gone"],
            );
            assert!(zgit_in(&repo, &cache, &["--rebuild-index"], &[]).status.success());
            for q in [
                &["rev-list", "--count", "FOO_HEAD"][..],
                &["show", "-s", "--format=%H", "FOO_HEAD"],
                &["rev-parse", "FOO_HEAD"],
                &["rev-parse", "config"],
                &["log", "-1", "--format=%H", "config", "--"],
                &["rev-parse", "dangling_br"],
                &["rev-parse", "HEAD"],
                &["rev-parse", "rt_v1"],
                &["rev-parse", "rt_v1^{}"],
                &["log", "-1", "--format=%H", "rt_v1", "--"],
                &["rev-parse", "clean_br"],
                &["show", "-s", "--format=%H", "clean_br"],
            ] {
                assert_dir_parity(&repo, &cache, q, &[]);
            }
            git_in_ok(&repo, &["symbolic-ref", "refs/remotes/HEAD/HEAD", "refs/remotes/HEAD/gone"]);
            for q in [
                &["rev-parse", "HEAD"][..],
                &["log", "-1", "--format=%H", "HEAD", "--"],
                &["log", "-1", "--format=%H"],
                &["show", "-s", "--format=%H", "HEAD"],
                &["show", "-s", "--format=%H"],
                &["diff", "--cached", "--name-only"],
            ] {
                assert_dir_parity(&repo, &cache, q, &[]);
            }
        }
        let _ = fs::remove_dir_all(&rt);
    }

    // 4. Linear exact-file `log` and directory-path fallback.
    {
        let r = TempRepo::new("r3_linear_path_log");
        for i in 1..=40 {
            r.write_file("sub/lin.txt", format!("l{i}\n").as_bytes());
            r.write_file(&format!("other_{i}.txt"), format!("o{i}\n").as_bytes());
            r.commit_all(&format!("lin{i}"));
        }
        r.rebuild();
        r.assert_route(&["log", "--oneline", "--", "sub/lin.txt"], "accelerated-log");
        r.par(&["log", "--oneline", "--", "sub/lin.txt"]);
        r.par(&["log", "-3", "--format=%h|%ad|%s", "--", "sub/lin.txt"]);
        r.par(&["log", "-2", "--oneline", "--", "sub"]);
        r.par(&["log", "--oneline", "-S", "l39", "--", "sub/lin.txt"]);

        // 5. Path-scoped `diff` parity plus invalidation after an edit.
        r.write_file("sub/lin.txt", b"l1\nEDITED_LINE\n");
        r.par(&["diff", "--", "sub/lin.txt"]);
        r.par(&["diff", "HEAD", "--", "sub/lin.txt"]);
        r.write_file("sub/lin.txt", b"l1\nSECOND_EDIT\n");
        r.par(&["diff", "--", "sub/lin.txt"]);
        r.par(&["diff", "HEAD", "--", "sub/lin.txt"]);
        r.git_ok(&["checkout", "-q", "--", "sub/lin.txt"]);
        r.par(&["diff", "--", "sub/lin.txt"]);
        r.par(&["diff", "HEAD", "--", "sub/lin.txt"]);

        // 6. Round 4: `-C ..` / nested-repo `-C ../..` singleflight discovery + conflicting pathspec env.
        fs::create_dir_all(r.root.join("a/b/child")).unwrap();
        git_in_ok(&r.root.join("a/b/child"), &["init", "-q", "-b", "main"]);
        git_in_ok(&r.root.join("a/b/child"), &["config", "user.name", "ZenGit Test"]);
        git_in_ok(&r.root.join("a/b/child"), &["config", "user.email", "test@zengit.dev"]);
        git_in_ok(&r.root.join("a/b/child"), &["config", "commit.gpgsign", "false"]);
        fs::write(r.root.join("a/b/child/c.txt"), b"c1\n").unwrap();
        git_in_ok(&r.root.join("a/b/child"), &["add", "c.txt"]);
        git_in_ok(&r.root.join("a/b/child"), &["commit", "-q", "-m", "child1"]);
        assert_dir_parity(&r.root.join("a/b/child"), &r.cache, &["-C", "../..", "diff"], &[]);
        r.write_file("sub/lin.txt", b"l1\nOUTER_EDIT_1\n");
        assert_dir_parity(&r.root.join("a/b/child"), &r.cache, &["-C", "../..", "diff"], &[]);
        assert_dir_parity(
            &r.root.join("a/b"),
            &r.cache,
            &["-C", "../..", "diff", "--", "sub/lin.txt"],
            &[],
        );
        r.write_file("sub/lin.txt", b"l1\nOUTER_EDIT_2\n");
        assert_dir_parity(
            &r.root.join("a/b"),
            &r.cache,
            &["-C", "../..", "diff", "--", "sub/lin.txt"],
            &[],
        );
        r.git_ok(&["checkout", "-q", "--", "sub/lin.txt"]);
        assert_dir_parity(
            &r.root,
            &r.cache,
            &["grep", "NEVER_PRESENT_R4_999", "HEAD", "HEAD~1"],
            &[("GIT_GLOB_PATHSPECS", "1"), ("GIT_NOGLOB_PATHSPECS", "1")],
        );
        assert_dir_parity(
            &r.root,
            &r.cache,
            &["grep", "NEVER_PRESENT_R5_999", "HEAD", "HEAD~1"],
            &[("GIT_ICASE_PATHSPECS", "1"), ("GIT_LITERAL_PATHSPECS", "1")],
        );
        r.par(&["log", "--oneline", "--author=ZenGit", "--invert-grep", "--grep=NEVER_R5_MATCH"]);
        fs::copy(r.root.join(".git/index"), r.root.join("alt.idx")).unwrap();
        fs::copy(r.root.join(".git/index"), r.root.join("a/b/alt.idx")).unwrap();
        git_in(
            &r.root,
            &["rm", "--cached", "-q", "sub/lin.txt"],
            &[("GIT_INDEX_FILE", "a/b/alt.idx")],
        );
        for q in [
            &["show", ":sub/lin.txt"][..],
            &["cat-file", "-p", ":sub/lin.txt"],
            &["status", "--porcelain"],
        ] {
            assert_dir_parity(&r.root.join("a/b"), &r.cache, q, &[("GIT_INDEX_FILE", "alt.idx")]);
        }
        assert_dir_parity(
            &r.root,
            &r.cache,
            &["-C", "a/b", "show", ":sub/lin.txt"],
            &[("GIT_INDEX_FILE", "alt.idx")],
        );
        assert_dir_parity(
            &r.root.join("a/b"),
            &r.cache,
            &["-C", "../..", "status", "--porcelain"],
            &[("GIT_INDEX_FILE", "alt.idx")],
        );
        git_in(&r.root, &["rm", "--cached", "-q", "sub/lin.txt"], &[("GIT_INDEX_FILE", "alt.idx")]);
        for q in [&["status", "--porcelain"][..], &["-C", "../..", "status", "--porcelain"]] {
            assert_dir_parity(&r.root.join("a/b"), &r.cache, q, &[("GIT_INDEX_FILE", "alt.idx")]);
        }
        let _ = fs::remove_file(r.root.join("alt.idx"));
        let _ = fs::remove_file(r.root.join("a/b/alt.idx"));

        // 7. Round 7: empty `GIT_INDEX_FILE=""`, nested bare repo inside outer worktree,
        //    and uncommitted `.mailmap` under `--git-dir=.git` / `GIT_DIR=.git` / bare-repo worktree.
        for q in [&["show", ":sub/lin.txt"][..], &["cat-file", "-p", ":sub/lin.txt"]] {
            assert_dir_parity(&r.root, &r.cache, q, &[("GIT_INDEX_FILE", "")]);
        }
        let inner_bare = r.root.join("a/inner.git");
        git_in_ok(&r.root, &["clone", "-q", "--bare", ".", inner_bare.to_str().unwrap()]);
        git_in_ok(&inner_bare, &["branch", "hx", "HEAD~2"]);
        assert_dir_parity(
            &inner_bare,
            &r.cache,
            &["diff", "-U1", "refs/heads/hx", "HEAD", "--"],
            &[],
        );
        git_in_ok(&inner_bare, &["update-ref", "HEAD", "HEAD~1"]);
        assert_dir_parity(
            &inner_bare,
            &r.cache,
            &["diff", "-U1", "refs/heads/hx", "HEAD", "--"],
            &[],
        );

        r.write_file(".mailmap", b"Mapped Zen <mapped@zengit.dev> ZenGit Test <test@zengit.dev>\n");
        assert_dir_parity(
            &r.root,
            &r.cache,
            &["--git-dir=.git", "log", "-3", "--format=%H", "--author=Mapped"],
            &[],
        );
        assert_dir_parity(
            &r.root,
            &r.cache,
            &["log", "-3", "--format=%H", "--author=Mapped"],
            &[("GIT_DIR", ".git")],
        );
        let _ = fs::remove_file(r.root.join(".mailmap"));

        let bare_wt = r.root.parent().unwrap().join("r7_bare_linked_wt");
        git_in_ok(
            &inner_bare,
            &["worktree", "add", "-q", "-b", "wt_r7", bare_wt.to_str().unwrap(), "main"],
        );
        assert!(zgit_in(&bare_wt, &r.cache, &["--rebuild-index"], &[]).status.success());
        fs::write(
            bare_wt.join(".mailmap"),
            b"Mapped Zen <mapped@zengit.dev> ZenGit Test <test@zengit.dev>\n",
        )
        .unwrap();
        assert_dir_parity(
            &bare_wt,
            &r.cache,
            &["log", "-3", "--format=%H", "--author=Mapped"],
            &[],
        );

        // 8. Round 8: `--bare` before `-C`, untracked `.gitattributes` `astextplain` under `--git-dir`,
        //    and `extensions.worktreeConfig=true` honoring `core.bare=true` in a linked worktree.
        assert_dir_parity(
            &inner_bare,
            &r.cache,
            &["--bare", "-C", r.root.to_str().unwrap(), "log", "-1", "--format=%H"],
            &[],
        );
        git_in_ok(&r.root, &["config", "diff.astextplain.textconv", "tr a-z A-Z <"]);
        r.write_file(".gitattributes", b"*.txt diff=astextplain\n");
        assert_dir_parity(
            &r.root,
            &r.cache,
            &["--git-dir=.git", "log", "-3", "--format=%H", "-S", "L39"],
            &[],
        );
        assert_dir_parity(
            &r.root,
            &r.cache,
            &["log", "-3", "--format=%H", "-S", "L39"],
            &[("GIT_DIR", ".git")],
        );
        let _ = fs::remove_file(r.root.join(".gitattributes"));
        r.write_file("sub/.gitattributes", b"*.txt diff=astextplain\n");
        assert_dir_parity(
            &r.root,
            &r.cache,
            &["--git-dir=.git", "log", "-3", "--format=%H", "-S", "L39"],
            &[],
        );
        assert_dir_parity(&r.root, &r.cache, &["log", "-3", "--format=%H", "-S", "L39"], &[]);
        let _ = fs::remove_file(r.root.join("sub/.gitattributes"));
        git_in_ok(&r.root, &["config", "--unset", "diff.astextplain.textconv"]);

        // 9. Round 9: `GIT_DIR=<bare>/worktrees/<wt>`, `-c extensions.worktreeConfig=true`,
        //    `-c core.bare=true`, and `--bare --git-dir=.git` with untracked `.mailmap`.
        let wt_gitdir = inner_bare.join("worktrees/r7_bare_linked_wt");
        assert_dir_parity(
            &bare_wt,
            &r.cache,
            &["log", "-3", "--format=%H", "--author=Mapped"],
            &[("GIT_DIR", wt_gitdir.to_str().unwrap())],
        );
        assert_dir_parity(
            &bare_wt,
            &r.cache,
            &[
                "-c",
                "extensions.worktreeConfig=true",
                "log",
                "-3",
                "--format=%H",
                "--author=Mapped",
            ],
            &[],
        );
        r.write_file(".mailmap", b"Mapped Zen <mapped@zengit.dev> ZenGit Test <test@zengit.dev>\n");
        for q in [
            &["-c", "core.bare=true", "log", "-3", "--format=%H", "--author=Mapped"][..],
            &["--bare", "--git-dir=.git", "log", "-3", "--format=%H", "--author=Mapped"],
            &["-c", "core.bare=true", "rev-parse", "--is-bare-repository"],
            &["--bare", "--git-dir=.git", "rev-parse", "--is-bare-repository"],
        ] {
            assert_dir_parity(&r.root, &r.cache, q, &[]);
        }
        let _ = fs::remove_file(r.root.join(".mailmap"));

        git_in_ok(&inner_bare, &["config", "extensions.worktreeConfig", "true"]);
        for q in [
            &["rev-parse", "--is-bare-repository"][..],
            &["rev-parse", "--is-inside-work-tree"],
            &["diff"],
        ] {
            assert_dir_parity(&bare_wt, &r.cache, q, &[]);
        }

        // 10. Round 10: included `[core] bare=false` vs repo `core.bare=true`, `GIT_CONFIG_COUNT`
        //     `core.bare=true` inside `.git`, and untracked `build/` + deep `a/b/c/d/e/.gitattributes`.
        assert_dir_parity(
            &r.root.join(".git"),
            &r.cache,
            &["rev-parse", "--is-bare-repository"],
            &[
                ("GIT_CONFIG_COUNT", "1"),
                ("GIT_CONFIG_KEY_0", "core.bare"),
                ("GIT_CONFIG_VALUE_0", "true"),
            ],
        );
        fs::write(r.root.join(".git/inc_bare"), b"[core]\n\tbare = false\n").unwrap();
        git_in_ok(&r.root, &["config", "core.bare", "true"]);
        git_in_ok(&r.root, &["config", "include.path", "inc_bare"]);
        for q in [
            &["rev-parse", "--show-toplevel"][..],
            &["rev-parse", "--is-inside-work-tree"],
            &["diff"],
        ] {
            assert_dir_parity(&r.root, &r.cache, q, &[]);
        }
        git_in_ok(&r.root, &["config", "--unset", "include.path"]);
        git_in_ok(&r.root, &["config", "core.bare", "false"]);
        let _ = fs::remove_file(r.root.join(".git/inc_bare"));

        r.write_file("build/b.txt", b"build_lower_tok\n");
        r.write_file("a/b/c/d/e/deep.txt", b"deep_lower_tok\n");
        r.commit_all("r10_build_and_deep");
        r.rebuild();
        git_in_ok(&r.root, &["config", "diff.astextplain.textconv", "tr a-z A-Z <"]);
        r.write_file("build/.gitattributes", b"*.txt diff=astextplain\n");
        r.par(&["log", "-1", "--format=%H", "-S", "BUILD_LOWER_TOK"]);
        let _ = fs::remove_file(r.root.join("build/.gitattributes"));
        r.write_file("a/b/c/d/e/.gitattributes", b"*.txt diff=astextplain\n");
        r.par(&["log", "-1", "--format=%H", "-S", "DEEP_LOWER_TOK"]);
        let _ = fs::remove_file(r.root.join("a/b/c/d/e/.gitattributes"));
        git_in_ok(&r.root, &["config", "--unset", "diff.astextplain.textconv"]);

        // 11. Round 11: historically committed then `git rm --cached`d `node_modules/pkg/a.txt`
        //     with untracked `node_modules/pkg/.gitattributes`, negative-pattern warnings inside
        //     tracked `node_modules/pkg/`, and symlinked nested `sub/.gitattributes`.
        r.write_file("node_modules/pkg/a.txt", b"nm_hist_lower_tok\n");
        r.commit_all("r11_nm_add");
        git_in_ok(&r.root, &["rm", "-rf", "--cached", "node_modules"]);
        git_in_ok(&r.root, &["commit", "-m", "r11_nm_rm_cached"]);
        r.rebuild();
        git_in_ok(&r.root, &["config", "diff.astextplain.textconv", "tr a-z A-Z <"]);
        r.write_file("node_modules/pkg/.gitattributes", b"*.txt diff=astextplain\n");
        for q in [
            &["log", "-2", "--format=%H", "-S", "NM_HIST_LOWER_TOK"][..],
            &["diff", "--stat", "HEAD~2", "HEAD~1", "-S", "NM_HIST_LOWER_TOK"],
        ] {
            r.par(q);
        }
        r.write_file("node_modules/pkg/.gitattributes", b"!badpat diff\n");
        for q in [
            &["log", "-2", "--format=%H", "-S", "nope_never_matches"][..],
            &["log", "-2", "--format=%H", "-p"],
        ] {
            r.par(q);
        }
        let _ = fs::remove_dir_all(r.root.join("node_modules"));
        #[cfg(unix)]
        {
            r.write_file("sub_sym/s.txt", b"sym_lower_tok\n");
            r.commit_all("r11_sym_base");
            r.rebuild();
            let ext_attr = r.cache.join("ext_gitattributes");
            fs::write(&ext_attr, b"*.txt diff=astextplain\n!negwarn diff\n").unwrap();
            std::os::unix::fs::symlink(&ext_attr, r.root.join("sub_sym/.gitattributes")).unwrap();
            for q in [
                &["log", "-1", "--format=%H", "-S", "SYM_LOWER_TOK"][..],
                &["log", "-1", "--format=%H", "-S", "nope_never_matches"],
                &["blame", "sub_sym/s.txt"],
            ] {
                r.par(q);
            }
            let _ = fs::remove_file(r.root.join("sub_sym/.gitattributes"));
            let _ = fs::remove_file(&ext_attr);

            // Round 12: dangling symlink `.gitattributes`, symlinked directory, global
            // `core.attributesFile` negative-pattern warnings on `diff -S` & `log -S`, `.odt`
            // `astextplain` extension, and true `diff.astextplain.textconv = astextplain` binary.
            std::os::unix::fs::symlink(
                "/nonexistent_zgit_attr_target",
                r.root.join("sub_sym/.gitattributes"),
            )
            .unwrap();
            for q in [
                &["log", "-1", "--format=%H", "-S", "nope_never_matches"][..],
                &["diff", "--stat", "HEAD~1", "HEAD", "-S", "nope_never_matches"],
            ] {
                r.par(q);
            }
            let _ = fs::remove_file(r.root.join("sub_sym/.gitattributes"));

            r.write_file("hist_dir/h.txt", b"hist_dir_lower_tok\n");
            r.commit_all("r12_hist_dir_add");
            git_in_ok(&r.root, &["rm", "-rf", "hist_dir"]);
            git_in_ok(&r.root, &["commit", "-m", "r12_hist_dir_rm"]);
            r.write_file("docs/spec.odt", b"odt_lower_tok\n");
            r.commit_all("r12_odt_add");
            r.rebuild();

            use std::os::unix::fs::PermissionsExt;
            let bin_dir = r.cache.join("astextplain_bin");
            fs::create_dir_all(&bin_dir).unwrap();
            let helper = bin_dir.join("astextplain");
            fs::write(&helper, b"#!/bin/sh\ntr a-z A-Z < \"$1\"\n").unwrap();
            fs::set_permissions(&helper, fs::Permissions::from_mode(0o755)).unwrap();
            let path_env =
                format!("{}:{}", bin_dir.display(), std::env::var("PATH").unwrap_or_default());
            git_in_ok(&r.root, &["config", "diff.astextplain.textconv", "astextplain"]);

            let real_dir = r.cache.join("real_hist_attr_dir");
            fs::create_dir_all(&real_dir).unwrap();
            fs::write(real_dir.join(".gitattributes"), b"*.txt diff=astextplain\n").unwrap();
            std::os::unix::fs::symlink(&real_dir, r.root.join("hist_dir")).unwrap();
            assert_dir_parity(
                &r.root,
                &r.cache,
                &["log", "-5", "--format=%H", "-S", "HIST_DIR_LOWER_TOK"],
                &[("PATH", &path_env)],
            );
            let _ = fs::remove_file(r.root.join("hist_dir"));
            let _ = fs::remove_dir_all(&real_dir);

            let global_attr = r.cache.join("global_gitattributes");
            fs::write(&global_attr, b"*.odt diff=astextplain\n!global_bad diff\n").unwrap();
            git_in_ok(&r.root, &["config", "core.attributesFile", global_attr.to_str().unwrap()]);
            for q in [
                &["log", "-3", "--format=%H", "-S", "ODT_LOWER_TOK"][..],
                &["log", "-3", "--format=%H", "-S", "nope_never_matches"],
                &["diff", "--stat", "HEAD~1", "HEAD", "-S", "nope_never_matches"],
            ] {
                assert_dir_parity(&r.root, &r.cache, q, &[("PATH", &path_env)]);
            }

            // Round 13: `:(optional)` + relative `core.attributesFile` from a subdirectory,
            // quoted invalid escape `"a\q b" text`, and `diff.renames=copies` `--name-only`.
            let rel_attr = r.root.join("rel_top_attrs");
            fs::write(&rel_attr, b"\"a\\q b\" text\n").unwrap();
            git_in_ok(&r.root, &["config", "core.attributesFile", "rel_top_attrs"]);
            git_in_ok(&r.root, &["config", "diff.renames", "copies"]);
            let subdir = r.root.join("docs");
            for q in [
                &["log", "-3", "--format=%H", "-S", "nope_never_matches"][..],
                &["diff", "--stat", "HEAD~1", "HEAD", "-S", "nope_never_matches"],
                &["diff", "--name-only", "HEAD~1", "HEAD"],
            ] {
                assert_dir_parity(&subdir, &r.cache, q, &[("PATH", &path_env)]);
            }
            git_in_ok(&r.root, &["config", "core.attributesFile", ":(optional)rel_top_attrs"]);
            assert_dir_parity(
                &subdir,
                &r.cache,
                &["diff", "--stat", "HEAD~1", "HEAD", "-S", "nope_never_matches"],
                &[("PATH", &path_env)],
            );
            git_in_ok(&r.root, &["config", "--unset", "diff.renames"]);
            git_in_ok(&r.root, &["config", "--unset", "core.attributesFile"]);
            let _ = fs::remove_file(&rel_attr);

            // Round 14: `:(optional)<missing>` fallback to `XDG_CONFIG_HOME/git/attributes`,
            // default `diff.renames=true` add+modify `diff/show --name-status` warning,
            // quoted nested `"[attr]foo"` macro warning, and relative `XDG_CONFIG_HOME` from subdir.
            let xdg_abs = r.cache.join("xdg_cfg");
            fs::create_dir_all(xdg_abs.join("git")).unwrap();
            fs::write(xdg_abs.join("git/attributes"), b"*.odt diff=astextplain\n*.c builtin_zzz\n")
                .unwrap();
            r.write_file("docs/spec.odt", b"odt_lower_tok\nodt_v2_tok\n");
            r.write_file("docs/added_r14.c", b"int r14 = 1;\n");
            r.commit_all("r14_add_plus_mod");
            r.rebuild();
            git_in_ok(&r.root, &["config", "diff.renames", "true"]);
            git_in_ok(&r.root, &["config", "core.attributesFile", ":(optional)does_not_exist_r14"]);
            for q in [
                &["log", "-2", "--format=%H", "-S", "ODT_V2_TOK"][..],
                &["diff", "--name-status", "HEAD~1", "HEAD"],
                &["diff", "--name-only", "HEAD~1", "HEAD"],
                &["show", "--name-status", "--format=%s", "HEAD"],
            ] {
                assert_dir_parity(
                    &r.root,
                    &r.cache,
                    q,
                    &[("PATH", &path_env), ("XDG_CONFIG_HOME", xdg_abs.to_str().unwrap())],
                );
            }
            git_in_ok(&r.root, &["config", "--unset", "core.attributesFile"]);

            r.write_file("docs/.gitattributes", b"\"[attr]foo\" text\n");
            for q in [
                &["diff", "--name-status", "HEAD~1", "HEAD"][..],
                &["log", "-2", "--format=%H", "-S", "nope_never_matches"],
            ] {
                assert_dir_parity(&r.root, &r.cache, q, &[("PATH", &path_env)]);
            }
            let _ = fs::remove_file(r.root.join("docs/.gitattributes"));

            fs::create_dir_all(r.root.join("rel_xdg/git")).unwrap();
            fs::write(
                r.root.join("rel_xdg/git/attributes"),
                b"*.odt diff=astextplain\n!rel_xdg_bad diff\n",
            )
            .unwrap();
            assert_dir_parity(
                &subdir,
                &r.cache,
                &["log", "-2", "--format=%H", "-S", "ODT_V2_TOK"],
                &[("PATH", &path_env), ("XDG_CONFIG_HOME", "rel_xdg")],
            );
            let _ = fs::remove_dir_all(r.root.join("rel_xdg"));

            // Round 15: octal `core.abbrev=010`, `includeIf` doubled-slash patterns (`~///`, `.///`),
            // and relative `GIT_CONFIG_GLOBAL` with `-C`.
            assert_dir_parity(
                &r.root,
                &r.cache,
                &["-c", "core.abbrev=010", "rev-parse", "--short", "HEAD"],
                &[],
            );
            let bad_inc = r.cache.join("bad_abbrev_inc.cfg");
            fs::write(&bad_inc, b"[core]\n\tabbrev = 19\n").unwrap();
            git_in_ok(
                &r.root,
                &["config", "includeIf.gitdir:~///.path", bad_inc.to_str().unwrap()],
            );
            git_in_ok(
                &r.root,
                &["config", "includeIf.gitdir:.///.path", bad_inc.to_str().unwrap()],
            );
            assert_dir_parity(&r.root, &r.cache, &["rev-parse", "--short", "HEAD"], &[]);
            git_in_ok(&r.root, &["config", "--unset", "includeIf.gitdir:~///.path"]);
            git_in_ok(&r.root, &["config", "--unset", "includeIf.gitdir:.///.path"]);
            let _ = fs::remove_file(&bad_inc);

            fs::write(r.root.join("rel_global.cfg"), b"[core]\n\tabbrev = 17\n").unwrap();
            assert_dir_parity(
                &r.cache,
                &r.cache,
                &["-C", r.root.to_str().unwrap(), "rev-parse", "--short", "HEAD"],
                &[("GIT_CONFIG_GLOBAL", "rel_global.cfg")],
            );
            let _ = fs::remove_file(r.root.join("rel_global.cfg"));

            // Round 16: symlinked `$PWD` with `includeIf.gitdir:`, trailing-space numeric config,
            // strict `core.whitespace`/`diff.wsErrorHighlight`/`diff.dirstat`/`color.*` attribute
            // case sensitivity, and `index`/`pack`/`fetch` boolean config validation.
            #[cfg(unix)]
            {
                let sym_parent = r.cache.join("sym_work");
                fs::create_dir_all(&sym_parent).unwrap();
                let sym_repo = sym_parent.join("proj");
                std::os::unix::fs::symlink(&r.root, &sym_repo).unwrap();
                let sym_inc = r.cache.join("sym_abbrev_inc.cfg");
                fs::write(&sym_inc, b"[core]\n\tabbrev = 19\n").unwrap();
                let cond_key = format!("includeIf.gitdir:{}/.path", sym_parent.display());
                git_in_ok(&r.root, &["config", &cond_key, sym_inc.to_str().unwrap()]);
                assert_dir_parity(
                    &sym_repo,
                    &r.cache,
                    &["rev-parse", "--short", "HEAD"],
                    &[("PWD", sym_repo.to_str().unwrap())],
                );
                assert_dir_parity(
                    &sym_repo,
                    &r.cache,
                    &["log", "-1", "--oneline"],
                    &[("PWD", sym_repo.to_str().unwrap())],
                );
                assert_dir_parity(
                    &sym_repo,
                    &r.cache,
                    &["-C", ".", "rev-parse", "--short", "HEAD"],
                    &[("PWD", sym_repo.to_str().unwrap())],
                );
                assert_dir_parity(
                    &sym_repo,
                    &r.cache,
                    &["-C", "src", "rev-parse", "--short", "HEAD"],
                    &[("PWD", sym_repo.to_str().unwrap())],
                );
                assert_dir_parity(
                    &sym_repo,
                    &r.cache,
                    &["-C", "src", "log", "-1", "--oneline"],
                    &[("PWD", sym_repo.to_str().unwrap())],
                );
                git_in_ok(&r.root, &["config", "--unset", &cond_key]);
                let _ = fs::remove_file(&sym_inc);
                let _ = fs::remove_dir_all(&sym_parent);

                // Nested repo with legacy dangling symlink `HEAD` -> `refs/heads/unborn` must not
                // climb to the outer parent repository.
                let nested = r.root.join("nested_sym_head");
                fs::create_dir_all(&nested).unwrap();
                git_in_ok(&nested, &["init", "-q"]);
                let nested_head = nested.join(".git/HEAD");
                let _ = fs::remove_file(&nested_head);
                std::os::unix::fs::symlink("refs/heads/unborn", &nested_head).unwrap();
                assert_dir_parity(&nested, &r.cache, &["rev-parse", "HEAD"], &[]);
                assert_dir_parity(&nested, &r.cache, &["log", "-1"], &[]);
                let _ = fs::remove_dir_all(&nested);
            }
            for bad_spec in [
                "core.abbrev=12 ",
                "core.whitespace=tabwidth=64",
                "core.whitespace=tabwidth=0x10",
                "core.whitespace=tab-in,indent",
                "diff.wsErrorHighlight=-old",
                "diff.wsErrorHighlight=old,,new",
                "diff.dirstat= lines",
                "color.diff.meta=BOLD",
                "color.diff.meta=RED",
                "index.sparse=bogus",
                "index.skipHash=bogus",
                "pack.useSparse=bogus",
                "pack.readReverseIndex=bogus",
                "fetch.writeCommitGraph=bogus",
                "gc.writeCommitGraph=bogus",
                "pack.useBitmapBoundaryTraversal=bogus",
                "pack.usePathWalk=bogus",
                "fetch.negotiationAlgorithm=bogus",
                "format.filenameMaxLength=bogus",
                "format.encodeEmailHeaders=bogus",
                "format.subjectPrefix",
                "grep.lineNumber=bogus",
                "grep.fullName=bogus",
                "diff.wordRegex",
                "diff.drv.funcname",
                "diff.drv.algorithm",
                "diff.drv.trustExitCode=bogus",
                "diff.color=bogus",
                "diff.color.meta=bogus",
                "diff.color.meta",
            ] {
                assert_dir_parity(&r.root, &r.cache, &["-c", bad_spec, "log", "-1"], &[]);
            }
            assert_dir_parity(&r.root, &r.cache, &["-c", "index.threads=bogus", "ls-files"], &[]);
            assert_dir_parity(
                &r.root,
                &r.cache,
                &["-c", "tag.gpgSign=bogus", "tag", "--contains", "HEAD"],
                &[],
            );
            assert_dir_parity(
                &r.root,
                &r.cache,
                &["-c", "submodule.propagateBranches=bogus", "branch", "--contains", "HEAD"],
                &[],
            );

            // Round 19–20: `--pathspec-from-file=-` and `git grep -e -- -f-` with piped stdin must
            // preserve piped input (and never enter stdin-nulling singleflight).
            {
                use std::io::Write as _;
                let run_with_stdin = |bin: std::path::PathBuf, args: &[&str], input: &[u8]| {
                    let mut child = Command::new(bin)
                        .current_dir(&r.root)
                        .env("ZGIT_CACHE_DIR", &r.cache)
                        .env("ZGIT_NO_STATS", "1")
                        .env("ZGIT_NO_UPDATE_CHECK", "1")
                        .args(args)
                        .stdin(Stdio::piped())
                        .stdout(Stdio::piped())
                        .stderr(Stdio::piped())
                        .spawn()
                        .unwrap();
                    if let Err(e) = child.stdin.take().unwrap().write_all(input) {
                        assert_eq!(e.kind(), std::io::ErrorKind::BrokenPipe);
                    }
                    child.wait_with_output().unwrap()
                };
                for (args, input) in [
                    (
                        &["diff", "--name-only", "--pathspec-from-file=-", "HEAD~3", "HEAD"][..],
                        &b"src/sub/lib.rs\n"[..],
                    ),
                    (
                        &["status", "--short", "--pathspec-from-file=-"][..],
                        &b"src/sub/lib.rs\n"[..],
                    ),
                    (&["grep", "-e", "--", "-f-", "HEAD"][..], &b"fn\n"[..]),
                ] {
                    let g_out = run_with_stdin(stock_git(), args, input);
                    let z_out = run_with_stdin(zgit_bin(), args, input);
                    assert_eq!(g_out.status.code(), z_out.status.code(), "{args:?}");
                    assert_eq!(g_out.stdout, z_out.stdout, "{args:?}");
                    assert_eq!(g_out.stderr, z_out.stderr, "{args:?}");
                }
            }

            // Round 22: nested `refs/...` ambiguity warnings (`refs/heads/x` +
            // `refs/heads/refs/heads/x`), `~/C:...` tilde paths, and deep (`>= 248`-char)
            // ceiling / `--is-inside-git-dir` parity.
            git_in_ok(&r.root, &["update-ref", "refs/heads/ambig_probe", "HEAD"]);
            git_in_ok(&r.root, &["update-ref", "refs/heads/refs/heads/ambig_probe", "HEAD~1"]);
            for args in [
                &["rev-parse", "refs/heads/ambig_probe"][..],
                &["show", "--no-patch", "--oneline", "refs/heads/ambig_probe"][..],
                &["log", "-n", "1", "--oneline", "refs/heads/ambig_probe"][..],
                &["cat-file", "-t", "refs/heads/ambig_probe"][..],
                &["rev-list", "--count", "refs/heads/ambig_probe"][..],
            ] {
                assert_dir_parity(&r.root, &r.cache, args, &[]);
            }
            git_in_ok(&r.root, &["update-ref", "-d", "refs/heads/refs/heads/ambig_probe"]);
            git_in_ok(&r.root, &["update-ref", "-d", "refs/heads/ambig_probe"]);

            assert_dir_parity(
                &r.root,
                &r.cache,
                &["-c", "include.path=~/C:zgit_nonexistent_cfg", "rev-parse", "HEAD"],
                &[],
            );
            assert_dir_parity(
                &r.root,
                &r.cache,
                &[
                    "-c",
                    "core.attributesfile=~/C:zgit_nonexistent_attr",
                    "log",
                    "-n",
                    "1",
                    "-S",
                    "fn",
                ],
                &[],
            );
            {
                let seg = "d".repeat(56);
                let ceil_sub = r.root.join("ceil_sub");
                let deep_wt = ceil_sub.join(&seg).join(&seg).join(&seg).join(&seg).join(&seg);
                if fs::create_dir_all(&deep_wt).is_ok()
                    && let (Some(ceil_str), Some(deep_wt_str)) =
                        (ceil_sub.to_str(), deep_wt.to_str())
                {
                    assert_dir_parity(
                        &r.root,
                        &r.cache,
                        &["-C", deep_wt_str, "rev-parse", "HEAD"],
                        &[("GIT_CEILING_DIRECTORIES", ceil_str)],
                    );
                    assert_dir_parity(
                        &r.root,
                        &r.cache,
                        &["-C", deep_wt_str, "rev-parse", "--is-inside-work-tree"],
                        &[("GIT_CEILING_DIRECTORIES", ceil_str)],
                    );
                }
                let _ = fs::remove_dir_all(&ceil_sub);

                let git_sub = r.root.join(".git").join("zgit_deep_probe");
                let deep_gd = git_sub.join(&seg).join(&seg).join(&seg).join(&seg).join(&seg);
                if fs::create_dir_all(&deep_gd).is_ok()
                    && let Some(deep_gd_str) = deep_gd.to_str()
                {
                    assert_dir_parity(
                        &r.root,
                        &r.cache,
                        &[
                            "-C",
                            deep_gd_str,
                            "rev-parse",
                            "--is-inside-git-dir",
                            "--is-inside-work-tree",
                        ],
                        &[],
                    );
                }
                let _ = fs::remove_dir_all(&git_sub);
            }

            // Round 23: missing 40-hex OID colliding with a same-named branch, symlink-backed
            // loose refs, and `tag`/`branch`/`for-each-ref` `--merged`/`--contains` followed by `--`.
            {
                let hex40 = "1234567890123456789012345678901234567890";
                git_in_ok(&r.root, &["update-ref", &format!("refs/heads/{hex40}"), "HEAD"]);
                for args in [
                    &["rev-parse", hex40][..],
                    &["cat-file", "-e", hex40][..],
                    &["cat-file", "-t", hex40][..],
                    &["log", "-n", "1", "--oneline", hex40][..],
                ] {
                    assert_dir_parity(&r.root, &r.cache, args, &[]);
                }
                git_in_ok(&r.root, &["update-ref", "-d", &format!("refs/heads/{hex40}")]);
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::symlink;
                git_in_ok(&r.root, &["update-ref", "refs/heads/sym_probe", "HEAD~1"]);
                git_in_ok(&r.root, &["pack-refs", "--all"]);
                let sym_p = r.root.join(".git/refs/heads/sym_probe");
                let _ = fs::remove_file(&sym_p);
                symlink("refs/heads/main", &sym_p).unwrap();
                for args in [
                    &["show-ref", "--verify", "-q", "refs/heads/sym_probe"][..],
                    &["show-ref", "--verify", "refs/heads/sym_probe"][..],
                    &["rev-parse", "sym_probe"][..],
                    &["for-each-ref", "--format=%(refname) %(objectname)", "refs/heads/"][..],
                ] {
                    assert_dir_parity(&r.root, &r.cache, args, &[]);
                }
                let _ = fs::remove_file(&sym_p);
                git_in_ok(&r.root, &["update-ref", "-d", "refs/heads/sym_probe"]);
            }
            for args in [
                &["tag", "--merged", "--"][..],
                &["tag", "--no-merged", "--"][..],
                &["tag", "--contains", "--"][..],
                &["tag", "--no-contains", "--"][..],
                &["branch", "--merged", "--"][..],
                &["branch", "--contains", "--"][..],
                &["for-each-ref", "--format=%(refname)", "--merged", "--", "refs/heads/"][..],
                &["for-each-ref", "--format=%(refname)", "--contains", "--", "refs/heads/"][..],
            ] {
                assert_dir_parity(&r.root, &r.cache, args, &[]);
            }

            // Round 24: refs pointing at a deleted loose commit still present in `.zgidx`
            // must defer to stock `git` across `merge-base`, `tag/branch --contains`, and `log --all`.
            {
                let tree_hex = String::from_utf8(
                    Command::new(stock_git())
                        .current_dir(&r.root)
                        .args(["rev-parse", "HEAD^{tree}"])
                        .output()
                        .unwrap()
                        .stdout,
                )
                .unwrap();
                let head_hex = String::from_utf8(
                    Command::new(stock_git())
                        .current_dir(&r.root)
                        .args(["rev-parse", "HEAD"])
                        .output()
                        .unwrap()
                        .stdout,
                )
                .unwrap();
                let ghost_hex = String::from_utf8(
                    Command::new(stock_git())
                        .current_dir(&r.root)
                        .args([
                            "commit-tree",
                            tree_hex.trim(),
                            "-p",
                            head_hex.trim(),
                            "-m",
                            "ephemeral loose commit",
                        ])
                        .output()
                        .unwrap()
                        .stdout,
                )
                .unwrap();
                let ghost = ghost_hex.trim();
                git_in_ok(&r.root, &["update-ref", "refs/heads/ghost_br", ghost]);
                git_in_ok(&r.root, &["update-ref", "refs/tags/ghost_tag", ghost]);
                let _ = Command::new(zgit_bin())
                    .current_dir(&r.root)
                    .env("ZGIT_CACHE_DIR", &r.cache)
                    .env("ZGIT_NO_STATS", "1")
                    .env("ZGIT_NO_UPDATE_CHECK", "1")
                    .args(["--rebuild-index"])
                    .output()
                    .unwrap();
                let loose_p = r.root.join(".git/objects").join(&ghost[..2]).join(&ghost[2..]);
                #[cfg(unix)]
                if let Ok(m) = fs::metadata(&loose_p) {
                    use std::os::unix::fs::PermissionsExt;
                    let mut perms = m.permissions();
                    perms.set_mode(0o644);
                    let _ = fs::set_permissions(&loose_p, perms);
                }
                fs::remove_file(&loose_p).unwrap();
                for args in [
                    &["merge-base", "ghost_br", "main"][..],
                    &["tag", "--contains", "HEAD~1"][..],
                    &["branch", "--contains", "HEAD~1"][..],
                    &["log", "-n", "1", "--oneline", "--all"][..],
                ] {
                    assert_dir_parity(&r.root, &r.cache, args, &[]);
                }
                fs::write(r.root.join(".git/HEAD"), format!("{ghost}\n")).unwrap();
                for args in [
                    &["rev-list", "--count", "HEAD"][..],
                    &["log", "-n", "1", "--oneline", "-S", "fn"][..],
                    &["last-modified", "--", "src/sub/lib.rs"][..],
                ] {
                    assert_dir_parity(&r.root, &r.cache, args, &[]);
                }
                git_in_ok(&r.root, &["symbolic-ref", "HEAD", "refs/heads/main"]);
                git_in_ok(&r.root, &["update-ref", "-d", "refs/heads/ghost_br"]);
                git_in_ok(&r.root, &["update-ref", "-d", "refs/tags/ghost_tag"]);

                git_in_ok(
                    &r.root,
                    &["tag", "-a", "-m", "ephemeral annotated", "ghost_ann", "HEAD"],
                );
                let ann_hex = String::from_utf8(
                    Command::new(stock_git())
                        .current_dir(&r.root)
                        .args(["rev-parse", "refs/tags/ghost_ann"])
                        .output()
                        .unwrap()
                        .stdout,
                )
                .unwrap();
                let ann = ann_hex.trim();
                git_in_ok(&r.root, &["pack-refs", "--all"]);
                let ann_p = r.root.join(".git/objects").join(&ann[..2]).join(&ann[2..]);
                #[cfg(unix)]
                if let Ok(m) = fs::metadata(&ann_p) {
                    use std::os::unix::fs::PermissionsExt;
                    let mut perms = m.permissions();
                    perms.set_mode(0o644);
                    let _ = fs::set_permissions(&ann_p, perms);
                }
                fs::remove_file(&ann_p).unwrap();
                for args in [
                    &["rev-list", "--count", "--tags"][..],
                    &["rev-list", "--count", "--all"][..],
                    &["log", "-n", "1", "--oneline", "--tags", "-S", "fn"][..],
                ] {
                    assert_dir_parity(&r.root, &r.cache, args, &[]);
                }
                git_in_ok(&r.root, &["update-ref", "-d", "refs/tags/ghost_ann"]);
                let _ = Command::new(zgit_bin())
                    .current_dir(&r.root)
                    .env("ZGIT_CACHE_DIR", &r.cache)
                    .env("ZGIT_NO_STATS", "1")
                    .env("ZGIT_NO_UPDATE_CHECK", "1")
                    .args(["--rebuild-index"])
                    .output()
                    .unwrap();
            }

            // Round 27: `A..B -- <file>` merge simplification when `p0` is a deeper ancestor of `A`
            // (not `A` itself) and both parents are TREESAME on `<file>`.
            {
                let sub_r = TempRepo::new("r27_treesame_anc_merge");
                let fi = "\
commit refs/heads/main
mark :1
committer T <t@e> 1700000100 +0000
data 2
B
M 100644 inline f.txt
data 5
base

commit refs/heads/release
mark :2
committer T <t@e> 1700000200 +0000
data 2
X
from :1
M 100644 inline other.txt
data 3
x1

commit refs/heads/release
mark :3
committer T <t@e> 1700000300 +0000
data 2
N
from :2
M 100644 inline other.txt
data 3
x2

commit refs/heads/side
mark :4
committer T <t@e> 1700000400 +0000
data 3
S1
from :1
M 100644 inline f.txt
data 7
NEEDLE

commit refs/heads/side
mark :5
committer T <t@e> 1700000500 +0000
data 3
S2
from :4
M 100644 inline f.txt
data 5
base

commit refs/heads/main
mark :6
committer T <t@e> 1700000600 +0000
data 2
M
from :1
merge :5
M 100644 inline f.txt
data 5
base

";
                let mut child = Command::new(stock_git())
                    .current_dir(&sub_r.root)
                    .args(["fast-import", "--quiet"])
                    .stdin(Stdio::piped())
                    .spawn()
                    .unwrap();
                {
                    use std::io::Write as _;
                    child.stdin.take().unwrap().write_all(fi.as_bytes()).unwrap();
                }
                assert!(child.wait().unwrap().success());
                git_in_ok(&sub_r.root, &["checkout", "-f", "main"]);
                let _ = Command::new(zgit_bin())
                    .current_dir(&sub_r.root)
                    .env("ZGIT_CACHE_DIR", &sub_r.cache)
                    .env("ZGIT_NO_STATS", "1")
                    .env("ZGIT_NO_UPDATE_CHECK", "1")
                    .args(["--rebuild-index"])
                    .output()
                    .unwrap();
                for args in [
                    &["log", "--format=%s", "release..main", "--", "f.txt"][..],
                    &["log", "--format=%s", "-S", "NEEDLE", "release..main", "--", "f.txt"][..],
                ] {
                    assert_dir_parity(&sub_r.root, &sub_r.cache, args, &[]);
                }

                // Round 29: two post-`--` paths with zero revisions can trigger Git's implicit
                // `--no-index` diff when a path escapes the worktree (directly or via symlink).
                let ext_dir = sub_r.cache.join("r29_outside_diff");
                fs::create_dir_all(&ext_dir).unwrap();
                let ext_a = ext_dir.join("a.txt");
                let ext_b = ext_dir.join("b.txt");
                fs::write(&ext_a, "v1\n").unwrap();
                fs::write(&ext_b, "v2\n").unwrap();
                let (sa, sb) = (ext_a.to_str().unwrap(), ext_b.to_str().unwrap());
                assert_dir_parity(&sub_r.root, &sub_r.cache, &["diff", "--", sa, sb], &[]);
                fs::write(&ext_a, "v3\n").unwrap();
                assert_dir_parity(&sub_r.root, &sub_r.cache, &["diff", "--", sa, sb], &[]);
                #[cfg(unix)]
                {
                    std::os::unix::fs::symlink(&ext_dir, sub_r.root.join("ext_link")).unwrap();
                    assert_dir_parity(
                        &sub_r.root,
                        &sub_r.cache,
                        &["diff", "--", "ext_link/a.txt", "f.txt"],
                        &[],
                    );
                }

                // Round 30: `column.{ui,tag}` layout words (`column`/`row`/`plain`, invalid
                // `nocolumn`) in `.git/config`, plus >=2100 numeric date bounds falling back to
                // Git's approxidate ("now") instead of pruning future-dated commits.
                git_in_ok(&sub_r.root, &["tag", "t_alpha"]);
                git_in_ok(&sub_r.root, &["tag", "t_beta"]);
                let cfg_path = sub_r.root.join(".git/config");
                let orig_cfg = fs::read(&cfg_path).unwrap();
                for snippet in [
                    "[column]\n\tui = column\n",
                    "[column]\n\tui = never\n\ttag = row\n",
                    "[column]\n\tui = always,plain\n",
                    "[column]\n\tui = nocolumn\n",
                    "[column]\n\ttag = \"never\\tplain\"\n",
                ] {
                    let mut buf = orig_cfg.clone();
                    buf.extend_from_slice(snippet.as_bytes());
                    fs::write(&cfg_path, &buf).unwrap();
                    assert_dir_parity(
                        &sub_r.root,
                        &sub_r.cache,
                        &["tag", "--contains", "HEAD"],
                        &[],
                    );
                }
                fs::write(&cfg_path, &orig_cfg).unwrap();

                fs::write(sub_r.root.join("f.txt"), "future2050\n").unwrap();
                git_in_ok(&sub_r.root, &["add", "f.txt"]);
                let st = Command::new(stock_git())
                    .current_dir(&sub_r.root)
                    .env("GIT_AUTHOR_DATE", "2524608000 +0000")
                    .env("GIT_COMMITTER_DATE", "2524608000 +0000")
                    .args([
                        "-c",
                        "user.name=T",
                        "-c",
                        "user.email=t@e",
                        "commit",
                        "-q",
                        "-m",
                        "Y2050",
                    ])
                    .status()
                    .unwrap();
                assert!(st.success());
                let _ = Command::new(zgit_bin())
                    .current_dir(&sub_r.root)
                    .env("ZGIT_CACHE_DIR", &sub_r.cache)
                    .env("ZGIT_NO_STATS", "1")
                    .env("ZGIT_NO_UPDATE_CHECK", "1")
                    .args(["--rebuild-index"])
                    .output()
                    .unwrap();
                for args in [
                    &["log", "--format=%s", "--since=202401011200"][..],
                    &["log", "--format=%s", "--until=9999999999"][..],
                    &["log", "--format=%s", "--since=@9999999999"][..],
                    &["grep", "ABSENT_TOKEN_99999", "HEAD", "HEAD~1", "-n"][..],
                    &["grep", "HEAD", "-e", "ABSENT_TOKEN_99999"][..],
                ] {
                    assert_dir_parity(&sub_r.root, &sub_r.cache, args, &[]);
                }
                assert_dir_parity(
                    &sub_r.root,
                    &sub_r.cache,
                    &["status", "--short"],
                    &[("ZGIT_PIPE_STALL_SECS", "9223372036854775807")],
                );

                // Round 32: `[core "sub"] repositoryformatversion = 1` must not mask a v0 repo
                // carrying `[extensions] noop`.
                {
                    let mut buf = orig_cfg.clone();
                    buf.extend_from_slice(
                        b"[core \"sub\"]\n\trepositoryformatversion = 1\n[extensions]\n\tnoop = true\n",
                    );
                    fs::write(&cfg_path, &buf).unwrap();
                    assert_dir_parity(&sub_r.root, &sub_r.cache, &["rev-parse", "HEAD"], &[]);
                    fs::write(&cfg_path, &orig_cfg).unwrap();
                }

                // Round 32 (Unix): singleflight leader must terminate promptly on `SIGTERM` even
                // when stdout is a full, un-read pipe (`f_out` blocked in kernel `write(1)`), and
                // `--audit-agents --fix` prefers Homebrew `opt/zengit/bin/zgit` over `Cellar` while
                // repairing a dangling `zgit` symlink.
                #[cfg(unix)]
                {
                    fs::write(
                        sub_r.root.join("big.txt"),
                        "line_of_diff_payload_0123456789\n".repeat(16_384),
                    )
                    .unwrap();
                    git_in_ok(&sub_r.root, &["add", "big.txt"]);
                    fs::write(
                        sub_r.root.join("big.txt"),
                        "changed_diff_payload_9876543210\n".repeat(16_384),
                    )
                    .unwrap();
                    let mut sf_child = Command::new(zgit_bin())
                        .current_dir(&sub_r.root)
                        .env("ZGIT_CACHE_DIR", &sub_r.cache)
                        .env("ZGIT_NO_STATS", "1")
                        .env("ZGIT_NO_UPDATE_CHECK", "1")
                        .args(["diff"])
                        .stdin(Stdio::null())
                        .stdout(Stdio::piped())
                        .stderr(Stdio::piped())
                        .spawn()
                        .unwrap();
                    std::thread::sleep(std::time::Duration::from_millis(120));
                    unsafe { libc::kill(sf_child.id() as libc::pid_t, libc::SIGTERM) };
                    let t0 = std::time::Instant::now();
                    let st = loop {
                        if let Some(s) = sf_child.try_wait().unwrap() {
                            break s;
                        }
                        assert!(
                            t0.elapsed() < std::time::Duration::from_secs(5),
                            "singleflight leader hung on SIGTERM with full stdout pipe"
                        );
                        std::thread::sleep(std::time::Duration::from_millis(20));
                    };
                    use std::os::unix::process::ExitStatusExt;
                    assert!(st.signal() == Some(libc::SIGTERM) || st.code() == Some(143));
                    git_in_ok(&sub_r.root, &["reset", "-q", "HEAD"]);
                    let _ = fs::remove_file(sub_r.root.join("big.txt"));

                    let hb_root = sub_r.cache.join("r32_homebrew");
                    let cellar_pkg = hb_root.join("Cellar/zengit/0.1.6");
                    let cellar_bin = cellar_pkg.join("bin");
                    let opt_dir = hb_root.join("opt");
                    let install_dir = hb_root.join("local_bin");
                    fs::create_dir_all(&cellar_bin).unwrap();
                    fs::create_dir_all(&opt_dir).unwrap();
                    fs::create_dir_all(&install_dir).unwrap();
                    let cellar_zgit = cellar_bin.join("zgit");
                    fs::copy(zgit_bin(), &cellar_zgit).unwrap();
                    let opt_pkg = opt_dir.join("zengit");
                    std::os::unix::fs::symlink("../Cellar/zengit/0.1.6", &opt_pkg).unwrap();
                    let opt_zgit = opt_pkg.join("bin/zgit");
                    std::os::unix::fs::symlink(
                        hb_root.join("Cellar/zengit/0.1.5/bin/zgit"),
                        install_dir.join("zgit"),
                    )
                    .unwrap();
                    let fix_out = Command::new(&cellar_zgit)
                        .env("ZGIT_INSTALL_DIR", &install_dir)
                        .env("ZGIT_NO_STATS", "1")
                        .env("ZGIT_NO_UPDATE_CHECK", "1")
                        .args(["--audit-agents", "--fix"])
                        .output()
                        .unwrap();
                    assert!(fix_out.status.success());
                    assert_eq!(
                        fs::canonicalize(fs::read_link(install_dir.join("git")).unwrap()).unwrap(),
                        fs::canonicalize(&opt_zgit).unwrap()
                    );
                    assert_eq!(
                        fs::read_link(install_dir.join("git")).unwrap(),
                        fs::canonicalize(&hb_root).unwrap().join("opt/zengit/bin/zgit")
                    );
                    assert!(install_dir.join("zgit").exists());
                }

                // Round 32/33: `log -1` must fail when a walked parent commit object is truncated
                // or missing, and `show -s` must fail when a root tree object is truncated.
                {
                    let miss_r = TempRepo::new("r32_missing_parent_log1");
                    fs::write(miss_r.root.join("a.txt"), "1\n").unwrap();
                    git_in_ok(&miss_r.root, &["add", "a.txt"]);
                    git_in_ok(&miss_r.root, &["commit", "-q", "-m", "p0"]);
                    let p0_hex = String::from_utf8(
                        Command::new(stock_git())
                            .current_dir(&miss_r.root)
                            .args(["rev-parse", "HEAD"])
                            .output()
                            .unwrap()
                            .stdout,
                    )
                    .unwrap();
                    let p0 = p0_hex.trim();
                    fs::write(miss_r.root.join("a.txt"), "2\n").unwrap();
                    git_in_ok(&miss_r.root, &["add", "a.txt"]);
                    git_in_ok(&miss_r.root, &["commit", "-q", "-m", "tip"]);
                    let tree_hex = String::from_utf8(
                        Command::new(stock_git())
                            .current_dir(&miss_r.root)
                            .args(["rev-parse", "HEAD^{tree}"])
                            .output()
                            .unwrap()
                            .stdout,
                    )
                    .unwrap();
                    let tip_tree = tree_hex.trim();
                    let obj_p = miss_r.root.join(".git/objects").join(&p0[..2]).join(&p0[2..]);
                    #[cfg(unix)]
                    if let Ok(m) = fs::metadata(&obj_p) {
                        use std::os::unix::fs::PermissionsExt;
                        let mut perms = m.permissions();
                        perms.set_mode(0o644);
                        let _ = fs::set_permissions(&obj_p, perms);
                    }
                    let orig_p0 = fs::read(&obj_p).unwrap();
                    fs::write(&obj_p, &orig_p0[..orig_p0.len() - 6]).unwrap();
                    assert_dir_parity(
                        &miss_r.root,
                        &miss_r.cache,
                        &["log", "-1", "--format=%H"],
                        &[],
                    );
                    fs::remove_file(&obj_p).unwrap();
                    assert_dir_parity(
                        &miss_r.root,
                        &miss_r.cache,
                        &["log", "-1", "--format=%H"],
                        &[],
                    );
                    fs::write(&obj_p, &orig_p0).unwrap();

                    let tree_p =
                        miss_r.root.join(".git/objects").join(&tip_tree[..2]).join(&tip_tree[2..]);
                    #[cfg(unix)]
                    if let Ok(m) = fs::metadata(&tree_p) {
                        use std::os::unix::fs::PermissionsExt;
                        let mut perms = m.permissions();
                        perms.set_mode(0o644);
                        let _ = fs::set_permissions(&tree_p, perms);
                    }
                    let orig_tree = fs::read(&tree_p).unwrap();
                    fs::write(&tree_p, &orig_tree[..orig_tree.len() - 6]).unwrap();
                    assert_dir_parity(
                        &miss_r.root,
                        &miss_r.cache,
                        &["show", "-s", "--format=%H"],
                        &[],
                    );
                    fs::write(&tree_p, &orig_tree).unwrap();

                    // Round 34: corrupt `.git/shallow` on `rev-parse --is-shallow-repository` and
                    // literally crafted empty-filename tree entries on `ls-tree` / `show -s`.
                    let shallow_p = miss_r.root.join(".git/shallow");
                    fs::write(&shallow_p, b"not-an-oid\n").unwrap();
                    assert_dir_parity(
                        &miss_r.root,
                        &miss_r.cache,
                        &["rev-parse", "--is-shallow-repository"],
                        &[],
                    );
                    fs::remove_file(&shallow_p).unwrap();

                    let mut bad_tree_raw = b"100644 \0".to_vec();
                    for i in 0..20 {
                        bad_tree_raw.push(u8::from_str_radix(&p0[i * 2..i * 2 + 2], 16).unwrap());
                    }
                    let mut ho = Command::new(stock_git())
                        .current_dir(&miss_r.root)
                        .args(["hash-object", "-t", "tree", "-w", "--literally", "--stdin"])
                        .stdin(Stdio::piped())
                        .stdout(Stdio::piped())
                        .spawn()
                        .unwrap();
                    {
                        use std::io::Write as _;
                        ho.stdin.take().unwrap().write_all(&bad_tree_raw).unwrap();
                    }
                    let bad_tree_hex =
                        String::from_utf8(ho.wait_with_output().unwrap().stdout).unwrap();
                    let bad_tree = bad_tree_hex.trim();
                    let mut ct = Command::new(stock_git())
                        .current_dir(&miss_r.root)
                        .args(["commit-tree", bad_tree])
                        .stdin(Stdio::piped())
                        .stdout(Stdio::piped())
                        .spawn()
                        .unwrap();
                    {
                        use std::io::Write as _;
                        ct.stdin.take().unwrap().write_all(b"badtree\n").unwrap();
                    }
                    let bad_c_hex =
                        String::from_utf8(ct.wait_with_output().unwrap().stdout).unwrap();
                    let bad_c = bad_c_hex.trim();
                    assert_dir_parity(&miss_r.root, &miss_r.cache, &["ls-tree", bad_tree], &[]);
                    assert_dir_parity(
                        &miss_r.root,
                        &miss_r.cache,
                        &["show", "-s", "--format=%H", bad_c],
                        &[],
                    );

                    // Round 35 + 37: `scripts/install.sh` strict SemVer `ZGIT_VERSION` validation + bootstrap dry-run.
                    #[cfg(unix)]
                    {
                        let install_sh = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                            .join("scripts/install.sh");
                        for bad_ver in [
                            "v",
                            ".",
                            "0.1..2",
                            "0.1.0-a..b",
                            "0.1.0-a.",
                            "0.1.0-.",
                            "0.1.0+.",
                            "../0.1.0",
                            "bogus",
                        ] {
                            let st = Command::new("bash")
                                .arg(&install_sh)
                                .arg("--dry-run")
                                .env("ZGIT_VERSION", bad_ver)
                                .stdout(Stdio::null())
                                .stderr(Stdio::null())
                                .status()
                                .unwrap();
                            assert_eq!(
                                st.code(),
                                Some(2),
                                "install.sh accepted invalid ZGIT_VERSION={bad_ver}"
                            );
                        }
                        for ok_args in [&["--dry-run"][..], &["--native", "--dry-run"][..]] {
                            let out = Command::new("bash")
                                .arg(&install_sh)
                                .args(ok_args)
                                .env("ZGIT_VERSION", "0.1.6")
                                .output()
                                .unwrap();
                            assert_eq!(out.status.code(), Some(0));
                            let s = String::from_utf8_lossy(&out.stdout);
                            assert!(
                                s.contains("[dry-run] bootstrap ZenGit"),
                                "expected remote bootstrap when ZGIT_VERSION=0.1.6 is set, got: {s}"
                            );
                        }
                        for mixed_au in ["True", "False", "Off", "On", " ENABLED "] {
                            let st = Command::new("bash")
                                .arg(&install_sh)
                                .arg("--dry-run")
                                .env_remove("ZGIT_VERSION")
                                .env("ZGIT_AUTO_UPDATE", mixed_au)
                                .stdout(Stdio::null())
                                .stderr(Stdio::null())
                                .status()
                                .unwrap();
                            assert_eq!(
                                st.code(),
                                Some(0),
                                "install.sh rejected valid mixed-case ZGIT_AUTO_UPDATE={mixed_au}"
                            );
                        }
                        let custom_tgt = miss_r.root.join("custom-cargo-target");
                        let out = Command::new("bash")
                            .arg(&install_sh)
                            .args(["--native", "--dry-run"])
                            .env_remove("ZGIT_VERSION")
                            .env("CARGO_TARGET_DIR", &custom_tgt)
                            .env("CARGO_BUILD_TARGET", "x86_64-unknown-linux-gnu")
                            .output()
                            .unwrap();
                        assert_eq!(out.status.code(), Some(0));
                        let s = String::from_utf8_lossy(&out.stdout);
                        let exp_bin = custom_tgt.join("x86_64-unknown-linux-gnu/release/zgit");
                        assert!(
                            s.contains(&format!("--target-dir {}", custom_tgt.display()))
                                && s.contains(&exp_bin.display().to_string()),
                            "expected install.sh to honor CARGO_TARGET_DIR + CARGO_BUILD_TARGET, got: {s}"
                        );
                    }

                    // Round 37: inherited legacy `GIT_CONFIG` must not mask global `core.abbrev`
                    // when `includeIf` triggers the `git config --includes -z --list` fallback.
                    let inc_file = miss_r.root.join("extra_inc.cfg");
                    fs::write(&inc_file, "[user]\n\tname = Extra\n").unwrap();
                    let glob_cfg = miss_r.root.join("global_git_config.cfg");
                    fs::write(
                        &glob_cfg,
                        "[core]\n\tabbrev = 12\n[includeIf \"onbranch:main\"]\n\tpath = extra_inc.cfg\n",
                    )
                    .unwrap();
                    let repo_cfg = miss_r.root.join(".git/config");
                    assert_dir_parity(
                        &miss_r.root,
                        &miss_r.cache,
                        &["log", "-1", "--format=%h"],
                        &[
                            ("GIT_CONFIG", repo_cfg.to_str().unwrap()),
                            ("GIT_CONFIG_GLOBAL", glob_cfg.to_str().unwrap()),
                            ("GIT_CONFIG_NOSYSTEM", "1"),
                        ],
                    );

                    // Round 39: `--auto-update status` must work without stock `git` on `PATH`,
                    // and symlinked `~/.gitconfig` / symlinked `$HOME` must match stock Git on
                    // `includeIf "gitdir:./..."` and `includeIf "gitdir/i:~/..."`.
                    let au_out = Command::new(zgit_bin())
                        .args(["--auto-update", "status"])
                        .env("PATH", "")
                        .env("ZGIT_NO_STATS", "1")
                        .env("ZGIT_NO_UPDATE_CHECK", "1")
                        .output()
                        .unwrap();
                    assert_eq!(
                        au_out.status.code(),
                        Some(0),
                        "expected --auto-update status to succeed with empty PATH"
                    );

                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::symlink;
                        let sym_box = miss_r.root.join("r39_sym_cfg");
                        let dotfiles = sym_box.join("dotfiles");
                        let dot_work_r = dotfiles.join("work/r");
                        let home_dir = sym_box.join("home_dir");
                        let home_work_r = home_dir.join("work/r");
                        fs::create_dir_all(&dot_work_r).unwrap();
                        fs::create_dir_all(&home_work_r).unwrap();
                        let inc19 = sym_box.join("inc19.cfg");
                        fs::write(&inc19, "[core]\n\tabbrev = 19\n").unwrap();
                        fs::write(
                            dotfiles.join("gitconfig"),
                            format!(
                                "[includeIf \"gitdir:./work/\"]\n\tpath = {}\n",
                                inc19.display()
                            ),
                        )
                        .unwrap();
                        symlink(dotfiles.join("gitconfig"), home_dir.join(".gitconfig")).unwrap();
                        for rdir in [&dot_work_r, &home_work_r] {
                            git_in_ok(rdir, &["init", "-q"]);
                            git_in_ok(rdir, &["config", "user.email", "t@example.com"]);
                            git_in_ok(rdir, &["config", "user.name", "T"]);
                            fs::write(rdir.join("f.txt"), b"x\n").unwrap();
                            git_in_ok(rdir, &["add", "f.txt"]);
                            git_in_ok(rdir, &["commit", "-q", "-m", "init"]);
                            assert_dir_parity(
                                rdir,
                                &miss_r.cache,
                                &["rev-parse", "--short", "HEAD"],
                                &[
                                    ("HOME", home_dir.to_str().unwrap()),
                                    ("GIT_CONFIG_NOSYSTEM", "1"),
                                ],
                            );
                        }

                        let sym_home = sym_box.join("sym_home");
                        symlink(&home_dir, &sym_home).unwrap();
                        fs::remove_file(home_dir.join(".gitconfig")).unwrap();
                        fs::write(
                            home_dir.join(".gitconfig"),
                            format!(
                                "[includeIf \"gitdir/i:~/Work/\"]\n\tpath = {}\n",
                                inc19.display()
                            ),
                        )
                        .unwrap();
                        assert_dir_parity(
                            &home_work_r,
                            &miss_r.cache,
                            &["rev-parse", "--short", "HEAD"],
                            &[("HOME", sym_home.to_str().unwrap()), ("GIT_CONFIG_NOSYSTEM", "1")],
                        );

                        // Round 42: Unix must ignore Windows `USERPROFILE` when `HOME` is empty/unset.
                        fs::write(sym_box.join(".gitconfig"), "[core]\n\tabbrev = 18\n").unwrap();
                        assert_dir_parity(
                            &home_work_r,
                            &miss_r.cache,
                            &["rev-parse", "--short", "HEAD"],
                            &[
                                ("HOME", ""),
                                ("USERPROFILE", sym_box.to_str().unwrap()),
                                ("GIT_CONFIG_NOSYSTEM", "1"),
                            ],
                        );
                        let _ = fs::remove_dir_all(&sym_box);
                    }
                }
            }

            git_in_ok(&r.root, &["config", "--unset", "diff.renames"]);
            let _ = fs::remove_dir_all(&xdg_abs);
            let _ = fs::remove_file(&global_attr);
            let _ = fs::remove_dir_all(&bin_dir);
        }
        git_in_ok(&r.root, &["config", "--unset", "diff.astextplain.textconv"]);

        // Round 45: wildcard pathspec followed by `..` components (`untracked_dir/[x]/../../a.txt`)
        // lexically collapses outside the prefix directory in stock Git and must not false-negative.
        r.assert_parity(&[
            "log",
            "--oneline",
            "-S",
            "alpha",
            "--",
            "untracked_dir/[x]/../../a.txt",
        ]);

        // Round 49: empty `tag.sort =` / `branch.sort =` in `.git/config` must defer to stock Git
        // (`fatal: malformed field name:`, exit 128) rather than being treated as unset.
        git_in_ok(&r.root, &["tag", "r49_sort_tag"]);
        git_in_ok(&r.root, &["config", "tag.sort", ""]);
        git_in_ok(&r.root, &["config", "branch.sort", ""]);
        r.assert_parity(&["tag", "--contains", "HEAD"]);
        r.assert_parity(&["branch", "--no-merged", "HEAD"]);
        git_in_ok(&r.root, &["config", "--unset", "tag.sort"]);
        git_in_ok(&r.root, &["config", "--unset", "branch.sort"]);
        git_in_ok(&r.root, &["tag", "-d", "r49_sort_tag"]);

        // Round 51: `git log -L '^:<funcname>:<file>' A..B` anchored funcname range &
        // case-sensitive `extensions.objectformat` / `extensions.refstorage` validation.
        r.write_file("r51_fn.c", b"int r51_target(void) {\n    return 1;\n}\n");
        r.commit_all("r51 fn v1");
        r.write_file("r51_fn.c", b"int r51_target(void) {\n    return 2;\n}\n");
        r.commit_all("r51 fn v2");
        r.rebuild();
        r.assert_parity(&["log", "-L", "^:r51_target:r51_fn.c", "HEAD~1..HEAD"]);
        r.assert_parity(&["log", "-L", "^:r51_target:r51_fn.c", "HEAD..HEAD"]);
        r.assert_parity(&[
            "-c",
            "core.repositoryformatversion=1",
            "-c",
            "extensions.objectformat=SHA1",
            "branch",
            "--show-current",
        ]);
        r.assert_parity(&[
            "-c",
            "core.repositoryformatversion=1",
            "-c",
            "extensions.refstorage=FILES",
            "branch",
            "--show-current",
        ]);

        let _ = fs::remove_dir_all(&bare_wt);
        let _ = fs::remove_dir_all(&inner_bare);
    }
}
