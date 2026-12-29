//! Regression parity and fast-path verification tests for v0.1.1 audit findings:
//! - `--follow` across merge commits (both `ours` and reverse-parent merges + zero-hit acceleration)
//! - bare repository default `mailmap.blob = HEAD:.mailmap`
//! - concurrent `git pack-refs --all --prune` loose/packed ref race safety
//! - `blame --abbrev`, `log -L --date`, `branch -a -r --contains`, and `config` mutating syntax
//! - packed annotated tag peeling in `merge-base` and `branch --contains`
//! - `--pickaxe-regex -S` gap indexing, 4..=7-byte `DOM_LINE_G3` conjunction, and `COMMIT_FLAG_META_SAT`
//! - multi-flag `rev-parse`, `show-ref --verify`, benign `-c`, `[includeIf "gitdir:..."]`, and submodule `.git` files

use std::{
    fs,
    io::Write,
    process::{Command, Stdio},
    thread,
    time::Duration,
};

use super::harness::{TempRepo, scratch_dir, stock_git, utf8_locale, zgit_bin};

#[test]
fn follow_across_merges_and_bare_mailmap_and_pack_refs_race_parity() {
    // 1. `git log --follow` across merge commits where one parent renamed/deleted `new.txt`:
    for first_parent_side in ["main", "side"] {
        let r = TempRepo::new(&format!("follow_merge_{first_parent_side}"));
        let mut body = String::new();
        for i in 0..30 {
            body.push_str(&format!("line {i} shared_body_payload\n"));
        }
        r.write_file("new.txt", body.as_bytes());
        r.commit_all("root adds new.txt");
        assert!(r.git(&["checkout", "-q", "-b", "side"]).status.success());
        r.write_file("old.txt", b"tiny_side_only_tok\n");
        r.commit_all("side adds old.txt");
        fs::remove_file(r.root.join("new.txt")).unwrap();
        r.write_file("old.txt", body.as_bytes());
        r.commit_all("side moves new.txt body to old.txt");
        assert!(r.git(&["checkout", "-q", "main"]).status.success());

        if first_parent_side == "main" {
            assert!(
                r.git(&[
                    "merge",
                    "-q",
                    "--no-ff",
                    "-s",
                    "ours",
                    "-m",
                    "merge ours",
                    "side"
                ])
                .status
                .success()
            );
        } else {
            assert!(r.git(&["checkout", "-q", "side"]).status.success());
            r.write_file("z.txt", b"z\n");
            r.commit_all("side z");
            let main_tree = String::from_utf8(r.git(&["rev-parse", "main^{tree}"]).stdout)
                .unwrap()
                .trim()
                .to_string();
            let merged_cid = String::from_utf8(
                r.git(&[
                    "commit-tree",
                    &main_tree,
                    "-p",
                    "side",
                    "-p",
                    "main",
                    "-m",
                    "merge takes main",
                ])
                .stdout,
            )
            .unwrap()
            .trim()
            .to_string();
            assert!(r.git(&["checkout", "-q", "main"]).status.success());
            assert!(
                r.git(&["reset", "-q", "--hard", &merged_cid])
                    .status
                    .success()
            );
        }

        for i in 0..70 {
            r.write_file("fill.txt", format!("fill_{i}\n").as_bytes());
            r.commit_all(&format!("fill {i}"));
        }
        r.write_file("new.txt", format!("{body}tail_line\n").as_bytes());
        r.commit_all("edit new.txt");
        assert!(r.zgit(&["--rebuild-index"]).status.success());

        for q in [
            &["log", "--follow", "--oneline", "--", "new.txt"][..],
            &[
                "log",
                "--follow",
                "--oneline",
                "--name-status",
                "--",
                "new.txt",
            ],
            &[
                "log",
                "--follow",
                "--oneline",
                "--no-merges",
                "--",
                "new.txt",
            ],
            &[
                "log",
                "--follow",
                "--oneline",
                "--first-parent",
                "--",
                "new.txt",
            ],
            &[
                "log",
                "--follow",
                "--oneline",
                "-S",
                "tiny_side_only_tok",
                "--",
                "new.txt",
            ],
            &["log", "--follow", "--oneline", "-3", "--", "new.txt"],
            &[
                "log",
                "--oneline",
                "-m",
                "--name-status",
                "--follow",
                "--",
                "new.txt",
            ],
            &["log", "-R", "--follow", "--oneline", "--", "new.txt"],
        ] {
            r.assert_parity(q);
        }

        // Zero-hit `-S` on `--follow` still accelerates via whole-DAG content pruning:
        let v_zero = String::from_utf8_lossy(
            &r.zgit(&[
                "--verify",
                "log",
                "--follow",
                "--oneline",
                "-S",
                "ABSENT_FOLLOW_MERGE_TOK_991",
                "--",
                "new.txt",
            ])
            .stdout,
        )
        .into_owned();
        assert!(
            v_zero.contains("accelerated-log"),
            "expected zero-hit --follow -S to accelerate across merge: {v_zero}"
        );
    }

    // 2. Bare repository default `mailmap.blob = HEAD:.mailmap`:
    {
        let src = TempRepo::new("bare_mailmap_src");
        assert!(
            src.git(&["config", "user.name", "OldAuthorName"])
                .status
                .success()
        );
        assert!(
            src.git(&["config", "user.email", "old@example.com"])
                .status
                .success()
        );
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
        let bare_dir = bare_base.join("bare.git");
        let bare_cache = bare_base.join("cache");
        fs::create_dir_all(&bare_cache).unwrap();
        assert!(
            Command::new(stock_git())
                .args([
                    "clone",
                    "-q",
                    "--bare",
                    src.root.to_str().unwrap(),
                    bare_dir.to_str().unwrap(),
                ])
                .output()
                .unwrap()
                .status
                .success()
        );
        assert!(
            Command::new(zgit_bin())
                .arg("--rebuild-index")
                .current_dir(&bare_dir)
                .env("ZGIT_GIT_BIN", stock_git())
                .env("ZGIT_CACHE_DIR", &bare_cache)
                .output()
                .unwrap()
                .status
                .success()
        );
        for q in [
            &["log", "--oneline", "--author=MappedAuthorName"][..],
            &[
                "log",
                "--format=%aN <%aE>",
                "--author=MappedAuthorName",
                "-S",
                "entry_5",
            ],
            &["log", "--oneline", "--author=OldAuthorName"],
        ] {
            let g = Command::new(stock_git())
                .args(q)
                .current_dir(&bare_dir)
                .env("GIT_PAGER", "cat")
                .env("LC_ALL", utf8_locale())
                .output()
                .unwrap();
            let z = Command::new(zgit_bin())
                .args(q)
                .current_dir(&bare_dir)
                .env("ZGIT_GIT_BIN", stock_git())
                .env("ZGIT_CACHE_DIR", &bare_cache)
                .env("GIT_PAGER", "cat")
                .env("LC_ALL", utf8_locale())
                .output()
                .unwrap();
            assert_eq!(
                g.status.code(),
                z.status.code(),
                "bare mailmap rc for {q:?}"
            );
            assert_eq!(g.stdout, z.stdout, "bare mailmap stdout for {q:?}");
        }
        let _ = fs::remove_dir_all(&bare_base);
    }

    // 3. Concurrent `git pack-refs --all --prune` race stress test (`new` and `stale` packed-refs):
    {
        let r = TempRepo::new("pack_refs_race");
        for i in 0..70 {
            r.write_file("a.txt", format!("v_{i}\n").as_bytes());
            r.commit_all(&format!("m{i}"));
        }
        assert!(
            r.git(&["checkout", "-q", "-b", "tmp_side"])
                .status
                .success()
        );
        r.write_file("side.txt", b"side_pack_race_token_77\n");
        r.commit_all("side tip");
        let side_tip = String::from_utf8(r.git(&["rev-parse", "HEAD"]).stdout)
            .unwrap()
            .trim()
            .to_string();
        assert!(r.git(&["checkout", "-q", "main"]).status.success());
        assert!(r.git(&["branch", "-q", "-D", "tmp_side"]).status.success());
        assert!(r.git(&["pack-refs", "--all", "--prune"]).status.success());
        assert!(
            r.git(&["update-ref", "refs/heads/side", &side_tip])
                .status
                .success()
        );
        assert!(r.zgit(&["--rebuild-index"]).status.success());

        for stale in [false, true] {
            for _ in 0..8 {
                let _ = r.git(&["update-ref", "-d", "refs/heads/side"]);
                if stale {
                    assert!(
                        r.git(&["update-ref", "refs/heads/side", "main~3"])
                            .status
                            .success()
                    );
                    assert!(r.git(&["pack-refs", "--all", "--prune"]).status.success());
                }
                assert!(
                    r.git(&["update-ref", "refs/heads/side", &side_tip])
                        .status
                        .success()
                );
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
                assert_eq!(out.status.code(), exp.status.code());
                assert_eq!(out.stdout, exp.stdout);
            }
        }
    }
}

#[test]
fn config_safety_plumbing_flags_packed_tags_regex_gaps_and_fastpaths() {
    let r = TempRepo::new("v011_fastpaths_and_safety");
    let mut fi = Vec::new();
    for i in 1..=80usize {
        let ts = 1_700_100_000u64 + (i as u64) * 60;
        let enc_hdr: &[u8] = if i % 5 == 0 {
            b"encoding ISO-8859-1\n"
        } else {
            b""
        };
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
            if i == 1 {
                String::new()
            } else {
                format!("from :{}\n", i - 1)
            },
            content.len()
        )
        .unwrap();
    }
    let mut fi_cmd = Command::new(stock_git())
        .args(["fast-import", "--quiet"])
        .current_dir(&r.root)
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    fi_cmd.stdin.take().unwrap().write_all(&fi).unwrap();
    assert!(fi_cmd.wait().unwrap().success());
    assert!(r.git(&["reset", "-q", "--hard"]).status.success());

    // Annotated tag packed into packfile while `refs/tags/v1.0` stays loose:
    assert!(
        r.git(&["tag", "-a", "-m", "release v1.0", "v1.0", "HEAD~15"])
            .status
            .success()
    );
    let tag_oid = String::from_utf8(r.git(&["rev-parse", "refs/tags/v1.0"]).stdout)
        .unwrap()
        .trim()
        .to_string();
    assert!(r.git(&["repack", "-a", "-d", "-q"]).status.success());
    // Rewrite `refs/tags/v1.0` as a loose ref pointing to the now-packed tag object!
    fs::create_dir_all(r.root.join(".git/refs/tags")).unwrap();
    fs::write(r.root.join(".git/refs/tags/v1.0"), format!("{tag_oid}\n")).unwrap();
    assert!(r.git(&["branch", "feature_ref", "HEAD~5"]).status.success());
    assert!(
        r.git(&["update-ref", "refs/remotes/origin/main", "HEAD~2"])
            .status
            .success()
    );
    assert!(r.zgit(&["--rebuild-index"]).status.success());

    // 1. Packed annotated tag with loose ref accelerates `merge-base` & `branch --contains`:
    for accel_tag_q in [
        &["--verify", "merge-base", "v1.0", "HEAD"][..],
        &["--verify", "branch", "--contains", "v1.0"],
    ] {
        let v = String::from_utf8_lossy(&r.zgit(accel_tag_q).stdout).into_owned();
        assert!(
            v.contains("accelerated-log"),
            "expected accelerated-log for {accel_tag_q:?}, got:\n{v}"
        );
    }
    r.assert_parity(&["merge-base", "v1.0", "HEAD"]);
    r.assert_parity(&["branch", "--contains", "v1.0"]);

    // 2. `branch -a -r` vs `branch -r -a` last-flag-wins parity:
    r.assert_parity(&["branch", "-a", "-r", "--contains", "v1.0"]);
    r.assert_parity(&["branch", "-r", "-a", "--contains", "v1.0"]);

    // 3. `blame --abbrev` (no `=`) + `--since` / `--reverse`, and `log -L --date short`:
    r.assert_parity(&[
        "blame",
        "--abbrev",
        "--since=1700102000",
        "--",
        "src/sub/lib.rs",
    ]);
    r.assert_parity(&[
        "blame",
        "--abbrev",
        "--reverse",
        "HEAD~5..HEAD",
        "--",
        "src/sub/lib.rs",
    ]);
    r.assert_parity(&["log", "-L", "1,1:src/sub/lib.rs", "--date", "short", "-1"]);

    // 4. `detect_readonly_config` rejects positional-setter and Git 2.46+ `config set` under `--verify`:
    let before_name = String::from_utf8(r.git(&["config", "--get", "user.name"]).stdout).unwrap();
    let mut1_out = r.zgit(&["--verify", "config", "user.name", "--get"]);
    assert_eq!(
        mut1_out.status.code(),
        Some(2),
        "expected config user.name --get to be refused by --verify as mutating: {:?}",
        String::from_utf8_lossy(&mut1_out.stderr)
    );
    let mut2_out = r.zgit(&["--verify", "config", "set", "user.name", "pwned"]);
    assert_eq!(
        mut2_out.status.code(),
        Some(2),
        "expected config set to be refused by --verify as mutating: {:?}",
        String::from_utf8_lossy(&mut2_out.stderr)
    );
    let after_name = String::from_utf8(r.git(&["config", "--get", "user.name"]).stdout).unwrap();
    assert_eq!(
        before_name, after_name,
        "--verify must never mutate user.name"
    );
    r.assert_parity(&["config", "--get", "user.name"]);
    r.assert_parity(&["config", "--list", "--local"]);

    // 5. `--pickaxe-regex -S` gap indexing, 4..=7-byte `-S` conjunction, & `COMMIT_FLAG_META_SAT`:
    for accel_s in [
        &["--verify", "log", "--oneline", "-S", "qxzj"][..],
        &["--verify", "log", "--oneline", "-S", "qxzjvw"],
        &[
            "--verify",
            "log",
            "--oneline",
            "--pickaxe-regex",
            "-S",
            "tok_[0-9]+_end",
        ],
        &[
            "--verify",
            "log",
            "--oneline",
            "--pickaxe-regex",
            "-S",
            "absent_[0-9]+_zzz",
        ],
        &[
            "--verify",
            "log",
            "--oneline",
            "--pickaxe-regex",
            "-S",
            "tok_.+_end",
        ],
    ] {
        let v = String::from_utf8_lossy(&r.zgit(accel_s).stdout).into_owned();
        assert!(
            v.contains("accelerated-log"),
            "expected accelerated-log for {accel_s:?} (even with ISO-8859-1 commits!), got:\n{v}"
        );
    }
    for pq in [
        &[
            "log",
            "--oneline",
            "--pickaxe-regex",
            "-S",
            "tok_[0-9]+_end",
        ][..],
        &[
            "log",
            "--oneline",
            "--pickaxe-regex",
            "-S",
            "multi_a[^z]multi_b",
        ],
        &[
            "log",
            "--oneline",
            "--pickaxe-regex",
            "-S",
            "multi_a[[:space:]]multi_b",
        ],
        &["log", "--oneline", "--pickaxe-regex", "-S", "alpha_4b"],
    ] {
        r.assert_parity(pq);
    }

    // 6. Multi-flag `rev-parse`, `@`, `--short=9`, `show-ref --verify`, & benign `-c`:
    for fast_q in [
        &[
            "--verify",
            "rev-parse",
            "--show-toplevel",
            "--git-dir",
            "--git-common-dir",
            "--absolute-git-dir",
            "--is-inside-work-tree",
            "--is-bare-repository",
            "--is-shallow-repository",
            "--show-cdup",
        ][..],
        &["--verify", "rev-parse", "--short=9", "@"],
        &["--verify", "rev-parse", "@~2"],
        &["--verify", "show-ref", "--verify", "HEAD"],
        &["--verify", "show-ref", "--verify", "-s", "refs/heads/main"],
        &[
            "--verify",
            "-c",
            "color.ui=false",
            "-c",
            "core.quotepath=false",
            "branch",
            "--show-current",
        ],
        &["--verify", "-c", "gc.auto=0", "rev-parse", "HEAD"],
    ] {
        let v = String::from_utf8_lossy(&r.zgit(fast_q).stdout).into_owned();
        assert!(
            v.contains("accelerated-log"),
            "expected zero-spawn accelerated-log for {fast_q:?}, got:\n{v}"
        );
    }
    for exact_q in [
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
        ][..],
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
    ] {
        r.assert_parity(exact_q);
    }

    // 7. `[includeIf "gitdir:..."]` evaluation without forcing `passthrough_only`:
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
    let v_inc =
        String::from_utf8_lossy(&r.zgit(&["--verify", "rev-parse", "HEAD"]).stdout).into_owned();
    assert!(
        v_inc.contains("accelerated-log"),
        "expected simple [includeIf \"gitdir:...\"] to stay accelerated, got:\n{v_inc}"
    );
    r.assert_parity(&["rev-parse", "HEAD"]);
    r.assert_parity(&["log", "-1", "--format=%an"]);
}

#[test]
fn v013_multi_model_audit_regressions_and_fastpaths() {
    // 1. Opus P1 (`--follow --diff-filter=A|D|R` across merge renames) + Opus P2 (`\E` in `-F`):
    let r = TempRepo::new("v013_audit_suite");
    let mut shared = String::new();
    for i in 0..24 {
        shared.push_str(&format!("line {i} origin_tok_p1 payload\n"));
    }
    r.write_file("src/orig.rs", shared.as_bytes());
    r.write_file("src/escape.txt", b"literal alpha\\Ebeta and alphaXbeta\n");
    r.commit_all("seed orig.rs and alpha\\Ebeta msg");

    assert!(
        r.git(&["checkout", "-q", "-b", "ren_side"])
            .status
            .success()
    );
    fs::remove_file(r.root.join("src/orig.rs")).unwrap();
    r.write_file(
        "src/renamed.rs",
        format!("{shared}// renamed side\n").as_bytes(),
    );
    r.commit_all("rename orig.rs -> renamed.rs on branch");

    assert!(r.git(&["checkout", "-q", "main"]).status.success());
    r.write_file("src/other.rs", b"pub fn other() -> usize { 1 }\n");
    r.commit_all("unrelated commit on main");
    assert!(
        r.git(&["merge", "--no-ff", "-q", "ren_side", "-m", "merge ren_side"])
            .status
            .success()
    );
    r.write_file(
        "src/renamed.rs",
        format!("{shared}// renamed side\n// post-merge edit\n").as_bytes(),
    );
    r.commit_all("post-merge touch");
    assert!(r.zgit(&["--rebuild-index"]).status.success());

    for q in [
        &[
            "log",
            "--follow",
            "--oneline",
            "--diff-filter=A",
            "--",
            "src/renamed.rs",
        ][..],
        &[
            "log",
            "--follow",
            "--oneline",
            "--diff-filter=R",
            "--",
            "src/renamed.rs",
        ],
        &[
            "log",
            "--follow",
            "--oneline",
            "-S",
            "origin_tok_p1",
            "--diff-filter=A",
            "--",
            "src/renamed.rs",
        ],
        &["log", "--oneline", "-F", "--grep=alpha\\Ebeta"],
        &["log", "--oneline", "-P", "--grep=alpha\\\\Ebeta"],
        &["log", "--oneline", "-S", "alpha\\Ebeta"],
        &["grep", "-F", "alpha\\Ebeta", "HEAD"],
    ] {
        r.assert_parity(q);
    }

    // 2. Opus P3 (nested `sub/.gitattributes` `[attr]` macro / `!` warning on 0-hit fast path):
    r.write_file(
        "src/nested/.gitattributes",
        b"[attr]custom_macro text\n!negated_pat text\n",
    );
    r.assert_parity(&["log", "--oneline", "-S", "__zero_hit_never_v013__"]);
    r.assert_parity(&["grep", "__zero_hit_never_v013__", "HEAD"]);
    r.commit_all("commit nested warn gitattributes");
    r.assert_parity(&["log", "--oneline", "-S", "__zero_hit_never_v013__"]);
    r.assert_parity(&["diff", "-S", "__zero_hit_never_v013__", "HEAD~1", "HEAD"]);
    fs::remove_file(r.root.join("src/nested/.gitattributes")).unwrap();
    r.commit_all("remove nested warn gitattributes");
    assert!(r.zgit(&["--rebuild-index"]).status.success());

    // 3. Opus P4 (`argv[0] = "git"` shim passes `--verify`/`--doctor`/`--bench`/`--stats`/`--cache` to stock git):
    #[cfg(unix)]
    {
        let shim_dir = r.root.parent().unwrap().join("v013_git_shim");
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
            assert_eq!(
                g.status.code(),
                z.status.code(),
                "shim exit mismatch on {meta_args:?}"
            );
            assert_eq!(g.stderr, z.stderr, "shim stderr mismatch on {meta_args:?}");
        }
    }

    // 4. Neon F1 (pruned unreachable 40-hex OID still present in `.zgidx` must fail closed like stock git):
    assert!(r.git(&["repack", "-a", "-d", "-q"]).status.success());
    assert!(
        r.git(&["checkout", "-q", "-b", "doomed_branch"])
            .status
            .success()
    );
    r.write_file("src/doomed.txt", b"doomed_tok_f1\n");
    r.commit_all("doomed loose commit");
    let doomed_sha = String::from_utf8(r.git(&["rev-parse", "HEAD"]).stdout)
        .unwrap()
        .trim()
        .to_string();
    assert!(r.zgit(&["--rebuild-index"]).status.success());
    assert!(r.git(&["checkout", "-q", "main"]).status.success());
    assert!(
        r.git(&["branch", "-D", "-q", "doomed_branch"])
            .status
            .success()
    );
    assert!(
        r.git(&["reflog", "expire", "--expire=now", "--all"])
            .status
            .success()
    );
    assert!(r.git(&["prune", "--expire=now"]).status.success());

    for pruned_q in [
        vec!["rev-list", "--count", &doomed_sha],
        vec!["rev-list", "--count", &format!("{doomed_sha}..HEAD")],
        vec!["merge-base", &doomed_sha, "HEAD"],
        vec!["merge-base", "--is-ancestor", &doomed_sha, "HEAD"],
        vec!["log", "--oneline", "-S", "__miss_f1__", &doomed_sha],
        vec!["diff", "-S", "__miss_f1__", &doomed_sha, "HEAD"],
        vec!["branch", "--contains", &doomed_sha],
        vec!["tag", "--contains", &doomed_sha],
    ] {
        let refs: Vec<&str> = pruned_q.to_vec();
        r.assert_parity(&refs);
    }

    // 5. ZGITIDX1 v38 generation numbers, criss-cross + clock skew, Grok #2 (`A...B`, `--left-right`),
    //    Opus U2 (`A..B -- <exact_path>` across TREESAME merges), Grok #4 (Fast Path C without `.zgwalk`),
    //    Grok #3 (rebased linked worktree pending window), Grok #5 (implicit-HEAD `blame`), and Opus U3 (`diff --name-status`):
    let r2 = TempRepo::new("v013_dag_and_fastpaths");
    r2.write_file("src/lib.rs", b"pub fn alpha() -> i32 {\n    1\n}\n");
    r2.write_file("src/untouched.rs", b"pub const KEEP: i32 = 7;\n");
    r2.commit_all("base");
    assert!(r2.git(&["tag", "v0"]).status.success());

    assert!(r2.git(&["checkout", "-q", "-b", "br_a"]).status.success());
    r2.write_file("src/a.rs", b"symdiff_left_tok\n");
    r2.commit_all("left_a");

    assert!(
        r2.git(&["checkout", "-q", "-b", "br_b", "main"])
            .status
            .success()
    );
    r2.write_file("src/b.rs", b"symdiff_right_tok\n");
    r2.write_file("src/lib.rs", b"pub fn alpha() -> i32 {\n    2\n}\n");
    r2.commit_all("right_b");

    // Criss-cross merges + TREESAME merge wrt `src/lib.rs`:
    assert!(
        r2.git(&["checkout", "-q", "-b", "cc_1", "br_a"])
            .status
            .success()
    );
    assert!(
        r2.git(&["merge", "--no-ff", "-q", "br_b", "-m", "cc_1 merge"])
            .status
            .success()
    );
    assert!(
        r2.git(&["checkout", "-q", "-b", "cc_2", "br_b"])
            .status
            .success()
    );
    assert!(
        r2.git(&["merge", "--no-ff", "-q", "br_a", "-m", "cc_2 merge"])
            .status
            .success()
    );
    assert!(r2.git(&["checkout", "-q", "main"]).status.success());
    assert!(
        r2.git(&["merge", "--no-ff", "-q", "cc_1", "-m", "main merge cc_1"])
            .status
            .success()
    );
    r2.write_file("src/head_note.rs", b"pub const NOTE: i32 = 42;\n");
    r2.commit_all("linear commit after merge");
    assert!(r2.git(&["tag", "v1"]).status.success());
    assert!(r2.zgit(&["--rebuild-index"]).status.success());

    for dag_q in [
        &["merge-base", "cc_1", "cc_2"][..],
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
        &[
            "log",
            "--oneline",
            "-G",
            "symdiff_(left|right)_tok",
            "br_a...br_b",
        ],
        &["log", "--oneline", "v0..main", "--", "src/lib.rs"],
        &["rev-list", "--count", "v0..main", "--", "src/lib.rs"],
        &["log", "--oneline", "v0..main", "--", "src/untouched.rs"],
        &["diff", "--name-only", "v0", "main"],
        &["diff", "--name-status", "-z", "v0..main"],
        &["diff", "--name-status", "br_a...br_b"],
        &["diff", "--no-renames", "--name-status", "v0", "main"],
        &["blame", "-L", "1,2", "src/lib.rs"],
        &["blame", "--", "src/untouched.rs"],
    ] {
        r2.assert_parity(dag_q);
    }

    // Verify fast-path routes hit as designed:
    for (verify_args, expected_route) in [
        (
            &[
                "--verify",
                "rev-list",
                "--left-right",
                "--count",
                "br_a...br_b",
            ][..],
            "accelerated-log",
        ),
        (
            &[
                "--verify",
                "log",
                "--oneline",
                "v0..main",
                "--",
                "src/lib.rs",
            ],
            "accelerated-log",
        ),
        (
            &["--verify", "diff", "--name-only", "v0..main"],
            "accelerated-log",
        ),
        (
            &[
                "--verify",
                "diff",
                "--no-renames",
                "--name-status",
                "v0..main",
            ],
            "accelerated-log",
        ),
        (
            &["--verify", "blame", "-L", "1,1", "src/untouched.rs"],
            "accelerated-log",
        ),
    ] {
        let out = String::from_utf8_lossy(&r2.zgit(verify_args).stdout).into_owned();
        assert!(
            out.contains(expected_route),
            "expected {expected_route} for {verify_args:?}, got:\n{out}"
        );
    }

    // Rename-active `diff --name-status` fallback preserves `R100` when both add & delete exist,
    // while `--no-renames` stays accelerated:
    assert!(
        r2.git(&["checkout", "-q", "-b", "ren_diff"])
            .status
            .success()
    );
    fs::remove_file(r2.root.join("src/untouched.rs")).unwrap();
    r2.write_file("src/moved_untouched.rs", b"pub const KEEP: i32 = 7;\n");
    r2.commit_all("pure rename for diff --name-status");
    r2.assert_parity(&["diff", "--name-status", "main", "ren_diff"]);
    r2.assert_parity(&["diff", "--no-renames", "--name-status", "main", "ren_diff"]);
    assert!(r2.git(&["checkout", "-q", "main"]).status.success());

    // Evil merge inventing `src/evil_only.rs` (neither parent has it, `cand_cids.is_empty()`):
    assert!(
        r2.git(&["checkout", "-q", "-b", "evil_br", "br_a"])
            .status
            .success()
    );
    assert!(
        r2.git(&["merge", "--no-ff", "--no-commit", "-q", "br_b"])
            .status
            .success()
    );
    r2.write_file("src/evil_only.rs", b"evil_merge_invented\n");
    r2.commit_all("evil merge inventing file");
    assert!(r2.git(&["checkout", "-q", "main"]).status.success());
    assert!(r2.zgit(&["--rebuild-index"]).status.success());
    r2.assert_parity(&["log", "--oneline", "v0..evil_br", "--", "src/evil_only.rs"]);

    // Clock-skewed branch: generation-number reachability (`merge-base`, `--is-ancestor`,
    // `branch --contains`) stays accelerated AND range walks remain byte-identical:
    assert!(
        r2.git(&["checkout", "-q", "-b", "skew_br", "main"])
            .status
            .success()
    );
    r2.write_file("src/skew.rs", b"clock_skew_v38\n");
    assert!(r2.git(&["add", "-A"]).status.success());
    assert!(
        Command::new(stock_git())
            .args(["commit", "-q", "-m", "skewed_child"])
            .current_dir(&r2.root)
            .env("GIT_COMMITTER_DATE", "2001-09-09T01:46:40Z")
            .env("GIT_AUTHOR_DATE", "2001-09-09T01:46:40Z")
            .status()
            .unwrap()
            .success()
    );
    assert!(r2.git(&["checkout", "-q", "main"]).status.success());
    assert!(
        r2.git(&["merge", "--no-ff", "-q", "cc_2", "-m", "merge cc_2"])
            .status
            .success()
    );
    assert!(
        r2.git(&["merge", "--no-ff", "-q", "skew_br", "-m", "merge skew_br"])
            .status
            .success()
    );
    assert!(r2.zgit(&["--rebuild-index"]).status.success());
    let v_skew = String::from_utf8_lossy(
        &r2.zgit(&["--verify", "merge-base", "skew_br", "br_b"])
            .stdout,
    )
    .into_owned();
    assert!(
        v_skew.contains("accelerated-log"),
        "expected generation-number merge-base under clock skew, got:\n{v_skew}"
    );
    let v_skew_anc = String::from_utf8_lossy(
        &r2.zgit(&["--verify", "merge-base", "--is-ancestor", "br_a", "skew_br"])
            .stdout,
    )
    .into_owned();
    assert!(
        v_skew_anc.contains("accelerated-log"),
        "expected generation-number is-ancestor under clock skew, got:\n{v_skew_anc}"
    );
    r2.assert_parity(&["merge-base", "skew_br", "cc_2"]);
    r2.assert_parity(&["merge-base", "--is-ancestor", "main", "skew_br"]);
    r2.assert_parity(&["branch", "--contains", "main"]);
    r2.assert_parity(&["rev-list", "--left-right", "--count", "skew_br...cc_2"]);

    // Dirty & staged worktree must bypass implicit-HEAD blame so `Not Committed Yet` matches stock git
    // (`-s` suppresses live `time(NULL)` seconds on `Not Committed Yet` lines to avoid wall-clock second rollover):
    r2.write_file("src/lib.rs", b"pub fn alpha() -> i32 {\n    999\n}\n");
    r2.assert_parity(&["blame", "-s", "-L", "1,2", "src/lib.rs"]);
    assert!(r2.git(&["add", "src/lib.rs"]).status.success());
    r2.assert_parity(&["blame", "-s", "-L", "1,2", "src/lib.rs"]);
    assert!(
        r2.git(&["checkout", "-q", "--", "src/lib.rs"])
            .status
            .success()
    );

    // Fast Path C: remove any `.zgwalk` sidecar and confirm non-linear `HEAD` walk still accelerates:
    for ent in fs::read_dir(&r2.cache).unwrap().flatten() {
        if ent.path().extension().and_then(|s| s.to_str()) == Some("zgwalk") {
            fs::remove_file(ent.path()).unwrap();
        }
    }
    let v_fpc = String::from_utf8_lossy(
        &r2.zgit(&["--verify", "log", "--oneline", "-S", "symdiff_left_tok"])
            .stdout,
    )
    .into_owned();
    assert!(
        v_fpc.contains("accelerated-log"),
        "expected Fast Path C non-linear acceleration without .zgwalk, got:\n{v_fpc}"
    );
    r2.assert_parity(&["log", "--oneline", "-S", "symdiff_left_tok"]);

    // Grok #3: linked worktree rebased onto an older indexed ancestor (`v0`, not `main` HEAD):
    let wt_dir = r2.root.parent().unwrap().join("v013_rebased_wt");
    assert!(
        r2.git(&[
            "worktree",
            "add",
            "-q",
            "-b",
            "wt_rebased",
            wt_dir.to_str().unwrap(),
            "v0"
        ])
        .status
        .success()
    );
    fs::write(wt_dir.join("src/wt_feat.rs"), b"wt_pending_tok_v013\n").unwrap();
    assert!(
        Command::new(stock_git())
            .args(["add", "-A"])
            .current_dir(&wt_dir)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new(stock_git())
            .args(["commit", "-q", "-m", "wt commit on v0"])
            .current_dir(&wt_dir)
            .status()
            .unwrap()
            .success()
    );
    let wt_ver = Command::new(zgit_bin())
        .args(["--verify", "log", "--oneline", "-S", "wt_pending_tok_v013"])
        .current_dir(&wt_dir)
        .env("ZGIT_GIT_BIN", stock_git())
        .env("ZGIT_CACHE_DIR", &r2.cache)
        .output()
        .unwrap();
    assert!(
        String::from_utf8_lossy(&wt_ver.stdout).contains("accelerated-log"),
        "expected rebased worktree pending window acceleration, got:\n{}",
        String::from_utf8_lossy(&wt_ver.stdout)
    );
    let wt_g = Command::new(stock_git())
        .args(["log", "--oneline", "-S", "wt_pending_tok_v013"])
        .current_dir(&wt_dir)
        .output()
        .unwrap();
    let wt_z = Command::new(zgit_bin())
        .args(["log", "--oneline", "-S", "wt_pending_tok_v013"])
        .current_dir(&wt_dir)
        .env("ZGIT_GIT_BIN", stock_git())
        .env("ZGIT_CACHE_DIR", &r2.cache)
        .output()
        .unwrap();
    assert_eq!(wt_g.stdout, wt_z.stdout);

    // 6. Opus U1: unindexable `-G` regex on >= 1,500-commit warm repo hits parallel-render fast path:
    let r_big = TempRepo::new("v013_parallel_unindexed");
    let mut fi = Command::new(stock_git())
        .args(["fast-import", "--quiet"])
        .current_dir(&r_big.root)
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let stdin = fi.stdin.as_mut().unwrap();
        for i in 1..=1_520u32 {
            let msg = format!("c{i}\n");
            let blob = format!("rec_{i}_val\n");
            write!(
                stdin,
                "commit refs/heads/main\nmark :{i}\ncommitter T <t@e.com> {} +0000\ndata {}\n{msg}",
                1_700_000_000u64 + i as u64,
                msg.len()
            )
            .unwrap();
            if i > 1 {
                writeln!(stdin, "from :{}", i - 1).unwrap();
            }
            write!(
                stdin,
                "M 100644 inline f.txt\ndata {}\n{blob}\n",
                blob.len()
            )
            .unwrap();
        }
    }
    assert!(fi.wait().unwrap().success());
    assert!(
        r_big
            .git(&["checkout", "-q", "-f", "main"])
            .status
            .success()
    );
    assert!(r_big.zgit(&["--rebuild-index"]).status.success());
    // Sub-group alternation `^rec_(5|750|1515)_val$` expands into 3 exact literals (`accelerated-log`),
    // while character-class `^rec_[0-9]{4}_val$` / `^[0-9]{4}$` is unindexed and hits `parallel-render`:
    r_big.assert_parity(&["log", "--oneline", "-G", "^rec_(5|750|1515)_val$"]);
    let v_alt = String::from_utf8_lossy(
        &r_big
            .zgit(&[
                "--verify",
                "log",
                "--oneline",
                "-G",
                "^rec_(5|750|1515)_val$",
            ])
            .stdout,
    )
    .into_owned();
    assert!(
        v_alt.contains("accelerated-log"),
        "expected accelerated-log on alternation -G, got:\n{v_alt}"
    );
    r_big.assert_parity(&["log", "--oneline", "-G", "^rec_151[0-9]_val$"]);
    r_big.assert_parity(&["log", "--oneline", "-G", "[0-9]{4}"]);
    if std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
        >= 2
    {
        let v_par = String::from_utf8_lossy(
            &r_big
                .zgit(&["--verify", "log", "--oneline", "-G", "[0-9]{4}"])
                .stdout,
        )
        .into_owned();
        assert!(
            v_par.contains("parallel-render"),
            "expected parallel-render on >=1500-commit unindexed -G, got:\n{v_par}"
        );
    }

    // 7. Muse M1 (contended batch leader receiving SIGTERM on silent child exits promptly):
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        use std::time::Instant;

        let mock_git = scratch_dir("v013_sigterm_leader").join("silent_git.sh");
        fs::write(
            &mock_git,
            b"#!/bin/sh\nif [ \"$1\" = \"rev-parse\" ]; then exec /usr/bin/git \"$@\"; fi\ntrap 'exit 143' TERM INT\nsleep 10\n",
        )
        .unwrap();
        fs::set_permissions(&mock_git, fs::Permissions::from_mode(0o755)).unwrap();

        let mut leader = Command::new(zgit_bin())
            .args(["status", "--porcelain"])
            .current_dir(&r2.root)
            .env("ZGIT_GIT_BIN", &mock_git)
            .env("ZGIT_CACHE_DIR", &r2.cache)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        thread::sleep(Duration::from_millis(80));
        let mut follower = Command::new(zgit_bin())
            .args(["status", "--porcelain"])
            .current_dir(&r2.root)
            .env("ZGIT_GIT_BIN", &mock_git)
            .env("ZGIT_CACHE_DIR", &r2.cache)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        thread::sleep(Duration::from_millis(80));

        let t0 = Instant::now();
        let _ = Command::new("kill")
            .args(["-TERM", &leader.id().to_string()])
            .status();
        let _ = leader.wait();
        let elapsed = t0.elapsed();
        let _ = Command::new("kill")
            .args(["-TERM", &follower.id().to_string()])
            .status();
        let _ = follower.wait();
        assert!(
            elapsed < Duration::from_secs(3),
            "contended batch leader took too long after SIGTERM: {elapsed:?}"
        );
    }
}

#[test]
fn v013_pass2_multi_model_audit_regressions() {
    // 1. Opus H1a/H1b/H1c + M4 + Neon F1 (`relevant_commit` range boundary merge simplification):
    let rb = TempRepo::new("v013_pass2_boundary_merges");
    rb.write_file("f.txt", b"0\n");
    rb.write_file("other.txt", b"0\n");
    rb.commit_all("base");
    rb.git(&["branch", "p0_anc"]);
    rb.git(&["branch", "side_mod"]);
    rb.git(&["branch", "side_same"]);

    rb.git(&["checkout", "-q", "p0_anc"]);
    rb.write_file("other.txt", b"anc\n");
    rb.commit_all("p0_anc_c");
    rb.git(&["branch", "neg_bot"]);

    rb.git(&["checkout", "-q", "neg_bot"]);
    rb.write_file("other.txt", b"bot\n");
    rb.commit_all("neg_bot_c");

    rb.git(&["checkout", "-q", "side_mod"]);
    rb.write_file("f.txt", b"1\n");
    rb.commit_all("side_mod_c");

    rb.git(&["checkout", "-q", "side_same"]);
    rb.write_file("other.txt", b"side_same\n");
    rb.commit_all("side_same_c");

    // `m_keep`: p0=`p0_anc`, p1=`side_mod`, result has `f.txt=1`
    rb.git(&["checkout", "-q", "-B", "m_keep", "p0_anc"]);
    assert!(
        rb.git(&["merge", "--no-ff", "-m", "m_keep", "side_mod"])
            .status
            .success()
    );

    // `m_p0_same`: p0=`p0_anc`, p1=`side_mod`, `-s ours` keeps `f.txt=0` (TREESAME to p0_anc only!)
    rb.git(&["checkout", "-q", "-B", "m_p0_same", "p0_anc"]);
    assert!(
        rb.git(&[
            "merge",
            "--no-ff",
            "-s",
            "ours",
            "-m",
            "m_p0_same",
            "side_mod"
        ])
        .status
        .success()
    );

    // `m_bot_p0`: p0=`neg_bot` (`BOTTOM`), p1=`side_same`, `-s ours` keeps `f.txt=0`
    rb.git(&["checkout", "-q", "-B", "m_bot_p0", "neg_bot"]);
    assert!(
        rb.git(&[
            "merge",
            "--no-ff",
            "-s",
            "ours",
            "-m",
            "m_bot_p0",
            "side_same"
        ])
        .status
        .success()
    );

    // `m_both_anc`: p0=`p0_anc` (`!BOTTOM`), p1=`base` (`!BOTTOM`), result keeps `f.txt=0`
    rb.git(&["checkout", "-q", "-B", "m_both_anc", "p0_anc"]);
    assert!(
        rb.git(&[
            "merge",
            "--no-ff",
            "-s",
            "ours",
            "-m",
            "m_both_anc",
            "HEAD~1"
        ])
        .status
        .success()
    );

    assert!(rb.zgit(&["--rebuild-index"]).status.success());
    for args in [
        &["log", "--oneline", "neg_bot..m_keep", "--", "f.txt"][..],
        &["log", "--oneline", "neg_bot..m_p0_same", "--", "f.txt"][..],
        &[
            "log",
            "--oneline",
            "--first-parent",
            "neg_bot..m_p0_same",
            "--",
            "f.txt",
        ][..],
        &["log", "--oneline", "neg_bot..m_bot_p0", "--", "f.txt"][..],
        &["log", "--oneline", "neg_bot..m_both_anc", "--", "f.txt"][..],
        // Opus M1: `--left-right --count A...B -- <path>` preserves `<left>\t<right>` output!
        &[
            "rev-list",
            "--left-right",
            "--count",
            "neg_bot...m_keep",
            "--",
            "f.txt",
        ][..],
        // Opus L3: bare `..` is a pathspec, NOT `HEAD..HEAD`!
        &["diff", "--name-only", "..", "--"][..],
    ] {
        rb.assert_parity(args);
    }

    // 2. Opus H2 (`refs/replace/*` must defer `diff --name-only` / `--name-status` to stock `git`):
    let rr = TempRepo::new("v013_pass2_replace_diff_names");
    rr.write_file("a.txt", b"v1\n");
    rr.commit_all("c1");
    rr.write_file("a.txt", b"v2\n");
    rr.commit_all("c2");
    rr.write_file("replaced.txt", b"surrogate\n");
    rr.commit_all("c3_surrogate");
    let c2_hex = String::from_utf8(rr.git(&["rev-parse", "HEAD~1"]).stdout)
        .unwrap()
        .trim()
        .to_string();
    let c3_hex = String::from_utf8(rr.git(&["rev-parse", "HEAD"]).stdout)
        .unwrap()
        .trim()
        .to_string();
    assert!(rr.git(&["replace", &c2_hex, &c3_hex]).status.success());
    rr.assert_parity(&["diff", "--name-only", "HEAD~2", "HEAD~1"]);
    rr.assert_parity(&["diff", "--name-status", "HEAD~2", "HEAD~1"]);

    // 3. Opus M2 (`.gitattributes` clean conversion CRLF implicit-`HEAD` `blame` parity):
    let rc = TempRepo::new("v013_pass2_blame_crlf_attr");
    rc.write_file(".gitattributes", b"* text=auto eol=lf\n");
    rc.write_file("line.txt", b"alpha\nbeta\n");
    rc.commit_all("lf_commit");
    assert!(rc.zgit(&["--rebuild-index"]).status.success());
    fs::write(rc.root.join("line.txt"), b"alpha\r\nbeta\r\n").unwrap();
    rc.assert_parity(&["blame", "-s", "line.txt"]);

    // 4. Opus M3 (`diff --name-status` with trailing-slash gitlink pathspec `-- submod/`):
    let sub = TempRepo::new("v013_pass2_sub_child");
    sub.write_file("s.txt", b"1\n");
    sub.commit_all("s1");
    let sub_h1 = String::from_utf8(sub.git(&["rev-parse", "HEAD"]).stdout)
        .unwrap()
        .trim()
        .to_string();
    sub.write_file("s.txt", b"2\n");
    sub.commit_all("s2");
    let sub_h2 = String::from_utf8(sub.git(&["rev-parse", "HEAD"]).stdout)
        .unwrap()
        .trim()
        .to_string();

    let sup = TempRepo::new("v013_pass2_sub_super");
    sup.write_file("top.txt", b"a\n");
    assert!(sup.git(&["add", "top.txt"]).status.success());
    assert!(
        sup.git(&[
            "update-index",
            "--add",
            "--cacheinfo",
            &format!("160000,{sub_h1},submod"),
        ])
        .status
        .success()
    );
    assert!(sup.git(&["commit", "-q", "-m", "sup1"]).status.success());
    assert!(
        sup.git(&[
            "update-index",
            "--cacheinfo",
            &format!("160000,{sub_h2},submod"),
        ])
        .status
        .success()
    );
    assert!(sup.git(&["commit", "-q", "-m", "sup2"]).status.success());
    sup.assert_parity(&["diff", "--name-status", "HEAD~1", "HEAD", "--", "submod/"]);
    sup.assert_parity(&["diff", "--name-only", "HEAD~1", "HEAD", "--", "submod/"]);
}
