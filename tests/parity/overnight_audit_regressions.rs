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
