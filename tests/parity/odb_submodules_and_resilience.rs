//! Submodules, dircache/gitattributes safety, replace refs, corrupt ODB resilience, commit-graph EDGE chunks, and POSIX regex parity.

use std::{
    env, fs,
    path::PathBuf,
    process::{Command, Stdio},
};

use super::harness::{TempRepo, stock_git, zgit_bin};

#[test]
fn submodules_dircache_gitattributes_pending_window_and_plumbing() {
    let r = TempRepo::new("submodules-dircache");
    r.write_file("src/follow.rs", b"fn v0() {}\n");
    r.write_file("src/other.rs", b"pub const X: usize = 0;\n");
    r.commit_all("c0");
    assert!(
        r.git(&["mv", "src/follow.rs", "src/renamed.rs"])
            .status
            .success()
    );
    r.write_file("src/renamed.rs", b"fn v0() {}\nfn v1() {}\n");
    r.commit_all("c1-rename");
    for k in 2..=8 {
        if k % 3 == 0 {
            r.write_file(
                "src/renamed.rs",
                format!("fn v0() {{}}\nfn v{k}() {{}}\n").as_bytes(),
            );
        } else {
            r.write_file(
                "src/other.rs",
                format!("pub const X: usize = {k};\n").as_bytes(),
            );
        }
        r.commit_all(&format!("c{k}"));
    }

    // Cold (and stale-format) non-pickaxe `--since` / `--grep` / `-- path` must not build `.zgidx` inline:
    let cold_since = r.zgit(&["--verify", "log", "--oneline", "--since=2 days ago"]);
    assert!(cold_since.status.success());
    let cold_since_txt = String::from_utf8_lossy(&cold_since.stdout);
    assert!(
        cold_since_txt.contains("guarded-passthrough"),
        "cold --since must not build .zgidx inline:\n{cold_since_txt}"
    );
    assert!(
        !fs::read_dir(&r.cache)
            .ok()
            .into_iter()
            .flatten()
            .flatten()
            .any(|e| e.path().extension().is_some_and(|x| x == "zgidx")),
        "verify cold --since should not leave a synchronously built .zgidx"
    );

    assert!(r.zgit(&["--rebuild-index"]).status.success());

    // Simulate stale format v25 header: path query must still bypass inline rebuild.
    let zgidx = fs::read_dir(&r.cache)
        .unwrap()
        .filter_map(Result::ok)
        .map(|e| e.path())
        .find(|p| p.extension().is_some_and(|x| x == "zgidx"))
        .unwrap();
    let mut raw_idx = fs::read(&zgidx).unwrap();
    raw_idx[8..12].copy_from_slice(&25u32.to_le_bytes());
    fs::write(&zgidx, &raw_idx).unwrap();
    let stale_v = String::from_utf8_lossy(
        &r.zgit(&["--verify", "log", "--oneline", "--", "src/renamed.rs"])
            .stdout,
    )
    .into_owned();
    assert!(
        stale_v.contains("guarded-passthrough"),
        "stale-format index must not trigger synchronous rebuild on path log:\n{stale_v}"
    );
    assert!(r.zgit(&["--rebuild-index"]).status.success());

    //B2: `log --follow --skip=0..5` parity across interleaved non-touching commits & rename!
    for sk in 0..=5 {
        let sk_arg = format!("--skip={sk}");
        r.assert_parity(&[
            "log",
            "--format=%H",
            "--follow",
            &sk_arg,
            "--",
            "src/renamed.rs",
        ]);
        r.assert_parity(&[
            "log",
            "--format=%H",
            "--follow",
            &sk_arg,
            "-S",
            "fn v",
            "--",
            "src/renamed.rs",
        ]);
    }

    //P5 & P8: Benign `-c` blob show / merge-base acceleration + >512-commit range/rev path acceleration!
    for accel_q in [
        &[
            "--verify",
            "-c",
            "color.ui=false",
            "-c",
            "core.quotepath=false",
            "show",
            "HEAD:src/renamed.rs",
        ][..],
        &[
            "--verify",
            "-c",
            "advice.detachedHead=false",
            "merge-base",
            "HEAD~4",
            "HEAD",
        ],
    ] {
        let v = String::from_utf8_lossy(&r.zgit(accel_q).stdout).into_owned();
        assert!(
            v.contains("accelerated-log"),
            "expected accelerated-log for {accel_q:?}:\n{v}"
        );
    }

    let r_big = TempRepo::new("range-path-walk");
    {
        let mut fi = String::with_capacity(64_000);
        for k in 1..=530usize {
            let path = if k % 120 == 0 {
                "src/rare_target.rs"
            } else {
                "src/noise.rs"
            };
            let data = format!("pub const STEP: usize = {k};\n");
            fi.push_str(&format!(
                "commit refs/heads/main\nmark :{k}\ncommitter P <p@t.io> {} +0000\ndata 4\nc{k:03}\n",
                1_700_000_000 + k * 10
            ));
            if k > 1 {
                fi.push_str(&format!("from :{}\n", k - 1));
            }
            fi.push_str(&format!(
                "M 100644 inline {path}\ndata {}\n{data}\n",
                data.len()
            ));
        }
        let mut child = Command::new(stock_git())
            .args(["fast-import", "--quiet"])
            .current_dir(&r_big.root)
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        {
            use std::io::Write as _;
            let mut sin = child.stdin.take().unwrap();
            sin.write_all(fi.as_bytes()).unwrap();
        }
        assert!(child.wait().unwrap().success());
        assert!(
            r_big
                .git(&["checkout", "-q", "-f", "main"])
                .status
                .success()
        );
    }
    assert!(r_big.zgit(&["--rebuild-index"]).status.success());
    for p5_q in [
        &[
            "--verify",
            "log",
            "--oneline",
            "HEAD~300..HEAD",
            "--",
            "src/rare_target.rs",
        ][..],
        &[
            "--verify",
            "log",
            "--oneline",
            "HEAD~50",
            "--",
            "src/rare_target.rs",
        ],
        &[
            "--verify",
            "log",
            "--oneline",
            "--all",
            "--",
            "src/rare_target.rs",
        ],
    ] {
        let v = String::from_utf8_lossy(&r_big.zgit(p5_q).stdout).into_owned();
        assert!(
            v.contains("accelerated-log"),
            "expected P5 accelerated-log for {p5_q:?}:\n{v}"
        );
    }

    //P10: Linked worktree at same HEAD shares main walk immediately with zero `.zgwalk` sidecar,
    //and +1 commit ahead uses zero-rewrite pending window!
    let wt_same_dir = r_big.root.parent().unwrap().join("wt_w9_same");
    assert!(
        r_big
            .git(&[
                "worktree",
                "add",
                "-q",
                "-b",
                "wt-same",
                wt_same_dir.to_str().unwrap(),
                "HEAD"
            ])
            .status
            .success()
    );
    let wt_same = TempRepo {
        root: wt_same_dir.clone(),
        cache: r_big.cache.clone(),
    };
    let wt_v0 = String::from_utf8_lossy(
        &wt_same
            .zgit(&["--verify", "log", "--oneline", "-S", "STEP: usize = 120"])
            .stdout,
    )
    .into_owned();
    assert!(
        wt_v0.contains("accelerated-log"),
        "expected zero-sidecar worktree hit:\n{wt_v0}"
    );
    wt_same.write_file("src/wt_new.rs", b"pub const WT_DELTA_TOKEN_909: u32 = 1;\n");
    wt_same.commit_all("wt-ahead-1");
    let wt_v1 = String::from_utf8_lossy(
        &wt_same
            .zgit(&["--verify", "log", "--oneline", "-S", "WT_DELTA_TOKEN_909"])
            .stdout,
    )
    .into_owned();
    assert!(
        wt_v1.contains("accelerated-log"),
        "expected worktree pending-window hit:\n{wt_v1}"
    );
    std::mem::forget(wt_same);
    let _ = fs::remove_dir_all(&wt_same_dir);
    assert!(r_big.git(&["worktree", "prune"]).status.success());

    //B4: Malformed config values must exit 128 identically to stock `git`!
    for bad_cfg in [
        "core.checkStat=never",
        "feature.experimental=maybe",
        "commitGraph.generationVersion=9",
        "core.packedGitLimit=-5",
        "index.version=99",
        "core.safecrlf=bogus",
        "core.disambiguate=bogus",
        "push.default=bogus",
        "push.default=Simple",
        "core.createObject=bogus",
        "core.fsyncObjectFiles=true",
        "core.looseCompression=99",
        "core.warnAmbiguousRefs=bogus",
        "branch.autoSetupRebase=bogus",
        "pack.packSizeLimit=-1",
        "log.date=bogus",
        "log.follow=bogus",
        "diff.noprefix=bogus",
        "diff.autorefreshindex=bogus",
        "diff.ignoresubmodules=bogus",
        "log.showRoot=bogus",
        "submodule.recurse=bogus",
        "color.ui =false",
        "color.ui= false",
        "advice.foo_bar=false",
        "advice.=false",
    ] {
        r.assert_parity(&["-c", bad_cfg, "rev-list", "--count", "--no-merges", "HEAD"]);
        r.assert_parity(&["-c", bad_cfg, "show", "HEAD:src/renamed.rs"]);
    }

    //Item 5: `--merges` / `--no-merges` combined with `--[no-]min-parents` / `--[no-]max-parents`!
    for parent_q in [
        &[
            "log",
            "--oneline",
            "--merges",
            "--min-parents=1",
            "-S",
            "fn v1",
        ][..],
        &[
            "log",
            "--oneline",
            "--merges",
            "--min-parents=0",
            "-S",
            "fn v1",
        ],
        &[
            "log",
            "--oneline",
            "--merges",
            "--no-min-parents",
            "-S",
            "fn v1",
        ],
        &[
            "log",
            "--oneline",
            "--no-merges",
            "--max-parents=2",
            "-S",
            "fn v1",
        ],
        &[
            "log",
            "--oneline",
            "--no-merges",
            "--no-max-parents",
            "-S",
            "fn v1",
        ],
        &["log", "--oneline", "--merges", "--no-merges", "-S", "fn v1"],
    ] {
        r.assert_parity(parent_q);
    }

    //B1 & B5: `submodule.recurse=true` and invalid `GIT_ATTR_SOURCE` on multi-revision `git grep`!
    let sub_src = TempRepo::new("submod-src");
    sub_src.write_file("in.txt", b"zebracrossing_submod_token\n");
    sub_src.commit_all("sub-init");
    let sup = TempRepo::new("submod-super");
    sup.write_file("root.txt", b"super-init\n");
    sup.commit_all("sup-c0");
    assert!(
        sup.git(&[
            "-c",
            "protocol.file.allow=always",
            "submodule",
            "add",
            "-q",
            sub_src.root.to_str().unwrap(),
            "sm",
        ])
        .status
        .success()
    );
    sup.commit_all("sup-c1-add-sm");
    sup.write_file("root.txt", b"super-v2\n");
    sup.commit_all("sup-c2");
    assert!(sup.zgit(&["--rebuild-index"]).status.success());
    assert!(
        sup.git(&["config", "submodule.recurse", "true"])
            .status
            .success()
    );
    sup.assert_parity(&["grep", "zebracrossing_submod_token", "HEAD", "HEAD~1"]);
    sup.assert_parity(&["grep", "-l", "zebracrossing_submod_token", "HEAD", "HEAD~1"]);
    sup.assert_parity(&[
        "grep",
        "--no-recurse-submodules",
        "zebracrossing_submod_token",
        "HEAD",
        "HEAD~1",
    ]);

    //B5: bad `GIT_ATTR_SOURCE` on multi-rev `git grep`
    let g_bad_attr = Command::new(stock_git())
        .args(["grep", "-l", "-I", "super", "HEAD", "HEAD~1"])
        .current_dir(&sup.root)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_ATTR_SOURCE", "refs/heads/nonexistent_attr_tree_999")
        .output()
        .unwrap();
    let z_bad_attr = Command::new(zgit_bin())
        .args(["grep", "-l", "-I", "super", "HEAD", "HEAD~1"])
        .current_dir(&sup.root)
        .env("ZGIT_GIT_BIN", stock_git())
        .env("ZGIT_CACHE_DIR", &sup.cache)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_ATTR_SOURCE", "refs/heads/nonexistent_attr_tree_999")
        .output()
        .unwrap();
    assert_eq!(z_bad_attr.status.code(), g_bad_attr.status.code());
    assert_eq!(z_bad_attr.stdout, g_bad_attr.stdout);

    //B6: Tracked `.gitattributes` (root AND nested) deleted from working tree in a repo containing gitlinks,
    //while keeping full acceleration when all tracked `.gitattributes` exist (or were cleanly `git rm`d)!
    assert!(
        sup.git(&["config", "--unset", "submodule.recurse"])
            .status
            .success()
    );
    sup.write_file(".gitattributes", b"*.bin -diff\n");
    sup.write_file("sub/.gitattributes", b"*.dat -diff\n");
    sup.write_file("data.bin", b"needle_attr_gitlink_42\n");
    sup.write_file("sub/item.dat", b"nested_attr_gitlink_77\n");
    sup.commit_all("sup-c3-attr");
    assert!(sup.zgit(&["--rebuild-index"]).status.success());
    //Both `.gitattributes` present on disk -> safe & accelerated (monorepo case)!
    let v_present = String::from_utf8_lossy(
        &sup.zgit(&[
            "--verify",
            "log",
            "--oneline",
            "-S",
            "__absent_needle_monorepo__",
        ])
        .stdout,
    )
    .into_owned();
    assert!(
        v_present.contains("accelerated-log"),
        "expected accelerated-log when .gitattributes present:\n{v_present}"
    );
    //Nested `sub/.gitattributes` missing from worktree while root `.gitattributes` remains -> passthrough parity!
    fs::remove_file(sup.root.join("sub/.gitattributes")).unwrap();
    sup.assert_parity(&["log", "--oneline", "--stat", "-G", "nested_attr_gitlink_77"]);
    //Root `.gitattributes` missing too -> passthrough parity!
    fs::remove_file(sup.root.join(".gitattributes")).unwrap();
    sup.assert_parity(&["log", "--oneline", "--stat", "-G", "needle_attr_gitlink_42"]);
    //Cleanly `git rm`d from index (`monorepo` historical-only case) -> accelerated again!
    assert!(
        sup.git(&["rm", "-q", ".gitattributes", "sub/.gitattributes"])
            .status
            .success()
    );
    sup.commit_all("sup-c4-rm-attr");
    assert!(sup.zgit(&["--rebuild-index"]).status.success());
    let v_rm = String::from_utf8_lossy(
        &sup.zgit(&[
            "--verify",
            "log",
            "--oneline",
            "-S",
            "__absent_needle_monorepo__",
        ])
        .stdout,
    )
    .into_owned();
    assert!(
        v_rm.contains("accelerated-log"),
        "expected accelerated-log when no .gitattributes in index:\n{v_rm}"
    );

    // After commit/gc, plain `--since` must take `since-head` immediately without blocking to rebuild:
    r_big.write_file("src/post_commit.rs", b"pub const AFTER_COMMIT: u32 = 1;\n");
    r_big.commit_all("post-commit-since");
    let v_since_dirty = String::from_utf8_lossy(
        &r_big
            .zgit(&["--verify", "log", "--oneline", "--since=@1700000000"])
            .stdout,
    )
    .into_owned();
    assert!(
        v_since_dirty.contains("since-head"),
        "expected immediate since-head passthrough after new commit:\n{v_since_dirty}"
    );

    // Reftable + detached linked worktree `--all`:
    let rt_dir = r.cache.parent().unwrap().join("zgit-w9-reftable-repo");
    let rt_cache = r.cache.parent().unwrap().join("zgit-w9-reftable-cache");
    let _ = fs::remove_dir_all(&rt_dir);
    let _ = fs::remove_dir_all(&rt_cache);
    fs::create_dir_all(&rt_dir).unwrap();
    fs::create_dir_all(&rt_cache).unwrap();
    if Command::new(stock_git())
        .args(["init", "-q", "-b", "main", "--ref-format=reftable"])
        .current_dir(&rt_dir)
        .status()
        .is_ok_and(|s| s.success())
    {
        let rt = TempRepo {
            root: rt_dir.clone(),
            cache: rt_cache.clone(),
        };
        let _ = rt.git(&["config", "user.name", "Test"]);
        let _ = rt.git(&["config", "user.email", "t@e.st"]);
        rt.write_file("a.txt", b"base\n");
        rt.commit_all("rt-base");
        assert!(rt.zgit(&["--rebuild-index"]).status.success());
        let rt_wt_dir = r.cache.parent().unwrap().join("wt_w9_reftable_det");
        let _ = fs::remove_dir_all(&rt_wt_dir);
        assert!(
            rt.git(&[
                "worktree",
                "add",
                "-q",
                "--detach",
                rt_wt_dir.to_str().unwrap(),
                "HEAD"
            ])
            .status
            .success()
        );
        let rt_wt = TempRepo {
            root: rt_wt_dir.clone(),
            cache: rt_cache.clone(),
        };
        rt_wt.write_file("wt.txt", b"reftable_detached_secret\n");
        rt_wt.commit_all("rt-wt-only-secret");
        let cnt_out = rt.zgit(&["rev-list", "--count", "--all"]);
        assert_eq!(String::from_utf8_lossy(&cnt_out.stdout).trim(), "2");
        rt.assert_parity(&["rev-list", "--count", "--all"]);
        rt.assert_parity(&["log", "--oneline", "--all", "--grep=rt-wt-only-secret"]);
        std::mem::forget(rt_wt);
        let _ = fs::remove_dir_all(&rt_wt_dir);
    }
    let _ = fs::remove_dir_all(&rt_dir);
    let _ = fs::remove_dir_all(&rt_cache);

    //S1: `ZGIT_CACHE_MAX_MB` LRU budget eviction in `--cache --gc`!
    let lru_cache = r.cache.parent().unwrap().join("zgit-w9-lru-cache");
    let _ = fs::remove_dir_all(&lru_cache);
    fs::create_dir_all(&lru_cache).unwrap();
    let fake_old = lru_cache.join("00000000000000000000000000000001.zgidx");
    fs::write(&fake_old, vec![0xABu8; 2 * 1024 * 1024]).unwrap();
    let gc_out = Command::new(zgit_bin())
        .args(["--cache", "--gc"])
        .env("ZGIT_GIT_BIN", stock_git())
        .env("ZGIT_CACHE_DIR", &lru_cache)
        .env("ZGIT_CACHE_MAX_MB", "1")
        .output()
        .unwrap();
    assert!(gc_out.status.success());
    assert!(
        !fake_old.exists(),
        "expected >1 MiB invalid/LRU zgidx evicted under ZGIT_CACHE_MAX_MB=1"
    );
    let _ = fs::remove_dir_all(&lru_cache);

    //Tick-2 parity regressions: `-L` with `%S` & ambiguous rev/file, ref-filter 0-hit flag validation,
    //valueless nonbool config (`core.abbrev`), `core.abbrev=true/1/41`, `grep.patternType=PERL`,
    //invalid boolean env (`GIT_NO_LAZY_FETCH=bogus`), and in-process `GIT_CONFIG_COUNT`!
    let r_t2 = TempRepo::new("pending-window-plumbing");
    r_t2.write_file("src/renamed.rs", b"fn v0() {}\nfn v1() {}\n");
    r_t2.write_file("main", b"file-named-like-branch\n");
    r_t2.commit_all("t2-init");
    assert!(r_t2.zgit(&["--rebuild-index"]).status.success());
    r_t2.assert_parity(&["log", "-s", "-L1,1:src/renamed.rs", "--format=%h %S"]);
    r_t2.assert_parity(&["log", "-L1,1:src/renamed.rs", "main"]);
    r_t2.assert_parity(&["log", "-L1,1:src/renamed.rs", "main", "--"]);
    r_t2.assert_parity(&["branch", "--column", "-v", "--no-merged", "HEAD"]);
    r_t2.assert_parity(&["for-each-ref", "--shell", "--perl", "--no-merged", "HEAD"]);
    r_t2.assert_parity(&["for-each-ref", "--count=99999999999", "--no-merged", "HEAD"]);
    for t2_cfg in [
        "core.abbrev",
        "core.abbrev=true",
        "core.abbrev=1",
        "core.abbrev=41",
        "diff.srcprefix",
        "core.editor",
        "color.diff.old",
        "color.decorate.head=bogus",
        "diff.foo.binary=bogus",
        "grep.patternType=PERL",
        "commitGraph.changedPathsVersion=9",
        "core.attributesFile=~__zgit_no_such_user_999__/attr",
    ] {
        r_t2.assert_parity(&["-c", t2_cfg, "show", "HEAD:src/renamed.rs"]);
        r_t2.assert_parity(&["-c", t2_cfg, "cat-file", "-p", "HEAD:src/renamed.rs"]);
    }
    let g_env = Command::new(stock_git())
        .args(["show", "HEAD:src/renamed.rs"])
        .current_dir(&r_t2.root)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_NO_LAZY_FETCH", "bogus")
        .output()
        .unwrap();
    let z_env = Command::new(zgit_bin())
        .args(["show", "HEAD:src/renamed.rs"])
        .current_dir(&r_t2.root)
        .env("ZGIT_GIT_BIN", stock_git())
        .env("ZGIT_CACHE_DIR", &r_t2.cache)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_NO_LAZY_FETCH", "bogus")
        .output()
        .unwrap();
    assert_eq!(z_env.status.code(), g_env.status.code());
    assert_eq!(z_env.stderr, g_env.stderr);

    let z_cfg_cnt = Command::new(zgit_bin())
        .args(["--verify", "show", "HEAD:src/renamed.rs"])
        .current_dir(&r_t2.root)
        .env("ZGIT_GIT_BIN", stock_git())
        .env("ZGIT_CACHE_DIR", &r_t2.cache)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_COUNT", "1")
        .env("GIT_CONFIG_KEY_0", "color.ui")
        .env("GIT_CONFIG_VALUE_0", "false")
        .output()
        .unwrap();
    let z_cfg_s = String::from_utf8_lossy(&z_cfg_cnt.stdout);
    assert!(
        z_cfg_s.contains("PASS [accelerated-log]"),
        "expected accelerated-log with GIT_CONFIG_COUNT:\n{z_cfg_s}"
    );

    // (A) `git add` & `git commit` must NOT rewrite `.zgidx` (`monorepo` zero-rewrite pending window
    //+ `--since` + `--author` + `rev-list --count`), (B) in-process `rev-parse`, `symbolic-ref`, `show <rev>:<dir>`,
    //and `cat-file -e/-t/-s/-p/commit/tree`, and (C) all 11 parity edge cases!
    let zgidx_t2 = fs::read_dir(&r_t2.cache)
        .unwrap()
        .filter_map(Result::ok)
        .map(|e| e.path())
        .find(|p| p.extension().is_some_and(|x| x == "zgidx"))
        .unwrap();
    let idx_bytes_before = fs::read(&zgidx_t2).unwrap();
    r_t2.write_file("src/s11_staged.rs", b"pub const STAGED_ONLY: u32 = 1;\n");
    assert!(r_t2.git(&["add", "src/s11_staged.rs"]).status.success());
    let v_after_add = String::from_utf8_lossy(
        &r_t2
            .zgit(&[
                "--verify",
                "log",
                "--oneline",
                "-S",
                "no_such_symbol_xyz_pending",
            ])
            .stdout,
    )
    .into_owned();
    assert!(
        v_after_add.contains("PASS [accelerated-log]"),
        "expected warm hit after git add:\n{v_after_add}"
    );
    assert_eq!(
        fs::read(&zgidx_t2).unwrap(),
        idx_bytes_before,
        "git add must not rewrite .zgidx!"
    );

    r_t2.commit_all("s11-pending-commit");
    for s11_accel in [
        &[
            "--verify",
            "log",
            "--no-ext-diff",
            "--no-textconv",
            "--since=2000-01-01",
            "--fixed-strings",
            "--author=ZenGit",
            "--format=%h %s",
            "-n",
            "20",
            "--skip=0",
        ][..],
        &["--verify", "rev-list", "--count", "HEAD"],
        &["--verify", "rev-parse", "HEAD"],
        &["--verify", "rev-parse", "--verify", "HEAD~1"],
        &["--verify", "rev-parse", "--verify", "HEAD^{tree}"],
        &["--verify", "rev-parse", "--abbrev-ref", "HEAD"],
        &["--verify", "rev-parse", "--symbolic-full-name", "HEAD"],
        &["--verify", "rev-parse", "--show-toplevel"],
        &["--verify", "rev-parse", "--is-inside-work-tree"],
        &["--verify", "rev-parse", "--is-inside-git-dir"],
        &["--verify", "rev-parse", "--is-bare-repository"],
        &["--verify", "rev-parse", "--show-prefix"],
        &["--verify", "symbolic-ref", "HEAD"],
        &["--verify", "symbolic-ref", "--short", "HEAD"],
        &["--verify", "show", "HEAD:"],
        &["--verify", "show", "HEAD:src"],
        &["--verify", "show", "HEAD:src/"],
        &["--verify", "cat-file", "-e", "HEAD:src/renamed.rs"],
        &["--verify", "cat-file", "-t", "HEAD"],
        &["--verify", "cat-file", "-t", "HEAD:src"],
        &["--verify", "cat-file", "-s", "HEAD:src/renamed.rs"],
        &["--verify", "cat-file", "-s", "HEAD"],
        &["--verify", "cat-file", "-p", "HEAD"],
        &["--verify", "cat-file", "-p", "HEAD:src"],
        &["--verify", "cat-file", "commit", "HEAD"],
        &["--verify", "cat-file", "tree", "HEAD:src"],
    ] {
        let out = r_t2.zgit(s11_accel);
        let s = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success() && s.contains("PASS [accelerated-log]"),
            "expected PASS [accelerated-log] for {s11_accel:?}, got:\n{s}\nstderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    assert_eq!(
        fs::read(&zgidx_t2).unwrap(),
        idx_bytes_before,
        "1-commit pending window + --since/--author/rev-list --count must not rewrite .zgidx!"
    );

    //     r_t2.assert_parity(&["rev-list", "--count", "--pretty=bogus", "HEAD"]);
    r_t2.assert_parity(&["rev-list", "--count", "--date=bogus", "HEAD"]);
    r_t2.assert_parity(&["--bare", "rev-list", "--count", "HEAD"]);
    r_t2.assert_parity(&["-c", "format.pretty=bogus", "show", "HEAD:src/renamed.rs"]);
    r_t2.assert_parity(&[
        "-c",
        "format.pretty=%S %h",
        "log",
        "-s",
        "-L1,1:src/renamed.rs",
    ]);
    r_t2.assert_parity(&["diff", "--myers", "HEAD~1", "HEAD", "-S", "__absent__"]);
    r_t2.assert_parity(&["-c", "tag.sort=bogus", "tag", "--contains", "HEAD"]);
    r_t2.assert_parity(&["-c", "branch.sort=bogus", "branch", "--no-merged", "HEAD"]);
    r_t2.assert_parity(&[
        "-c",
        "column.ui=bogus_col_mode",
        "tag",
        "--contains",
        "HEAD",
    ]);
    //Dangling remote symref warning on `branch -r --contains` & `for-each-ref`:
    let rem_dir = r_t2.root.join(".git/refs/remotes/origin");
    fs::create_dir_all(&rem_dir).unwrap();
    fs::write(
        rem_dir.join("HEAD"),
        b"ref: refs/remotes/origin/nonexistent_branch\n",
    )
    .unwrap();
    r_t2.assert_parity(&["branch", "-r", "--no-merged", "HEAD"]);
    r_t2.assert_parity(&["for-each-ref", "--no-merged", "HEAD"]);
    let _ = fs::remove_dir_all(&rem_dir);
    //`/dev/full` write-error parity on `show` (rc=255) and `cat-file blob` (rc=128 + exact stderr):
    if let Ok(df_g) = fs::OpenOptions::new().write(true).open("/dev/full")
        && let Ok(df_z) = fs::OpenOptions::new().write(true).open("/dev/full")
    {
        for sub_args in [
            &["show", "HEAD:src/renamed.rs"][..],
            &["cat-file", "blob", "HEAD:src/renamed.rs"],
        ] {
            let g_df = Command::new(stock_git())
                .args(sub_args)
                .current_dir(&r_t2.root)
                .stdout(Stdio::from(df_g.try_clone().unwrap()))
                .output()
                .unwrap();
            let z_df = Command::new(zgit_bin())
                .args(sub_args)
                .current_dir(&r_t2.root)
                .env("ZGIT_GIT_BIN", stock_git())
                .env("ZGIT_CACHE_DIR", &r_t2.cache)
                .stdout(Stdio::from(df_z.try_clone().unwrap()))
                .output()
                .unwrap();
            assert_eq!(
                z_df.status.code(),
                g_df.status.code(),
                "/dev/full rc mismatch for {sub_args:?}"
            );
            assert_eq!(
                z_df.stderr, g_df.stderr,
                "/dev/full stderr mismatch for {sub_args:?}"
            );
        }
    }

    // in-process `show -s` / `log -1` pretty formatting & `ls-tree` + annotated tags / `.mailmap` / subdirs!
    assert!(
        r_t2.git(&["tag", "-a", "-m", "annotated release tag", "v12.0"])
            .status
            .success()
    );
    for s12_accel in [
        &[
            "--verify",
            "show",
            "-s",
            "--format=%H %T %P | %an <%ae> %at | %cn <%ce> %ct | %s",
            "HEAD",
        ][..],
        &[
            "--verify",
            "show",
            "--no-patch",
            "--pretty=format:%H%x00%s%n%%",
            "HEAD",
        ],
        &["--verify", "show", "-s", "--format="],
        &["--verify", "show", "-s", "--format=%B", "HEAD~1"],
        &["--verify", "log", "-1", "--format=%H %s", "v12.0"],
        &["--verify", "log", "-n", "1", "--pretty=tformat:%b", "HEAD"],
        &["--verify", "ls-tree", "HEAD"],
        &["--verify", "ls-tree", "-r", "HEAD"],
        &["--verify", "ls-tree", "-d", "HEAD"],
        &["--verify", "ls-tree", "-dr", "HEAD"],
        &["--verify", "ls-tree", "-rt", "HEAD"],
        &["--verify", "ls-tree", "--name-only", "-r", "HEAD"],
        &["--verify", "ls-tree", "-z", "--name-only", "-r", "HEAD"],
        &["--verify", "ls-tree", "HEAD:src"],
    ] {
        let v_out = r_t2.zgit(s12_accel);
        let v_s = String::from_utf8_lossy(&v_out.stdout);
        assert!(
            v_s.contains("PASS [accelerated-log]"),
            "expected PASS [accelerated-log] for {s12_accel:?}, got:\n{v_s}\nstderr: {}",
            String::from_utf8_lossy(&v_out.stderr)
        );
    }
    //Annotated tag on `show -s` MUST print tag header (delegates cleanly), while `v12.0^{commit}` accelerates:
    r_t2.assert_parity(&["show", "-s", "--format=%H", "v12.0"]);
    r_t2.assert_parity(&["show", "-s", "--format=%H", "v12.0^{commit}"]);
    r_t2.assert_parity(&["rev-parse", "v12.0"]);
    r_t2.assert_parity(&["rev-parse", "v12.0^{commit}"]);
    r_t2.assert_parity(&["cat-file", "-t", "v12.0"]);
    r_t2.assert_parity(&[
        "-c",
        "log.showSignature=true",
        "show",
        "-s",
        "--format=%H",
        "HEAD",
    ]);
    //`.mailmap` in worktree must rewrite `%an <%ae>` identically to stock `git` (while `--no-mailmap` still accelerates):
    r_t2.write_file(
        ".mailmap",
        b"Mapped Author <mapped@zengit.test> <zengit@example.com>\n",
    );
    r_t2.assert_parity(&["show", "-s", "--format=%an <%ae>", "HEAD"]);
    r_t2.assert_parity(&["log", "-1", "--format=%an <%ae>", "HEAD"]);
    let v_nomm = String::from_utf8_lossy(
        &r_t2
            .zgit(&[
                "--verify",
                "show",
                "-s",
                "--no-mailmap",
                "--format=%an <%ae>",
                "HEAD",
            ])
            .stdout,
    )
    .into_owned();
    assert!(
        v_nomm.contains("PASS [accelerated-log]"),
        "expected --no-mailmap to accelerate:\n{v_nomm}"
    );
    fs::remove_file(r_t2.root.join(".mailmap")).unwrap();
    //Subdirectory `ls-tree` vs `--full-name` vs `--full-tree` parity:
    r_t2.assert_parity(&["-C", "src", "ls-tree", "HEAD"]);
    r_t2.assert_parity(&["-C", "src", "ls-tree", "--full-name", "HEAD"]);
    let v_ft = String::from_utf8_lossy(
        &r_t2
            .zgit(&[
                "--verify",
                "-C",
                "src",
                "ls-tree",
                "--full-tree",
                "-r",
                "HEAD",
            ])
            .stdout,
    )
    .into_owned();
    assert!(
        v_ft.contains("PASS [accelerated-log]"),
        "expected --full-tree ls-tree to accelerate:\n{v_ft}"
    );

    //     r_t2.assert_parity(&["log", "-1", "--format", "%H", "HEAD"]);
    r_t2.assert_parity(&["ls-tree", "--name-only", "--name-status", "HEAD"]);
    r_t2.assert_parity(&["-c", "color.ui=always", "show", "HEAD:src"]);
    r_t2.assert_parity(&[
        "-c",
        "color.diff=always",
        "-c",
        "color.ui=never",
        "show",
        "HEAD:src",
    ]);
    r_t2.assert_parity(&[
        "-c",
        "core.repositoryFormatVersion=0",
        "-c",
        "extensions.relativeWorktrees=true",
        "rev-parse",
        "HEAD",
    ]);
    r_t2.assert_parity(&[
        "-c",
        "core.repositoryFormatVersion=1",
        "-c",
        "extensions.relativeWorktrees=bogus",
        "rev-parse",
        "HEAD",
    ]);
    //Chained symref `HEAD -> refs/heads/alias_br -> refs/heads/main`:
    assert!(
        r_t2.git(&["symbolic-ref", "refs/heads/alias_br", "refs/heads/main"])
            .status
            .success()
    );
    assert!(
        r_t2.git(&["symbolic-ref", "HEAD", "refs/heads/alias_br"])
            .status
            .success()
    );
    r_t2.assert_parity(&["symbolic-ref", "HEAD"]);
    r_t2.assert_parity(&["symbolic-ref", "--short", "HEAD"]);
    r_t2.assert_parity(&["rev-parse", "--abbrev-ref", "HEAD"]);
    r_t2.assert_parity(&["rev-parse", "--symbolic-full-name", "HEAD"]);
    assert!(
        r_t2.git(&["symbolic-ref", "HEAD", "refs/heads/main"])
            .status
            .success()
    );
    let _ = fs::remove_file(r_t2.root.join(".git/refs/heads/alias_br"));
    //`rev-list --count --no-merges` & `--first-parent` acceleration:
    for cnt_q in [
        &["--verify", "rev-list", "--count", "--no-merges", "HEAD"][..],
        &["--verify", "rev-list", "--count", "--merges", "HEAD"],
        &["--verify", "rev-list", "--count", "--first-parent", "HEAD"],
    ] {
        let v_cnt = String::from_utf8_lossy(&r_t2.zgit(cnt_q).stdout).into_owned();
        assert!(
            v_cnt.contains("PASS [accelerated-log]"),
            "expected {cnt_q:?} to accelerate:\n{v_cnt}"
        );
    }
    //Signed commit (`gpgsig` multi-line header) acceleration + `%b` whitespace-only line & NUL byte parity:
    let tree_hex = String::from_utf8(r_t2.git(&["rev-parse", "HEAD^{tree}"]).stdout).unwrap();
    let tree_hex = tree_hex.trim();
    let signed_raw = format!(
        "tree {tree_hex}\nauthor Signer <s@example.com> 1700000100 +0000\ncommitter Signer <s@example.com> 1700000100 +0000\ngpgsig -----BEGIN SSH SIGNATURE-----\n U1NIU0lHAAAAAQAAADMAAAALc3NoLWVkMjU1MTkAAAAg\n -----END SSH SIGNATURE-----\n\nsigned commit subject\n\nsigned body line\n"
    );
    let mut ho = Command::new(stock_git())
        .args(["hash-object", "-t", "commit", "-w", "--stdin"])
        .current_dir(&r_t2.root)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    std::io::Write::write_all(&mut ho.stdin.take().unwrap(), signed_raw.as_bytes()).unwrap();
    let signed_oid = String::from_utf8(ho.wait_with_output().unwrap().stdout).unwrap();
    let signed_oid = signed_oid.trim();
    let v_sig = String::from_utf8_lossy(
        &r_t2
            .zgit(&[
                "--verify",
                "show",
                "-s",
                "--no-mailmap",
                "--format=%H|%an|%s|%b",
                signed_oid,
            ])
            .stdout,
    )
    .into_owned();
    assert!(
        v_sig.contains("PASS [accelerated-log]"),
        "expected signed commit show -s to accelerate:\n{v_sig}"
    );

    let ws_body_raw = format!(
        "tree {tree_hex}\nauthor A <a@b.c> 1700000101 +0000\ncommitter A <a@b.c> 1700000101 +0000\n\nsubj\n\n   \nreal body\n"
    );
    let mut ho2 = Command::new(stock_git())
        .args(["hash-object", "-t", "commit", "-w", "--stdin"])
        .current_dir(&r_t2.root)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    std::io::Write::write_all(&mut ho2.stdin.take().unwrap(), ws_body_raw.as_bytes()).unwrap();
    let ws_oid = String::from_utf8(ho2.wait_with_output().unwrap().stdout).unwrap();
    r_t2.assert_parity(&["show", "-s", "--format=%b", ws_oid.trim()]);

    // hardware & parity convergence regressions:
    // 1.Leading-whitespace `-c " user.name=x"` must exit 128 identically to stock `git`:
    r_t2.assert_parity(&["-c", " user.name=x", "rev-parse", "HEAD"]);
    r_t2.assert_parity(&["-c", " user.name=x", "log", "-1", "--oneline"]);
    // 2.`-c color.ui=always -c color.ui=never` clears `color.ui` and accelerates `show HEAD:src`:
    let v_col_clear = String::from_utf8_lossy(
        &r_t2
            .zgit(&[
                "--verify",
                "-c",
                "color.ui=always",
                "-c",
                "color.ui=never",
                "show",
                "HEAD:src",
            ])
            .stdout,
    )
    .into_owned();
    assert!(
        v_col_clear.contains("PASS [accelerated-log]"),
        "expected cleared color.ui to accelerate:\n{v_col_clear}"
    );
    // 3.Attached `-Csrc` and two-token `log --format %H` (`PARSE_OPT_OPTARG`) must match stock `git` errors,
    //while `-C src`, `--no-optional-locks`, and `branch --show-current` accelerate in-process:
    r_t2.assert_parity(&["-Csrc", "rev-parse", "--show-prefix"]);
    r_t2.assert_parity(&["log", "--format", "%H", "-S", "zgit_nonexistent_s13"]);
    for s13_q in [
        &["--verify", "-C", "src", "rev-parse", "--show-prefix"][..],
        &["--verify", "--no-optional-locks", "rev-parse", "HEAD"],
        &[
            "--verify",
            "--no-optional-locks",
            "branch",
            "--show-current",
        ],
    ] {
        let out = String::from_utf8_lossy(&r_t2.zgit(s13_q).stdout).into_owned();
        assert!(
            out.contains("PASS [accelerated-log]") || out.contains("PASS [zero-hit-fast]"),
            "expected {s13_q:?} to accelerate:\n{out}"
        );
    }
    //Detached `HEAD` on `branch --show-current`:
    let cur_head = String::from_utf8(r_t2.git(&["rev-parse", "HEAD"]).stdout).unwrap();
    assert!(
        r_t2.git(&["checkout", "-q", "--detach", cur_head.trim()])
            .status
            .success()
    );
    let v_det =
        String::from_utf8_lossy(&r_t2.zgit(&["--verify", "branch", "--show-current"]).stdout)
            .into_owned();
    assert!(
        v_det.contains("PASS [accelerated-log]"),
        "expected detached branch --show-current to accelerate:\n{v_det}"
    );
    assert!(r_t2.git(&["checkout", "-q", "main"]).status.success());
    //Explicit `encoding utf-8` commit header accelerates in-process `show -s`:
    let utf8_enc_raw = format!(
        "tree {tree_hex}\nauthor U <u@b.c> 1700000102 +0000\ncommitter U <u@b.c> 1700000102 +0000\nencoding utf-8\n\nutf8 header subj\n"
    );
    let mut ho3 = Command::new(stock_git())
        .args(["hash-object", "-t", "commit", "-w", "--stdin"])
        .current_dir(&r_t2.root)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    std::io::Write::write_all(&mut ho3.stdin.take().unwrap(), utf8_enc_raw.as_bytes()).unwrap();
    let enc_oid = String::from_utf8(ho3.wait_with_output().unwrap().stdout).unwrap();
    let v_enc = String::from_utf8_lossy(
        &r_t2
            .zgit(&[
                "--verify",
                "show",
                "-s",
                "--no-mailmap",
                "--format=%H|%s",
                enc_oid.trim(),
            ])
            .stdout,
    )
    .into_owned();
    assert!(
        v_enc.contains("PASS [accelerated-log]"),
        "expected encoding utf-8 commit to accelerate:\n{v_enc}"
    );

    // hardware & parity convergence regressions:
    // 1.`git rev-parse HEAD --verify` exits 128 (`--verify` after rev), while `--verify HEAD` accelerates:
    r_t2.assert_parity(&["rev-parse", "HEAD", "--verify"]);
    r_t2.assert_parity(&["rev-parse", "HEAD", "-q"]);
    let v_rp = String::from_utf8_lossy(
        &r_t2
            .zgit(&["--verify", "rev-parse", "--verify", "HEAD"])
            .stdout,
    )
    .into_owned();
    assert!(
        v_rp.contains("PASS [accelerated-log]"),
        "expected rev-parse --verify HEAD to accelerate:\n{v_rp}"
    );

    // 2.Annotated tag `cat-file -p` & `cat-file tag` accelerate in-process + `:path` index stage parity:
    assert!(
        r_t2.git(&["tag", "-a", "-m", "annotated release s14", "v14.0-ann"])
            .status
            .success()
    );
    for tf in [
        &["--verify", "cat-file", "-p", "v14.0-ann"][..],
        &["--verify", "cat-file", "tag", "v14.0-ann"],
    ] {
        let out = String::from_utf8_lossy(&r_t2.zgit(tf).stdout).into_owned();
        assert!(
            out.contains("PASS [accelerated-log]"),
            "expected {tf:?} to accelerate:\n{out}"
        );
    }
    r_t2.assert_parity(&["cat-file", "-p", ":src/lib.rs"]);

    // 3.`git blame --show-stats` preserves stock `git` footer on stderr/stdout:
    r_t2.assert_parity(&["blame", "--show-stats", "HEAD", "--", "src/lib.rs"]);

    // 4.Leading whitespace in `.git/HEAD` exits 128 identically to stock `git`:
    let head_file = r_t2.root.join(".git/HEAD");
    let orig_head_bytes = fs::read(&head_file).unwrap();
    fs::write(&head_file, b" ref: refs/heads/main\n").unwrap();
    r_t2.assert_parity(&["rev-parse", "HEAD"]);
    r_t2.assert_parity(&["symbolic-ref", "HEAD"]);
    fs::write(&head_file, &orig_head_bytes).unwrap();

    // 5.`[include] path = extra_s14.cfg` followed natively in `.git/config` without slow passthrough:
    fs::write(
        r_t2.root.join(".git/extra_s14.cfg"),
        "[diff]\n\trenames = true\n",
    )
    .unwrap();
    let cfg_file = r_t2.root.join(".git/config");
    let orig_cfg = fs::read_to_string(&cfg_file).unwrap();
    fs::write(
        &cfg_file,
        format!("{orig_cfg}\n[include]\n\tpath = extra_s14.cfg\n"),
    )
    .unwrap();
    assert!(r_t2.zgit(&["--rebuild-index"]).status.success());
    let v_inc =
        String::from_utf8_lossy(&r_t2.zgit(&["--verify", "rev-parse", "HEAD"]).stdout).into_owned();
    assert!(
        v_inc.contains("PASS [accelerated-log]"),
        "expected [include] config to accelerate:\n{v_inc}"
    );
    fs::write(&cfg_file, &orig_cfg).unwrap();
    let _ = fs::remove_file(r_t2.root.join(".git/extra_s14.cfg"));

    // 6.Non-ASCII UTF-8 `-i -G "café"` matches `CAFÉ` + `diff -B --no-renames -S` rewrite-break parity:
    fs::write(
        r_t2.root.join("src/cafe_s14.txt"),
        "WELCOME TO CAFÉ ZEN\nold_rewrite_body_1\nold_rewrite_body_2\nold_rewrite_body_3\n",
    )
    .unwrap();
    assert!(r_t2.git(&["add", "src/cafe_s14.txt"]).status.success());
    assert!(
        r_t2.git(&["commit", "-q", "-m", "add uppercase CAFE"])
            .status
            .success()
    );
    fs::write(
        r_t2.root.join("src/cafe_s14.txt"),
        "completely_replaced_line_a\ncompletely_replaced_line_b\ncompletely_replaced_line_c\n",
    )
    .unwrap();
    assert!(r_t2.git(&["add", "src/cafe_s14.txt"]).status.success());
    assert!(
        r_t2.git(&["commit", "-q", "-m", "total rewrite of cafe_s14"])
            .status
            .success()
    );
    assert!(r_t2.zgit(&["--rebuild-index"]).status.success());
    r_t2.assert_parity(&["log", "--oneline", "-i", "-G", "café"]);
    r_t2.assert_parity(&[
        "diff",
        "-B",
        "--no-renames",
        "-S",
        "WELCOME TO CAFÉ ZEN",
        "HEAD~2",
        "HEAD",
    ]);

    // 7.Default `diff.renameLimit=1000` `COMMIT_FLAG_RENAME_HEAVY` + `rename-warns` fast-path parity:
    let blob_a = String::from_utf8(
        Command::new(stock_git())
            .args(["hash-object", "-w", "--stdin"])
            .current_dir(&r_t2.root)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .and_then(|mut c| {
                std::io::Write::write_all(&mut c.stdin.take().unwrap(), b"alpha_s14_blob\n")?;
                c.wait_with_output()
            })
            .unwrap()
            .stdout,
    )
    .unwrap();
    let blob_b = String::from_utf8(
        Command::new(stock_git())
            .args(["hash-object", "-w", "--stdin"])
            .current_dir(&r_t2.root)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .and_then(|mut c| {
                std::io::Write::write_all(&mut c.stdin.take().unwrap(), b"beta_s14_blob\n")?;
                c.wait_with_output()
            })
            .unwrap()
            .stdout,
    )
    .unwrap();
    let (ba, bb) = (blob_a.trim(), blob_b.trim());
    let mut mkt1_in = String::new();
    let mut mkt2_in = String::new();
    for idx in 0..4005 {
        mkt1_in.push_str(&format!("100644 blob {ba}\told_{idx:05}.txt\n"));
        mkt2_in.push_str(&format!("100644 blob {bb}\tnew_{idx:05}.txt\n"));
    }
    let mktree = |input: &str| -> String {
        let mut c = Command::new(stock_git())
            .arg("mktree")
            .current_dir(&r_t2.root)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        std::io::Write::write_all(&mut c.stdin.take().unwrap(), input.as_bytes()).unwrap();
        String::from_utf8(c.wait_with_output().unwrap().stdout)
            .unwrap()
            .trim()
            .to_string()
    };
    let t_old = mktree(&mkt1_in);
    let t_new = mktree(&mkt2_in);
    let prev_head = String::from_utf8(r_t2.git(&["rev-parse", "HEAD"]).stdout).unwrap();
    let c_old = String::from_utf8(
        r_t2.git(&[
            "commit-tree",
            &t_old,
            "-p",
            prev_head.trim(),
            "-m",
            "s14 bulk old",
        ])
        .stdout,
    )
    .unwrap();
    let c_new = String::from_utf8(
        r_t2.git(&[
            "commit-tree",
            &t_new,
            "-p",
            c_old.trim(),
            "-m",
            "s14 bulk rename-heavy",
        ])
        .stdout,
    )
    .unwrap();
    assert!(
        r_t2.git(&["update-ref", "HEAD", c_new.trim()])
            .status
            .success()
    );
    assert!(r_t2.zgit(&["--rebuild-index"]).status.success());
    //Warm `rename-warns` on 1st call, then verify 2nd call replays the exact non-empty rename warning in ~1ms!
    r_t2.assert_parity(&["log", "--oneline", "-S", "zgit_never_present_s14_a"]);
    let v_rw = String::from_utf8_lossy(
        &r_t2
            .zgit(&[
                "--verify",
                "log",
                "--oneline",
                "-S",
                "zgit_never_present_s14_b",
            ])
            .stdout,
    )
    .into_owned();
    assert!(
        v_rw.contains("PASS [accelerated-log]")
            && v_rw.contains("0 B stdout")
            && !v_rw.contains(" 0 B stderr"),
        "expected rename-warns 0-hit to replay non-empty stderr warning via accelerated-log:\n{v_rw}"
    );
    r_t2.assert_parity(&["log", "--oneline", "-S", "WELCOME TO CAFÉ ZEN"]);
    r_t2.assert_parity(&["log", "--oneline", "-G", "["]);
}

#[test]
fn replace_refs_ambiguous_head_column_ui_and_ls_tree() {
    fn sha1_short_block(msg: &[u8]) -> [u8; 20] {
        assert!(msg.len() < 56);
        let mut blk = [0u8; 64];
        blk[..msg.len()].copy_from_slice(msg);
        blk[msg.len()] = 0x80;
        let bit_len = (msg.len() as u64) * 8;
        blk[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let mut w = [0u32; 80];
        for (i, chunk) in blk.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(*chunk);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (
            0x67452301u32,
            0xEFCDAB89u32,
            0x98BADCFEu32,
            0x10325476u32,
            0xC3D2E1F0u32,
        );
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A827999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDCu32),
                _ => (b ^ c ^ d, 0xCA62C1D6u32),
            };
            let t = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = t;
        }
        let h = [
            0x67452301u32.wrapping_add(a),
            0xEFCDAB89u32.wrapping_add(b),
            0x98BADCFEu32.wrapping_add(c),
            0x10325476u32.wrapping_add(d),
            0xC3D2E1F0u32.wrapping_add(e),
        ];
        let mut out = [0u8; 20];
        for (i, v) in h.into_iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&v.to_be_bytes());
        }
        out
    }

    let repo = TempRepo::new("replace-ambig-column");
    repo.write_file("src/a.txt", b"line_alpha\n");
    repo.commit_all("c1");
    repo.write_file("src/a.txt", b"line_beta\n");
    repo.commit_all("c2");
    repo.write_file("src/a.txt", b"line_gamma\n");
    repo.commit_all("c3");
    assert!(repo.git(&["tag", "v15"]).status.success());
    assert!(repo.zgit(&["--rebuild-index"]).status.success());

    // 1.Loose `refs/replace/*` & `.git/info/grafts` respected by `rev-parse HEAD~1` / `HEAD^`:
    let c1_hex = String::from_utf8(repo.git(&["rev-parse", "HEAD~2"]).stdout)
        .unwrap()
        .trim()
        .to_string();
    let c2_hex = String::from_utf8(repo.git(&["rev-parse", "HEAD~1"]).stdout)
        .unwrap()
        .trim()
        .to_string();
    fs::create_dir_all(repo.root.join(".git/refs/replace")).unwrap();
    fs::write(
        repo.root.join(format!(".git/refs/replace/{c2_hex}")),
        format!("{c1_hex}\n"),
    )
    .unwrap();
    repo.assert_parity(&["rev-parse", "HEAD~1"]);
    repo.assert_parity(&["rev-parse", "HEAD~1^{tree}"]);
    repo.assert_parity(&["rev-parse", "--verify", "-q", "HEAD~2"]);
    fs::remove_dir_all(repo.root.join(".git/refs/replace")).unwrap();

    let head_hex = String::from_utf8(repo.git(&["rev-parse", "HEAD"]).stdout)
        .unwrap()
        .trim()
        .to_string();
    fs::write(
        repo.root.join(".git/info/grafts"),
        format!("{head_hex} {c1_hex}\n"),
    )
    .unwrap();
    repo.assert_parity(&["rev-parse", "HEAD~1"]);
    fs::remove_file(repo.root.join(".git/info/grafts")).unwrap();

    // 2.Ambiguous 4-char short OID: `log` disambiguates to commit (rc=0) while `rev-list` and `shortlog` exit 128!
    let p4 = &head_hex[..4];
    let want_hi = u16::from_str_radix(p4, 16).unwrap();
    let mut colliding_body = None;
    for idx in 0..500_000u32 {
        let body = format!("s15_b_{idx}\n");
        let full = format!("blob {}\0{body}", body.len());
        let d = sha1_short_block(full.as_bytes());
        if u16::from_be_bytes([d[0], d[1]]) == want_hi {
            colliding_body = Some(body);
            break;
        }
    }
    let body = colliding_body.expect("find 16-bit SHA-1 prefix collision");
    let mut ho = Command::new(stock_git())
        .args(["hash-object", "-w", "--stdin"])
        .current_dir(&repo.root)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    std::io::Write::write_all(&mut ho.stdin.take().unwrap(), body.as_bytes()).unwrap();
    assert!(ho.wait().unwrap().success());
    repo.assert_parity(&["log", "-1", "--oneline", p4]);
    repo.assert_parity(&["rev-list", p4]);
    repo.assert_parity(&["shortlog", "-s", p4]);

    // 3.`GIT_TEST_DATE_NOW` honored on relative `--since`:
    let g_dt = Command::new(stock_git())
        .args(["rev-list", "--count", "--since=2 days ago", "HEAD"])
        .current_dir(&repo.root)
        .env("GIT_TEST_DATE_NOW", "1000000000")
        .env("LC_ALL", "C.UTF-8")
        .output()
        .unwrap();
    let z_dt = Command::new(zgit_bin())
        .args(["rev-list", "--count", "--since=2 days ago", "HEAD"])
        .current_dir(&repo.root)
        .env("ZGIT_GIT_BIN", stock_git())
        .env("ZGIT_CACHE_DIR", &repo.cache)
        .env_remove("ZGIT_DEPTH")
        .env("GIT_TEST_DATE_NOW", "1000000000")
        .env("LC_ALL", "C.UTF-8")
        .output()
        .unwrap();
    assert_eq!(g_dt.status.code(), z_dt.status.code());
    assert_eq!(g_dt.stdout, z_dt.stdout);
    assert_eq!(g_dt.stderr, z_dt.stderr);

    // 4.`column.*` validation (`valueless`, booleans, `noalways`, uppercase, empty subkey preserving `column.ui`, `branch -v` conflict):
    for bad_col in [
        "column.ui",
        "column.ui=true",
        "column.ui=false",
        "column.ui=noalways",
        "column.ui=ALWAYS",
        "column.ui=no",
    ] {
        repo.assert_parity(&["-c", bad_col, "tag", "-l", "--contains", "HEAD"]);
    }
    repo.assert_parity(&["-c", "column.ui=nodense", "tag", "-l", "--contains", "HEAD"]);
    repo.assert_parity(&[
        "-c",
        "column.ui=always",
        "-c",
        "column.tag=",
        "tag",
        "-l",
        "--contains",
        "HEAD",
    ]);
    repo.assert_parity(&[
        "-c",
        "column.ui=always",
        "branch",
        "-v",
        "--contains",
        "HEAD",
    ]);

    // 5.`diff.*` 32-bit i32 overflow + `wsErrorHighlight` / `colorMovedWS` / `dirstat` / `submodule` + `diff -B` / `--find-copies-harder`:
    repo.assert_parity(&[
        "-c",
        "diff.renameLimit=3000000000",
        "log",
        "-1",
        "--oneline",
    ]);
    repo.assert_parity(&["-c", "diff.context=3000000000", "log", "-1", "--oneline"]);
    repo.assert_parity(&["-c", "core.bigFileThreshold=4g", "log", "-1", "--oneline"]);
    repo.assert_parity(&["-c", "diff.wsErrorHighlight=OLD", "log", "-1", "--oneline"]);
    repo.assert_parity(&[
        "-c",
        "diff.wsErrorHighlight= old ",
        "log",
        "-1",
        "--oneline",
    ]);
    repo.assert_parity(&["-c", "diff.wsErrorHighlight=-", "log", "-1", "--oneline"]);
    repo.assert_parity(&["-c", "diff.wsErrorHighlight=old,", "log", "-1", "--oneline"]);
    repo.assert_parity(&[
        "-c",
        "diff.colorMovedWS=allow-indentation-change,ignore-all-space",
        "log",
        "-1",
        "--oneline",
    ]);
    repo.assert_parity(&["-c", "diff.dirstat=.", "log", "-1", "--oneline"]);
    repo.assert_parity(&["-c", "diff.submodule=LOG", "log", "-1", "--oneline"]);
    repo.assert_parity(&["diff", "-B///", "-S", "never_s15", "HEAD~1", "HEAD"]);
    repo.assert_parity(&["diff", "-B1/2/3", "-S", "never_s15", "HEAD~1", "HEAD"]);
    repo.assert_parity(&["diff", "-B%", "-S", "never_s15", "HEAD~1", "HEAD"]);
    repo.assert_parity(&["diff", "-B/", "-S", "never_s15", "HEAD~1", "HEAD"]);
    repo.assert_parity(&[
        "diff",
        "--find-copies-harder",
        "-S",
        "never_s15",
        "HEAD~1",
        "HEAD",
    ]);
    repo.assert_parity(&["diff", "-C", "-C", "-S", "never_s15", "HEAD~1", "HEAD"]);
    repo.assert_parity(&[
        "diff",
        "-S",
        "never_s15",
        "HEAD~1",
        "HEAD",
        "--",
        "--no-renames",
    ]);

    // 6.`ls-tree HEAD:<gitlink>` parity (empty tree, valid tree, commit OID, and missing submodule commit):
    let ht = String::from_utf8(repo.git(&["rev-parse", "HEAD^{tree}"]).stdout)
        .unwrap()
        .trim()
        .to_string();
    assert!(
        repo.git(&[
            "update-index",
            "--add",
            "--cacheinfo",
            "160000,4b825dc642cb6eb9a060e54bf8d69288fbee4904,sub_empty"
        ])
        .status
        .success()
    );
    assert!(
        repo.git(&[
            "update-index",
            "--add",
            "--cacheinfo",
            &format!("160000,{ht},sub_tree")
        ])
        .status
        .success()
    );
    assert!(
        repo.git(&[
            "update-index",
            "--add",
            "--cacheinfo",
            &format!("160000,{head_hex},sub_commit")
        ])
        .status
        .success()
    );
    assert!(
        repo.git(&[
            "update-index",
            "--add",
            "--cacheinfo",
            "160000,1111111111111111111111111111111111111111,sub_missing"
        ])
        .status
        .success()
    );
    assert!(
        repo.git(&["commit", "-q", "-m", "add gitlinks"])
            .status
            .success()
    );
    for spec in [
        "HEAD:sub_empty",
        "HEAD:sub_tree",
        "HEAD:sub_commit",
        "HEAD:sub_missing",
        "HEAD:sub_tree/src",
    ] {
        repo.assert_parity(&["ls-tree", spec]);
    }

    // 7.Pending-window `rev-list --count --merges HEAD` parity after advancing `HEAD` without rebuilding index:
    repo.assert_parity(&["rev-list", "--count", "--merges", "HEAD"]);
    repo.assert_parity(&["rev-list", "--count", "HEAD"]);
    repo.assert_parity(&["for-each-ref", "--contains", "HEAD~2", "refs/heads/main"]);
}

#[test]
fn corrupt_refs_reftable_tags_ini_midx_and_config_parity() {
    let repo = TempRepo::new("corrupt-refs-reftable");
    repo.write_file("src/a.txt", b"line_alpha_s16\n");
    repo.commit_all("c1");
    repo.write_file("src/a.txt", b"line_beta_s16\n");
    repo.commit_all("c2");
    assert!(repo.zgit(&["--rebuild-index"]).status.success());

    // 1.Corrupt / empty loose branch ref (`branch --show-current` and `symbolic-ref HEAD` must exit 128) vs unborn branch (`rc=0`):
    let main_ref = repo.root.join(".git/refs/heads/main");
    let orig_main = fs::read(&main_ref).unwrap();
    for bad_ref in [&b""[..], b"not-an-oid\n"] {
        fs::write(&main_ref, bad_ref).unwrap();
        repo.assert_parity(&["branch", "--show-current"]);
        repo.assert_parity(&["symbolic-ref", "HEAD"]);
        repo.assert_parity(&["symbolic-ref", "--short", "HEAD"]);
        repo.assert_parity(&["rev-parse", "--symbolic-full-name", "HEAD"]);
    }
    fs::write(&main_ref, &orig_main).unwrap();

    //Unborn branch (`NotFound` target ref) still exits 0 cleanly:
    assert!(
        repo.git(&["symbolic-ref", "HEAD", "refs/heads/unborn_s16"])
            .status
            .success()
    );
    repo.assert_parity(&["branch", "--show-current"]);
    repo.assert_parity(&["symbolic-ref", "HEAD"]);
    assert!(
        repo.git(&["symbolic-ref", "HEAD", "refs/heads/main"])
            .status
            .success()
    );

    // 2.`--find-copies=C` / `--find-copies=C50%` must exit 129 (not 0):
    repo.assert_parity(&[
        "diff",
        "--find-copies=C",
        "-S",
        "never_s16",
        "HEAD~1",
        "HEAD",
    ]);
    repo.assert_parity(&[
        "diff",
        "--find-copies=C50%",
        "-S",
        "never_s16",
        "HEAD~1",
        "HEAD",
    ]);

    // 3.`GIT_CONFIG_COUNT` whitespace rejection (`"1 "` -> exit 128) & missing `GIT_CONFIG_VALUE_0` (`exit 128`):
    for env_case in [
        vec![
            ("GIT_CONFIG_COUNT", "1 "),
            ("GIT_CONFIG_KEY_0", "core.bare"),
            ("GIT_CONFIG_VALUE_0", "false"),
        ],
        vec![("GIT_CONFIG_COUNT", "1"), ("GIT_CONFIG_KEY_0", "core.bare")],
    ] {
        let mut g_cmd = Command::new(stock_git());
        g_cmd
            .args(["log", "-1", "--oneline"])
            .current_dir(&repo.root)
            .env("LC_ALL", "C.UTF-8");
        let mut z_cmd = Command::new(zgit_bin());
        z_cmd
            .args(["log", "-1", "--oneline"])
            .current_dir(&repo.root)
            .env("ZGIT_GIT_BIN", stock_git())
            .env("ZGIT_CACHE_DIR", &repo.cache)
            .env_remove("ZGIT_DEPTH")
            .env("LC_ALL", "C.UTF-8");
        for (k, v) in &env_case {
            g_cmd.env(k, v);
            z_cmd.env(k, v);
        }
        let (go, zo) = (g_cmd.output().unwrap(), z_cmd.output().unwrap());
        assert_eq!(go.status.code(), zo.status.code());
        assert_eq!(go.stderr, zo.stderr);
    }

    // 4.INI config grammar parity (spaces in `[section]`, valueless `# comment`, multiline quoted `\` + `# comment`):
    let cfg_path = repo.root.join(".git/config");
    let orig_cfg = fs::read(&cfg_path).unwrap();
    for snippet in [
        "\n[ core ]\n\tfilemode = true\n",
        "\n[core ]\n\tfilemode = true\n",
        "\n[core \"sub\" ]\n\tx = 1\n",
        "\n[core\"sub\"]\n\tx = 1\n",
        "\n[core]\n\tfilemode # comment\n",
        "\n[core]\n\tfilemode#comment\n",
        "\n[include]\n\tpath = \"nonexistent_s16\\\n.cfg\" # comment after multiline quote\n",
    ] {
        let mut buf = orig_cfg.clone();
        buf.extend_from_slice(snippet.as_bytes());
        fs::write(&cfg_path, &buf).unwrap();
        repo.assert_parity(&["branch", "--show-current"]);
        repo.assert_parity(&["log", "-1", "--oneline"]);
    }
    fs::write(&cfg_path, &orig_cfg).unwrap();

    // 5.Config value parity (`log.diffMerges`, `diff.colorMoved`, `diff.colorMovedWS`, `diff.dirstat`, `core.abbrev` octal/hex, `color.pager`, `core.commentChar`, `core.whitespace`, valueless `user.name`):
    for cfg_kv in [
        "log.diffMerges=true",
        "log.diffMerges=false",
        "log.diffMerges=0",
        "log.diffMerges=ON",
        "diff.colorMoved=ZEBRA",
        "diff.colorMoved=TRUE",
        "diff.colorMovedWS=IGNORE-ALL-SPACE",
        "diff.colorMovedWS=no, ignore-all-space",
        "diff.dirstat=LINES",
        "diff.dirstat=.5",
        "diff.dirstat=1.25",
        "core.abbrev=08",
        "core.abbrev=010",
        "core.abbrev=0x10",
        "color.pager=always",
        "core.commentChar=",
        "core.whitespace=tab-in-indent,indent-with-non-tab",
        "user.name",
        "user.email",
    ] {
        repo.assert_parity(&["-c", cfg_kv, "log", "-1", "--oneline"]);
    }

    // 6.`.git` pointer file without space after `gitdir:` (`gitdir:.git` -> exit 128):
    let bad_wt = repo.root.parent().unwrap().join("bad_gitdir_ptr_s16");
    fs::create_dir_all(&bad_wt).unwrap();
    fs::write(bad_wt.join(".git"), b"gitdir:../repo/.git\n").unwrap();
    let g_ptr = Command::new(stock_git())
        .args(["rev-parse", "HEAD"])
        .current_dir(&bad_wt)
        .env("LC_ALL", "C.UTF-8")
        .output()
        .unwrap();
    let z_ptr = Command::new(zgit_bin())
        .args(["rev-parse", "HEAD"])
        .current_dir(&bad_wt)
        .env("ZGIT_GIT_BIN", stock_git())
        .env("ZGIT_CACHE_DIR", &repo.cache)
        .env_remove("ZGIT_DEPTH")
        .env("LC_ALL", "C.UTF-8")
        .output()
        .unwrap();
    assert_eq!(g_ptr.status.code(), z_ptr.status.code());
    assert_eq!(g_ptr.stderr, z_ptr.stderr);

    // 7.Reftable `git tag --contains` parity:
    let rt_dir = repo.root.parent().unwrap().join("reftable_tags_s16");
    if Command::new(stock_git())
        .args([
            "init",
            "-q",
            "--ref-format=reftable",
            rt_dir.to_str().unwrap(),
        ])
        .status()
        .is_ok_and(|s| s.success())
    {
        assert!(
            Command::new(stock_git())
                .args(["config", "user.email", "t@example.com"])
                .current_dir(&rt_dir)
                .status()
                .unwrap()
                .success()
        );
        assert!(
            Command::new(stock_git())
                .args(["config", "user.name", "Tester"])
                .current_dir(&rt_dir)
                .status()
                .unwrap()
                .success()
        );
        fs::write(rt_dir.join("f.txt"), "hello reftable\n").unwrap();
        assert!(
            Command::new(stock_git())
                .args(["add", "."])
                .current_dir(&rt_dir)
                .status()
                .unwrap()
                .success()
        );
        assert!(
            Command::new(stock_git())
                .args(["commit", "-q", "-m", "c1"])
                .current_dir(&rt_dir)
                .status()
                .unwrap()
                .success()
        );
        assert!(
            Command::new(stock_git())
                .args(["tag", "v1.0-rt"])
                .current_dir(&rt_dir)
                .status()
                .unwrap()
                .success()
        );
        let _ = Command::new(zgit_bin())
            .args(["log", "-S", "hello"])
            .current_dir(&rt_dir)
            .env("ZGIT_GIT_BIN", stock_git())
            .env("ZGIT_CACHE_DIR", &repo.cache)
            .env_remove("ZGIT_DEPTH")
            .output();
        let g_rt = Command::new(stock_git())
            .args(["tag", "-l", "--contains", "HEAD"])
            .current_dir(&rt_dir)
            .env("LC_ALL", "C.UTF-8")
            .output()
            .unwrap();
        let z_rt = Command::new(zgit_bin())
            .args(["tag", "-l", "--contains", "HEAD"])
            .current_dir(&rt_dir)
            .env("ZGIT_GIT_BIN", stock_git())
            .env("ZGIT_CACHE_DIR", &repo.cache)
            .env_remove("ZGIT_DEPTH")
            .env("LC_ALL", "C.UTF-8")
            .output()
            .unwrap();
        assert_eq!(g_rt.status.code(), z_rt.status.code());
        assert_eq!(g_rt.stdout, z_rt.stdout);
        assert_eq!(g_rt.stderr, z_rt.stderr);
    }

    // 8.FIFO inside `ZGIT_CACHE_DIR` (`O_NONBLOCK` must never block `zgit` or `--cache --gc`):
    #[cfg(unix)]
    {
        let fifo_p = repo.cache.join("rogue.zgwalk");
        let c_fifo = std::ffi::CString::new(fifo_p.to_str().unwrap()).unwrap();
        unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) };
        let gc_out = repo.zgit(&["--cache", "--gc"]);
        assert!(gc_out.status.success());
        repo.assert_parity(&["log", "-1", "--oneline"]);
        let _ = fs::remove_file(&fifo_p);
    }
}

#[test]
fn stats_redaction_branch_switch_corrupt_blob_and_cat_file() {
    let repo = TempRepo::new("parity_and_resilience");

    // 1.Seed linear + branch history with packed + deltified + loose objects:
    fs::write(repo.root.join("alpha.txt"), "base_line_0000\nshared_context_block_repeat_01\nshared_context_block_repeat_02\nshared_context_block_repeat_03\n").unwrap();
    repo.git(&["add", "."]);
    repo.git(&["commit", "-q", "-m", "c1 base"]);

    fs::write(repo.root.join("alpha.txt"), "base_line_0000\nshared_context_block_repeat_01\nshared_context_block_repeat_02\nshared_context_block_repeat_03\nneedle_s17_deltified_v2\n").unwrap();
    repo.git(&["add", "."]);
    repo.git(&["commit", "-q", "-m", "c2 delta"]);
    repo.git(&["repack", "-a", "-d", "-f", "-q"]);

    repo.git(&["checkout", "-q", "-b", "side_s17"]);
    fs::write(repo.root.join("side.txt"), "side_branch_needle_s17\n").unwrap();
    repo.git(&["add", "."]);
    repo.git(&["commit", "-q", "-m", "c3 side"]);

    repo.git(&["checkout", "-q", "main"]);
    fs::write(repo.root.join("loose.txt"), "loose_main_needle_s17\n").unwrap();
    repo.git(&["add", "."]);
    repo.git(&["commit", "-q", "-m", "c4 main loose"]);
    let blob_oid = String::from_utf8(repo.git(&["rev-parse", "HEAD:loose.txt"]).stdout)
        .unwrap()
        .trim()
        .to_string();
    repo.git(&[
        "tag",
        "-a",
        "-m",
        "annotated blob tag",
        "v17-blob-tag",
        &blob_oid,
    ]);

    // 2.Warm index on `main` (which also indexes `side_s17` via `unindexed_commit_ref_tips`),
    // then switch to `side_s17` in the primary worktree and verify `.zgidx` is NOT rewritten!
    let rb0 = repo.zgit(&["--rebuild-index"]);
    assert!(
        rb0.status.success(),
        "initial rebuild failed: {}",
        String::from_utf8_lossy(&rb0.stderr)
    );
    let zgidx_file = fs::read_dir(&repo.cache)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .find(|p| p.extension().and_then(|x| x.to_str()) == Some("zgidx"))
        .expect("expected .zgidx file");
    let ino_before = {
        use std::os::unix::fs::MetadataExt;
        fs::metadata(&zgidx_file).unwrap().ino()
    };
    repo.git(&["checkout", "-q", "side_s17"]);
    let rb_side = Command::new(zgit_bin())
        .arg("--rebuild-index")
        .current_dir(&repo.root)
        .env("ZGIT_GIT_BIN", stock_git())
        .env("ZGIT_CACHE_DIR", &repo.cache)
        .env("ZGIT_AUTOWARM_CHILD", "1")
        .env_remove("ZGIT_DEPTH")
        .output()
        .unwrap();
    assert!(rb_side.status.success());
    let ino_after_switch = {
        use std::os::unix::fs::MetadataExt;
        fs::metadata(&zgidx_file).unwrap().ino()
    };
    assert_eq!(
        ino_before, ino_after_switch,
        "switching to an already-indexed branch in primary worktree must write .zgwalk without rewriting .zgidx"
    );
    repo.assert_parity(&["log", "--oneline", "-S", "side_branch_needle_s17"]);
    repo.assert_parity(&["log", "--oneline", "-S", "loose_main_needle_s17"]);
    repo.git(&["checkout", "-q", "main"]);
    repo.assert_parity(&["log", "--oneline", "-S", "loose_main_needle_s17"]);

    // 3.Header-only `cg_fp` refresh after `git commit-graph write --reachable`:
    repo.git(&["commit-graph", "write", "--reachable"]);
    let rb_cg = Command::new(zgit_bin())
        .arg("--rebuild-index")
        .current_dir(&repo.root)
        .env("ZGIT_GIT_BIN", stock_git())
        .env("ZGIT_CACHE_DIR", &repo.cache)
        .env("ZGIT_AUTOWARM_CHILD", "1")
        .env_remove("ZGIT_DEPTH")
        .output()
        .unwrap();
    assert!(rb_cg.status.success());
    repo.assert_parity(&["log", "--oneline", "-S", "needle_s17_deltified_v2"]);

    // 4.Strict allowlist redaction in `stats.bin` + corrupt stats auto-repair on `--enable`:
    let stats_path = repo.cache.join("stats.bin");
    fs::write(&stats_path, b"corrupt_short_stats").unwrap();
    let en = repo.zgit(&["--stats", "--enable"]);
    assert!(en.status.success());
    assert_eq!(fs::metadata(&stats_path).unwrap().len(), 32_768);

    let _ = repo.zgit(&["grep", "-ne", "-SUPER_SECRET_FLAG_W17A"]);
    let _ = repo.zgit(&["grep", "-neSUPER_SECRET_ATTACHED_W17B"]);
    let _ = repo.zgit(&["log", "-1", "-ISUPER_SECRET_IGNORE_W17C"]);
    let _ = repo.zgit(&["log", "-1", "-passwd_secret_w17d"]);
    let _ = repo.zgit(&["ls-files", "-x*.secret_ext_w17e"]);
    let _ = repo.zgit(&[
        "log",
        "-1",
        "--ignore-matching-lines",
        "SUPER_SECRET_IML_W17F",
    ]);
    let _ = repo.zgit(&["log", "-1", "--grep=SUPER_SECRET_GREP_W17G"]);

    let raw_stats = fs::read(&stats_path).unwrap();
    let stats_json =
        String::from_utf8_lossy(&repo.zgit(&["--stats", "--json"]).stdout).into_owned();
    for secret_frag in [
        "SUPER_SECRET",
        "W17A",
        "W17B",
        "W17C",
        "passwd_secret",
        "s17d",
        "secret_ext",
        "s17e",
        "W17F",
        "W17G",
    ] {
        assert!(
            !raw_stats
                .windows(secret_frag.len())
                .any(|w| w == secret_frag.as_bytes()),
            "stats.bin leaked secret fragment {secret_frag:?}"
        );
        assert!(
            !stats_json.contains(secret_frag),
            "--stats --json leaked secret fragment {secret_frag:?}: {stats_json}"
        );
    }
    assert!(repo.zgit(&["--stats", "--disable"]).status.success());

    // 5.`cat-file -e/-t/-s` across packed, deltified, loose, >32B oversize loose header, & corrupt loose, plus `^{blob}`:
    let c2_blob = String::from_utf8(repo.git(&["rev-parse", "main~1:alpha.txt"]).stdout)
        .unwrap()
        .trim()
        .to_string();
    let c1_blob = String::from_utf8(repo.git(&["rev-parse", "main~2:alpha.txt"]).stdout)
        .unwrap()
        .trim()
        .to_string();
    for target in [
        "HEAD",
        "HEAD^{tree}",
        "v17-blob-tag",
        "v17-blob-tag^{blob}",
        &blob_oid,
        &c1_blob,
        &c2_blob,
    ] {
        repo.assert_parity(&["rev-parse", target]);
        for flag in ["-e", "-t", "-s", "-p"] {
            repo.assert_parity(&["cat-file", flag, target]);
        }
    }

    //Craft a loose object with a >32-byte header and a loose object with corrupt deflate bytes:
    let bad_oid_garb = "ab".repeat(20);
    let garb_dir = repo.root.join(".git/objects").join(&bad_oid_garb[..2]);
    fs::create_dir_all(&garb_dir).unwrap();
    let garb_obj = garb_dir.join(&bad_oid_garb[2..]);
    fs::write(&garb_obj, b"not_a_valid_zlib_stream").unwrap();
    for flag in ["-e", "-t", "-s"] {
        repo.assert_parity(&["cat-file", flag, &bad_oid_garb]);
    }
    let _ = fs::remove_file(&garb_obj);
    let _ = fs::remove_dir(&garb_dir);

    // 6.Symref chain depth `SYMLOOP_MAX = 5` parity (4 hops -> 0, 5 hops -> 128):
    let head_hex = String::from_utf8(repo.git(&["rev-parse", "HEAD"]).stdout).unwrap();
    fs::write(repo.root.join(".git/refs/heads/hop0"), &head_hex).unwrap();
    for k in 1..=5 {
        fs::write(
            repo.root.join(format!(".git/refs/heads/hop{k}")),
            format!("ref: refs/heads/hop{}\n", k - 1),
        )
        .unwrap();
    }
    repo.assert_parity(&["rev-parse", "--verify", "refs/heads/hop4"]);
    repo.assert_parity(&["rev-parse", "--verify", "refs/heads/hop5"]);

    // 7.Linked worktree stray `refs/heads/<name>` must NEVER shadow `common_git_dir/refs/heads/<name>`:
    let wt_dir = repo.root.parent().unwrap().join("wt_s17");
    repo.git(&[
        "worktree",
        "add",
        "-q",
        "-b",
        "wt_branch_s17",
        wt_dir.to_str().unwrap(),
        "main",
    ]);
    let wt_gitdir_line = fs::read_to_string(wt_dir.join(".git")).unwrap();
    let wt_gitdir = PathBuf::from(wt_gitdir_line.trim().strip_prefix("gitdir: ").unwrap());
    fs::create_dir_all(wt_gitdir.join("refs/heads")).unwrap();
    let older_hex = String::from_utf8(repo.git(&["rev-parse", "main~2"]).stdout).unwrap();
    fs::write(wt_gitdir.join("refs/heads/wt_branch_s17"), &older_hex).unwrap();
    let g_wt = Command::new(stock_git())
        .args(["rev-parse", "HEAD"])
        .current_dir(&wt_dir)
        .env("LC_ALL", "C.UTF-8")
        .output()
        .unwrap();
    let z_wt = Command::new(zgit_bin())
        .args(["rev-parse", "HEAD"])
        .current_dir(&wt_dir)
        .env("ZGIT_GIT_BIN", stock_git())
        .env("ZGIT_CACHE_DIR", &repo.cache)
        .env_remove("ZGIT_DEPTH")
        .env("LC_ALL", "C.UTF-8")
        .output()
        .unwrap();
    assert_eq!(g_wt.status.code(), z_wt.status.code());
    assert_eq!(g_wt.stdout, z_wt.stdout);
    assert_eq!(g_wt.stderr, z_wt.stderr);

    // 8.Missing `objects/info/alternates` must emit identical stderr across `WorktreeOnly` & `RefsOnly`:
    let alt_file = repo.root.join(".git/objects/info/alternates");
    fs::write(&alt_file, "/nonexistent/s17/missing/alternate/objects\n").unwrap();
    for cmd in [
        &["branch", "--show-current"][..],
        &["symbolic-ref", "HEAD"][..],
        &["rev-parse", "--is-inside-work-tree"][..],
        &["rev-parse", "HEAD"][..],
    ] {
        repo.assert_parity(cmd);
    }
    fs::remove_file(&alt_file).unwrap();

    // 9.Corrupt/missing historical blob resilience (`build_single_commit_resilient` on retry):
    let corrupt_repo = TempRepo::new("corrupt_hist_blob");
    fs::write(
        corrupt_repo.root.join("old.txt"),
        "damaged_ancient_blob_s17\n",
    )
    .unwrap();
    corrupt_repo.git(&["add", "."]);
    corrupt_repo.git(&["commit", "-q", "-m", "old commit with soon-missing blob"]);
    let old_blob = String::from_utf8(corrupt_repo.git(&["rev-parse", "HEAD:old.txt"]).stdout)
        .unwrap()
        .trim()
        .to_string();
    fs::write(
        corrupt_repo.root.join("healthy.txt"),
        "healthy_recent_needle_s17\n",
    )
    .unwrap();
    corrupt_repo.git(&["add", "."]);
    corrupt_repo.git(&["commit", "-q", "-m", "healthy recent commit"]);

    let old_blob_path = corrupt_repo
        .root
        .join(".git/objects")
        .join(&old_blob[..2])
        .join(&old_blob[2..]);
    let saved_blob = fs::read(&old_blob_path).unwrap();
    fs::remove_file(&old_blob_path).unwrap();

    let rb_corrupt = corrupt_repo.zgit(&["--rebuild-index"]);
    assert!(
        rb_corrupt.status.success(),
        "rebuild should saturate only the damaged commit and succeed, got stderr: {}",
        String::from_utf8_lossy(&rb_corrupt.stderr)
    );
    corrupt_repo.assert_parity(&["log", "-1", "--oneline", "-S", "healthy_recent_needle_s17"]);
    fs::write(&old_blob_path, saved_blob).unwrap();
}

#[test]
fn octopus_commit_graph_edge_huffman_packs_and_symref_parity() {
    let repo = TempRepo::new("parity");
    repo.git(&["config", "diff.renames", "copies"]);

    // 1.Large varied-alphabet text blob (>256B dynamic Huffman header) + copy-source `-C -S` parity:
    let mut big_text = String::with_capacity(65_536);
    for i in 0..1024u32 {
        let ch = char::from_u32(0x21 + (i % 90)).unwrap_or('x');
        big_text.push_str(&format!(
            "line_{i:04}_{ch}_s18_huffman_payload_{:08x}\n",
            i.wrapping_mul(0x9e37_79b9)
        ));
    }
    big_text.push_str("unique_s18_copy_source_needle_77\n");
    fs::write(repo.root.join("origin.txt"), big_text.as_bytes()).unwrap();
    fs::write(repo.root.join("sub_p.txt"), "base_path_s18\n").unwrap();
    repo.git(&["add", "."]);
    repo.git(&["commit", "-q", "-m", "c1 base"]);

    let origin_oid = String::from_utf8(repo.git(&["rev-parse", "HEAD:origin.txt"]).stdout)
        .unwrap()
        .trim()
        .to_string();
    //Loose large-Huffman-header `cat-file -e/-t/-s`:
    repo.assert_parity(&["cat-file", "-e", &origin_oid]);
    repo.assert_parity(&["cat-file", "-t", &origin_oid]);
    repo.assert_parity(&["cat-file", "-s", &origin_oid]);

    //Modify `origin.txt` AND add a copy `copied.txt` in the same commit (`has_added && has_modified`):
    let mut copied_text = big_text.clone();
    copied_text.push_str("copied_extra_line_s18\n");
    let mut mod_origin = big_text.replace(
        "unique_s18_copy_source_needle_77\n",
        "modified_origin_line_s18\n",
    );
    mod_origin.push_str("tail_mod_s18\n");
    fs::write(repo.root.join("origin.txt"), mod_origin.as_bytes()).unwrap();
    fs::write(repo.root.join("copied.txt"), copied_text.as_bytes()).unwrap();
    repo.git(&["add", "."]);
    repo.git(&["commit", "-q", "-m", "c2 copy + modify"]);

    // 2.Octopus merge (`>= 3` parents) + `commit-graph write` (`EDGE` chunk `p1` resolution + `<octopus>^2`):
    repo.git(&["checkout", "-q", "-b", "oct_a"]);
    fs::write(repo.root.join("oct_a.txt"), "oct_a_needle_s18\n").unwrap();
    fs::write(repo.root.join("sub_p.txt"), "oct_a_path_needle_s18\n").unwrap();
    repo.git(&["add", "."]);
    repo.git(&["commit", "-q", "-m", "oct_a commit"]);

    repo.git(&["checkout", "-q", "-b", "oct_b", "main"]);
    fs::write(repo.root.join("oct_b.txt"), "oct_b_needle_s18\n").unwrap();
    repo.git(&["add", "."]);
    repo.git(&["commit", "-q", "-m", "oct_b commit"]);

    repo.git(&["checkout", "-q", "main"]);
    fs::write(repo.root.join("oct_main.txt"), "oct_main_needle_s18\n").unwrap();
    repo.git(&["add", "."]);
    repo.git(&["commit", "-q", "-m", "oct_main commit"]);
    assert!(
        repo.git(&["merge", "-q", "-m", "octopus merge", "oct_a", "oct_b"])
            .status
            .success()
    );
    assert!(
        repo.git(&["commit-graph", "write", "--reachable", "--changed-paths"])
            .status
            .success()
    );

    assert!(repo.zgit(&["--rebuild-index"]).status.success());
    repo.assert_parity(&["rev-parse", "HEAD^2"]);
    repo.assert_parity(&[
        "log",
        "--oneline",
        "-C",
        "-S",
        "unique_s18_copy_source_needle_77",
    ]);
    repo.assert_parity(&["log", "--oneline", "-S", "oct_b_needle_s18"]);

    //Verify `stage_cg_fp_refresh_only` succeeds on a repo WITH an octopus merge + commit-graph!
    assert!(repo.git(&["repack", "-a", "-d", "-q"]).status.success());
    assert!(
        repo.git(&["commit-graph", "write", "--reachable", "--changed-paths"])
            .status
            .success()
    );
    let rb_oct_refresh = Command::new(zgit_bin())
        .arg("--rebuild-index")
        .current_dir(&repo.root)
        .env("ZGIT_GIT_BIN", stock_git())
        .env("ZGIT_CACHE_DIR", &repo.cache)
        .env("ZGIT_AUTOWARM_CHILD", "1")
        .output()
        .unwrap();
    assert!(rb_oct_refresh.status.success());

    // 3.Main-worktree zero-rewrite branch switch -> path-scoped `log -- sub_p.txt` uses `.zgwalk` (accelerated!):
    repo.git(&["checkout", "-q", "oct_a"]);
    let rb_sw = Command::new(zgit_bin())
        .arg("--rebuild-index")
        .current_dir(&repo.root)
        .env("ZGIT_GIT_BIN", stock_git())
        .env("ZGIT_CACHE_DIR", &repo.cache)
        .env("ZGIT_AUTOWARM_CHILD", "1")
        .output()
        .unwrap();
    assert!(rb_sw.status.success());
    let scratch_parent = repo.root.parent().unwrap();
    let route_file = scratch_parent.join("s18_path_route.txt");
    let z_pw = Command::new(zgit_bin())
        .args([
            "log",
            "--oneline",
            "-S",
            "oct_a_path_needle_s18",
            "--",
            "sub_p.txt",
        ])
        .current_dir(&repo.root)
        .env("ZGIT_GIT_BIN", stock_git())
        .env("ZGIT_CACHE_DIR", &repo.cache)
        .env("ZGIT_REPORT_ROUTE_FILE", &route_file)
        .output()
        .unwrap();
    let g_pw = repo.git(&[
        "log",
        "--oneline",
        "-S",
        "oct_a_path_needle_s18",
        "--",
        "sub_p.txt",
    ]);
    assert_eq!(z_pw.stdout, g_pw.stdout);
    let route_txt = fs::read_to_string(&route_file).unwrap_or_default();
    assert!(
        route_txt.contains("accelerated-log"),
        "expected accelerated-log on main-worktree .zgwalk path search, got {route_txt:?}"
    );
    repo.git(&["checkout", "-q", "main"]);

    // 4.Corrupt/empty loose object must fail `cat-file -e` identically to stock `git`:
    let fake_oid = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef";
    let fake_dir = repo.root.join(".git/objects/de");
    fs::create_dir_all(&fake_dir).unwrap();
    let fake_file = fake_dir.join(&fake_oid[2..]);
    fs::write(&fake_file, b"corrupt_not_zlib").unwrap();
    repo.assert_parity(&["cat-file", "-e", fake_oid]);
    fs::remove_file(&fake_file).unwrap();

    // 5.4-hop symref chain targeting symbolic `HEAD` (`s0 -> s1 -> s2 -> s3 -> HEAD -> refs/heads/main`, 5 hops total)
    // must hit `SYMLOOP_MAX = 5` and match stock `git`:
    fs::write(repo.root.join(".git/refs/heads/s18_s3"), "ref: HEAD\n").unwrap();
    fs::write(
        repo.root.join(".git/refs/heads/s18_s2"),
        "ref: refs/heads/s18_s3\n",
    )
    .unwrap();
    fs::write(
        repo.root.join(".git/refs/heads/s18_s1"),
        "ref: refs/heads/s18_s2\n",
    )
    .unwrap();
    fs::write(
        repo.root.join(".git/refs/heads/s18_s0"),
        "ref: refs/heads/s18_s1\n",
    )
    .unwrap();
    repo.assert_parity(&["rev-parse", "--verify", "refs/heads/s18_s0"]);
    repo.assert_parity(&["rev-parse", "--verify", "refs/heads/s18_s1"]);
    for s in ["s18_s0", "s18_s1", "s18_s2", "s18_s3"] {
        let _ = fs::remove_file(repo.root.join(".git/refs/heads").join(s));
    }

    // 6.Non-canonical `000644` raw tree entry mode (`canon_git_mode` -> `160000` commit, matching Git `canon_mode`):
    let head_oid_hex = String::from_utf8(repo.git(&["rev-parse", "HEAD"]).stdout)
        .unwrap()
        .trim()
        .to_string();
    let mut head_oid_bin = [0u8; 20];
    for i in 0..20 {
        head_oid_bin[i] = u8::from_str_radix(&head_oid_hex[i * 2..i * 2 + 2], 16).unwrap();
    }
    let mut raw_tree = b"644 weird_zero_mode\0".to_vec();
    raw_tree.extend_from_slice(&head_oid_bin);
    let mut hash_in = Command::new(stock_git())
        .args(["hash-object", "-t", "tree", "-w", "--stdin", "--literally"])
        .current_dir(&repo.root)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    {
        use std::io::Write;
        hash_in.stdin.take().unwrap().write_all(&raw_tree).unwrap();
    }
    let weird_tree_oid = String::from_utf8(hash_in.wait_with_output().unwrap().stdout)
        .unwrap()
        .trim()
        .to_string();
    if !weird_tree_oid.is_empty() {
        repo.assert_parity(&["ls-tree", &weird_tree_oid]);
        repo.assert_parity(&["cat-file", "-p", &weird_tree_oid]);
    }

    // 7.`> 5`-level `objects/info/alternates` chain (`alt_odb_max_depth = 5` stderr + visibility parity):
    let mut alt_dirs = Vec::new();
    for idx in 0..7 {
        let d = scratch_parent.join(format!("alt_lvl_{idx}/objects"));
        fs::create_dir_all(d.join("info")).unwrap();
        alt_dirs.push(d);
    }
    for idx in 0..6 {
        fs::write(
            alt_dirs[idx].join("info/alternates"),
            format!("{}\n", alt_dirs[idx + 1].display()),
        )
        .unwrap();
    }
    let root_alt = repo.root.join(".git/objects/info/alternates");
    fs::write(&root_alt, format!("{}\n", alt_dirs[0].display())).unwrap();
    repo.assert_parity(&["rev-parse", "HEAD"]);
    repo.assert_parity(&["cat-file", "-t", "HEAD"]);
    fs::remove_file(&root_alt).unwrap();
}

#[test]
fn sigchld_ign_autowarm_cloexec_split_graph_and_shim_backup() {
    let repo = TempRepo::new("parity");
    //Pin commit timestamps 10 minutes in the past (`now - 600`) so Git's `approxidate("007 days ago")`
    //(which evaluates to `now` because 3-digit zero-padded numbers are ignored by Git `date.c`)
    //never races across a 1-second boundary between `git` and `zgit` invocations, while still catching
    //any misparse of `"007 days ago"` as 7 days ago on `--until=007 days ago`.
    let base_ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        .saturating_sub(600);
    for k in 0..8 {
        fs::write(
            repo.root.join("s19_alpha.txt"),
            format!("line_{k}_tok_alpha_{k}_payload\n"),
        )
        .unwrap();
        repo.git(&["add", "."]);
        let ts_str = format!("@{} +0000", base_ts + k);
        let st = Command::new(stock_git())
            .args(["commit", "-q", "-m", &format!("s19 commit {k}")])
            .current_dir(&repo.root)
            .env("GIT_AUTHOR_DATE", &ts_str)
            .env("GIT_COMMITTER_DATE", &ts_str)
            .status()
            .unwrap();
        assert!(st.success());
    }
    assert!(repo.zgit(&["--rebuild-index"]).status.success());
    let scratch_parent = repo.root.parent().unwrap().to_path_buf();
    let zgit = zgit_bin();

    // 1.`--max-age=<date>`, `--min-age=<date>`, and zero-padded relative dates (`"07"` vs `"007"`):
    repo.assert_parity(&[
        "log",
        "--oneline",
        "--max-age=2024-01-01",
        "-S",
        "tok_alpha_",
    ]);
    repo.assert_parity(&[
        "log",
        "--oneline",
        "--min-age=2024-01-01",
        "-S",
        "tok_alpha_",
    ]);
    repo.assert_parity(&[
        "log",
        "--oneline",
        "--since=07 days ago",
        "-S",
        "tok_alpha_",
    ]);
    repo.assert_parity(&[
        "log",
        "--oneline",
        "--since=007 days ago",
        "-S",
        "tok_alpha_",
    ]);
    repo.assert_parity(&[
        "log",
        "--oneline",
        "--until=007 days ago",
        "-S",
        "tok_alpha_",
    ]);

    // 2.`zgit -C <repo> --bench` from outside any Git repository:
    let bench_out = Command::new(&zgit)
        .current_dir(&scratch_parent)
        .env("ZGIT_GIT_BIN", stock_git())
        .env("ZGIT_CACHE_DIR", &repo.cache)
        .env("ZGIT_NO_AUTOWARM", "1")
        .arg("-C")
        .arg(&repo.root)
        .arg("--bench")
        .output()
        .unwrap();
    assert!(
        bench_out.status.success() && String::from_utf8_lossy(&bench_out.stdout).contains("EXACT"),
        "zgit -C <repo> --bench failed: status={:?} stderr={}",
        bench_out.status,
        String::from_utf8_lossy(&bench_out.stderr)
    );

    // 3.Unix `SIGCHLD = SIG_IGN` parent disposition + autowarm `FD_CLOEXEC` non-inheritance:
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;

        let mut cmd_sup = Command::new(&zgit);
        cmd_sup
            .current_dir(&repo.root)
            .env("ZGIT_GIT_BIN", stock_git())
            .env("ZGIT_CACHE_DIR", &repo.cache)
            .args(["status", "--porcelain"]);
        unsafe {
            cmd_sup.pre_exec(|| {
                libc::signal(libc::SIGCHLD, libc::SIG_IGN);
                Ok(())
            });
        }
        let sup_out = cmd_sup.output().unwrap();
        assert!(
            sup_out.status.success(),
            "supervised status under SIGCHLD=SIG_IGN failed"
        );

        let mut cmd_acc = Command::new(&zgit);
        cmd_acc
            .current_dir(&repo.root)
            .env("ZGIT_GIT_BIN", stock_git())
            .env("ZGIT_CACHE_DIR", &repo.cache)
            .args(["log", "--oneline", "-S", "tok_alpha_"]);
        unsafe {
            cmd_acc.pre_exec(|| {
                libc::signal(libc::SIGCHLD, libc::SIG_IGN);
                Ok(())
            });
        }
        let acc_out = cmd_acc.output().unwrap();
        let git_expected = repo.git(&["log", "--oneline", "-S", "tok_alpha_"]);
        assert_eq!(acc_out.status.code(), git_expected.status.code());
        assert_eq!(acc_out.stdout, git_expected.stdout);

        //Inherited non-CLOEXEC pipe write-end must NOT be kept open by detached background autowarm:
        let cold_cache = scratch_parent.join("s19_cold_autowarm_cache");
        fs::create_dir_all(&cold_cache).unwrap();
        let mut pfds: [libc::c_int; 2] = [-1; 2];
        assert_eq!(unsafe { libc::pipe(pfds.as_mut_ptr()) }, 0);
        let (r_fd, w_fd) = (pfds[0], pfds[1]);
        unsafe {
            //Explicitly clear `FD_CLOEXEC` on `w_fd` so the child inherits it across `execve` unless
            //`maybe_spawn_background_autowarm`'s `pre_exec` marks descriptors >= 3 `FD_CLOEXEC`.
            let fl = libc::fcntl(w_fd, libc::F_GETFD);
            libc::fcntl(w_fd, libc::F_SETFD, fl & !libc::FD_CLOEXEC);
        }
        let cold_out = Command::new(&zgit)
            .current_dir(&repo.root)
            .env("ZGIT_GIT_BIN", stock_git())
            .env("ZGIT_CACHE_DIR", &cold_cache)
            .env_remove("ZGIT_NO_AUTOWARM")
            .env("ZGIT_FORCE_AUTOWARM", "1")
            .args(["log", "-n", "3", "--oneline", "-S", "tok_alpha_"])
            .output()
            .unwrap();
        assert!(cold_out.status.success());
        unsafe { libc::close(w_fd) };
        let mut pfd = libc::pollfd {
            fd: r_fd,
            events: libc::POLLIN,
            revents: 0,
        };
        let poll_rc = unsafe { libc::poll(&mut pfd, 1, 1500) };
        let mut tmp_b = [0u8; 8];
        let n_read = if poll_rc > 0 {
            unsafe { libc::read(r_fd, tmp_b.as_mut_ptr().cast(), tmp_b.len()) }
        } else {
            -999
        };
        unsafe { libc::close(r_fd) };
        assert_eq!(
            n_read, 0,
            "background autowarmer leaked inherited non-CLOEXEC pipe fd!"
        );
    }

    // 4.Keyed `repo#<hex>` in `stats.bin` differs across distinct per-user `zgit.key` secrets:
    let stats_cache_a = scratch_parent.join("s19_stats_a");
    let stats_cache_b = scratch_parent.join("s19_stats_b");
    let mut tags = Vec::new();
    for sc in [&stats_cache_a, &stats_cache_b] {
        fs::create_dir_all(sc).unwrap();
        assert!(
            Command::new(&zgit)
                .env("ZGIT_GIT_BIN", stock_git())
                .env("ZGIT_CACHE_DIR", sc)
                .args(["--stats", "--enable"])
                .status()
                .unwrap()
                .success()
        );
        let _ = Command::new(&zgit)
            .current_dir(&repo.root)
            .env("ZGIT_GIT_BIN", stock_git())
            .env("ZGIT_CACHE_DIR", sc)
            .env("ZGIT_NO_AUTOWARM", "1")
            .args(["log", "--oneline", "-S", "zzz_never_exists_s19_key"])
            .output()
            .unwrap();
        let js = Command::new(&zgit)
            .env("ZGIT_GIT_BIN", stock_git())
            .env("ZGIT_CACHE_DIR", sc)
            .args(["--stats", "--json"])
            .output()
            .unwrap();
        let txt = String::from_utf8(js.stdout).unwrap();
        let pos = txt
            .find("repo#")
            .expect("expected repo#<hex> in stats json");
        tags.push(txt[pos..pos + 17].to_string());
    }
    assert_ne!(
        tags[0], tags[1],
        "repo#<hex> must be keyed by per-cache zgit.key"
    );

    // 5.Repeated `--audit-agents --fix` across upgraded `zgit` paths preserves original `.bak-pre-zgit`:
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let fake_bin = scratch_parent.join("s19_shim_bin");
        let dir_a = scratch_parent.join("s19_ver_a");
        let dir_b = scratch_parent.join("s19_ver_b");
        fs::create_dir_all(&fake_bin).unwrap();
        fs::create_dir_all(&dir_a).unwrap();
        fs::create_dir_all(&dir_b).unwrap();
        let orig_git = fake_bin.join("git");
        fs::write(&orig_git, b"#!/bin/sh\necho ORIGINAL_PRE_ZGIT_WRAPPER\n").unwrap();
        fs::set_permissions(&orig_git, fs::Permissions::from_mode(0o755)).unwrap();

        let za = dir_a.join("zgit");
        let zb = dir_b.join("zgit");
        fs::copy(&zgit, &za).unwrap();
        fs::copy(&zgit, &zb).unwrap();
        fs::set_permissions(&za, fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(&zb, fs::Permissions::from_mode(0o755)).unwrap();

        for z_cand in [&za, &zb] {
            let st = Command::new(z_cand)
                .env("ZGIT_GIT_BIN", stock_git())
                .env("ZGIT_INSTALL_DIR", &fake_bin)
                .args(["--audit-agents", "--fix"])
                .status()
                .unwrap();
            assert!(st.success());
        }
        let manifest_dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let uninst = Command::new("bash")
            .arg(manifest_dir.join("scripts/install.sh"))
            .arg("--prefix")
            .arg(&fake_bin)
            .arg("--uninstall")
            .status()
            .unwrap();
        assert!(uninst.success());
        let restored = fs::read_to_string(&orig_git).unwrap();
        assert!(
            restored.contains("ORIGINAL_PRE_ZGIT_WRAPPER"),
            "expected original pre-zgit wrapper restored, got: {restored}"
        );
    }

    // 6.Split `commit-graph` `BASE` chunk mismatch detection (even when trailing SHA-1 matches):
    assert!(
        Command::new(stock_git())
            .current_dir(&repo.root)
            .args(["commit-graph", "write", "--reachable", "--split=replace"])
            .status()
            .unwrap()
            .success()
    );
    fs::write(
        repo.root.join("s19_split_tip.txt"),
        "split layer 1 commit\n",
    )
    .unwrap();
    assert!(repo.git(&["add", "s19_split_tip.txt"]).status.success());
    assert!(
        Command::new(stock_git())
            .current_dir(&repo.root)
            .env("GIT_AUTHOR_NAME", "T")
            .env("GIT_AUTHOR_EMAIL", "t@example.com")
            .env("GIT_COMMITTER_NAME", "T")
            .env("GIT_COMMITTER_EMAIL", "t@example.com")
            .args(["commit", "-q", "-m", "s19 split layer 1"])
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new(stock_git())
            .current_dir(&repo.root)
            .args(["commit-graph", "write", "--reachable", "--split=no-merge"])
            .status()
            .unwrap()
            .success()
    );
    let chain_file = repo
        .root
        .join(".git/objects/info/commit-graphs/commit-graph-chain");
    if let Ok(chain_txt) = fs::read_to_string(&chain_file) {
        let hashes: Vec<&str> = chain_txt
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .collect();
        if hashes.len() >= 2 {
            let g1_path = repo.root.join(format!(
                ".git/objects/info/commit-graphs/graph-{}.graph",
                hashes[1]
            ));
            let mut g1 = fs::read(&g1_path).unwrap();
            //Locate `BASE` chunk in layer 1's chunk table (`offset 8`), flip 1 byte in `BASE`, and
            //recompute the trailing 20-byte SHA-1 checksum via `git hash-object` or inline SHA-1:
            let n_chunks = g1[6] as usize;
            let mut base_off = None;
            for ci in 0..n_chunks {
                let entry = 8 + ci * 12;
                if &g1[entry..entry + 4] == b"BASE" {
                    base_off = Some(u64::from_be_bytes(
                        g1[entry + 4..entry + 12].try_into().unwrap(),
                    ) as usize);
                    break;
                }
            }
            if let Some(bo) = base_off {
                g1[bo] ^= 0xff;
                //Fix trailing 20-byte SHA-1 via Python `hashlib.sha1` if present, else leave mutated:
                if let Ok(mut py) = Command::new("python3")
                    .args(["-c", "import hashlib,sys; d=sys.stdin.buffer.read(); sys.stdout.buffer.write(d[:-20]+hashlib.sha1(d[:-20]).digest())"])
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .spawn()
                {
                    use std::io::Write;
                    let _ = py.stdin.take().unwrap().write_all(&g1);
                    if let Ok(out) = py.wait_with_output()
                        && out.status.success()
                        && out.stdout.len() == g1.len()
                    {
                        g1 = out.stdout;
                    }
                }
                let _ = fs::remove_file(&g1_path);
                fs::write(&g1_path, &g1).unwrap();
                repo.assert_parity(&["log", "-n", "5", "--oneline"]);
                repo.assert_parity(&["rev-parse", "HEAD"]);
                repo.assert_parity(&["log", "--oneline", "-S", "tok_alpha_"]);
            }
        }
    }

    // 7.Corrupt non-UTF-8 loose `refs/heads/main` shadowing an older `packed-refs` entry must NOT
    // silently serve the stale `packed-refs` OID, and `-F`/`-m` boolean flags in `stats` must
    // record `log_pickaxe`:
    let repo2 = TempRepo::new("loose_shadow");
    fs::write(repo2.root.join("f.txt"), "c1_s20\n").unwrap();
    repo2.git(&["add", "."]);
    repo2.git(&["commit", "-q", "-m", "c1"]);
    assert!(repo2.git(&["pack-refs", "--all"]).status.success());
    fs::write(repo2.root.join("f.txt"), "c2_s20_tok_beta\n").unwrap();
    repo2.git(&["add", "."]);
    repo2.git(&["commit", "-q", "-m", "c2"]);
    assert!(repo2.zgit(&["--rebuild-index"]).status.success());

    //Verify `git log -F -S` and `git log -m -S` increment `log_pickaxe` in `--stats`:
    let stats_s20 = scratch_parent.join("s20_stats_fm");
    fs::create_dir_all(&stats_s20).unwrap();
    assert!(
        Command::new(&zgit)
            .env("ZGIT_GIT_BIN", stock_git())
            .env("ZGIT_CACHE_DIR", &stats_s20)
            .args(["--stats", "--enable"])
            .status()
            .unwrap()
            .success()
    );
    for extra in ["-F", "-m"] {
        let _ = Command::new(&zgit)
            .current_dir(&repo2.root)
            .env("ZGIT_GIT_BIN", stock_git())
            .env("ZGIT_CACHE_DIR", &stats_s20)
            .env("ZGIT_NO_AUTOWARM", "1")
            .args(["log", "--oneline", extra, "-S", "c2_s20_tok_beta"])
            .output()
            .unwrap();
    }
    let js_s20 = String::from_utf8(
        Command::new(&zgit)
            .env("ZGIT_GIT_BIN", stock_git())
            .env("ZGIT_CACHE_DIR", &stats_s20)
            .args(["--stats", "--json"])
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap();
    assert!(
        js_s20.contains("\"pickaxe\":2"),
        "expected pickaxe=2 for `log -F -S` and `log -m -S`, got: {js_s20}"
    );

    //Corrupt `.git/refs/heads/main` with non-UTF-8 bytes while `packed-refs` still has `c1`:
    let loose_main = repo2.root.join(".git/refs/heads/main");
    fs::write(&loose_main, [0xffu8, 0xfe, 0xfd, b'\n']).unwrap();
    repo2.assert_parity(&["rev-parse", "HEAD"]);
    repo2.assert_parity(&["show", "-s", "--format=%H", "HEAD"]);
    repo2.assert_parity(&["log", "-n", "1", "--oneline"]);
}

#[test]
fn posix_regex_parity_line_log_eisdir_packed_refs_and_stats() {
    let repo = TempRepo::new("parity");
    fs::write(repo.root.join("gone.txt"), "line_one_s21\n").unwrap();
    fs::write(repo.root.join("stay.txt"), "seed_s21\n").unwrap();
    repo.git(&["add", "."]);
    repo.git(&["commit", "-q", "-m", "c1: add gone and stay"]);

    repo.git(&["rm", "-q", "gone.txt"]);
    repo.git(&["commit", "-q", "-m", "c2: remove gone.txt"]);

    for i in 0..25 {
        fs::write(
            repo.root.join("stay.txt"),
            format!("stay_iter_{i}_tok_s21\n"),
        )
        .unwrap();
        repo.git(&["add", "stay.txt"]);
        repo.git(&["commit", "-q", "-m", &format!("c_stay_{i}")]);
    }
    assert!(repo.zgit(&["--rebuild-index"]).status.success());
    //Warm `quiet-setups` for both `log -G` and `log --basic-regexp --grep`:
    repo.assert_parity(&["log", "--oneline", "-G", "zzz_warmup_never_s21"]);
    repo.assert_parity(&[
        "log",
        "--oneline",
        "--basic-regexp",
        "--grep=zzz_warmup_never_s21",
    ]);

    // 1.`git log -L 1,1:gone.txt HEAD` must report `<HEAD_oid>` (NOT `<c2_oid>`) in `stderr`:
    repo.assert_parity(&["log", "-L", "1,1:gone.txt", "HEAD"]);

    // 2.GNU vs musl regex parity across ERE (`diff -G`, `log -G`) and BRE (`--basic-regexp`):
    for ere_pat in [
        "zzz_never_s21$*",
        "zzz_never_s21^*",
        "zzz_never_s21\\`*",
        "zzz_never_s21\\'+",
        "zzz_never_s21\\b*",
        "zzz_never_s21\\<+",
        "zzz_never_s21\\1",
        "zzz_never_s21[$*]+",
        "[!]zzz_never_s21$*[0-9]",
        "zzz_never_s21[a-b-c]",
        "zzz_never_s21[+-[:digit:]]",
        "zzz_never_s21[a-z--@]",
    ] {
        repo.assert_parity(&["diff", &format!("-G{ere_pat}"), "HEAD~1", "HEAD"]);
        repo.assert_parity(&["log", "--oneline", "-G", ere_pat]);
    }
    repo.assert_parity(&["log", "--oneline", "-i", "-G", "zzz_never_s21[_-z]"]);
    //Multi-line `--grep` splits on `\n` in Git (`[a` is invalid on line 1):
    repo.assert_parity(&["log", "--oneline", "-S", "zzz_missing_s21", "--grep=fix"]);
    repo.assert_parity(&["log", "--oneline", "-S", "zzz_missing_s21", "--grep=[a\nb]"]);
    for (flag, meta_pat) in [
        ("-E", "{foo}abc"),
        ("-E", "({foo})"),
        ("--basic-regexp", "\\(a\\1\\)"),
        ("--basic-regexp", "\\1\\(a\\)"),
    ] {
        repo.assert_parity(&[
            "log",
            "--oneline",
            "-S",
            "zzz_missing_s21",
            flag,
            &format!("--grep={meta_pat}"),
        ]);
    }
    //Valid `[!]` bracket literal (`println[!]\(`) must still accelerate cleanly:
    let rf_bang = repo.root.parent().unwrap().join("s22_bang_route.txt");
    let out_bang = Command::new(zgit_bin())
        .current_dir(&repo.root)
        .env("ZGIT_GIT_BIN", stock_git())
        .env("ZGIT_CACHE_DIR", &repo.cache)
        .env("ZGIT_REPORT_ROUTE_FILE", &rf_bang)
        .args(["log", "--oneline", "-G", "println[!]_{0,1}s21"])
        .output()
        .unwrap();
    assert!(out_bang.status.success());
    assert_eq!(
        fs::read_to_string(&rf_bang).unwrap().trim(),
        "accelerated-log"
    );
    for bre_pat in [
        "zzz_never_s21\\+*",
        "zzz_never_s21\\+\\{2\\}",
        "zzz_never_s21\\`\\{2\\}",
        "^\\{1\\}zzz_never_s21",
        "zzz_never_s21\\{1\\}*",
        "zzz_never_s21\\{1\\}\\{1\\}",
    ] {
        repo.assert_parity(&[
            "log",
            "--oneline",
            "--basic-regexp",
            &format!("--grep={bre_pat}"),
        ]);
    }

    // 3.`--branches`, `--tags`, `--remotes`, `--notes`, `--pretty` before `-S` in `--stats`:
    let zgit = zgit_bin();
    let scratch_parent = repo.root.parent().unwrap();
    let stats_dir = scratch_parent.join("s21_stats");
    fs::create_dir_all(&stats_dir).unwrap();
    assert!(
        Command::new(&zgit)
            .env("ZGIT_GIT_BIN", stock_git())
            .env("ZGIT_CACHE_DIR", &stats_dir)
            .args(["--stats", "--enable"])
            .status()
            .unwrap()
            .success()
    );
    for flag in ["--branches", "--tags", "--remotes", "--notes", "--pretty"] {
        let _ = Command::new(&zgit)
            .current_dir(&repo.root)
            .env("ZGIT_GIT_BIN", stock_git())
            .env("ZGIT_CACHE_DIR", &stats_dir)
            .env("ZGIT_NO_AUTOWARM", "1")
            .args(["log", "-1", flag, "-S", "stay_iter_5_tok_s21"])
            .output()
            .unwrap();
    }
    let stats_json = String::from_utf8(
        Command::new(&zgit)
            .env("ZGIT_GIT_BIN", stock_git())
            .env("ZGIT_CACHE_DIR", &stats_dir)
            .args(["--stats", "--json"])
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap();
    assert!(
        stats_json.contains("\"pickaxe\":5"),
        "expected pickaxe=5 across --branches/--tags/--remotes/--notes/--pretty, got: {stats_json}"
    );

    // 4.Leftover empty `.git/refs/heads/main/` directory with `main` in `packed-refs` must still
    // resolve `HEAD` cleanly (`--doctor`, `log -S`, `rev-parse`):
    assert!(
        repo.git(&["pack-refs", "--all", "--prune"])
            .status
            .success()
    );
    fs::create_dir_all(repo.root.join(".git/refs/heads/main")).unwrap();
    assert!(repo.zgit(&["--rebuild-index"]).status.success());
    let doc_out = String::from_utf8(repo.zgit(&["--doctor"]).stdout).unwrap();
    assert!(
        !doc_out.contains("unborn branch"),
        "expected --doctor to resolve packed-refs HEAD through empty loose dir, got:\n{doc_out}"
    );
    repo.assert_parity(&["rev-parse", "HEAD"]);
    let rf = scratch_parent.join("s21_eisdir_route.txt");
    let out = Command::new(&zgit)
        .current_dir(&repo.root)
        .env("ZGIT_GIT_BIN", stock_git())
        .env("ZGIT_CACHE_DIR", &repo.cache)
        .env("ZGIT_REPORT_ROUTE_FILE", &rf)
        .args(["log", "--oneline", "-S", "stay_iter_10_tok_s21"])
        .output()
        .unwrap();
    assert!(out.status.success());
    assert_eq!(fs::read_to_string(&rf).unwrap().trim(), "accelerated-log");

    // 5.Diverged `A..B` range on `git log -L` where `A..B` never touched `stay.txt` must still
    // validate invalid `-L 10,20:stay.txt` (exit 128) instead of rewriting to an empty `A..MB`:
    repo.git(&["checkout", "-q", "-b", "div_a"]);
    fs::write(repo.root.join("only_a.txt"), "branch_a\n").unwrap();
    repo.git(&["add", "only_a.txt"]);
    repo.git(&["commit", "-q", "-m", "div_a commit"]);

    repo.git(&["checkout", "-q", "main"]);
    repo.git(&["checkout", "-q", "-b", "div_b"]);
    fs::write(repo.root.join("only_b.txt"), "branch_b\n").unwrap();
    repo.git(&["add", "only_b.txt"]);
    repo.git(&["commit", "-q", "-m", "div_b commit"]);
    assert!(repo.zgit(&["--rebuild-index"]).status.success());
    repo.assert_parity(&["log", "-L", "10,20:stay.txt", "div_a..div_b"]);
    repo.assert_parity(&["log", "-L", "1,1:stay.txt", "div_a..div_b"]);

    // 6.`-s ours` merge over a >1,000-file rename commit must preserve `diff.renameLimit` stderr
    // warnings on `git diff -G <missing> <side> <merge>`:
    let r_ours = TempRepo::new("ours_rename");
    for k in 0..1005 {
        fs::write(r_ours.root.join(format!("old_{k}.txt")), format!("v_{k}\n")).unwrap();
    }
    r_ours.git(&["add", "."]);
    r_ours.git(&["commit", "-q", "-m", "base 1005 files"]);
    r_ours.git(&["checkout", "-q", "-b", "side_heavy"]);
    for k in 0..1005 {
        fs::remove_file(r_ours.root.join(format!("old_{k}.txt"))).unwrap();
        fs::write(
            r_ours.root.join(format!("new_{k}.txt")),
            format!("v_{k}_mod\n"),
        )
        .unwrap();
    }
    r_ours.git(&["add", "-A"]);
    r_ours.git(&["commit", "-q", "-m", "side 1005 delete+add"]);
    r_ours.git(&["checkout", "-q", "main"]);
    r_ours.git(&[
        "merge",
        "-q",
        "--no-ff",
        "-s",
        "ours",
        "side_heavy",
        "-m",
        "ours merge",
    ]);
    assert!(r_ours.zgit(&["--rebuild-index"]).status.success());
    r_ours.assert_parity(&["diff", "-Gzzz_never_s23", "side_heavy", "HEAD"]);

    // 7.Single-commit `-B` (`--break-rewrites`) rewriting >1,000 files (`num_added = 0, num_modified = 1005`)
    // must preserve `diff.renameLimit` stderr warnings on `git diff -B -G/-S`:
    for k in 0..1005 {
        fs::write(
            r_ours.root.join(format!("old_{k}.txt")),
            format!("rewritten_completely_{k}\n"),
        )
        .unwrap();
    }
    r_ours.git(&["add", "-A"]);
    r_ours.git(&["commit", "-q", "-m", "rewrite all 1005 files in-place"]);
    assert!(r_ours.zgit(&["--rebuild-index"]).status.success());
    r_ours.assert_parity(&["diff", "-B", "-Gzzz_never_s24", "HEAD~1", "HEAD"]);
    r_ours.assert_parity(&["diff", "-B", "-Szzz_never_s24", "HEAD~1", "HEAD"]);

    // 8.Read-only (`0400`) `stats.bin` must render cleanly when valid and reject oversized files:
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let sb = stats_dir.join("stats.bin");
        fs::set_permissions(&sb, fs::Permissions::from_mode(0o400)).unwrap();
        let ro_ok = Command::new(&zgit)
            .env("ZGIT_GIT_BIN", stock_git())
            .env("ZGIT_CACHE_DIR", &stats_dir)
            .args(["--stats", "--json"])
            .output()
            .unwrap();
        assert!(
            ro_ok.status.success(),
            "expected 0400 stats.bin --json to succeed"
        );
        assert!(String::from_utf8_lossy(&ro_ok.stdout).contains("\"pickaxe\":5"));

        fs::set_permissions(&sb, fs::Permissions::from_mode(0o600)).unwrap();
        let mut oversized = fs::read(&sb).unwrap();
        oversized.extend_from_slice(&[0u8; 8]);
        fs::write(&sb, &oversized).unwrap();
        fs::set_permissions(&sb, fs::Permissions::from_mode(0o400)).unwrap();
        let ro_bad = Command::new(&zgit)
            .env("ZGIT_GIT_BIN", stock_git())
            .env("ZGIT_CACHE_DIR", &stats_dir)
            .args(["--stats", "--json"])
            .output()
            .unwrap();
        assert!(
            !ro_bad.status.success(),
            "expected oversized 0400 stats.bin to be rejected"
        );
        fs::set_permissions(&sb, fs::Permissions::from_mode(0o600)).unwrap();
    }

    // 9.INI inline `#` and `;` comments after unquoted values (including `[include] path = ... # note`
    // and backslash-continued values), plus invalid `filemode # comment` rejection, and empty
    // `--diff-filter=` no-op parity:
    let r_ini = TempRepo::new("ini_and_df");
    fs::write(r_ini.root.join("f1.txt"), "one\n").unwrap();
    fs::write(r_ini.root.join("f2.txt"), "two\n").unwrap();
    r_ini.git(&["add", "."]);
    r_ini.git(&["commit", "-q", "-m", "alpha_msg_s25"]);
    r_ini.git(&["rm", "-q", "f2.txt"]);
    r_ini.git(&["commit", "-q", "-m", "beta_msg_s25"]);
    let inc_hash = scratch_parent.join("s25_inc_hash.cfg");
    let inc_semi = scratch_parent.join("s25_inc_semi.cfg");
    fs::write(&inc_hash, "[grep]\n\tpatternType = extended ; use ERE\n").unwrap();
    fs::write(&inc_semi, "[core]\n\tautocrlf = false # trailing hash\n").unwrap();
    let base_git_cfg = fs::read_to_string(r_ini.root.join(".git/config")).unwrap();
    let hash_str = inc_hash.to_str().unwrap();
    let semi_str = inc_semi.to_str().unwrap();
    let (semi_a, semi_b) = semi_str.split_at(semi_str.len() / 2);
    fs::write(
        r_ini.root.join(".git/config"),
        format!(
            "{base_git_cfg}[include]\n\tpath = {hash_str} # inline hash comment\n\tpath = {semi_a}\\\n{semi_b} ; continued inline semi\n"
        ),
    )
    .unwrap();
    assert!(r_ini.zgit(&["--rebuild-index"]).status.success());
    r_ini.assert_parity(&["log", "--oneline", "--grep=alpha_msg_s25|beta_msg_s25"]);
    r_ini.assert_parity(&["log", "--oneline", "--diff-filter=D", "--diff-filter="]);
    r_ini.assert_parity(&[
        "log",
        "--oneline",
        "--diff-filter=D",
        "--diff-filter=",
        "--author=Test",
    ]);
    r_ini.assert_parity(&["log", "--oneline", "--diff-filter=d", "--diff-filter=A"]);

    //Invalid `filemode # comment` without `=` and `\` continuations before `=` must fail identically
    //to stock `git`, and `[remote "a]b"] promisor = "true" # note` must not corrupt quote state:
    for bad_ini in [
        format!("{base_git_cfg}[core]\n\tfilemode # illegal comment before eq\n"),
        format!("{base_git_cfg}[core]\\\n\tfilemode = true\n"),
        format!("{base_git_cfg}[diff]\n\trenames \\\n= false\n"),
        format!("{base_git_cfg}[co\\\nre]\n\tfilemode = true\n"),
    ] {
        fs::write(r_ini.root.join(".git/config"), &bad_ini).unwrap();
        r_ini.assert_parity(&["log", "-1", "--oneline"]);
        r_ini.assert_parity(&["rev-parse", "HEAD"]);
        r_ini.assert_parity(&["log", "--oneline", "-S", "zzz_never_s26"]);
    }
    fs::write(
        r_ini.root.join(".git/config"),
        format!("{base_git_cfg}[remote \"a]b\"] promisor = \"true\" # inline note\n"),
    )
    .unwrap();
    let rf_prom = scratch_parent.join("s26_prom_route.txt");
    let prom_out = Command::new(&zgit)
        .current_dir(&r_ini.root)
        .env("ZGIT_GIT_BIN", stock_git())
        .env("ZGIT_CACHE_DIR", &r_ini.cache)
        .env("ZGIT_REPORT_ROUTE_FILE", &rf_prom)
        .args(["log", "--oneline", "-S", "one"])
        .output()
        .unwrap();
    assert!(prom_out.status.success());
    assert!(
        fs::read_to_string(&rf_prom)
            .unwrap()
            .contains("passthrough"),
        "expected [remote \"a]b\"] promisor = \"true\" # note to force passthrough"
    );

    //Restore valid config and verify `-C`, gitlink (`0o160000`), and `-R` rename/copy pair limits
    //on a `> 512`-commit repository so every check genuinely executes `accelerated-log` (never
    //`small-history` passthrough) and uses strictly increasing file counts (`11`, `13`, `15`) so
    //earlier commits cannot mask later `diff.renameLimit` warnings:
    fs::write(r_ini.root.join(".git/config"), &base_git_cfg).unwrap();
    {
        use std::io::Write;
        let r_cp = TempRepo::new("copy_exact_moves");
        r_cp.git(&["config", "diff.renames", "true"]);
        let mut fi_cp = String::with_capacity(64 * 1024);
        for n in 1..=530usize {
            let ts = 1_700_000_000u64 + (n as u64) * 60;
            let from_line = if n == 1 {
                String::new()
            } else {
                format!("from :{}\n", n - 1)
            };
            let body = format!("cp_noise_{n}\n");
            fi_cp.push_str(&format!(
                "commit refs/heads/main\nmark :{n}\ncommitter t <t@t> {ts} +0000\ndata 6\nc{n:04}\n{from_line}M 100644 inline cp_noise.txt\ndata {}\n{body}\n",
                body.len()
            ));
        }
        let mut fi_c = Command::new(stock_git())
            .args(["fast-import", "--quiet"])
            .current_dir(&r_cp.root)
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        fi_c.stdin
            .take()
            .unwrap()
            .write_all(fi_cp.as_bytes())
            .unwrap();
        assert!(fi_c.wait().unwrap().success());
        assert!(r_cp.git(&["checkout", "-f", "-q", "main"]).status.success());

        //Case 1 (`11` exact moves + `11` new files -> `-C -l10` warns `at least 11`):
        for k in 0..11 {
            fs::write(
                r_cp.root.join(format!("orig_{k}.txt")),
                format!("orig_payload_{k}\n"),
            )
            .unwrap();
        }
        r_cp.git(&["add", "."]);
        r_cp.git(&["commit", "-q", "-m", "base 11"]);
        for k in 0..11 {
            r_cp.git(&["mv", &format!("orig_{k}.txt"), &format!("moved_{k}.txt")]);
            fs::write(
                r_cp.root.join(format!("added_{k}.txt")),
                format!("unrelated_new_{k}\n"),
            )
            .unwrap();
        }
        r_cp.git(&["add", "-A"]);
        r_cp.git(&["commit", "-q", "-m", "11 exact moves + 11 new files"]);
        assert!(r_cp.zgit(&["--rebuild-index"]).status.success());
        let cp11_ver = String::from_utf8_lossy(
            &r_cp
                .zgit(&[
                    "--verify",
                    "log",
                    "-C",
                    "-l10",
                    "--oneline",
                    "-S",
                    "NOPE_MISSING_W26",
                ])
                .stdout,
        )
        .into_owned();
        assert!(
            cp11_ver.contains("accelerated-log"),
            "expected accelerated-log on r_cp -C -l10 (11), got: {cp11_ver}"
        );
        assert!(
            String::from_utf8_lossy(
                &r_cp
                    .git(&["log", "-C", "-l10", "--oneline", "-S", "NOPE_MISSING_W26"])
                    .stderr
            )
            .contains("at least 11")
        );
        r_cp.assert_parity(&["log", "-C", "-l10", "--oneline", "-S", "NOPE_MISSING_W26"]);

        //Case 2 (`13` new files + `13` modified `0o160000` gitlinks -> `-C -l10` warns `at least 13`, unmasked by `11`):
        let base_sub_oid = String::from_utf8(r_cp.git(&["rev-parse", "HEAD"]).stdout)
            .unwrap()
            .trim()
            .to_string();
        for k in 0..13 {
            r_cp.git(&[
                "update-index",
                "--add",
                "--cacheinfo",
                &format!("160000,{base_sub_oid},sub_{k}"),
            ]);
        }
        r_cp.git(&["commit", "-q", "-m", "add 13 gitlinks"]);
        for k in 0..13 {
            fs::write(
                r_cp.root.join(format!("nf_{k}.txt")),
                format!("nf_val_{k}\n"),
            )
            .unwrap();
            r_cp.git(&["add", &format!("nf_{k}.txt")]);
            r_cp.git(&[
                "update-index",
                "--cacheinfo",
                &format!("160000,1111111111111111111111111111111111111111,sub_{k}"),
            ]);
        }
        r_cp.git(&["commit", "-q", "-m", "13 new files + 13 modified gitlinks"]);
        assert!(r_cp.zgit(&["--rebuild-index"]).status.success());
        let cp13_ver = String::from_utf8_lossy(
            &r_cp
                .zgit(&[
                    "--verify",
                    "log",
                    "-C",
                    "-l10",
                    "--oneline",
                    "-S",
                    "NOPE_MISSING_W27",
                ])
                .stdout,
        )
        .into_owned();
        assert!(
            cp13_ver.contains("accelerated-log"),
            "expected accelerated-log on r_cp -C -l10 (13), got: {cp13_ver}"
        );
        assert!(
            String::from_utf8_lossy(
                &r_cp
                    .git(&["log", "-C", "-l10", "--oneline", "-S", "NOPE_MISSING_W27"])
                    .stderr
            )
            .contains("at least 13")
        );
        r_cp.assert_parity(&["log", "-C", "-l10", "--oneline", "-S", "NOPE_MISSING_W27"]);

        //Case 3 (`13` deleted `0o160000` gitlinks + `15` added files -> forward `-l10` warns `at least 15`):
        for k in 0..13 {
            r_cp.git(&["update-index", "--force-remove", &format!("sub_{k}")]);
        }
        for k in 0..15 {
            fs::write(
                r_cp.root.join(format!("after_sub_{k}.txt")),
                format!("after_{k}\n"),
            )
            .unwrap();
            r_cp.git(&["add", &format!("after_sub_{k}.txt")]);
        }
        r_cp.git(&["commit", "-q", "-m", "13 deleted gitlinks + 15 added files"]);
        assert!(r_cp.zgit(&["--rebuild-index"]).status.success());
        let ren15_ver = String::from_utf8_lossy(
            &r_cp
                .zgit(&[
                    "--verify",
                    "log",
                    "-l10",
                    "--oneline",
                    "-S",
                    "NOPE_MISSING_W27",
                ])
                .stdout,
        )
        .into_owned();
        assert!(
            ren15_ver.contains("accelerated-log"),
            "expected accelerated-log on r_cp -l10 (15), got: {ren15_ver}"
        );
        assert!(
            String::from_utf8_lossy(
                &r_cp
                    .git(&["log", "-l10", "--oneline", "-S", "NOPE_MISSING_W27"])
                    .stderr
            )
            .contains("at least 15")
        );
        r_cp.assert_parity(&["log", "-l10", "--oneline", "-S", "NOPE_MISSING_W27"]);
    }

    //Verify mode-type changes (`T`, regular file -> symlink), asymmetric `-R -l10` warnings,
    //and `--follow` acceleration on both plain walks and `A..B` ranges (when the file was added
    //before the range, edited alongside unrelated adds/deletes, or merged via `-s ours`, while
    //falling back cleanly when renamed inside the range):
    #[cfg(unix)]
    {
        use std::io::Write;
        let r_tc = TempRepo::new("typechange_follow");
        r_tc.git(&["config", "diff.renames", "true"]);
        let commit_at = |repo: &TempRepo, ts: u64, msg: &str| {
            let ts_s = format!("@{ts} +0000");
            let st = Command::new(stock_git())
                .args(["commit", "-q", "-m", msg])
                .current_dir(&repo.root)
                .env("GIT_AUTHOR_DATE", &ts_s)
                .env("GIT_COMMITTER_DATE", &ts_s)
                .status()
                .unwrap();
            assert!(st.success());
        };
        fs::write(r_tc.root.join("root_tracked.rs"), "root_line_init\n").unwrap();
        r_tc.git(&["add", "-A"]);
        commit_at(&r_tc, 1_700_000_100, "root seed");
        //Add `tracked.rs` in a non-root commit BEFORE `v1_base` so `DIFF_META_PATH_ADD` is set
        //outside `v1_base..HEAD`:
        fs::write(r_tc.root.join("tracked.rs"), "line_init\n").unwrap();
        fs::write(r_tc.root.join("doomed.rs"), "bye\n").unwrap();
        for k in 0..19 {
            fs::write(
                r_tc.root.join(format!("a_{k}")),
                format!("unique_reg_{k}\n"),
            )
            .unwrap();
            std::os::unix::fs::symlink(format!("sym_tgt_{k}"), r_tc.root.join(format!("d_{k}")))
                .unwrap();
        }
        r_tc.git(&["add", "-A"]);
        commit_at(&r_tc, 1_700_000_200, "pre-range add tracked + tc base");
        r_tc.git(&["tag", "v1_base"]);

        //Exact typechange cancellation reproducer under `diff.renames = true`:
        //- `a_k` (`19`): regular file `unique_reg_k` -> symlink `sym_tgt_k` (`T`)
        //- `c_k` (`19`): added regular file `unique_reg_k` (`A`)
        //- `d_k` (`19`): deleted symlink `sym_tgt_k` (`D`)
        //Under `diff.renames = true`, Git ignores `T` in `diffcore-rename.c`, leaving `19` unmatched
        //`A`s * `19` unmatched `D`s = 361 > 100 (`at least 19` warning in both forward `-l10` and
        //reverse `-R -l10`), whereas pushing `T` into `add_keys`/`del_keys` (v34) cancelled all 38!
        for k in 0..19 {
            fs::remove_file(r_tc.root.join(format!("a_{k}"))).unwrap();
            std::os::unix::fs::symlink(format!("sym_tgt_{k}"), r_tc.root.join(format!("a_{k}")))
                .unwrap();
            fs::write(
                r_tc.root.join(format!("c_{k}")),
                format!("unique_reg_{k}\n"),
            )
            .unwrap();
            fs::remove_file(r_tc.root.join(format!("d_{k}"))).unwrap();
        }
        r_tc.git(&["add", "-A"]);
        commit_at(
            &r_tc,
            1_700_000_300,
            "tc non-cancelling under diff.renames=true",
        );

        //Modify `tracked.rs` and `root_tracked.rs` while deleting `doomed.rs` AND adding `side.rs`:
        fs::write(r_tc.root.join("tracked.rs"), "line_init\nline_edit_1\n").unwrap();
        fs::write(
            r_tc.root.join("root_tracked.rs"),
            "root_line_init\nroot_line_edit_1\n",
        )
        .unwrap();
        fs::remove_file(r_tc.root.join("doomed.rs")).unwrap();
        fs::write(r_tc.root.join("side.rs"), "unrelated_new_file\n").unwrap();
        r_tc.git(&["add", "-A"]);
        commit_at(
            &r_tc,
            1_700_000_400,
            "edit tracked + delete doomed + add side",
        );

        //Also merge a side branch via `-s ours` where the side branch edited `tracked.rs`,
        //PLUS a normal clean merge AND a conflicted merge touching both `tracked.rs` and `root_tracked.rs`:
        r_tc.git(&["checkout", "-q", "-b", "side_edit"]);
        fs::write(r_tc.root.join("tracked.rs"), "line_init\nline_edit_side\n").unwrap();
        r_tc.git(&["add", "tracked.rs"]);
        commit_at(&r_tc, 1_700_000_500, "side branch edit tracked");
        r_tc.git(&["checkout", "-q", "main"]);
        {
            let ts_s = "@1700000600 +0000";
            let st = Command::new(stock_git())
                .args([
                    "merge",
                    "-q",
                    "-s",
                    "ours",
                    "-m",
                    "ours merge side_edit",
                    "side_edit",
                ])
                .current_dir(&r_tc.root)
                .env("GIT_AUTHOR_DATE", ts_s)
                .env("GIT_COMMITTER_DATE", ts_s)
                .status()
                .unwrap();
            assert!(st.success());
        }
        r_tc.git(&["checkout", "-q", "-b", "clean_merge_br"]);
        fs::write(
            r_tc.root.join("root_tracked.rs"),
            "root_line_init\nroot_line_edit_1\nclean_br_tail\n",
        )
        .unwrap();
        r_tc.git(&["add", "root_tracked.rs"]);
        commit_at(&r_tc, 1_700_000_650, "clean branch edit root_tracked");
        r_tc.git(&["checkout", "-q", "main"]);
        {
            let ts_s = "@1700000700 +0000";
            let st = Command::new(stock_git())
                .args([
                    "merge",
                    "-q",
                    "--no-ff",
                    "-m",
                    "clean merge root_tracked",
                    "clean_merge_br",
                ])
                .current_dir(&r_tc.root)
                .env("GIT_AUTHOR_DATE", ts_s)
                .env("GIT_COMMITTER_DATE", ts_s)
                .status()
                .unwrap();
            assert!(st.success());
        }
        r_tc.git(&["checkout", "-q", "-b", "conflict_br"]);
        fs::write(
            r_tc.root.join("tracked.rs"),
            "line_init\nconflict_side_variant\n",
        )
        .unwrap();
        fs::write(
            r_tc.root.join("root_tracked.rs"),
            "root_line_init\nconflict_side_root\n",
        )
        .unwrap();
        r_tc.git(&["add", "tracked.rs", "root_tracked.rs"]);
        commit_at(&r_tc, 1_700_000_750, "conflict branch edit");
        r_tc.git(&["checkout", "-q", "main"]);
        fs::write(
            r_tc.root.join("tracked.rs"),
            "line_init\nconflict_main_variant\n",
        )
        .unwrap();
        fs::write(
            r_tc.root.join("root_tracked.rs"),
            "root_line_init\nconflict_main_root\n",
        )
        .unwrap();
        r_tc.git(&["add", "tracked.rs", "root_tracked.rs"]);
        commit_at(&r_tc, 1_700_000_800, "conflict main edit");
        let _ = r_tc.git(&["merge", "-q", "--no-commit", "conflict_br"]);
        fs::write(
            r_tc.root.join("tracked.rs"),
            "line_init\nresolved_conflict_tracked\n",
        )
        .unwrap();
        fs::write(
            r_tc.root.join("root_tracked.rs"),
            "root_line_init\nresolved_conflict_root\n",
        )
        .unwrap();
        r_tc.git(&["add", "tracked.rs", "root_tracked.rs"]);
        commit_at(&r_tc, 1_700_000_850, "resolved conflicted merge");

        let tip_oid = String::from_utf8(r_tc.git(&["rev-parse", "HEAD"]).stdout)
            .unwrap()
            .trim()
            .to_string();
        let mut fi = String::with_capacity(64 * 1024);
        for n in 1..=530usize {
            let ts = 1_700_010_000u64 + (n as u64) * 60;
            let from_line = if n == 1 {
                format!("from {tip_oid}\n")
            } else {
                format!("from :{}\n", n - 1)
            };
            let body = format!("noise_{n}\n");
            fi.push_str(&format!(
                "commit refs/heads/main\nmark :{n}\ncommitter t <t@t> {ts} +0000\ndata 6\nn{n:04}\n{from_line}M 100644 inline noise.txt\ndata {}\n{body}\n",
                body.len()
            ));
        }
        let mut fi_c = Command::new(stock_git())
            .args(["fast-import", "--quiet"])
            .current_dir(&r_tc.root)
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        fi_c.stdin.take().unwrap().write_all(fi.as_bytes()).unwrap();
        assert!(fi_c.wait().unwrap().success());
        assert!(r_tc.git(&["checkout", "-f", "-q", "main"]).status.success());

        //Create a side branch `ren_in_range` where `tracked.rs` IS renamed inside `v1_base..ren_in_range`:
        r_tc.git(&["checkout", "-q", "-b", "ren_in_range"]);
        r_tc.git(&["mv", "tracked.rs", "renamed_in_range.rs"]);
        commit_at(&r_tc, 1_700_100_000, "rename tracked inside range");
        r_tc.git(&["checkout", "-q", "main"]);

        assert!(r_tc.zgit(&["--rebuild-index"]).status.success());

        //Both forward `-l10` and reverse `-R -l10` warn `at least 19` via `accelerated-log`:
        let tc_fwd_warn = r_tc.git(&["log", "-l10", "--oneline", "-S", "NOPE_MISSING_W28"]);
        assert!(
            String::from_utf8_lossy(&tc_fwd_warn.stderr).contains("at least 19"),
            "expected stock git -l10 warning at least 19 on typechange commit, got: {}",
            String::from_utf8_lossy(&tc_fwd_warn.stderr)
        );
        let tc_fwd_ver = String::from_utf8_lossy(
            &r_tc
                .zgit(&[
                    "--verify",
                    "log",
                    "-l10",
                    "--oneline",
                    "-S",
                    "NOPE_MISSING_W28",
                ])
                .stdout,
        )
        .into_owned();
        assert!(
            tc_fwd_ver.contains("accelerated-log"),
            "expected accelerated-log on log -l10, got: {tc_fwd_ver}"
        );
        r_tc.assert_parity(&["log", "-l10", "--oneline", "-S", "NOPE_MISSING_W28"]);
        let tc_rev_warn = r_tc.git(&["log", "-R", "-l10", "--oneline", "-S", "NOPE_MISSING_W28"]);
        assert!(
            String::from_utf8_lossy(&tc_rev_warn.stderr).contains("at least 19"),
            "expected stock git -R -l10 warning at least 19 on typechange commit, got: {}",
            String::from_utf8_lossy(&tc_rev_warn.stderr)
        );
        let tc_rev_ver = String::from_utf8_lossy(
            &r_tc
                .zgit(&[
                    "--verify",
                    "log",
                    "-R",
                    "-l10",
                    "--oneline",
                    "-S",
                    "NOPE_MISSING_W28",
                ])
                .stdout,
        )
        .into_owned();
        assert!(
            tc_rev_ver.contains("accelerated-log"),
            "expected accelerated-log on log -R -l10, got: {tc_rev_ver}"
        );
        r_tc.assert_parity(&["log", "-R", "-l10", "--oneline", "-S", "NOPE_MISSING_W28"]);

        //Falsifiable `diff.renames = copies` + `diff.renameLimit = 400` + `-C` (`--find-copies-harder`
        //via repo config, NO `-c` CLI flag!) and `--find-copies-harder` + `--no-renames` checks:
        {
            let r_fch = TempRepo::new("fch_config_and_noren");
            r_fch.git(&["config", "diff.renames", "copies"]);
            r_fch.git(&["config", "diff.renameLimit", "400"]);
            let mut fi_fch = String::with_capacity(64 * 1024);
            fi_fch.push_str(
                "commit refs/heads/main\nmark :1\ncommitter t <t@t> 1700000100 +0000\ndata 2\nc1\n",
            );
            let src_body = "keep1\nkeep2\nkeep3\nNEEDLE_FCH_NOREN\n";
            fi_fch.push_str(&format!(
                "M 100644 inline src.txt\ndata {}\n{src_body}\n",
                src_body.len()
            ));
            for i in 0..410usize {
                let b = format!("unmod_fch_{i}\n");
                fi_fch.push_str(&format!(
                    "M 100644 inline u_{i}.txt\ndata {}\n{b}\n",
                    b.len()
                ));
            }
            fi_fch.push_str("commit refs/heads/main\nmark :2\ncommitter t <t@t> 1700000200 +0000\ndata 2\nc2\nfrom :1\n");
            let cp_body = "keep1\nkeep2\nkeep3\n";
            fi_fch.push_str(&format!(
                "M 100644 inline copy.txt\ndata {}\n{cp_body}\n",
                cp_body.len()
            ));
            for i in 0..410usize {
                let b = format!("added_fch_{i}\n");
                fi_fch.push_str(&format!(
                    "M 100644 inline n_{i}.txt\ndata {}\n{b}\n",
                    b.len()
                ));
            }
            let mut fi_p = Command::new(stock_git())
                .args(["fast-import", "--quiet"])
                .current_dir(&r_fch.root)
                .stdin(Stdio::piped())
                .spawn()
                .unwrap();
            fi_p.stdin
                .take()
                .unwrap()
                .write_all(fi_fch.as_bytes())
                .unwrap();
            assert!(fi_p.wait().unwrap().success());
            assert!(
                r_fch
                    .git(&["checkout", "-f", "-q", "main"])
                    .status
                    .success()
            );
            assert!(r_fch.zgit(&["--rebuild-index"]).status.success());

            //Without `-C`, `try_accel_diff_pickaxe` genuinely runs (`accelerated-log`):
            let no_c_ver = String::from_utf8_lossy(
                &r_fch
                    .zgit(&[
                        "--verify",
                        "diff",
                        "-S",
                        "NOPE_MISSING_W30",
                        "HEAD~1",
                        "HEAD",
                    ])
                    .stdout,
            )
            .into_owned();
            assert!(
                no_c_ver.contains("accelerated-log"),
                "expected accelerated-log on diff -S without -C under diff.renameLimit=400, got: {no_c_ver}"
            );
            //With `-C` atop `diff.renames = copies`, Git enables `--find-copies-harder` (`411 * 411 > 400^2`)
            //and warns `at least 411`; without the `!(copy_count >= 1 && repo.cfg.renames_copies)` guard,
            //`zgit` would take `try_accel_diff_pickaxe` (`411 * 0 = 0`) and drop the warning!
            assert!(
                String::from_utf8_lossy(
                    &r_fch
                        .git(&["diff", "-C", "-S", "NOPE_MISSING_W30", "HEAD~1", "HEAD"])
                        .stderr
                )
                .contains("at least 411")
            );
            r_fch.assert_parity(&["diff", "-C", "-S", "NOPE_MISSING_W30", "HEAD~1", "HEAD"]);

            //Raise `diff.renameLimit` above `411` so Git executes inexact `C75` copy detection on
            //`src.txt -> copy.txt`, verifying `--no-renames` after `--find-copies-harder`, `-C -C`,
            //or `diff.renames=copies` + `-C` keeps `find_copies_harder` active (`diff_setup_done`):
            r_fch.git(&["config", "diff.renameLimit", "1000"]);
            for args in [
                &[
                    "diff",
                    "--find-copies-harder",
                    "--no-renames",
                    "-S",
                    "NEEDLE_FCH_NOREN",
                    "HEAD~1",
                    "HEAD",
                ][..],
                &[
                    "diff",
                    "-C",
                    "-C",
                    "--no-renames",
                    "-S",
                    "NEEDLE_FCH_NOREN",
                    "HEAD~1",
                    "HEAD",
                ][..],
                &[
                    "diff",
                    "-C",
                    "--no-renames",
                    "-S",
                    "NEEDLE_FCH_NOREN",
                    "HEAD~1",
                    "HEAD",
                ][..],
            ] {
                assert!(
                    !r_fch.git(args).stdout.is_empty(),
                    "expected non-empty copy diff from stock git for {args:?}"
                );
                r_fch.assert_parity(args);
            }
        }

        //`--follow` over `v1_base..HEAD` AND plain `HEAD` accelerates even across `-s ours`, normal,
        //and conflicted merges touching `tracked.rs` and `root_tracked.rs`, and across `--since`/`--until`
        //bounds excluding pre-window adds or post-window renames:
        let fol_range_ver = String::from_utf8_lossy(
            &r_tc
                .zgit(&[
                    "--verify",
                    "log",
                    "--follow",
                    "--oneline",
                    "v1_base..HEAD",
                    "--",
                    "tracked.rs",
                ])
                .stdout,
        )
        .into_owned();
        assert!(
            fol_range_ver.contains("accelerated-log"),
            "expected accelerated-log for --follow on range v1_base..HEAD across merges, got: {fol_range_ver}"
        );
        r_tc.assert_parity(&[
            "log",
            "--follow",
            "--oneline",
            "v1_base..HEAD",
            "--",
            "tracked.rs",
        ]);
        r_tc.assert_parity(&[
            "log",
            "--follow",
            "--oneline",
            "-S",
            "resolved_conflict_tracked",
            "v1_base..HEAD",
            "--",
            "tracked.rs",
        ]);
        r_tc.assert_parity(&[
            "log",
            "--follow",
            "--first-parent",
            "--oneline",
            "v1_base..HEAD",
            "--",
            "tracked.rs",
        ]);
        r_tc.assert_parity(&[
            "log",
            "--follow",
            "--first-parent",
            "--oneline",
            "--",
            "root_tracked.rs",
        ]);

        let fol_since_ver = String::from_utf8_lossy(
            &r_tc
                .zgit(&[
                    "--verify",
                    "log",
                    "--follow",
                    "--since=@1700000250",
                    "--oneline",
                    "--",
                    "tracked.rs",
                ])
                .stdout,
        )
        .into_owned();
        assert!(
            fol_since_ver.contains("accelerated-log"),
            "expected accelerated-log for --follow --since excluding earlier add, got: {fol_since_ver}"
        );
        r_tc.assert_parity(&[
            "log",
            "--follow",
            "--since=@1700000250",
            "--oneline",
            "--",
            "tracked.rs",
        ]);
        r_tc.assert_parity(&[
            "log",
            "--follow",
            "--until=@1700050000",
            "--oneline",
            "v1_base..ren_in_range",
            "--",
            "renamed_in_range.rs",
        ]);

        //`--follow` over `v1_base..ren_in_range` where `renamed_in_range.rs` WAS added/renamed inside
        //the range falls back cleanly to stock `git` and follows history across the rename:
        r_tc.assert_parity(&[
            "log",
            "--follow",
            "--oneline",
            "v1_base..ren_in_range",
            "--",
            "renamed_in_range.rs",
        ]);
        r_tc.assert_parity(&[
            "log",
            "--follow",
            "--oneline",
            "-S",
            "line_edit_1",
            "v1_base..ren_in_range",
            "--",
            "renamed_in_range.rs",
        ]);
        let fol_head_ver = String::from_utf8_lossy(
            &r_tc
                .zgit(&[
                    "--verify",
                    "log",
                    "--follow",
                    "--oneline",
                    "--",
                    "root_tracked.rs",
                ])
                .stdout,
        )
        .into_owned();
        assert!(
            fol_head_ver.contains("accelerated-log"),
            "expected accelerated-log for --follow on root_tracked.rs, got: {fol_head_ver}"
        );
        r_tc.assert_parity(&["log", "--follow", "--oneline", "--", "root_tracked.rs"]);
        r_tc.assert_parity(&["log", "--follow", "--oneline", "--", "tracked.rs"]);
        r_tc.assert_parity(&["log", "-R", "--follow", "--oneline", "--", "tracked.rs"]);
    }

    //Verify standalone `multi-pack-index` with `num_base_midx_files != 0`
    //(`mmap[7] = 1` without `multi-pack-index.d/`) does not shadow `.idx` files or diverge from `git`:
    fs::write(r_ini.root.join(".git/config"), &base_git_cfg).unwrap();
    assert!(r_ini.git(&["repack", "-d", "-q"]).status.success());
    assert!(r_ini.git(&["multi-pack-index", "write"]).status.success());
    let midx_file = r_ini.root.join(".git/objects/pack/multi-pack-index");
    if midx_file.is_file() {
        let mut midx_bytes = fs::read(&midx_file).unwrap();
        if midx_bytes.len() > 32 {
            midx_bytes[7] = 1; // corrupt standalone `num_base_midx_files = 1` without `multi-pack-index.d`
            fs::write(&midx_file, &midx_bytes).unwrap();
            r_ini.assert_parity(&["log", "--oneline", "-S", "one"]);
            r_ini.assert_parity(&["rev-parse", "HEAD"]);
        }
    }
}
