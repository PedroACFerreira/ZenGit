//! Submodules, dircache/gitattributes safety, replace refs, corrupt ODB resilience, and commit-graph EDGE chunks.

use std::{
    env, fs,
    io::Write,
    path::PathBuf,
    process::{Command, Stdio},
};

use super::harness::{
    TempRepo, assert_dir_parity, find_ext, git_in, git_in_ok, stock_git, zgit_bin, zgit_in,
};

#[test]
fn submodules_dircache_gitattributes_pending_window_and_plumbing() {
    let r = TempRepo::new("submodules-dircache");
    r.write_file("src/follow.rs", b"fn v0() {}\n");
    r.write_file("src/other.rs", b"pub const X: usize = 0;\n");
    r.commit_all("c0");
    r.git_ok(&["mv", "src/follow.rs", "src/renamed.rs"]);
    r.write_file("src/renamed.rs", b"fn v0() {}\nfn v1() {}\n");
    r.commit_all("c1-rename");
    for k in 2..=8 {
        if k % 3 == 0 {
            r.write_file("src/renamed.rs", format!("fn v0() {{}}\nfn v{k}() {{}}\n").as_bytes());
        } else {
            r.write_file("src/other.rs", format!("pub const X: usize = {k};\n").as_bytes());
        }
        r.commit_all(&format!("c{k}"));
    }

    r.assert_route(&["log", "--oneline", "--since=2 days ago"], "guarded-passthrough");
    assert!(find_ext(&r.cache, "zgidx").is_none(), "cold --since must not build .zgidx inline");
    r.rebuild();

    let zgidx = find_ext(&r.cache, "zgidx").unwrap();
    let mut raw_idx = fs::read(&zgidx).unwrap();
    raw_idx[8..12].copy_from_slice(&25u32.to_le_bytes());
    fs::write(&zgidx, &raw_idx).unwrap();
    r.assert_route(&["log", "--oneline", "--", "src/renamed.rs"], "guarded-passthrough");
    r.rebuild();

    for sk in 0..=5 {
        let sk_arg = format!("--skip={sk}");
        r.par(&["log", "--format=%H", "--follow", &sk_arg, "--", "src/renamed.rs"]);
        r.par(&["log", "--format=%H", "--follow", &sk_arg, "-S", "fn v", "--", "src/renamed.rs"]);
    }

    r.assert_route(
        &["-c", "color.ui=false", "-c", "core.quotepath=false", "show", "HEAD:src/renamed.rs"],
        "accelerated-log",
    );
    r.assert_route(
        &["-c", "advice.detachedHead=false", "merge-base", "HEAD~4", "HEAD"],
        "accelerated-log",
    );

    let r_big = TempRepo::new("range-path-walk");
    {
        let mut fi = String::with_capacity(64_000);
        for k in 1..=530usize {
            let path = if k % 120 == 0 { "src/rare_target.rs" } else { "src/noise.rs" };
            let data = format!("pub const STEP: usize = {k};\n");
            fi.push_str(&format!(
                "commit refs/heads/main\nmark :{k}\ncommitter P <p@t.io> {} +0000\ndata 4\nc{k:03}\n{}M 100644 inline {path}\ndata {}\n{data}\n",
                1_700_000_000 + k * 10,
                if k > 1 { format!("from :{}\n", k - 1) } else { String::new() },
                data.len()
            ));
        }
        r_big.fast_import(fi.as_bytes());
        r_big.git_ok(&["checkout", "-q", "-f", "main"]);
    }
    r_big.rebuild();
    for q in [
        &["log", "--oneline", "HEAD~300..HEAD", "--", "src/rare_target.rs"][..],
        &["log", "--oneline", "HEAD~50", "--", "src/rare_target.rs"],
        &["log", "--oneline", "--all", "--", "src/rare_target.rs"],
    ] {
        r_big.assert_route(q, "accelerated-log");
    }

    let wt_same_dir = r_big.root.parent().unwrap().join("wt_same_head");
    r_big.git_ok(&[
        "worktree",
        "add",
        "-q",
        "-b",
        "wt-same",
        wt_same_dir.to_str().unwrap(),
        "HEAD",
    ]);
    let wt_same = TempRepo { root: wt_same_dir.clone(), cache: r_big.cache.clone() };
    wt_same.assert_route(&["log", "--oneline", "-S", "STEP: usize = 120"], "accelerated-log");
    wt_same.write_file("src/wt_new.rs", b"pub const WT_DELTA_TOKEN_909: u32 = 1;\n");
    wt_same.commit_all("wt-ahead-1");
    wt_same.assert_route(&["log", "--oneline", "-S", "WT_DELTA_TOKEN_909"], "accelerated-log");
    let _ = fs::remove_dir_all(&wt_same_dir);
    r_big.git_ok(&["worktree", "prune"]);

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
        r.par(&["-c", bad_cfg, "rev-list", "--count", "--no-merges", "HEAD"]);
        r.par(&["-c", bad_cfg, "show", "HEAD:src/renamed.rs"]);
    }

    r.par_all(&[
        &["log", "--oneline", "--merges", "--min-parents=1", "-S", "fn v1"],
        &["log", "--oneline", "--merges", "--min-parents=0", "-S", "fn v1"],
        &["log", "--oneline", "--merges", "--no-min-parents", "-S", "fn v1"],
        &["log", "--oneline", "--no-merges", "--max-parents=2", "-S", "fn v1"],
        &["log", "--oneline", "--no-merges", "--no-max-parents", "-S", "fn v1"],
        &["log", "--oneline", "--merges", "--no-merges", "-S", "fn v1"],
    ]);

    let sub_src = TempRepo::new("submod-src");
    sub_src.write_file("in.txt", b"zebracrossing_submod_token\n");
    sub_src.commit_all("sub-init");
    let sup = TempRepo::new("submod-super");
    sup.write_file("root.txt", b"super-init\n");
    sup.commit_all("sup-c0");
    sup.git_ok(&[
        "-c",
        "protocol.file.allow=always",
        "submodule",
        "add",
        "-q",
        sub_src.root.to_str().unwrap(),
        "sm",
    ]);
    sup.commit_all("sup-c1-add-sm");
    sup.write_file("root.txt", b"super-v2\n");
    sup.commit_all("sup-c2");
    sup.rebuild();
    sup.git_ok(&["config", "submodule.recurse", "true"]);
    sup.par_all(&[
        &["grep", "zebracrossing_submod_token", "HEAD", "HEAD~1"],
        &["grep", "-l", "zebracrossing_submod_token", "HEAD", "HEAD~1"],
        &["grep", "--no-recurse-submodules", "zebracrossing_submod_token", "HEAD", "HEAD~1"],
    ]);

    let bad_attr_env = [
        ("GIT_CONFIG_GLOBAL", "/dev/null"),
        ("GIT_ATTR_SOURCE", "refs/heads/nonexistent_attr_tree_999"),
    ];
    let g_bad_attr =
        git_in(&sup.root, &["grep", "-l", "-I", "super", "HEAD", "HEAD~1"], &bad_attr_env);
    let z_bad_attr = zgit_in(
        &sup.root,
        &sup.cache,
        &["grep", "-l", "-I", "super", "HEAD", "HEAD~1"],
        &bad_attr_env,
    );
    assert_eq!(
        (z_bad_attr.status.code(), z_bad_attr.stdout),
        (g_bad_attr.status.code(), g_bad_attr.stdout)
    );

    sup.git_ok(&["config", "--unset", "submodule.recurse"]);
    sup.write_file(".gitattributes", b"*.bin -diff\n");
    sup.write_file("sub/.gitattributes", b"*.dat -diff\n");
    sup.write_file("data.bin", b"needle_attr_gitlink_42\n");
    sup.write_file("sub/item.dat", b"nested_attr_gitlink_77\n");
    sup.commit_all("sup-c3-attr");
    sup.rebuild();
    sup.assert_route(&["log", "--oneline", "-S", "__absent_needle_monorepo__"], "accelerated-log");
    fs::remove_file(sup.root.join("sub/.gitattributes")).unwrap();
    sup.par(&["log", "--oneline", "--stat", "-G", "nested_attr_gitlink_77"]);
    fs::remove_file(sup.root.join(".gitattributes")).unwrap();
    sup.par(&["log", "--oneline", "--stat", "-G", "needle_attr_gitlink_42"]);
    sup.git_ok(&["rm", "-q", ".gitattributes", "sub/.gitattributes"]);
    sup.commit_all("sup-c4-rm-attr");
    sup.rebuild();
    sup.assert_route(&["log", "--oneline", "-S", "__absent_needle_monorepo__"], "accelerated-log");

    r_big.write_file("src/post_commit.rs", b"pub const AFTER_COMMIT: u32 = 1;\n");
    r_big.commit_all("post-commit-since");
    r_big.assert_route(&["log", "--oneline", "--since=@1700000000"], "since-head");

    let (rt_dir, rt_cache) = (
        r.cache.parent().unwrap().join("zgit-reftable-det-repo"),
        r.cache.parent().unwrap().join("zgit-reftable-det-cache"),
    );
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
        let rt = TempRepo { root: rt_dir.clone(), cache: rt_cache.clone() };
        rt.git_ok(&["config", "user.name", "Test"]);
        rt.git_ok(&["config", "user.email", "t@e.st"]);
        rt.write_file("a.txt", b"base\n");
        rt.commit_all("rt-base");
        rt.rebuild();
        let rt_wt_dir = r.cache.parent().unwrap().join("wt_reftable_det");
        let _ = fs::remove_dir_all(&rt_wt_dir);
        rt.git_ok(&["worktree", "add", "-q", "--detach", rt_wt_dir.to_str().unwrap(), "HEAD"]);
        let rt_wt = TempRepo { root: rt_wt_dir.clone(), cache: rt_cache.clone() };
        rt_wt.write_file("wt.txt", b"reftable_detached_secret\n");
        rt_wt.commit_all("rt-wt-only-secret");
        assert_eq!(rt.zgit_stdout(&["rev-list", "--count", "--all"]), "2\n");
        rt.par(&["rev-list", "--count", "--all"]);
        rt.par(&["log", "--oneline", "--all", "--grep=rt-wt-only-secret"]);
        let _ = fs::remove_dir_all(&rt_wt_dir);
    }
    let _ = fs::remove_dir_all(&rt_dir);
    let _ = fs::remove_dir_all(&rt_cache);

    let lru_cache = r.cache.parent().unwrap().join("zgit-lru-cache");
    let _ = fs::remove_dir_all(&lru_cache);
    fs::create_dir_all(&lru_cache).unwrap();
    let fake_old = lru_cache.join("00000000000000000000000000000001.zgidx");
    fs::write(&fake_old, vec![0xABu8; 2 * 1024 * 1024]).unwrap();
    assert!(
        Command::new(zgit_bin())
            .args(["--cache", "--gc"])
            .env("ZGIT_GIT_BIN", stock_git())
            .env("ZGIT_CACHE_DIR", &lru_cache)
            .env("ZGIT_CACHE_MAX_MB", "1")
            .status()
            .unwrap()
            .success()
    );
    assert!(!fake_old.exists());
    let _ = fs::remove_dir_all(&lru_cache);

    let r_t2 = TempRepo::new("pending-window-plumbing");
    r_t2.write_file("src/renamed.rs", b"fn v0() {}\nfn v1() {}\n");
    r_t2.write_file("main", b"file-named-like-branch\n");
    r_t2.commit_all("t2-init");
    r_t2.rebuild();
    r_t2.par_all(&[
        &["log", "-s", "-L1,1:src/renamed.rs", "--format=%h %S"],
        &["log", "-L1,1:src/renamed.rs", "main"],
        &["log", "-L1,1:src/renamed.rs", "main", "--"],
        &["branch", "--column", "-v", "--no-merged", "HEAD"],
        &["for-each-ref", "--shell", "--perl", "--no-merged", "HEAD"],
        &["for-each-ref", "--count=99999999999", "--no-merged", "HEAD"],
    ]);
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
        r_t2.par(&["-c", t2_cfg, "show", "HEAD:src/renamed.rs"]);
        r_t2.par(&["-c", t2_cfg, "cat-file", "-p", "HEAD:src/renamed.rs"]);
    }
    let lazy_env = [("GIT_CONFIG_GLOBAL", "/dev/null"), ("GIT_NO_LAZY_FETCH", "bogus")];
    let g_env = git_in(&r_t2.root, &["show", "HEAD:src/renamed.rs"], &lazy_env);
    let z_env = zgit_in(&r_t2.root, &r_t2.cache, &["show", "HEAD:src/renamed.rs"], &lazy_env);
    assert_eq!((z_env.status.code(), z_env.stderr), (g_env.status.code(), g_env.stderr));

    let z_cfg_cnt = zgit_in(
        &r_t2.root,
        &r_t2.cache,
        &["--verify", "show", "HEAD:src/renamed.rs"],
        &[
            ("GIT_CONFIG_GLOBAL", "/dev/null"),
            ("GIT_CONFIG_COUNT", "1"),
            ("GIT_CONFIG_KEY_0", "color.ui"),
            ("GIT_CONFIG_VALUE_0", "false"),
        ],
    );
    assert!(String::from_utf8_lossy(&z_cfg_cnt.stdout).contains("PASS [accelerated-log]"));

    let zgidx_t2 = find_ext(&r_t2.cache, "zgidx").unwrap();
    let idx_bytes_before = fs::read(&zgidx_t2).unwrap();
    r_t2.write_file("src/staged_only.rs", b"pub const STAGED_ONLY: u32 = 1;\n");
    r_t2.git_ok(&["add", "src/staged_only.rs"]);
    r_t2.assert_route(
        &["log", "--oneline", "-S", "no_such_symbol_xyz_pending"],
        "PASS [accelerated-log]",
    );
    assert_eq!(fs::read(&zgidx_t2).unwrap(), idx_bytes_before);

    r_t2.commit_all("pending-commit");
    for accel in [
        &[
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
        &["rev-list", "--count", "HEAD"],
        &["rev-parse", "HEAD"],
        &["rev-parse", "--verify", "HEAD~1"],
        &["rev-parse", "--verify", "HEAD^{tree}"],
        &["rev-parse", "--abbrev-ref", "HEAD"],
        &["rev-parse", "--symbolic-full-name", "HEAD"],
        &["rev-parse", "--show-toplevel"],
        &["rev-parse", "--is-inside-work-tree"],
        &["rev-parse", "--is-inside-git-dir"],
        &["rev-parse", "--is-bare-repository"],
        &["rev-parse", "--show-prefix"],
        &["symbolic-ref", "HEAD"],
        &["symbolic-ref", "--short", "HEAD"],
        &["show", "HEAD:"],
        &["show", "HEAD:src"],
        &["show", "HEAD:src/"],
        &["cat-file", "-e", "HEAD:src/renamed.rs"],
        &["cat-file", "-t", "HEAD"],
        &["cat-file", "-t", "HEAD:src"],
        &["cat-file", "-s", "HEAD:src/renamed.rs"],
        &["cat-file", "-s", "HEAD"],
        &["cat-file", "-p", "HEAD"],
        &["cat-file", "-p", "HEAD:src"],
        &["cat-file", "commit", "HEAD"],
        &["cat-file", "tree", "HEAD:src"],
    ] {
        r_t2.assert_route(accel, "PASS [accelerated-log]");
    }
    assert_eq!(fs::read(&zgidx_t2).unwrap(), idx_bytes_before);

    r_t2.par_all(&[
        &["rev-list", "--count", "--date=bogus", "HEAD"],
        &["--bare", "rev-list", "--count", "HEAD"],
        &["-c", "format.pretty=bogus", "show", "HEAD:src/renamed.rs"],
        &["-c", "format.pretty=%S %h", "log", "-s", "-L1,1:src/renamed.rs"],
        &["diff", "--myers", "HEAD~1", "HEAD", "-S", "__absent__"],
        &["-c", "tag.sort=bogus", "tag", "--contains", "HEAD"],
        &["-c", "branch.sort=bogus", "branch", "--no-merged", "HEAD"],
        &["-c", "column.ui=bogus_col_mode", "tag", "--contains", "HEAD"],
    ]);

    let rem_dir = r_t2.root.join(".git/refs/remotes/origin");
    fs::create_dir_all(&rem_dir).unwrap();
    fs::write(rem_dir.join("HEAD"), b"ref: refs/remotes/origin/nonexistent_branch\n").unwrap();
    r_t2.par(&["branch", "-r", "--no-merged", "HEAD"]);
    r_t2.par(&["for-each-ref", "--no-merged", "HEAD"]);
    let _ = fs::remove_dir_all(&rem_dir);

    if let (Ok(df_g), Ok(df_z)) = (
        fs::OpenOptions::new().write(true).open("/dev/full"),
        fs::OpenOptions::new().write(true).open("/dev/full"),
    ) {
        for sub_args in
            [&["show", "HEAD:src/renamed.rs"][..], &["cat-file", "blob", "HEAD:src/renamed.rs"]]
        {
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
            assert_eq!((z_df.status.code(), z_df.stderr), (g_df.status.code(), g_df.stderr));
        }
    }

    r_t2.git_ok(&["tag", "-a", "-m", "annotated release tag", "v12.0"]);
    for accel in [
        &["show", "-s", "--format=%H %T %P | %an <%ae> %at | %cn <%ce> %ct | %s", "HEAD"][..],
        &["show", "--no-patch", "--pretty=format:%H%x00%s%n%%", "HEAD"],
        &["show", "-s", "--format="],
        &["show", "-s", "--format=%B", "HEAD~1"],
        &["log", "-1", "--format=%H %s", "v12.0"],
        &["log", "-n", "1", "--pretty=tformat:%b", "HEAD"],
        &["ls-tree", "HEAD"],
        &["ls-tree", "-r", "HEAD"],
        &["ls-tree", "-d", "HEAD"],
        &["ls-tree", "-dr", "HEAD"],
        &["ls-tree", "-rt", "HEAD"],
        &["ls-tree", "--name-only", "-r", "HEAD"],
        &["ls-tree", "-z", "--name-only", "-r", "HEAD"],
        &["ls-tree", "HEAD:src"],
    ] {
        r_t2.assert_route(accel, "PASS [accelerated-log]");
    }
    r_t2.par_all(&[
        &["show", "-s", "--format=%H", "v12.0"],
        &["show", "-s", "--format=%H", "v12.0^{commit}"],
        &["rev-parse", "v12.0"],
        &["rev-parse", "v12.0^{commit}"],
        &["cat-file", "-t", "v12.0"],
        &["-c", "log.showSignature=true", "show", "-s", "--format=%H", "HEAD"],
    ]);

    r_t2.write_file(".mailmap", b"Mapped Author <mapped@zengit.test> <zengit@example.com>\n");
    r_t2.par(&["show", "-s", "--format=%an <%ae>", "HEAD"]);
    r_t2.par(&["log", "-1", "--format=%an <%ae>", "HEAD"]);
    r_t2.assert_route(
        &["show", "-s", "--no-mailmap", "--format=%an <%ae>", "HEAD"],
        "PASS [accelerated-log]",
    );
    fs::remove_file(r_t2.root.join(".mailmap")).unwrap();

    r_t2.par(&["-C", "src", "ls-tree", "HEAD"]);
    r_t2.par(&["-C", "src", "ls-tree", "--full-name", "HEAD"]);
    r_t2.assert_route(
        &["-C", "src", "ls-tree", "--full-tree", "-r", "HEAD"],
        "PASS [accelerated-log]",
    );

    r_t2.par_all(&[
        &["ls-tree", "--name-only", "--name-status", "HEAD"],
        &["-c", "color.ui=always", "show", "HEAD:src"],
        &["-c", "color.diff=always", "-c", "color.ui=never", "show", "HEAD:src"],
        &[
            "-c",
            "core.repositoryFormatVersion=0",
            "-c",
            "extensions.relativeWorktrees=true",
            "rev-parse",
            "HEAD",
        ],
        &[
            "-c",
            "core.repositoryFormatVersion=1",
            "-c",
            "extensions.relativeWorktrees=bogus",
            "rev-parse",
            "HEAD",
        ],
    ]);

    r_t2.git_ok(&["symbolic-ref", "refs/heads/alias_br", "refs/heads/main"]);
    r_t2.git_ok(&["symbolic-ref", "HEAD", "refs/heads/alias_br"]);
    r_t2.par_all(&[
        &["symbolic-ref", "HEAD"],
        &["symbolic-ref", "--short", "HEAD"],
        &["rev-parse", "--abbrev-ref", "HEAD"],
        &["rev-parse", "--symbolic-full-name", "HEAD"],
    ]);
    r_t2.git_ok(&["symbolic-ref", "HEAD", "refs/heads/main"]);
    let _ = fs::remove_file(r_t2.root.join(".git/refs/heads/alias_br"));

    for cnt_q in [
        &["rev-list", "--count", "--no-merges", "HEAD"][..],
        &["rev-list", "--count", "--merges", "HEAD"],
        &["rev-list", "--count", "--first-parent", "HEAD"],
    ] {
        r_t2.assert_route(cnt_q, "PASS [accelerated-log]");
    }

    let tree_hex = r_t2.git_stdout(&["rev-parse", "HEAD^{tree}"]);
    let signed_oid = r_t2.hash_object(
        "commit",
        format!(
            "tree {tree_hex}\nauthor Signer <s@example.com> 1700000100 +0000\ncommitter Signer <s@example.com> 1700000100 +0000\ngpgsig -----BEGIN SSH SIGNATURE-----\n U1NIU0lHAAAAAQAAADMAAAALc3NoLWVkMjU1MTkAAAAg\n -----END SSH SIGNATURE-----\n\nsigned commit subject\n\nsigned body line\n"
        )
        .as_bytes(),
        false,
    );
    r_t2.assert_route(
        &["show", "-s", "--no-mailmap", "--format=%H|%an|%s|%b", &signed_oid],
        "PASS [accelerated-log]",
    );

    let ws_oid = r_t2.hash_object(
        "commit",
        format!("tree {tree_hex}\nauthor A <a@b.c> 1700000101 +0000\ncommitter A <a@b.c> 1700000101 +0000\n\nsubj\n\n   \nreal body\n")
            .as_bytes(),
        false,
    );
    r_t2.par(&["show", "-s", "--format=%b", &ws_oid]);

    r_t2.par_all(&[
        &["-c", " user.name=x", "rev-parse", "HEAD"],
        &["-c", " user.name=x", "log", "-1", "--oneline"],
        &["-Csrc", "rev-parse", "--show-prefix"],
        &["log", "--format", "%H", "-S", "zgit_nonexistent_optarg"],
    ]);
    r_t2.assert_route(
        &["-c", "color.ui=always", "-c", "color.ui=never", "show", "HEAD:src"],
        "PASS [accelerated-log]",
    );
    for q in [
        &["--verify", "-C", "src", "rev-parse", "--show-prefix"][..],
        &["--verify", "--no-optional-locks", "rev-parse", "HEAD"],
        &["--verify", "--no-optional-locks", "branch", "--show-current"],
    ] {
        let out = r_t2.zgit_stdout(q);
        assert!(
            out.contains("PASS [accelerated-log]") || out.contains("PASS [zero-hit-fast]"),
            "{out}"
        );
    }

    let cur_head = r_t2.git_stdout(&["rev-parse", "HEAD"]);
    r_t2.git_ok(&["checkout", "-q", "--detach", &cur_head]);
    r_t2.assert_route(&["branch", "--show-current"], "PASS [accelerated-log]");
    r_t2.git_ok(&["checkout", "-q", "main"]);

    let enc_oid = r_t2.hash_object(
        "commit",
        format!("tree {tree_hex}\nauthor U <u@b.c> 1700000102 +0000\ncommitter U <u@b.c> 1700000102 +0000\nencoding utf-8\n\nutf8 header subj\n")
            .as_bytes(),
        false,
    );
    r_t2.assert_route(
        &["show", "-s", "--no-mailmap", "--format=%H|%s", &enc_oid],
        "PASS [accelerated-log]",
    );

    r_t2.par(&["rev-parse", "HEAD", "--verify"]);
    r_t2.par(&["rev-parse", "HEAD", "-q"]);
    r_t2.assert_route(&["rev-parse", "--verify", "HEAD"], "PASS [accelerated-log]");

    r_t2.git_ok(&["tag", "-a", "-m", "annotated release tag 2", "v14.0-ann"]);
    r_t2.assert_route(&["cat-file", "-p", "v14.0-ann"], "PASS [accelerated-log]");
    r_t2.assert_route(&["cat-file", "tag", "v14.0-ann"], "PASS [accelerated-log]");
    r_t2.par(&["cat-file", "-p", ":src/lib.rs"]);
    r_t2.par(&["blame", "--show-stats", "HEAD", "--", "src/lib.rs"]);

    let head_file = r_t2.root.join(".git/HEAD");
    let orig_head_bytes = fs::read(&head_file).unwrap();
    fs::write(&head_file, b" ref: refs/heads/main\n").unwrap();
    r_t2.par(&["rev-parse", "HEAD"]);
    r_t2.par(&["symbolic-ref", "HEAD"]);
    fs::write(&head_file, &orig_head_bytes).unwrap();

    fs::write(r_t2.root.join(".git/extra_inc.cfg"), "[diff]\n\trenames = true\n").unwrap();
    let cfg_file = r_t2.root.join(".git/config");
    let orig_cfg = fs::read_to_string(&cfg_file).unwrap();
    fs::write(&cfg_file, format!("{orig_cfg}\n[include]\n\tpath = extra_inc.cfg\n")).unwrap();
    r_t2.rebuild();
    r_t2.assert_route(&["rev-parse", "HEAD"], "PASS [accelerated-log]");
    fs::write(&cfg_file, &orig_cfg).unwrap();
    let _ = fs::remove_file(r_t2.root.join(".git/extra_inc.cfg"));

    r_t2.write_file(
        "src/cafe_utf8.txt",
        b"WELCOME TO CAF\xc3\x89 ZEN\nold_rewrite_body_1\nold_rewrite_body_2\nold_rewrite_body_3\n",
    );
    r_t2.commit_all("add uppercase CAFE");
    r_t2.write_file(
        "src/cafe_utf8.txt",
        b"completely_replaced_line_a\ncompletely_replaced_line_b\ncompletely_replaced_line_c\n",
    );
    r_t2.commit_all("total rewrite of cafe_utf8");
    r_t2.rebuild();
    r_t2.par(&["log", "--oneline", "-i", "-G", "café"]);
    r_t2.par(&["diff", "-B", "--no-renames", "-S", "WELCOME TO CAFÉ ZEN", "HEAD~2", "HEAD"]);

    let ba = r_t2.hash_object("blob", b"alpha_bulk_blob\n", false);
    let bb = r_t2.hash_object("blob", b"beta_bulk_blob\n", false);
    let (mut mkt1_in, mut mkt2_in) = (String::new(), String::new());
    for idx in 0..4005 {
        mkt1_in.push_str(&format!("100644 blob {ba}\told_{idx:05}.txt\n"));
        mkt2_in.push_str(&format!("100644 blob {bb}\tnew_{idx:05}.txt\n"));
    }
    let mktree = |input: &str| {
        let mut c = Command::new(stock_git())
            .arg("mktree")
            .current_dir(&r_t2.root)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        c.stdin.take().unwrap().write_all(input.as_bytes()).unwrap();
        String::from_utf8(c.wait_with_output().unwrap().stdout).unwrap().trim().to_string()
    };
    let (t_old, t_new) = (mktree(&mkt1_in), mktree(&mkt2_in));
    let prev_head = r_t2.git_stdout(&["rev-parse", "HEAD"]);
    let c_old = r_t2.git_stdout(&["commit-tree", &t_old, "-p", &prev_head, "-m", "bulk old"]);
    let c_new = r_t2.git_stdout(&["commit-tree", &t_new, "-p", &c_old, "-m", "bulk rename-heavy"]);
    r_t2.git_ok(&["update-ref", "HEAD", &c_new]);
    r_t2.rebuild();

    r_t2.par(&["log", "--oneline", "-S", "zgit_never_present_bulk_a"]);
    let v_rw =
        r_t2.zgit_stdout(&["--verify", "log", "--oneline", "-S", "zgit_never_present_bulk_b"]);
    assert!(
        v_rw.contains("PASS [accelerated-log]")
            && v_rw.contains("0 B stdout")
            && !v_rw.contains(" 0 B stderr")
    );
    r_t2.par(&["log", "--oneline", "-S", "WELCOME TO CAFÉ ZEN"]);
    r_t2.par(&["log", "--oneline", "-G", "["]);
}

#[test]
fn replace_refs_ambiguous_head_column_ui_and_ls_tree() {
    fn sha1_short_block(msg: &[u8]) -> [u8; 20] {
        assert!(msg.len() < 56);
        let mut blk = [0u8; 64];
        blk[..msg.len()].copy_from_slice(msg);
        blk[msg.len()] = 0x80;
        blk[56..64].copy_from_slice(&((msg.len() as u64) * 8).to_be_bytes());
        let mut w = [0u32; 80];
        for (i, chunk) in blk.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(*chunk);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) =
            (0x67452301u32, 0xEFCDAB89u32, 0x98BADCFEu32, 0x10325476u32, 0xC3D2E1F0u32);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A827999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDCu32),
                _ => (b ^ c ^ d, 0xCA62C1D6u32),
            };
            let t =
                a.rotate_left(5).wrapping_add(f).wrapping_add(e).wrapping_add(k).wrapping_add(wi);
            (e, d, c, b, a) = (d, c, b.rotate_left(30), a, t);
        }
        let mut out = [0u8; 20];
        for (i, v) in [
            0x67452301u32.wrapping_add(a),
            0xEFCDAB89u32.wrapping_add(b),
            0x98BADCFEu32.wrapping_add(c),
            0x10325476u32.wrapping_add(d),
            0xC3D2E1F0u32.wrapping_add(e),
        ]
        .into_iter()
        .enumerate()
        {
            out[i * 4..i * 4 + 4].copy_from_slice(&v.to_be_bytes());
        }
        out
    }

    let repo = TempRepo::new("replace-ambig-column");
    for (line, msg) in
        [(&b"line_alpha\n"[..], "c1"), (b"line_beta\n", "c2"), (b"line_gamma\n", "c3")]
    {
        repo.write_file("src/a.txt", line);
        repo.commit_all(msg);
    }
    repo.git_ok(&["tag", "v15"]);
    repo.rebuild();

    let (c1_hex, c2_hex, head_hex) = (
        repo.git_stdout(&["rev-parse", "HEAD~2"]),
        repo.git_stdout(&["rev-parse", "HEAD~1"]),
        repo.git_stdout(&["rev-parse", "HEAD"]),
    );
    fs::create_dir_all(repo.root.join(".git/refs/replace")).unwrap();
    fs::write(repo.root.join(format!(".git/refs/replace/{c2_hex}")), format!("{c1_hex}\n"))
        .unwrap();
    repo.par_all(&[
        ["rev-parse", "HEAD~1"].as_slice(),
        &["rev-parse", "HEAD~1^{tree}"],
        &["rev-parse", "--verify", "-q", "HEAD~2"],
    ]);
    fs::remove_dir_all(repo.root.join(".git/refs/replace")).unwrap();

    fs::write(repo.root.join(".git/info/grafts"), format!("{head_hex} {c1_hex}\n")).unwrap();
    repo.par(&["rev-parse", "HEAD~1"]);
    fs::remove_file(repo.root.join(".git/info/grafts")).unwrap();

    let prefix4 = &head_hex[..4];
    let want_hi = u16::from_str_radix(prefix4, 16).unwrap();
    let body = (0..500_000u32)
        .find_map(|idx| {
            let b = format!("short_col_{idx}\n");
            let d = sha1_short_block(format!("blob {}\0{b}", b.len()).as_bytes());
            (u16::from_be_bytes([d[0], d[1]]) == want_hi).then_some(b)
        })
        .expect("find 16-bit SHA-1 prefix collision");
    let _ = repo.hash_object("blob", body.as_bytes(), false);
    repo.par_all(&[
        ["log", "-1", "--oneline", prefix4].as_slice(),
        &["rev-list", prefix4],
        &["shortlog", "-s", prefix4],
    ]);

    repo.assert_env_parity(
        &["rev-list", "--count", "--since=2 days ago", "HEAD"],
        &[("GIT_TEST_DATE_NOW", "1000000000")],
    );

    for bad_col in [
        "column.ui",
        "column.ui=true",
        "column.ui=false",
        "column.ui=noalways",
        "column.ui=ALWAYS",
        "column.ui=no",
    ] {
        repo.par(&["-c", bad_col, "tag", "-l", "--contains", "HEAD"]);
    }
    repo.par_all(&[
        &["-c", "column.ui=nodense", "tag", "-l", "--contains", "HEAD"],
        &["-c", "column.ui=always", "-c", "column.tag=", "tag", "-l", "--contains", "HEAD"],
        &["-c", "column.ui=always", "branch", "-v", "--contains", "HEAD"],
        &["-c", "diff.renameLimit=3000000000", "log", "-1", "--oneline"],
        &["-c", "diff.context=3000000000", "log", "-1", "--oneline"],
        &["-c", "core.bigFileThreshold=4g", "log", "-1", "--oneline"],
        &["-c", "diff.wsErrorHighlight=OLD", "log", "-1", "--oneline"],
        &["-c", "diff.wsErrorHighlight= old ", "log", "-1", "--oneline"],
        &["-c", "diff.wsErrorHighlight=-", "log", "-1", "--oneline"],
        &["-c", "diff.wsErrorHighlight=old,", "log", "-1", "--oneline"],
        &[
            "-c",
            "diff.colorMovedWS=allow-indentation-change,ignore-all-space",
            "log",
            "-1",
            "--oneline",
        ],
        &["-c", "diff.dirstat=.", "log", "-1", "--oneline"],
        &["-c", "diff.submodule=LOG", "log", "-1", "--oneline"],
        &["diff", "-B///", "-S", "never_hit_b", "HEAD~1", "HEAD"],
        &["diff", "-B1/2/3", "-S", "never_hit_b", "HEAD~1", "HEAD"],
        &["diff", "-B%", "-S", "never_hit_b", "HEAD~1", "HEAD"],
        &["diff", "-B/", "-S", "never_hit_b", "HEAD~1", "HEAD"],
        &["diff", "--find-copies-harder", "-S", "never_hit_b", "HEAD~1", "HEAD"],
        &["diff", "-C", "-C", "-S", "never_hit_b", "HEAD~1", "HEAD"],
        &["diff", "-S", "never_hit_b", "HEAD~1", "HEAD", "--", "--no-renames"],
    ]);

    let ht = repo.git_stdout(&["rev-parse", "HEAD^{tree}"]);
    for spec in [
        "160000,4b825dc642cb6eb9a060e54bf8d69288fbee4904,sub_empty".to_string(),
        format!("160000,{ht},sub_tree"),
        format!("160000,{head_hex},sub_commit"),
        "160000,1111111111111111111111111111111111111111,sub_missing".to_string(),
    ] {
        repo.git_ok(&["update-index", "--add", "--cacheinfo", &spec]);
    }
    repo.git_ok(&["commit", "-q", "-m", "add gitlinks"]);
    for spec in [
        "HEAD:sub_empty",
        "HEAD:sub_tree",
        "HEAD:sub_commit",
        "HEAD:sub_missing",
        "HEAD:sub_tree/src",
    ] {
        repo.par(&["ls-tree", spec]);
    }

    repo.par_all(&[
        &["rev-list", "--count", "--merges", "HEAD"],
        &["rev-list", "--count", "HEAD"],
        &["for-each-ref", "--contains", "HEAD~2", "refs/heads/main"],
    ]);
}

#[test]
fn corrupt_refs_reftable_tags_ini_midx_and_config_parity() {
    let repo = TempRepo::new("corrupt-refs-reftable");
    repo.write_file("src/a.txt", b"line_alpha_ref\n");
    repo.commit_all("c1");
    repo.write_file("src/a.txt", b"line_beta_ref\n");
    repo.commit_all("c2");
    repo.rebuild();

    let main_ref = repo.root.join(".git/refs/heads/main");
    let orig_main = fs::read(&main_ref).unwrap();
    for bad_ref in [&b""[..], b"not-an-oid\n"] {
        fs::write(&main_ref, bad_ref).unwrap();
        repo.par_all(&[
            &["branch", "--show-current"],
            &["symbolic-ref", "HEAD"],
            &["symbolic-ref", "--short", "HEAD"],
            &["rev-parse", "--symbolic-full-name", "HEAD"],
        ]);
    }
    fs::write(&main_ref, &orig_main).unwrap();

    repo.git_ok(&["symbolic-ref", "HEAD", "refs/heads/unborn_target"]);
    repo.par(&["branch", "--show-current"]);
    repo.par(&["symbolic-ref", "HEAD"]);
    repo.git_ok(&["symbolic-ref", "HEAD", "refs/heads/main"]);

    repo.par(&["diff", "--find-copies=C", "-S", "never_copies_c", "HEAD~1", "HEAD"]);
    repo.par(&["diff", "--find-copies=C50%", "-S", "never_copies_c", "HEAD~1", "HEAD"]);

    for env_case in [
        &[
            ("GIT_CONFIG_COUNT", "1 "),
            ("GIT_CONFIG_KEY_0", "core.bare"),
            ("GIT_CONFIG_VALUE_0", "false"),
        ][..],
        &[("GIT_CONFIG_COUNT", "1"), ("GIT_CONFIG_KEY_0", "core.bare")],
    ] {
        let go = git_in(&repo.root, &["log", "-1", "--oneline"], env_case);
        let zo = zgit_in(&repo.root, &repo.cache, &["log", "-1", "--oneline"], env_case);
        assert_eq!((go.status.code(), go.stderr), (zo.status.code(), zo.stderr));
    }

    let cfg_path = repo.root.join(".git/config");
    let orig_cfg = fs::read(&cfg_path).unwrap();
    for snippet in [
        "\n[ core ]\n\tfilemode = true\n",
        "\n[core ]\n\tfilemode = true\n",
        "\n[core \"sub\" ]\n\tx = 1\n",
        "\n[core\"sub\"]\n\tx = 1\n",
        "\n[core]\n\tfilemode # comment\n",
        "\n[core]\n\tfilemode#comment\n",
        "\n[include]\n\tpath = \"nonexistent_inc\\\n.cfg\" # comment after multiline quote\n",
    ] {
        let mut buf = orig_cfg.clone();
        buf.extend_from_slice(snippet.as_bytes());
        fs::write(&cfg_path, &buf).unwrap();
        repo.par(&["branch", "--show-current"]);
        repo.par(&["log", "-1", "--oneline"]);
    }
    fs::write(&cfg_path, &orig_cfg).unwrap();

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
        repo.par(&["-c", cfg_kv, "log", "-1", "--oneline"]);
    }

    let bad_wt = repo.root.parent().unwrap().join("bad_gitdir_ptr");
    fs::create_dir_all(&bad_wt).unwrap();
    fs::write(bad_wt.join(".git"), b"gitdir:../repo/.git\n").unwrap();
    let g_ptr = git_in(&bad_wt, &["rev-parse", "HEAD"], &[]);
    let z_ptr = zgit_in(&bad_wt, &repo.cache, &["rev-parse", "HEAD"], &[]);
    assert_eq!((g_ptr.status.code(), g_ptr.stderr), (z_ptr.status.code(), z_ptr.stderr));

    let rt_dir = repo.root.parent().unwrap().join("reftable_tags_dir");
    if Command::new(stock_git())
        .args(["init", "-q", "--ref-format=reftable", rt_dir.to_str().unwrap()])
        .status()
        .is_ok_and(|s| s.success())
    {
        git_in_ok(&rt_dir, &["config", "user.email", "t@example.com"]);
        git_in_ok(&rt_dir, &["config", "user.name", "Tester"]);
        fs::write(rt_dir.join("f.txt"), "hello reftable\n").unwrap();
        git_in_ok(&rt_dir, &["add", "."]);
        git_in_ok(&rt_dir, &["commit", "-q", "-m", "c1"]);
        git_in_ok(&rt_dir, &["tag", "v1.0-rt"]);
        let _ = zgit_in(&rt_dir, &repo.cache, &["log", "-S", "hello"], &[]);
        assert_dir_parity(&rt_dir, &repo.cache, &["tag", "-l", "--contains", "HEAD"], &[]);
    }

    #[cfg(unix)]
    {
        let fifo_p = repo.cache.join("rogue.zgwalk");
        let c_fifo = std::ffi::CString::new(fifo_p.to_str().unwrap()).unwrap();
        unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) };
        let j = repo.zgit_stdout(&["--cache", "--json"]);
        assert!(!j.contains("rogue"));
        repo.zgit_ok(&["--cache", "--gc"]);
        repo.par(&["log", "-1", "--oneline"]);
        let _ = fs::remove_file(&fifo_p);
    }
}

#[test]
fn stats_redaction_branch_switch_corrupt_blob_and_cat_file() {
    let repo = TempRepo::new("parity_and_resilience");

    repo.write_file(
        "alpha.txt",
        b"base_line_0000\nshared_context_block_repeat_01\nshared_context_block_repeat_02\nshared_context_block_repeat_03\n",
    );
    repo.commit_all("c1 base");
    repo.write_file(
        "alpha.txt",
        b"base_line_0000\nshared_context_block_repeat_01\nshared_context_block_repeat_02\nshared_context_block_repeat_03\nneedle_deltified_v2\n",
    );
    repo.commit_all("c2 delta");
    repo.git_ok(&["repack", "-a", "-d", "-f", "-q"]);

    repo.git_ok(&["checkout", "-q", "-b", "side_br"]);
    repo.write_file("side.txt", b"side_branch_needle_hit\n");
    repo.commit_all("c3 side");

    repo.git_ok(&["checkout", "-q", "main"]);
    repo.write_file("loose.txt", b"loose_main_needle_hit\n");
    repo.commit_all("c4 main loose");
    let blob_oid = repo.git_stdout(&["rev-parse", "HEAD:loose.txt"]);
    repo.git_ok(&["tag", "-a", "-m", "annotated blob tag", "v-blob-tag", &blob_oid]);

    repo.rebuild();
    let zgidx_file = find_ext(&repo.cache, "zgidx").expect("expected .zgidx file");
    let ino_before = {
        use std::os::unix::fs::MetadataExt;
        fs::metadata(&zgidx_file).unwrap().ino()
    };
    repo.git_ok(&["checkout", "-q", "side_br"]);
    assert!(
        zgit_in(&repo.root, &repo.cache, &["--rebuild-index"], &[("ZGIT_AUTOWARM_CHILD", "1")])
            .status
            .success()
    );
    let ino_after_switch = {
        use std::os::unix::fs::MetadataExt;
        fs::metadata(&zgidx_file).unwrap().ino()
    };
    assert_eq!(ino_before, ino_after_switch);
    repo.par(&["log", "--oneline", "-S", "side_branch_needle_hit"]);
    repo.par(&["log", "--oneline", "-S", "loose_main_needle_hit"]);
    repo.git_ok(&["checkout", "-q", "main"]);
    repo.par(&["log", "--oneline", "-S", "loose_main_needle_hit"]);

    repo.git_ok(&["commit-graph", "write", "--reachable"]);
    assert!(
        zgit_in(&repo.root, &repo.cache, &["--rebuild-index"], &[("ZGIT_AUTOWARM_CHILD", "1")])
            .status
            .success()
    );
    repo.par(&["log", "--oneline", "-S", "needle_deltified_v2"]);

    let stats_path = repo.cache.join("stats.bin");
    fs::write(&stats_path, b"corrupt_short_stats").unwrap();
    repo.zgit_ok(&["--stats", "--enable"]);
    assert_eq!(fs::metadata(&stats_path).unwrap().len(), 32_768);

    for secret_cmd in [
        &["grep", "-ne", "-SUPER_SECRET_FLAG_A1"][..],
        &["grep", "-neSUPER_SECRET_ATTACHED_B2"],
        &["log", "-1", "-ISUPER_SECRET_IGNORE_C3"],
        &["log", "-1", "-passwd_secret_d4"],
        &["ls-files", "-x*.secret_ext_e5"],
        &["log", "-1", "--ignore-matching-lines", "SUPER_SECRET_IML_F6"],
        &["log", "-1", "--grep=SUPER_SECRET_GREP_G7"],
    ] {
        let _ = repo.zgit(secret_cmd);
    }
    let raw_stats = fs::read(&stats_path).unwrap();
    let stats_json = repo.zgit_stdout(&["--stats", "--json"]);
    for frag in [
        "SUPER_SECRET",
        "FLAG_A1",
        "ATTACHED_B2",
        "IGNORE_C3",
        "passwd_secret",
        "secret_ext",
        "IML_F6",
        "GREP_G7",
    ] {
        assert!(
            !raw_stats.windows(frag.len()).any(|w| w == frag.as_bytes()),
            "stats.bin leaked {frag}"
        );
        assert!(!stats_json.contains(frag), "--stats --json leaked {frag}");
    }
    repo.zgit_ok(&["--stats", "--disable"]);

    let (c2_blob, c1_blob) = (
        repo.git_stdout(&["rev-parse", "main~1:alpha.txt"]),
        repo.git_stdout(&["rev-parse", "main~2:alpha.txt"]),
    );
    for target in
        ["HEAD", "HEAD^{tree}", "v-blob-tag", "v-blob-tag^{blob}", &blob_oid, &c1_blob, &c2_blob]
    {
        repo.par(&["rev-parse", target]);
        for flag in ["-e", "-t", "-s", "-p"] {
            repo.par(&["cat-file", flag, target]);
        }
    }

    let bad_oid_garb = "ab".repeat(20);
    let garb_dir = repo.root.join(".git/objects").join(&bad_oid_garb[..2]);
    fs::create_dir_all(&garb_dir).unwrap();
    let garb_obj = garb_dir.join(&bad_oid_garb[2..]);
    fs::write(&garb_obj, b"not_a_valid_zlib_stream").unwrap();
    for flag in ["-e", "-t", "-s"] {
        repo.par(&["cat-file", flag, &bad_oid_garb]);
    }
    let mut enc = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
    std::io::Write::write_all(&mut enc, format!("blob {}\0x", "9".repeat(36)).as_bytes()).unwrap();
    fs::write(&garb_obj, enc.finish().unwrap()).unwrap();
    for flag in ["-e", "-t", "-s"] {
        repo.par(&["cat-file", flag, &bad_oid_garb]);
    }
    let _ = fs::remove_file(&garb_obj);
    let _ = fs::remove_dir(&garb_dir);

    let head_hex = format!("{}\n", repo.git_stdout(&["rev-parse", "HEAD"]));
    fs::write(repo.root.join(".git/refs/heads/hop0"), &head_hex).unwrap();
    for k in 1..=5 {
        fs::write(
            repo.root.join(format!(".git/refs/heads/hop{k}")),
            format!("ref: refs/heads/hop{}\n", k - 1),
        )
        .unwrap();
    }
    repo.par(&["rev-parse", "--verify", "refs/heads/hop4"]);
    repo.par(&["rev-parse", "--verify", "refs/heads/hop5"]);

    let wt_dir = repo.root.parent().unwrap().join("wt_stray_ref");
    repo.git_ok(&[
        "worktree",
        "add",
        "-q",
        "-b",
        "wt_branch_stray",
        wt_dir.to_str().unwrap(),
        "main",
    ]);
    let wt_gitdir_line = fs::read_to_string(wt_dir.join(".git")).unwrap();
    let wt_gitdir = PathBuf::from(wt_gitdir_line.trim().strip_prefix("gitdir: ").unwrap());
    fs::create_dir_all(wt_gitdir.join("refs/heads")).unwrap();
    let older_hex = format!("{}\n", repo.git_stdout(&["rev-parse", "main~2"]));
    fs::write(wt_gitdir.join("refs/heads/wt_branch_stray"), &older_hex).unwrap();
    assert_dir_parity(&wt_dir, &repo.cache, &["rev-parse", "HEAD"], &[]);

    let alt_file = repo.root.join(".git/objects/info/alternates");
    fs::write(&alt_file, "/nonexistent/missing/alternate/objects\n").unwrap();
    repo.par_all(&[
        &["branch", "--show-current"],
        &["symbolic-ref", "HEAD"],
        &["rev-parse", "--is-inside-work-tree"],
        &["rev-parse", "HEAD"],
    ]);
    fs::remove_file(&alt_file).unwrap();

    let corrupt_repo = TempRepo::new("corrupt_hist_blob");
    corrupt_repo.write_file("old.txt", b"damaged_ancient_blob\n");
    corrupt_repo.commit_all("old commit with soon-missing blob");
    let old_blob = corrupt_repo.git_stdout(&["rev-parse", "HEAD:old.txt"]);
    corrupt_repo.write_file("healthy.txt", b"healthy_recent_needle\n");
    corrupt_repo.commit_all("healthy recent commit");

    let old_blob_path =
        corrupt_repo.root.join(".git/objects").join(&old_blob[..2]).join(&old_blob[2..]);
    let saved_blob = fs::read(&old_blob_path).unwrap();
    fs::remove_file(&old_blob_path).unwrap();
    corrupt_repo.rebuild();
    corrupt_repo.par(&["log", "-1", "--oneline", "-S", "healthy_recent_needle"]);
    fs::write(&old_blob_path, saved_blob).unwrap();
}

#[test]
fn multi_parent_commit_graph_edge_huffman_packs_and_symref_parity() {
    let repo = TempRepo::new("multi-parent-edge");
    repo.git_ok(&["config", "diff.renames", "copies"]);

    let mut big_text = String::with_capacity(65_536);
    for i in 0..1024u32 {
        let ch = char::from_u32(0x21 + (i % 90)).unwrap_or('x');
        big_text.push_str(&format!(
            "line_{i:04}_{ch}_huffman_payload_{:08x}\n",
            i.wrapping_mul(0x9e37_79b9)
        ));
    }
    big_text.push_str("unique_copy_source_needle_77\n");
    repo.write_file("origin.txt", big_text.as_bytes());
    repo.write_file("sub_p.txt", b"base_path_init\n");
    repo.commit_all("c1 base");

    let origin_oid = repo.git_stdout(&["rev-parse", "HEAD:origin.txt"]);
    for flag in ["-e", "-t", "-s"] {
        repo.par(&["cat-file", flag, &origin_oid]);
    }

    let mut copied_text = big_text.clone();
    copied_text.push_str("copied_extra_line\n");
    let mut mod_origin =
        big_text.replace("unique_copy_source_needle_77\n", "modified_origin_line\n");
    mod_origin.push_str("tail_mod\n");
    repo.write_file("origin.txt", mod_origin.as_bytes());
    repo.write_file("copied.txt", copied_text.as_bytes());
    repo.commit_all("c2 copy + modify");

    repo.git_ok(&["checkout", "-q", "-b", "mp_a"]);
    repo.write_file("mp_a.txt", b"mp_a_needle\n");
    repo.write_file("sub_p.txt", b"mp_a_path_needle\n");
    repo.commit_all("mp_a commit");

    repo.git_ok(&["checkout", "-q", "-b", "mp_b", "main"]);
    repo.write_file("mp_b.txt", b"mp_b_needle\n");
    repo.commit_all("mp_b commit");

    repo.git_ok(&["checkout", "-q", "main"]);
    repo.write_file("mp_main.txt", b"mp_main_needle\n");
    repo.commit_all("mp_main commit");
    repo.git_ok(&["merge", "-q", "-m", "multi-parent merge", "mp_a", "mp_b"]);
    repo.git_ok(&["commit-graph", "write", "--reachable", "--changed-paths"]);

    repo.rebuild();
    repo.par_all(&[
        &["rev-parse", "HEAD^2"],
        &["log", "--oneline", "-C", "-S", "unique_copy_source_needle_77"],
        &["log", "--oneline", "-S", "mp_b_needle"],
    ]);

    repo.git_ok(&["repack", "-a", "-d", "-q"]);
    repo.git_ok(&["commit-graph", "write", "--reachable", "--changed-paths"]);
    assert!(
        zgit_in(&repo.root, &repo.cache, &["--rebuild-index"], &[("ZGIT_AUTOWARM_CHILD", "1")])
            .status
            .success()
    );

    repo.git_ok(&["checkout", "-q", "mp_a"]);
    assert!(
        zgit_in(&repo.root, &repo.cache, &["--rebuild-index"], &[("ZGIT_AUTOWARM_CHILD", "1")])
            .status
            .success()
    );
    repo.assert_route_file(
        &["log", "--oneline", "-S", "mp_a_path_needle", "--", "sub_p.txt"],
        "accelerated-log",
    );
    repo.par(&["log", "--oneline", "-S", "mp_a_path_needle", "--", "sub_p.txt"]);
    repo.git_ok(&["checkout", "-q", "main"]);

    let fake_oid = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef";
    let fake_dir = repo.root.join(".git/objects/de");
    fs::create_dir_all(&fake_dir).unwrap();
    let fake_file = fake_dir.join(&fake_oid[2..]);
    fs::write(&fake_file, b"corrupt_not_zlib").unwrap();
    repo.par(&["cat-file", "-e", fake_oid]);
    fs::remove_file(&fake_file).unwrap();

    fs::write(repo.root.join(".git/refs/heads/sym_s3"), "ref: HEAD\n").unwrap();
    fs::write(repo.root.join(".git/refs/heads/sym_s2"), "ref: refs/heads/sym_s3\n").unwrap();
    fs::write(repo.root.join(".git/refs/heads/sym_s1"), "ref: refs/heads/sym_s2\n").unwrap();
    fs::write(repo.root.join(".git/refs/heads/sym_s0"), "ref: refs/heads/sym_s1\n").unwrap();
    repo.par(&["rev-parse", "--verify", "refs/heads/sym_s0"]);
    repo.par(&["rev-parse", "--verify", "refs/heads/sym_s1"]);
    for s in ["sym_s0", "sym_s1", "sym_s2", "sym_s3"] {
        let _ = fs::remove_file(repo.root.join(".git/refs/heads").join(s));
    }

    let head_oid_hex = repo.git_stdout(&["rev-parse", "HEAD"]);
    let mut head_oid_bin = [0u8; 20];
    for i in 0..20 {
        head_oid_bin[i] = u8::from_str_radix(&head_oid_hex[i * 2..i * 2 + 2], 16).unwrap();
    }
    let mut raw_tree = b"644 weird_zero_mode\0".to_vec();
    raw_tree.extend_from_slice(&head_oid_bin);
    let weird_tree_oid = repo.hash_object("tree", &raw_tree, true);
    if !weird_tree_oid.is_empty() {
        repo.par(&["ls-tree", &weird_tree_oid]);
        repo.par(&["cat-file", "-p", &weird_tree_oid]);
    }

    let scratch_parent = repo.root.parent().unwrap();
    let alt_dirs: Vec<_> = (0..7)
        .map(|idx| {
            let d = scratch_parent.join(format!("alt_lvl_{idx}/objects"));
            fs::create_dir_all(d.join("info")).unwrap();
            d
        })
        .collect();
    for idx in 0..6 {
        fs::write(
            alt_dirs[idx].join("info/alternates"),
            format!("{}\n", alt_dirs[idx + 1].display()),
        )
        .unwrap();
    }
    let root_alt = repo.root.join(".git/objects/info/alternates");
    fs::write(&root_alt, format!("{}\n", alt_dirs[0].display())).unwrap();
    repo.par(&["rev-parse", "HEAD"]);
    repo.par(&["cat-file", "-t", "HEAD"]);
    fs::remove_file(&root_alt).unwrap();
}

#[test]
fn sigchld_ign_autowarm_cloexec_split_graph_and_shim_backup() {
    let repo = TempRepo::new("sigchld-cloexec");
    let base_ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        .saturating_sub(600);
    for k in 0..8 {
        repo.write_file("alpha.txt", format!("line_{k}_tok_alpha_{k}_payload\n").as_bytes());
        repo.git_ok(&["add", "."]);
        repo.commit_dated(&format!("commit {k}"), &format!("@{} +0000", base_ts + k), &[], &[]);
    }
    repo.rebuild();
    let scratch_parent = repo.root.parent().unwrap().to_path_buf();
    let zgit = zgit_bin();

    repo.par_all(&[
        &["log", "--oneline", "--max-age=2024-01-01", "-S", "tok_alpha_"],
        &["log", "--oneline", "--min-age=2024-01-01", "-S", "tok_alpha_"],
        &["log", "--oneline", "--since=07 days ago", "-S", "tok_alpha_"],
        &["log", "--oneline", "--since=007 days ago", "-S", "tok_alpha_"],
        &["log", "--oneline", "--until=007 days ago", "-S", "tok_alpha_"],
    ]);

    let bench_out = zgit_in(
        &scratch_parent,
        &repo.cache,
        &["-C", repo.root.to_str().unwrap(), "--bench"],
        &[("ZGIT_NO_AUTOWARM", "1")],
    );
    assert!(
        bench_out.status.success() && String::from_utf8_lossy(&bench_out.stdout).contains("EXACT")
    );

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;

        for (args, expected) in [
            (&["status", "--porcelain"][..], None),
            (
                &["log", "--oneline", "-S", "tok_alpha_"],
                Some(repo.git(&["log", "--oneline", "-S", "tok_alpha_"]).stdout),
            ),
        ] {
            let mut cmd = Command::new(&zgit);
            cmd.current_dir(&repo.root)
                .env("ZGIT_GIT_BIN", stock_git())
                .env("ZGIT_CACHE_DIR", &repo.cache)
                .args(args);
            unsafe {
                cmd.pre_exec(|| {
                    libc::signal(libc::SIGCHLD, libc::SIG_IGN);
                    Ok(())
                });
            }
            let out = cmd.output().unwrap();
            assert!(out.status.success());
            if let Some(exp) = expected {
                assert_eq!(out.stdout, exp);
            }
        }

        let cold_cache = scratch_parent.join("cold_autowarm_cache");
        fs::create_dir_all(&cold_cache).unwrap();
        let mut pfds: [libc::c_int; 2] = [-1; 2];
        assert_eq!(unsafe { libc::pipe(pfds.as_mut_ptr()) }, 0);
        let (r_fd, w_fd) = (pfds[0], pfds[1]);
        unsafe {
            libc::fcntl(r_fd, libc::F_SETFD, libc::FD_CLOEXEC);
            libc::fcntl(w_fd, libc::F_SETFD, libc::FD_CLOEXEC);
        }
        let mut cold_cmd = Command::new(&zgit);
        cold_cmd
            .current_dir(&repo.root)
            .env("ZGIT_GIT_BIN", stock_git())
            .env("ZGIT_CACHE_DIR", &cold_cache)
            .env_remove("ZGIT_NO_AUTOWARM")
            .env("ZGIT_FORCE_AUTOWARM", "1")
            .args(["log", "-n", "3", "--oneline", "-S", "tok_alpha_"]);
        unsafe {
            use std::os::unix::process::CommandExt;
            cold_cmd.pre_exec(move || {
                let fl = libc::fcntl(w_fd, libc::F_GETFD);
                if fl >= 0 {
                    libc::fcntl(w_fd, libc::F_SETFD, fl & !libc::FD_CLOEXEC);
                }
                Ok(())
            });
        }
        let cold_out = cold_cmd.output().unwrap();
        assert!(cold_out.status.success());
        unsafe { libc::close(w_fd) };
        let mut pfd = libc::pollfd { fd: r_fd, events: libc::POLLIN, revents: 0 };
        let poll_rc = unsafe { libc::poll(&mut pfd, 1, 1500) };
        let mut tmp_b = [0u8; 8];
        let n_read = if poll_rc > 0 {
            unsafe { libc::read(r_fd, tmp_b.as_mut_ptr().cast(), tmp_b.len()) }
        } else {
            -999
        };
        unsafe { libc::close(r_fd) };
        assert_eq!(n_read, 0, "background autowarmer leaked inherited non-CLOEXEC pipe fd!");
    }

    let mut tags = Vec::new();
    for sc in [scratch_parent.join("stats_key_a"), scratch_parent.join("stats_key_b")] {
        fs::create_dir_all(&sc).unwrap();
        assert!(zgit_in(&repo.root, &sc, &["--stats", "--enable"], &[]).status.success());
        let _ = zgit_in(
            &repo.root,
            &sc,
            &["log", "--oneline", "-S", "zzz_never_exists_key"],
            &[("ZGIT_NO_AUTOWARM", "1")],
        );
        let txt = String::from_utf8(zgit_in(&repo.root, &sc, &["--stats", "--json"], &[]).stdout)
            .unwrap();
        let pos = txt.find("repo#").expect("expected repo#<hex>");
        tags.push(txt[pos..pos + 17].to_string());
    }
    assert_ne!(tags[0], tags[1]);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let (fake_bin, dir_a, dir_b) = (
            scratch_parent.join("shim_bin"),
            scratch_parent.join("ver_a"),
            scratch_parent.join("ver_b"),
        );
        for d in [&fake_bin, &dir_a, &dir_b] {
            fs::create_dir_all(d).unwrap();
        }
        let orig_git = fake_bin.join("git");
        fs::write(&orig_git, b"#!/bin/sh\necho ORIGINAL_PRE_ZGIT_WRAPPER\n").unwrap();
        fs::set_permissions(&orig_git, fs::Permissions::from_mode(0o755)).unwrap();

        for dir in [&dir_a, &dir_b] {
            let z_cand = dir.join("zgit");
            fs::copy(&zgit, &z_cand).unwrap();
            fs::set_permissions(&z_cand, fs::Permissions::from_mode(0o755)).unwrap();
            assert!(
                super::harness::exec_status(
                    Command::new(&z_cand)
                        .env("ZGIT_GIT_BIN", stock_git())
                        .env("ZGIT_INSTALL_DIR", &fake_bin)
                        .args(["--audit-agents", "--fix"])
                )
                .success()
            );
        }
        let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        assert!(
            Command::new("bash")
                .arg(manifest_dir.join("scripts/install.sh"))
                .args(["--prefix", fake_bin.to_str().unwrap(), "--uninstall"])
                .status()
                .unwrap()
                .success()
        );
        assert!(fs::read_to_string(&orig_git).unwrap().contains("ORIGINAL_PRE_ZGIT_WRAPPER"));
    }

    repo.git_ok(&["commit-graph", "write", "--reachable", "--split=replace"]);
    repo.write_file("split_tip.txt", b"split layer 1 commit\n");
    repo.commit_all("split layer 1");
    repo.git_ok(&["commit-graph", "write", "--reachable", "--split=no-merge"]);
    let chain_file = repo.root.join(".git/objects/info/commit-graphs/commit-graph-chain");
    if let Ok(chain_txt) = fs::read_to_string(&chain_file) {
        let hashes: Vec<&str> =
            chain_txt.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
        if hashes.len() >= 2 {
            let g1_path = repo
                .root
                .join(format!(".git/objects/info/commit-graphs/graph-{}.graph", hashes[1]));
            let mut g1 = fs::read(&g1_path).unwrap();
            let base_off = (0..g1[6] as usize).find_map(|ci| {
                let entry = 8 + ci * 12;
                (&g1[entry..entry + 4] == b"BASE").then(|| {
                    u64::from_be_bytes(g1[entry + 4..entry + 12].try_into().unwrap()) as usize
                })
            });
            if let Some(bo) = base_off {
                g1[bo] ^= 0xff;
                if let Ok(mut py) = Command::new("python3")
                    .args(["-c", "import hashlib,sys; d=sys.stdin.buffer.read(); sys.stdout.buffer.write(d[:-20]+hashlib.sha1(d[:-20]).digest())"])
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .spawn()
                {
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
                repo.par_all(&[
                    &["log", "-n", "5", "--oneline"],
                    &["rev-parse", "HEAD"],
                    &["log", "--oneline", "-S", "tok_alpha_"],
                ]);
            }
        }
    }

    let repo2 = TempRepo::new("loose_shadow");
    repo2.write_file("f.txt", b"c1_base\n");
    repo2.commit_all("c1");
    repo2.git_ok(&["pack-refs", "--all"]);
    repo2.write_file("f.txt", b"c2_tok_beta\n");
    repo2.commit_all("c2");
    repo2.rebuild();

    let stats_fm = scratch_parent.join("stats_fm");
    fs::create_dir_all(&stats_fm).unwrap();
    assert!(zgit_in(&repo2.root, &stats_fm, &["--stats", "--enable"], &[]).status.success());
    for extra in ["-F", "-m"] {
        let _ = zgit_in(
            &repo2.root,
            &stats_fm,
            &["log", "--oneline", extra, "-S", "c2_tok_beta"],
            &[("ZGIT_NO_AUTOWARM", "1")],
        );
    }
    let js_fm =
        String::from_utf8(zgit_in(&repo2.root, &stats_fm, &["--stats", "--json"], &[]).stdout)
            .unwrap();
    assert!(js_fm.contains("\"pickaxe\":2"), "{js_fm}");

    fs::write(repo2.root.join(".git/refs/heads/main"), [0xffu8, 0xfe, 0xfd, b'\n']).unwrap();
    repo2.par_all(&[
        ["rev-parse", "HEAD"].as_slice(),
        &["show", "-s", "--format=%H", "HEAD"],
        &["log", "-n", "1", "--oneline"],
    ]);
}
