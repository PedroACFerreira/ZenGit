//! Cross-platform integration & differential parity suite (Linux, macOS, and Windows).
//!
//! Runs on every target OS without Unix-only assumptions and never touches `/tmp`.

use std::{
    env, fs,
    path::PathBuf,
    process::{Command, Stdio},
};

fn zgit_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_zgit"))
}

fn find_stock_git() -> PathBuf {
    #[cfg(target_os = "macos")]
    for cand in [
        "/opt/homebrew/bin/git",
        "/usr/local/bin/git",
        "/usr/bin/git",
    ] {
        let p = PathBuf::from(cand);
        if p.is_file() {
            return p;
        }
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    for cand in [
        "/usr/bin/git",
        "/opt/homebrew/bin/git",
        "/usr/local/bin/git",
    ] {
        let p = PathBuf::from(cand);
        if p.is_file() {
            return p;
        }
    }
    let git_name = if cfg!(windows) { "git.exe" } else { "git" };
    if let Some(path_os) = env::var_os("PATH") {
        let self_canon = fs::canonicalize(zgit_bin()).ok();
        for dir in env::split_paths(&path_os) {
            let cand = dir.join(git_name);
            if cand.is_file() {
                if self_canon
                    .as_ref()
                    .zip(fs::canonicalize(&cand).ok())
                    .is_some_and(|(me, c)| *me == c)
                {
                    continue;
                }
                return cand;
            }
        }
    }
    PathBuf::from(git_name)
}

fn scratch_dir(name: &str) -> PathBuf {
    let base = env::var_os("TMPDIR")
        .or_else(|| env::var_os("TEMP"))
        .map(PathBuf::from)
        .filter(|p| !p.to_string_lossy().starts_with("/tmp"))
        .unwrap_or_else(|| {
            let home = env::var_os("HOME")
                .or_else(|| env::var_os("USERPROFILE"))
                .expect("HOME or USERPROFILE must be set");
            PathBuf::from(home).join(".cache").join("scratch")
        });
    let dir = base.join(format!("zgit-xplat-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create scratch dir");
    dir
}

struct XplatRepo {
    base: PathBuf,
    root: PathBuf,
    cache: PathBuf,
    git_bin: PathBuf,
}

impl Drop for XplatRepo {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.base);
    }
}

impl XplatRepo {
    fn new(name: &str) -> Self {
        let base = scratch_dir(name);
        let root = base.join("repo");
        let cache = base.join("cache");
        fs::create_dir_all(&root).unwrap();
        fs::create_dir_all(&cache).unwrap();
        let git_bin = find_stock_git();
        let s = Self {
            base,
            root,
            cache,
            git_bin,
        };
        assert!(s.git(&["init", "-q", "-b", "main"]).status.success());
        assert!(
            s.git(&["config", "user.name", "ZenGit Xplat"])
                .status
                .success()
        );
        assert!(
            s.git(&["config", "user.email", "xplat@zengit.dev"])
                .status
                .success()
        );
        assert!(
            s.git(&["config", "commit.gpgsign", "false"])
                .status
                .success()
        );
        s
    }

    fn git(&self, args: &[&str]) -> std::process::Output {
        Command::new(&self.git_bin)
            .args(args)
            .current_dir(&self.root)
            .env("GIT_PAGER", "cat")
            .stdin(Stdio::null())
            .output()
            .expect("spawn stock git")
    }

    fn zgit(&self, args: &[&str]) -> std::process::Output {
        Command::new(zgit_bin())
            .args(args)
            .current_dir(&self.root)
            .env("ZGIT_GIT_BIN", &self.git_bin)
            .env("ZGIT_CACHE_DIR", &self.cache)
            .env_remove("ZGIT_DEPTH")
            .env("GIT_PAGER", "cat")
            .stdin(Stdio::null())
            .output()
            .expect("spawn zgit")
    }

    fn assert_parity(&self, args: &[&str]) {
        let g = self.git(args);
        let z = self.zgit(args);
        assert_eq!(
            g.status.code(),
            z.status.code(),
            "exit code mismatch for {args:?}\ngit stderr: {}\nzgit stderr: {}",
            String::from_utf8_lossy(&g.stderr),
            String::from_utf8_lossy(&z.stderr)
        );
        assert_eq!(g.stdout, z.stdout, "stdout mismatch for {args:?}");
        assert_eq!(g.stderr, z.stderr, "stderr mismatch for {args:?}");
    }
}

#[test]
fn cross_platform_end_to_end_index_shortcuts_and_caches() {
    let repo = XplatRepo::new("e2e");
    fs::write(
        repo.root.join("mod_a.rs"),
        "pub fn alpha_xplat_symbol() -> u32 { 42 }\n",
    )
    .unwrap();
    assert!(repo.git(&["add", "."]).status.success());
    assert!(
        repo.git(&["commit", "-q", "-m", "initial commit"])
            .status
            .success()
    );

    fs::write(
        repo.root.join("mod_a.rs"),
        "pub fn alpha_xplat_symbol() -> u32 { 99 }\npub fn beta_xplat_needle() {}\n",
    )
    .unwrap();
    assert!(repo.git(&["add", "."]).status.success());
    assert!(
        repo.git(&["commit", "-q", "-m", "add beta needle"])
            .status
            .success()
    );
    assert!(repo.git(&["tag", "v0.1.0-xplat"]).status.success());

    let rb = repo.zgit(&["--rebuild-index"]);
    assert!(
        rb.status.success(),
        "--rebuild-index failed on this platform: {}",
        String::from_utf8_lossy(&rb.stderr)
    );
    assert!(
        repo.cache.join("zgit.key").is_file(),
        "zgit.key must be generated"
    );

    let nested = repo.root.join("sub").join("nested");
    fs::create_dir_all(&nested).unwrap();
    let nested_file = nested.join("deep.rs");
    fs::write(&nested_file, "pub fn gamma_xplat_deep() {}\n").unwrap();
    assert!(repo.git(&["add", "."]).status.success());
    assert!(
        repo.git(&["commit", "-q", "-m", "add nested file"])
            .status
            .success()
    );

    // Second force `--rebuild-index` while `.zgidx` already exists verifies Windows mmap-drop before rename:
    let rb2 = repo.zgit(&["--rebuild-index"]);
    assert!(
        rb2.status.success(),
        "second --rebuild-index failed: {}",
        String::from_utf8_lossy(&rb2.stderr)
    );

    let abs_file = fs::canonicalize(&nested_file).unwrap_or_else(|_| nested_file.clone());
    let abs_str = abs_file.to_string_lossy().into_owned();

    for q in [
        &["log", "--oneline", "-S", "beta_xplat_needle"][..],
        &["log", "--oneline", "-S", "gamma_xplat_deep", "--", &abs_str][..],
        &["log", "--oneline", "-S", "nonexistent_xplat_symbol_000"][..],
        &["log", "--oneline", "-G", "alpha_xplat_[a-z]+"][..],
        &["log", "--oneline", "-G", "[unclosed_xplat_regex"][..],
        &["diff", "-G", "alpha_xplat_[a-z]+", "HEAD~2", "HEAD"][..],
        &["rev-list", "--count", "HEAD"][..],
        &["branch", "--show-current"][..],
        &["symbolic-ref", "HEAD"][..],
        &["rev-parse", "--is-inside-work-tree"][..],
        &["rev-parse", "--show-toplevel"][..],
        &["rev-parse", "--show-prefix"][..],
        &["-C", "sub/nested", "rev-parse", "--show-toplevel"][..],
        &["-C", "sub/nested", "rev-parse", "--show-prefix"][..],
        &["rev-parse", "HEAD"][..],
        &["cat-file", "-e", "HEAD"][..],
        &["cat-file", "-t", "HEAD"][..],
        &["cat-file", "-s", "HEAD"][..],
        &["cat-file", "-p", "HEAD:mod_a.rs"][..],
        &["ls-tree", "HEAD"][..],
        &["merge-base", "HEAD~1", "HEAD"][..],
        &["tag", "--contains", "HEAD~1"][..],
        &["status", "--porcelain"][..],
    ] {
        repo.assert_parity(q);
    }

    for q in [
        &["log", "--oneline", "-G", "nonexistent_xplat_[0-9]+_zz99"][..],
        &[
            "log",
            "--oneline",
            "-G",
            "alpha_xplat_[a-z]+",
            "--",
            "mod_a.rs",
        ][..],
        &[
            "diff",
            "-G",
            "nonexistent_xplat_[0-9]+_zz99",
            "HEAD~2",
            "HEAD",
        ][..],
    ] {
        let route_file = repo.base.join("last_route.txt");
        let _ = fs::remove_file(&route_file);
        let z = Command::new(zgit_bin())
            .args(q)
            .current_dir(&repo.root)
            .env("ZGIT_GIT_BIN", &repo.git_bin)
            .env("ZGIT_CACHE_DIR", &repo.cache)
            .env("ZGIT_REPORT_ROUTE_FILE", &route_file)
            .stdin(Stdio::null())
            .output()
            .expect("spawn zgit with route file");
        assert!(z.status.success(), "accelerated query failed: {q:?}");
        let route = fs::read_to_string(&route_file).unwrap_or_default();
        assert!(
            route.starts_with("accelerated-"),
            "expected accelerated route on all platforms (including Windows) for {q:?}, got {route:?}"
        );
    }

    // Verify Git-for-Windows system default `diff.astextplain.textconv=astextplain` keeps
    // `ZGITIDX1` acceleration active on repos without `.doc/.docx/.dot/.pdf/.rtf` files:
    {
        let route_file = repo.base.join("astextplain_route.txt");
        let _ = fs::remove_file(&route_file);
        let z = Command::new(zgit_bin())
            .args([
                "-c",
                "diff.astextplain.textconv=astextplain",
                "log",
                "--oneline",
                "-G",
                "nonexistent_xplat_[0-9]+_zz99",
            ])
            .current_dir(&repo.root)
            .env("ZGIT_GIT_BIN", &repo.git_bin)
            .env("ZGIT_CACHE_DIR", &repo.cache)
            .env("ZGIT_REPORT_ROUTE_FILE", &route_file)
            .stdin(Stdio::null())
            .output()
            .expect("spawn zgit with astextplain config");
        assert!(z.status.success());
        let route = fs::read_to_string(&route_file).unwrap_or_default();
        assert!(
            route.starts_with("accelerated-"),
            "diff.astextplain.textconv=astextplain must stay accelerated when no astextplain files exist, got {route:?}"
        );

        let pdf_repo = XplatRepo::new("astextplain_pdf");
        fs::write(pdf_repo.root.join("manual.pdf"), b"%PDF-1.4 sample\n").unwrap();
        assert!(pdf_repo.git(&["add", "."]).status.success());
        assert!(
            pdf_repo
                .git(&["commit", "-q", "-m", "add pdf"])
                .status
                .success()
        );
        assert!(pdf_repo.zgit(&["--rebuild-index"]).status.success());
        let pdf_route_file = pdf_repo.base.join("pdf_route.txt");
        let zp = Command::new(zgit_bin())
            .args([
                "-c",
                "diff.astextplain.textconv=astextplain",
                "log",
                "--oneline",
                "-S",
                "nonexistent_pdf_token_999",
            ])
            .current_dir(&pdf_repo.root)
            .env("ZGIT_GIT_BIN", &pdf_repo.git_bin)
            .env("ZGIT_CACHE_DIR", &pdf_repo.cache)
            .env("ZGIT_REPORT_ROUTE_FILE", &pdf_route_file)
            .stdin(Stdio::null())
            .output()
            .expect("spawn zgit on pdf repo");
        assert!(zp.status.success());
        let pdf_route = fs::read_to_string(&pdf_route_file).unwrap_or_default();
        assert!(
            pdf_route.starts_with("guarded-passthrough"),
            "repo with .pdf must fall back under diff.astextplain.textconv=astextplain, got {pdf_route:?}"
        );
    }

    // Two-copy `git` shim loop prevention + `--audit-agents --fix` across Linux, macOS, & Windows:
    let git_name = if cfg!(windows) { "git.exe" } else { "git" };
    let shim_a = repo.base.join("shim_a");
    let shim_b = repo.base.join("shim_b");
    fs::create_dir_all(&shim_a).unwrap();
    fs::create_dir_all(&shim_b).unwrap();
    fs::copy(zgit_bin(), shim_b.join(git_name)).unwrap();
    let fix_out = Command::new(zgit_bin())
        .args(["--audit-agents", "--fix"])
        .env("ZGIT_INSTALL_DIR", &shim_a)
        .env("ZGIT_GIT_BIN", find_stock_git())
        .env("ZGIT_CACHE_DIR", &repo.cache)
        .output()
        .unwrap();
    assert!(
        fix_out.status.success(),
        "--audit-agents --fix failed: {}",
        String::from_utf8_lossy(&fix_out.stderr)
    );
    let orig_path = env::var_os("PATH").unwrap_or_default();
    let mut path_entries = vec![shim_a.clone(), shim_b.clone()];
    if let Some(stock_parent) = find_stock_git().parent() {
        path_entries.push(stock_parent.to_path_buf());
    }
    path_entries.extend(env::split_paths(&orig_path));
    let loop_path = env::join_paths(path_entries).unwrap();
    let loop_out = Command::new(shim_a.join(git_name))
        .args(["rev-parse", "HEAD"])
        .current_dir(&repo.root)
        .env("PATH", &loop_path)
        .env("ZGIT_CACHE_DIR", &repo.cache)
        .env_remove("ZGIT_GIT_BIN")
        .env_remove("ZGIT_SEEN_BINS")
        .output()
        .unwrap();
    assert!(
        loop_out.status.success(),
        "two-copy git shim loop failed: {}",
        String::from_utf8_lossy(&loop_out.stderr)
    );
    assert_eq!(loop_out.stdout, repo.git(&["rev-parse", "HEAD"]).stdout);

    assert!(
        repo.zgit(&["--verify", "log", "--oneline", "-S", "beta_xplat_needle"])
            .status
            .success()
    );
    assert!(
        repo.zgit(&["--cache", "--status", "--json"])
            .status
            .success()
    );
    assert!(repo.zgit(&["--stats", "--enable"]).status.success());
    repo.assert_parity(&["log", "--oneline", "-S", "nonexistent_xplat_symbol_000"]);
    let _ = repo.zgit(&["log", "-1", "--grep-reflog", "--SECRET_LONG_TOKEN_XPLAT"]);
    let _ = repo.zgit(&["--unknown-secret-flag-xplat", "status"]);
    let stats_raw = fs::read(repo.cache.join("stats.bin")).unwrap();
    let stats_json =
        String::from_utf8_lossy(&repo.zgit(&["--stats", "--json"]).stdout).into_owned();
    for forbidden in [
        "SECRET_LONG_TOKEN_XPLAT",
        "unknown-secret-flag-xplat",
        "zgit-xplat-e2e",
    ] {
        assert!(
            !stats_json.contains(forbidden),
            "stats json leaked {forbidden}: {stats_json}"
        );
        assert!(
            !stats_raw
                .windows(forbidden.len())
                .any(|w| w == forbidden.as_bytes()),
            "stats.bin leaked {forbidden}"
        );
    }
    assert!(repo.zgit(&["--stats", "--disable"]).status.success());
}

#[test]
fn crlf_gitattributes_filters_and_encoding_parity() {
    let repo = XplatRepo::new("crlf-attrs");
    assert!(
        repo.git(&["config", "filter.lfs.clean", "tr A-Z a-z"])
            .status
            .success()
    );
    assert!(
        repo.git(&["config", "filter.lfs.smudge", "tr a-z A-Z"])
            .status
            .success()
    );
    assert!(
        repo.git(&[
            "config",
            "diff.up.textconv",
            "sh -c 'tr a-z A-Z < \"$1\"' --"
        ])
        .status
        .success()
    );

    // Commit 1 (before .gitattributes): raw CRLF, LF script, raw UTF-16LE bytes, and raw filter files.
    fs::write(
        repo.root.join("raw_crlf.txt"),
        b"alpha_crlf_one\r\nbeta_crlf_two\r\n",
    )
    .unwrap();
    fs::write(
        repo.root.join("script.cmd"),
        b"@echo off\nrem lf_before_attr_token\n",
    )
    .unwrap();
    let mut raw_u16 = Vec::new();
    for u in "legacy_u16_raw_token\n".encode_utf16() {
        raw_u16.extend_from_slice(&u.to_le_bytes());
    }
    fs::write(repo.root.join("legacy.u16"), &raw_u16).unwrap();
    fs::write(repo.root.join("conv.up"), b"lower_only_secret_tok\n").unwrap();
    assert!(repo.git(&["add", "."]).status.success());
    assert!(
        repo.git(&["commit", "-q", "-m", "c1 raw pre-attr blobs"])
            .status
            .success()
    );
    assert!(repo.git(&["tag", "v1"]).status.success());

    // Commit 2: enable * text=auto, eol=crlf, ident, export-subst, filter=lfs, textconv, UTF-16LE-BOM + UTF-16LE.
    fs::write(
        repo.root.join(".gitattributes"),
        b"* text=auto\n*.cmd text eol=crlf\n*.id ident\n*.sub export-subst\n*.lfs filter=lfs\n*.up diff=up\n*.u16 text working-tree-encoding=UTF-16LE-BOM\n*.u16le text working-tree-encoding=UTF-16LE\n",
    )
    .unwrap();
    fs::write(
        repo.root.join("norm.txt"),
        b"norm_needle_xyz\r\nsecond_line\r\n",
    )
    .unwrap();
    fs::write(repo.root.join("ver.id"), b"hdr $Id$ ident_tok_123\n").unwrap();
    fs::write(
        repo.root.join("ver.sub"),
        b"sub $Format:%H$ subst_tok_456\n",
    )
    .unwrap();
    fs::write(repo.root.join("obj.lfs"), b"MIXED_Lfs_Pointer_888\n").unwrap();
    let mut bom_u16 = vec![0xFF, 0xFE];
    for u in "utf16_clean_needle_777\n".encode_utf16() {
        bom_u16.extend_from_slice(&u.to_le_bytes());
    }
    fs::write(repo.root.join("clean.u16"), &bom_u16).unwrap();
    let mut nobom_u16 = Vec::new();
    for u in "utf16_nobom_needle_999\n".encode_utf16() {
        nobom_u16.extend_from_slice(&u.to_le_bytes());
    }
    fs::write(repo.root.join("nobom.u16le"), &nobom_u16).unwrap();
    let add_c2 = repo.git(&["add", "."]);
    assert!(
        add_c2.status.success(),
        "git add c2 failed: {}",
        String::from_utf8_lossy(&add_c2.stderr)
    );
    assert!(
        repo.git(&[
            "commit",
            "-q",
            "-m",
            "c2 add gitattributes and encoded files"
        ])
        .status
        .success()
    );
    assert!(repo.git(&["tag", "v2"]).status.success());

    for idx in 0..5 {
        fs::write(
            repo.root.join(format!("pad_{idx}.txt")),
            format!("pad_line_{idx}\n"),
        )
        .unwrap();
        assert!(repo.git(&["add", "."]).status.success());
        assert!(
            repo.git(&["commit", "-q", "-m", &format!("pad {idx}")])
                .status
                .success()
        );
    }
    fs::write(
        repo.root.join("raw_crlf.txt"),
        b"alpha_crlf_one\r\nbeta_crlf_two\r\ngamma_added_three\r\n",
    )
    .unwrap();
    assert!(repo.git(&["add", "."]).status.success());
    assert!(
        repo.git(&["commit", "-q", "-m", "c3 renormalize crlf"])
            .status
            .success()
    );
    assert!(repo.git(&["tag", "v3"]).status.success());

    // Leave dirty working-tree CRLF + UTF-16LE + smudge changes to stress working-tree checks too.
    fs::write(repo.root.join("obj.lfs"), b"DIRTY_WT_SMUDGE_LINE\r\n").unwrap();

    assert!(repo.zgit(&["--rebuild-index"]).status.success());

    let queries: &[&[&str]] = &[
        &["status", "--porcelain"],
        &["diff", "--numstat"],
        &["rev-parse", "HEAD"],
        &["rev-parse", "HEAD:clean.u16"],
        &["cat-file", "-t", "HEAD:raw_crlf.txt"],
        &["cat-file", "-s", "HEAD:clean.u16"],
        &["cat-file", "-p", "HEAD:raw_crlf.txt"],
        &["cat-file", "blob", "HEAD:clean.u16"],
        &["cat-file", "--filters", "HEAD:clean.u16"],
        &["cat-file", "--filters", "HEAD:nobom.u16le"],
        &["cat-file", "--textconv", "HEAD:conv.up"],
        &["show", "HEAD:raw_crlf.txt"],
        &["show", "v1:script.cmd"],
        &["show", "HEAD:ver.id"],
        &["show", "HEAD:ver.sub"],
        &["show", "HEAD:clean.u16"],
        &["show", "HEAD:nobom.u16le"],
        &["show", "v1:legacy.u16"],
        &["show", "HEAD:obj.lfs"],
        &["log", "--oneline", "-S", "alpha_crlf_one"],
        &["log", "--oneline", "-S", "\r"],
        &["log", "--oneline", "-G", "\r$"],
        &["log", "--oneline", "-S", "ident_tok_123"],
        &["log", "--oneline", "-S", "subst_tok_456"],
        &["log", "--oneline", "-S", "utf16_clean_needle_777"],
        &["log", "--oneline", "-S", "utf16_nobom_needle_999"],
        &["log", "--oneline", "-S", "legacy_u16_raw_token"],
        &["log", "--oneline", "-S", "mixed_lfs_pointer_888"],
        &["log", "--oneline", "-S", "MIXED_Lfs_Pointer_888"],
        &["log", "--oneline", "-S", "LOWER_ONLY_SECRET_TOK"],
        &[
            "log",
            "--oneline",
            "--no-textconv",
            "-S",
            "LOWER_ONLY_SECRET_TOK",
        ],
        &["log", "-p", "-S", "gamma_added_three"],
        &["diff", "-S", "gamma_added_three", "v1", "v3"],
        &["diff", "-S", "LOWER_ONLY_SECRET_TOK", "v1", "v3"],
        &["grep", "alpha_crlf_one", "v1", "v2", "v3"],
        &["grep", "utf16_clean_needle_777", "v1", "v2", "v3"],
        &["grep", "mixed_lfs_pointer_888", "v1", "v2", "v3"],
        &[
            "grep",
            "--textconv",
            "LOWER_ONLY_SECRET_TOK",
            "v1",
            "v2",
            "v3",
        ],
        &["blame", "HEAD", "--", "raw_crlf.txt"],
        &["blame", "HEAD", "--", "ver.id"],
        &["blame", "HEAD", "--", "clean.u16"],
        &["blame", "HEAD", "--", "conv.up"],
        &["blame", "--textconv", "HEAD", "--", "conv.up"],
    ];

    for prefix in [
        &[][..],
        &["-c", "core.autocrlf=true"][..],
        &["-c", "core.autocrlf=input"][..],
        &["-c", "core.eol=crlf"][..],
    ] {
        for q in queries {
            let mut full = Vec::with_capacity(prefix.len() + q.len());
            full.extend_from_slice(prefix);
            full.extend_from_slice(q);
            repo.assert_parity(&full);
        }
    }
}

#[test]
fn cross_platform_poteto_worktrees_live_index_replace_and_plumbing() {
    let repo = XplatRepo::new("poteto-xplat");
    for i in 0..75u32 {
        let p = repo.root.join("src").join(format!("m_{}.rs", i % 6));
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(
            &p,
            format!(
                "pub fn xplat_fn_{i}() {{ let _ = \"xplat_shared_tok_{}\"; }}\n",
                i % 10
            )
            .as_bytes(),
        )
        .unwrap();
        assert!(repo.git(&["add", "-A"]).status.success());
        assert!(
            repo.git(&["commit", "-q", "-m", &format!("c{i}")])
                .status
                .success()
        );
    }

    // Build initial index, then hold an active `memmap2::Mmap` open on `.zgidx` while forcing
    // `--rebuild-index` + new commits — proving Windows live-mapped `.retire.` replacement works!
    assert!(repo.zgit(&["--rebuild-index"]).status.success());
    let zgidx_file = {
        let mut found = None;
        let mut stack = vec![repo.cache.clone()];
        while let Some(d) = stack.pop() {
            if let Ok(rd) = fs::read_dir(d) {
                for ent in rd.flatten() {
                    let p = ent.path();
                    if p.is_dir() {
                        stack.push(p);
                    } else if p.extension().is_some_and(|x| x == "zgidx") {
                        found = Some(p);
                        break;
                    }
                }
            }
        }
        found.expect("zgidx built")
    };
    let held_f = fs::File::open(&zgidx_file).unwrap();
    let _held_mmap = unsafe { memmap2::Mmap::map(&held_f) }.unwrap();
    assert!(
        repo.zgit(&["--rebuild-index"]).status.success(),
        "rebuilding .zgidx while another agent holds an active Mmap must succeed on all OSes"
    );
    repo.assert_parity(&["log", "--oneline", "-S", "xplat_shared_tok_3"]);
    repo.assert_parity(&["log", "--oneline", "@", "-S", "xplat_shared_tok_7"]);
    repo.assert_parity(&["rev-list", "--count", "@"]);

    // Linked worktree + relative `rev-parse --git-dir` / `--git-common-dir` from subdirectory
    let wt = repo.base.join("wt_agent");
    assert!(
        repo.git(&[
            "worktree",
            "add",
            "-q",
            "-b",
            "agent/xplat",
            wt.to_str().unwrap(),
        ])
        .status
        .success()
    );
    fs::write(wt.join("agent.rs"), b"pub fn xplat_wt_only_tok() {}\n").unwrap();
    assert!(
        Command::new(&repo.git_bin)
            .args(["add", "-A"])
            .current_dir(&wt)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new(&repo.git_bin)
            .args(["commit", "-q", "-m", "wt1"])
            .current_dir(&wt)
            .status()
            .unwrap()
            .success()
    );

    for sub in [&repo.root, &repo.root.join("src"), &wt, &wt.join("src")] {
        for flag in [
            "--git-dir",
            "--git-common-dir",
            "--show-toplevel",
            "--show-prefix",
        ] {
            let g = Command::new(&repo.git_bin)
                .args(["rev-parse", flag])
                .current_dir(sub)
                .stdin(Stdio::null())
                .output()
                .unwrap();
            let z = Command::new(zgit_bin())
                .args(["rev-parse", flag])
                .current_dir(sub)
                .env("ZGIT_GIT_BIN", &repo.git_bin)
                .env("ZGIT_CACHE_DIR", &repo.cache)
                .stdin(Stdio::null())
                .output()
                .unwrap();
            assert_eq!(g.status.code(), z.status.code());
            assert_eq!(
                g.stdout,
                z.stdout,
                "mismatch in {} for {flag}",
                sub.display()
            );
        }
    }

    // Dangling ref -> `show-ref --verify` must fail closed (exit 128)
    let bad_ref = repo.root.join(".git/refs/heads/missing-obj");
    fs::write(&bad_ref, b"1111111111111111111111111111111111111111\n").unwrap();
    repo.assert_parity(&["show-ref", "--verify", "refs/heads/missing-obj"]);
    let _ = fs::remove_file(&bad_ref);

    // `-C ""` and `-C <file>` + v0.1.3 symmetric-diff / diff-names / implicit-HEAD blame + ABBA `--bench --json`
    repo.assert_parity(&["-C", "", "rev-parse", "HEAD"]);
    repo.assert_parity(&["-C", "src/m_0.rs", "rev-parse", "HEAD"]);
    repo.assert_parity(&["rev-list", "--left-right", "--count", "HEAD~2...HEAD"]);
    repo.assert_parity(&["diff", "--name-status", "HEAD~2..HEAD"]);
    repo.assert_parity(&["blame", "-L", "1,1", "src/m_0.rs"]);
    let bench = repo.zgit(&["--bench", "--json", "--min-speedup", "0.01"]);
    assert!(bench.status.success());
    assert!(String::from_utf8_lossy(&bench.stdout).contains("\"protocol\":\"ABBAx3\""));
}
