//! Cross-platform integration and differential parity suite (Linux, macOS, and Windows).
//! Runs on every target OS without Unix-only assumptions and never touches `/tmp`.

use std::{
    env, fs,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
};

fn zgit_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_zgit"))
}

fn find_stock_git() -> PathBuf {
    #[cfg(target_os = "macos")]
    for cand in ["/opt/homebrew/bin/git", "/usr/local/bin/git", "/usr/bin/git"] {
        let p = PathBuf::from(cand);
        if p.is_file() {
            return p;
        }
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    for cand in ["/usr/bin/git", "/opt/homebrew/bin/git", "/usr/local/bin/git"] {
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
        let s = Self { base, root, cache, git_bin: find_stock_git() };
        s.git_ok(&["init", "-q", "-b", "main"]);
        s.git_ok(&["config", "user.name", "ZenGit Xplat"]);
        s.git_ok(&["config", "user.email", "xplat@zengit.dev"]);
        s.git_ok(&["config", "commit.gpgsign", "false"]);
        s
    }

    fn git(&self, args: &[&str]) -> Output {
        Command::new(&self.git_bin)
            .args(args)
            .current_dir(&self.root)
            .env("GIT_PAGER", "cat")
            .stdin(Stdio::null())
            .output()
            .expect("spawn stock git")
    }

    fn git_ok(&self, args: &[&str]) {
        let out = self.git(args);
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    fn git_stdout(&self, args: &[&str]) -> String {
        String::from_utf8(self.git(args).stdout).unwrap().trim().to_string()
    }

    fn zgit(&self, args: &[&str]) -> Output {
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

    fn zgit_ok(&self, args: &[&str]) -> Output {
        let out = self.zgit(args);
        assert!(
            out.status.success(),
            "zgit {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        out
    }

    fn write(&self, rel: &str, content: &[u8]) {
        let p = self.root.join(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(p, content).unwrap();
    }

    fn commit_all(&self, msg: &str) {
        self.git_ok(&["add", "-A"]);
        self.git_ok(&["commit", "-q", "-m", msg]);
    }

    fn commit_dated(&self, msg: &str, date: &str) {
        let out = Command::new(&self.git_bin)
            .args(["commit", "-q", "-m", msg])
            .current_dir(&self.root)
            .env("GIT_AUTHOR_DATE", date)
            .env("GIT_COMMITTER_DATE", date)
            .env("GIT_PAGER", "cat")
            .stdin(Stdio::null())
            .output()
            .expect("spawn stock git commit");
        assert!(
            out.status.success(),
            "commit_dated({msg}) failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    fn assert_parity(&self, args: &[&str]) {
        self.assert_parity_in(&self.root, args);
    }

    /// Byte-exact parity for `args` run in `cwd` (which need not be `self.root`).
    fn assert_parity_in(&self, cwd: &Path, args: &[&str]) {
        let g = Command::new(&self.git_bin)
            .args(args)
            .current_dir(cwd)
            .env("GIT_PAGER", "cat")
            .stdin(Stdio::null())
            .output()
            .expect("spawn stock git");
        let z = Command::new(zgit_bin())
            .args(args)
            .current_dir(cwd)
            .env("ZGIT_GIT_BIN", &self.git_bin)
            .env("ZGIT_CACHE_DIR", &self.cache)
            .env_remove("ZGIT_DEPTH")
            .env("GIT_PAGER", "cat")
            .stdin(Stdio::null())
            .output()
            .expect("spawn zgit");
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

    fn assert_route_prefix(&self, args: &[&str], prefix: &str) {
        let rf = self.base.join("last_route.txt");
        let _ = fs::remove_file(&rf);
        let z = Command::new(zgit_bin())
            .args(args)
            .current_dir(&self.root)
            .env("ZGIT_GIT_BIN", &self.git_bin)
            .env("ZGIT_CACHE_DIR", &self.cache)
            .env("ZGIT_REPORT_ROUTE_FILE", &rf)
            .stdin(Stdio::null())
            .output()
            .expect("spawn zgit with route file");
        assert!(z.status.success(), "route query failed: {args:?}");
        let route = fs::read_to_string(&rf).unwrap_or_default();
        assert!(route.starts_with(prefix), "expected {prefix:?} for {args:?}, got {route:?}");
    }
}

fn utf16le_bytes(text: &str, with_bom: bool) -> Vec<u8> {
    let mut out = if with_bom { vec![0xFF, 0xFE] } else { Vec::new() };
    for u in text.encode_utf16() {
        out.extend_from_slice(&u.to_le_bytes());
    }
    out
}

#[test]
fn cross_platform_end_to_end_index_shortcuts_and_caches() {
    let repo = XplatRepo::new("e2e");
    repo.write("mod_a.rs", b"pub fn alpha_xplat_symbol() -> u32 { 42 }\n");
    repo.commit_all("initial commit");

    repo.write(
        "mod_a.rs",
        b"pub fn alpha_xplat_symbol() -> u32 { 99 }\npub fn beta_xplat_needle() {}\n",
    );
    repo.commit_all("add beta needle");
    repo.git_ok(&["tag", "v0.1.0-xplat"]);

    repo.zgit_ok(&["--rebuild-index"]);
    assert!(repo.cache.join("zgit.key").is_file(), "zgit.key must be generated");

    repo.write("sub/nested/deep.rs", b"pub fn gamma_xplat_deep() {}\n");
    repo.commit_all("add nested file");
    let nested_file = repo.root.join("sub").join("nested").join("deep.rs");

    // Second `--rebuild-index` while `.zgidx` exists verifies Windows mmap-drop before rename.
    repo.zgit_ok(&["--rebuild-index"]);

    let abs_file = fs::canonicalize(&nested_file).unwrap_or(nested_file);
    let abs_str = abs_file.to_string_lossy().into_owned();

    for q in [
        &["log", "--oneline", "-S", "beta_xplat_needle"][..],
        &["log", "--oneline", "-S", "gamma_xplat_deep", "--", &abs_str],
        &["log", "--oneline", "-S", "nonexistent_xplat_symbol_000"],
        &["log", "--oneline", "-G", "alpha_xplat_[a-z]+"],
        &["log", "--oneline", "-G", "[unclosed_xplat_regex"],
        &["diff", "-G", "alpha_xplat_[a-z]+", "HEAD~2", "HEAD"],
        &["rev-list", "--count", "HEAD"],
        &["branch", "--show-current"],
        &["symbolic-ref", "HEAD"],
        &["rev-parse", "--is-inside-work-tree"],
        &["rev-parse", "--show-toplevel"],
        &["rev-parse", "--show-prefix"],
        &["-C", "sub/nested", "rev-parse", "--show-toplevel"],
        &["-C", "sub/nested", "rev-parse", "--show-prefix"],
        &["rev-parse", "HEAD"],
        &["cat-file", "-e", "HEAD"],
        &["cat-file", "-t", "HEAD"],
        &["cat-file", "-s", "HEAD"],
        &["cat-file", "-p", "HEAD:mod_a.rs"],
        &["ls-tree", "HEAD"],
        &["merge-base", "HEAD~1", "HEAD"],
        &["tag", "--contains", "HEAD~1"],
        &["status", "--porcelain"],
    ] {
        repo.assert_parity(q);
    }

    for q in [
        &["log", "--oneline", "-G", "nonexistent_xplat_[0-9]+_zz99"][..],
        &["log", "--oneline", "-G", "alpha_xplat_[a-z]+", "--", "mod_a.rs"],
        &["diff", "-G", "nonexistent_xplat_[0-9]+_zz99", "HEAD~2", "HEAD"],
        &[
            "-c",
            "diff.astextplain.textconv=astextplain",
            "log",
            "--oneline",
            "-G",
            "nonexistent_xplat_[0-9]+_zz99",
        ],
    ] {
        repo.assert_route_prefix(q, "accelerated-");
    }

    let pdf_repo = XplatRepo::new("astextplain_pdf");
    pdf_repo.write("manual.pdf", b"%PDF-1.4 sample\n");
    pdf_repo.commit_all("add pdf");
    pdf_repo.zgit_ok(&["--rebuild-index"]);
    pdf_repo.assert_route_prefix(
        &[
            "-c",
            "diff.astextplain.textconv=astextplain",
            "log",
            "--oneline",
            "-S",
            "nonexistent_pdf_token_999",
        ],
        "guarded-passthrough",
    );

    let git_name = if cfg!(windows) { "git.exe" } else { "git" };
    let (shim_a, shim_b) = (repo.base.join("shim_a"), repo.base.join("shim_b"));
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
    let mut path_entries = vec![shim_a.clone(), shim_b];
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

    repo.zgit_ok(&["--verify", "log", "--oneline", "-S", "beta_xplat_needle"]);
    repo.zgit_ok(&["--cache", "--status", "--json"]);
    repo.zgit_ok(&["--stats", "--enable"]);
    repo.assert_parity(&["log", "--oneline", "-S", "nonexistent_xplat_symbol_000"]);
    let _ = repo.zgit(&["log", "-1", "--grep-reflog", "--SECRET_LONG_TOKEN_XPLAT"]);
    let _ = repo.zgit(&["--unknown-secret-flag-xplat", "status"]);
    let stats_raw = fs::read(repo.cache.join("stats.bin")).unwrap();
    let stats_json =
        String::from_utf8_lossy(&repo.zgit(&["--stats", "--json"]).stdout).into_owned();
    for forbidden in ["SECRET_LONG_TOKEN_XPLAT", "unknown-secret-flag-xplat", "zgit-xplat-e2e"] {
        assert!(!stats_json.contains(forbidden), "stats json leaked {forbidden}: {stats_json}");
        assert!(
            !stats_raw.windows(forbidden.len()).any(|w| w == forbidden.as_bytes()),
            "stats.bin leaked {forbidden}"
        );
    }
    repo.zgit_ok(&["--stats", "--disable"]);
}

#[test]
fn crlf_gitattributes_filters_and_encoding_parity() {
    let repo = XplatRepo::new("crlf-attrs");
    repo.git_ok(&["config", "filter.lfs.clean", "tr A-Z a-z"]);
    repo.git_ok(&["config", "filter.lfs.smudge", "tr a-z A-Z"]);
    repo.git_ok(&["config", "diff.up.textconv", "sh -c 'tr a-z A-Z < \"$1\"' --"]);

    repo.write("raw_crlf.txt", b"alpha_crlf_one\r\nbeta_crlf_two\r\n");
    repo.write("script.cmd", b"@echo off\nrem lf_before_attr_token\n");
    repo.write("legacy.u16", &utf16le_bytes("legacy_u16_raw_token\n", false));
    repo.write("conv.up", b"lower_only_secret_tok\n");
    repo.commit_all("c1 raw pre-attr blobs");
    repo.git_ok(&["tag", "v1"]);

    repo.write(
        ".gitattributes",
        b"* text=auto\n*.cmd text eol=crlf\n*.id ident\n*.sub export-subst\n*.lfs filter=lfs\n*.up diff=up\n*.u16 text working-tree-encoding=UTF-16LE-BOM\n*.u16le text working-tree-encoding=UTF-16LE\n",
    );
    repo.write("norm.txt", b"norm_needle_xyz\r\nsecond_line\r\n");
    repo.write("ver.id", b"hdr $Id$ ident_tok_123\n");
    repo.write("ver.sub", b"sub $Format:%H$ subst_tok_456\n");
    repo.write("obj.lfs", b"MIXED_Lfs_Pointer_888\n");
    repo.write("clean.u16", &utf16le_bytes("utf16_clean_needle_777\n", true));
    repo.write("nobom.u16le", &utf16le_bytes("utf16_nobom_needle_999\n", false));
    repo.commit_all("c2 add gitattributes and encoded files");
    repo.git_ok(&["tag", "v2"]);

    for idx in 0..5 {
        repo.write(&format!("pad_{idx}.txt"), format!("pad_line_{idx}\n").as_bytes());
        repo.commit_all(&format!("pad {idx}"));
    }
    repo.write("raw_crlf.txt", b"alpha_crlf_one\r\nbeta_crlf_two\r\ngamma_added_three\r\n");
    repo.commit_all("c3 renormalize crlf");
    repo.git_ok(&["tag", "v3"]);

    repo.write("obj.lfs", b"DIRTY_WT_SMUDGE_LINE\r\n");
    repo.zgit_ok(&["--rebuild-index"]);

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
        &["log", "--oneline", "--no-textconv", "-S", "LOWER_ONLY_SECRET_TOK"],
        &["log", "-p", "-S", "gamma_added_three"],
        &["diff", "-S", "gamma_added_three", "v1", "v3"],
        &["diff", "-S", "LOWER_ONLY_SECRET_TOK", "v1", "v3"],
        &["grep", "alpha_crlf_one", "v1", "v2", "v3"],
        &["grep", "utf16_clean_needle_777", "v1", "v2", "v3"],
        &["grep", "mixed_lfs_pointer_888", "v1", "v2", "v3"],
        &["grep", "--textconv", "LOWER_ONLY_SECRET_TOK", "v1", "v2", "v3"],
        &["blame", "HEAD", "--", "raw_crlf.txt"],
        &["blame", "HEAD", "--", "ver.id"],
        &["blame", "HEAD", "--", "clean.u16"],
        &["blame", "HEAD", "--", "conv.up"],
        &["blame", "--textconv", "HEAD", "--", "conv.up"],
    ];

    for prefix in [
        &[][..],
        &["-c", "core.autocrlf=true"],
        &["-c", "core.autocrlf=input"],
        &["-c", "core.eol=crlf"],
    ] {
        for q in queries {
            let mut full = Vec::with_capacity(prefix.len() + q.len());
            full.extend_from_slice(prefix);
            full.extend_from_slice(q);
            repo.assert_parity(&full);
        }
    }
}

fn find_zgidx(dir: &Path) -> Option<PathBuf> {
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        if let Ok(rd) = fs::read_dir(d) {
            for ent in rd.flatten() {
                let p = ent.path();
                if p.is_dir() {
                    stack.push(p);
                } else if p.extension().is_some_and(|x| x == "zgidx") {
                    return Some(p);
                }
            }
        }
    }
    None
}

#[test]
fn cross_platform_worktrees_live_index_replace_and_plumbing() {
    let repo = XplatRepo::new("worktrees-xplat");
    for i in 0..75u32 {
        repo.write(
            &format!("src/m_{}.rs", i % 6),
            format!("pub fn xplat_fn_{i}() {{ let _ = \"xplat_shared_tok_{}\"; }}\n", i % 10)
                .as_bytes(),
        );
        repo.commit_all(&format!("c{i}"));
    }

    // Hold an active `memmap2::Mmap` open on `.zgidx` while forcing `--rebuild-index` (Windows `.retire.` check).
    repo.zgit_ok(&["--rebuild-index"]);
    let zgidx_file = find_zgidx(&repo.cache).expect("zgidx built");
    let held_f = fs::File::open(&zgidx_file).unwrap();
    let _held_mmap = unsafe { memmap2::Mmap::map(&held_f) }.unwrap();
    repo.zgit_ok(&["--rebuild-index"]);
    repo.assert_parity(&["log", "--oneline", "-S", "xplat_shared_tok_3"]);
    repo.assert_parity(&["log", "--oneline", "@", "-S", "xplat_shared_tok_7"]);
    repo.assert_parity(&["rev-list", "--count", "@"]);

    let wt = repo.base.join("wt_agent");
    repo.git_ok(&["worktree", "add", "-q", "-b", "agent/xplat", wt.to_str().unwrap()]);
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
        for flag in ["--git-dir", "--git-common-dir", "--show-toplevel", "--show-prefix"] {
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
            assert_eq!(g.stdout, z.stdout, "mismatch in {} for {flag}", sub.display());
        }
    }

    let bad_ref = repo.root.join(".git/refs/heads/missing-obj");
    fs::write(&bad_ref, b"1111111111111111111111111111111111111111\n").unwrap();
    repo.assert_parity(&["show-ref", "--verify", "refs/heads/missing-obj"]);
    let _ = fs::remove_file(&bad_ref);

    for q in [
        &["-C", "", "rev-parse", "HEAD"][..],
        &["-C", "src/m_0.rs", "rev-parse", "HEAD"],
        &["rev-list", "--left-right", "--count", "HEAD~2...HEAD"],
        &["diff", "--name-status", "HEAD~2..HEAD"],
        &["blame", "-L", "1,1", "src/m_0.rs"],
    ] {
        repo.assert_parity(q);
    }
    let bench = repo.zgit_ok(&["--bench", "--json", "--min-speedup", "0.01"]);
    assert!(String::from_utf8_lossy(&bench.stdout).contains("\"protocol\":\"ABBAx3\""));
}

/// Round 3 cross-platform regression suite: runs on Windows MSVC, macOS, and Linux.
///
/// Covers the P0 bare-`show` crashes (populated, unborn, and non-repo directories) and the Windows
/// `strip_win_verbatim` path over a relative `[include]` config file, a packed ODB (`repack -ad`)
/// and a `commit-graph` with changed paths.
#[test]
fn cross_platform_round3_show_unborn_and_packed_include_parity() {
    // 1. Bare `show` / `--no-pager show` in a populated repo, an unborn repo, and a non-repo dir.
    let repo = XplatRepo::new("r3-show");
    repo.write("f.txt", b"1\n2\n3\n4\n5\n");
    repo.commit_all("initial");
    repo.write("f.txt", b"1\n2\n3\n4\n5\nsix\n");
    repo.commit_all("second");

    let show_queries: &[&[&str]] = &[
        &["show"],
        &["--no-pager", "show"],
        &["show", "HEAD"],
        &["show", "-s", "HEAD"],
        &["--no-pager", "show", "-s", "--format=%H|%s", "HEAD"],
    ];
    for q in show_queries {
        repo.assert_parity(q);
    }

    // Unborn repository: stock `git` reports `fatal: ... does not have any commits yet` (rc=128).
    // A `SIGABRT` (rc=134) here is the P0 index-out-of-bounds regression.
    let unborn = repo.base.join("unborn");
    fs::create_dir_all(&unborn).unwrap();
    let u = Command::new(&repo.git_bin)
        .args(["init", "-q", "-b", "main"])
        .current_dir(&unborn)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(u.status.success(), "git init failed: {}", String::from_utf8_lossy(&u.stderr));
    for q in [&["show"][..], &["--no-pager", "show"], &["show", "-s", "HEAD"]] {
        repo.assert_parity_in(&unborn, q);
    }

    // Non-repository directory: stock `git` exits 128, never 134 (SIGABRT).
    let nonrepo = repo.base.join("not_a_repo");
    fs::create_dir_all(&nonrepo).unwrap();
    for q in [&["show"][..], &["--no-pager", "show"]] {
        repo.assert_parity_in(&nonrepo, q);
        assert_eq!(
            Command::new(&repo.git_bin)
                .args(q)
                .current_dir(&nonrepo)
                .stdin(Stdio::null())
                .output()
                .unwrap()
                .status
                .code(),
            Some(128),
            "stock git should exit 128 for {q:?} outside a repository"
        );
    }

    // 2. Relative `[include]` in `.git/config` + packed ODB + commit-graph with changed paths.
    //    This drives `query_git_config_list` through Windows `strip_win_verbatim` and then reads
    //    the packed objects and graph.
    let inc = XplatRepo::new("r3-include-packed");
    // `path` in `.git/config` resolves relative to `.git/`, so `../cfginc/extra.ini` is
    // `<repo>/cfginc/extra.ini`.
    fs::create_dir_all(inc.root.join("cfginc")).unwrap();
    fs::write(
        inc.root.join("cfginc").join("extra.ini"),
        b"[log]\n\tdecorate = no\n[core]\n\tabbrev = 12\n",
    )
    .unwrap();
    let mut cfg = fs::read(inc.root.join(".git/config")).unwrap();
    cfg.extend_from_slice(b"[include]\n\tpath = ../cfginc/extra.ini\n");
    fs::write(inc.root.join(".git/config"), cfg).unwrap();

    inc.write("f.txt", b"1\n2\n3\n4\n5\n");
    inc.git_ok(&["add", "-A"]);
    inc.commit_dated("T0", "1700000000 +0000");
    inc.write("f.txt", b"1\n2\n3\n4\ninc_needle_alpha\n");
    inc.git_ok(&["add", "-A"]);
    inc.commit_dated("T1", "1700000010 +0000");
    inc.write("f.txt", b"inc_needle_alpha\n2\n3\n4\n5\n");
    inc.git_ok(&["add", "-A"]);
    inc.commit_dated("T2", "1700000020 +0000");
    inc.git_ok(&["repack", "-ad", "-q"]);
    inc.git_ok(&["commit-graph", "write", "--reachable", "--changed-paths"]);
    inc.zgit_ok(&["--rebuild-index"]);

    // Prove the include is actually live before asserting parity on it.
    let abbrev = inc.git_stdout(&["rev-parse", "--short", "HEAD"]);
    assert_eq!(abbrev.len(), 12, "relative [include] core.abbrev should be 12, got {abbrev:?}");

    for q in [
        &["log", "--oneline", "-S", "inc_needle_alpha"][..],
        &["log", "--oneline", "-G", "inc_needle_[a-z]+"],
        &["log", "--oneline", "--decorate=no"],
        &["merge-base", "HEAD~1", "HEAD"],
        &["rev-list", "--count", "HEAD"],
        &["show", "-s", "--format=%H|%ad|%aD|%as", "HEAD"],
        &["show", "-s", "--format=%H|%ad|%aD|%as", "HEAD~2"],
        &["rev-parse", "HEAD"],
        &["rev-parse", "HEAD~1"],
        &["rev-parse", "--short", "HEAD"],
        &["cat-file", "-p", "HEAD:f.txt"],
        &["ls-tree", "HEAD"],
        &["diff", "--stat", "HEAD~2", "HEAD"],
        &["show", "--format=%H", "--name-only", "HEAD"],
    ] {
        inc.assert_parity(q);
    }

    // Same assertions after a second repack, which rewrites the pack and drops the loose objects.
    inc.git_ok(&["repack", "-ad", "-q"]);
    inc.git_ok(&["commit-graph", "write", "--reachable", "--changed-paths"]);
    inc.zgit_ok(&["--rebuild-index"]);
    for q in [
        &["log", "--oneline", "-S", "inc_needle_alpha"][..],
        &["show", "-s", "--format=%H|%ad|%aD|%as", "HEAD"],
        &["rev-parse", "HEAD"],
        &["rev-list", "--count", "HEAD"],
        &["show"],
    ] {
        inc.assert_parity(q);
    }
}
