//! TREESAME merge simplification, revision graph ranges, regex anchors, author/grep filters, and storm deduplication.

use std::{
    fs,
    io::Write,
    path::Path,
    process::{Command, Stdio},
    sync::{Arc, Barrier},
};

use super::harness::{TempRepo, find_ext, git_in, git_in_ok, stock_git, zgit_bin, zgit_in};

#[test]
fn path_treesame_merge_simplification_parity() {
    let r = TempRepo::new("path-treesame");
    r.git_ok(&["checkout", "-b", "main"]);

    r.write_file("src/core/planner.rs", b"pub fn plan() { let qz = 1; let xyz = 2; }\n");
    r.write_file("docs/setup.md", b"initial setup line\n");
    r.commit_all("seed planner and docs");
    {
        let mut stream = Vec::with_capacity(64 * 1024);
        for i in 0..530usize {
            let (body, msg, ts) = (
                format!("line {i} common_context_anchor\n"),
                format!("noise {i}\n"),
                1_700_000_100usize + i,
            );
            write!(
                &mut stream,
                "commit refs/heads/main\ncommitter T <t@e.com> {ts} +0000\ndata {}\n{msg}{}M 100644 inline noise/log.txt\ndata {}\n{body}",
                msg.len(),
                if i == 0 { "from refs/heads/main^0\n" } else { "" },
                body.len()
            )
            .unwrap();
        }
        stream.extend_from_slice(b"done\n");
        r.fast_import(&stream);
        r.git_ok(&["reset", "--hard", "HEAD"]);
    }

    r.git_ok(&["checkout", "-b", "side-revert"]);
    r.write_file("src/core/planner.rs", b"pub fn plan() { let reverted_tok = 99; }\n");
    r.commit_all("temp planner edit");
    r.write_file("src/core/planner.rs", b"pub fn plan() { let qz = 1; let xyz = 2; }\n");
    r.commit_all("revert planner edit");
    r.git_ok(&["checkout", "main"]);
    r.write_file("other.txt", b"main advance 1\n");
    r.commit_all("main advance 1");
    r.git_ok(&["merge", "--no-ff", "side-revert", "-m", "merge side-revert"]);

    r.git_ok(&["checkout", "-b", "side-feat"]);
    r.write_file(
        "src/core/planner.rs",
        b"pub fn plan() { let qz = 1; let xyz = 2; let side_feat_tok = 7; }\n",
    );
    r.commit_all("side feature planner");
    r.git_ok(&["checkout", "main"]);
    r.write_file("docs/setup.md", b"initial setup line\nalpha_or_beta_doc\n");
    r.commit_all("docs update on main");
    let _ = r.git(&["merge", "--no-ff", "--no-commit", "side-feat"]);
    r.write_file(
        "src/core/planner.rs",
        b"pub fn plan() { let qz = 1; let xyz = 2; let side_feat_tok = 7; let evil_merge_tok = 8; }\n",
    );
    r.commit_all("evil merge side-feat");

    r.write_file("docs/u0.txt", b"unchanged_u0_neighbor_line\nmutated_line_v1\n");
    r.commit_all("seed u0 file");
    r.write_file("docs/u0.txt", b"unchanged_u0_neighbor_line\nmutated_line_v2\n");
    r.commit_all("mutate adjacent line");
    r.rebuild();

    r.par_all(&[
        &["log", "--oneline", "-U0", "-G", "unchanged_u0_neighbor_line"],
        &["log", "--oneline", "-G", "unchanged_u0_neighbor_line"],
        &["log", "--oneline", "--reverse", "--reverse", "-S", "common_context_anchor"],
        &["log", "--oneline", "-S", "qz"],
        &["log", "--oneline", "-S", "xyz"],
        &["log", "--oneline", "-S", "zz_nonexistent_2b"],
        &["log", "--oneline", "-G", "[invalid_regex"],
        &["log", "--oneline", "-S", "reverted_tok", "--", "src/core/planner.rs"],
        &["log", "--oneline", "-S", "side_feat_tok", "--", "src/core/planner.rs"],
        &["log", "--oneline", "-S", "evil_merge_tok", "--", "src/core/planner.rs"],
        &[
            "log",
            "--oneline",
            "--first-parent",
            "-S",
            "evil_merge_tok",
            "--",
            "src/core/planner.rs",
        ],
        &["log", "--oneline", "-S", "qz", "--", "src/core"],
        &["log", "--oneline", "-G", "alpha|beta", "--", "docs/setup.md"],
        &["log", "--oneline", "--reverse", "-S", "side_feat_tok", "--", "src/core/planner.rs"],
    ]);

    for j in 0..7 {
        r.write_file(
            "src/core/planner.rs",
            format!("pub fn tip_{j}() {{ let tip_win_tok = {j}; }}\n").as_bytes(),
        );
        r.commit_all(&format!("tip window {j}"));
    }
    r.par(&["log", "--oneline", "-S", "tip_win_tok"]);
    r.par(&["log", "--oneline", "-S", "tip_win_tok", "--", "src/core/planner.rs"]);

    let shallow_dir = r.root.parent().unwrap().join("shallow-clone");
    let file_url = format!("file://{}", r.root.display());
    git_in_ok(&r.root, &["clone", "--depth=5", &file_url, shallow_dir.to_str().unwrap()]);
    assert!(zgit_in(&shallow_dir, &r.cache, &["--rebuild-index"], &[]).status.success());
    git_in_ok(&shallow_dir, &["fetch", "--unshallow"]);
    assert_eq!(
        git_in(&shallow_dir, &["--no-pager", "log", "--oneline", "-S", "qz"], &[]).stdout,
        zgit_in(&shallow_dir, &r.cache, &["--no-pager", "log", "--oneline", "-S", "qz"], &[])
            .stdout,
    );
}

#[cfg(unix)]
#[test]
fn treesame_merges_and_boundary_revisions() {
    use std::os::unix::fs::PermissionsExt;

    let r = TempRepo::new("treesame-boundary");
    let a_short: String = (100..900).map(|i| format!("{i}\n")).collect();
    let b_short: String = (900..1700).map(|i| format!("{i}\n")).collect();
    r.write_file("nums.txt", a_short.as_bytes());
    r.commit_all("short lines base");
    r.write_file("nums.txt", b_short.as_bytes());
    r.commit_all("short lines replaced");

    r.git_ok(&[
        "update-index",
        "--add",
        "--cacheinfo",
        "160000,1111111111111111111111111111111111111111,vendor/lib",
    ]);
    r.git_ok(&["commit", "-q", "-m", "add submodule"]);
    r.git_ok(&[
        "update-index",
        "--cacheinfo",
        "160000,2222222222222222222222222222222222222222,vendor/lib",
    ]);
    r.git_ok(&["commit", "-q", "-m", "bump submodule"]);

    let main_br = r.git_stdout(&["branch", "--show-current"]);
    r.git_ok(&["checkout", "-q", "-b", "br_dir_a"]);
    r.write_file("dir/a.txt", b"folder_entry_needle\n");
    r.commit_all("dir folder");
    r.git_ok(&["rm", "-r", "-q", "dir"]);
    r.write_file("dir", b"plain file y\n");
    r.commit_all("dir file y");
    r.git_ok(&["checkout", "-q", "-b", "br_dir_b", &main_br]);
    r.write_file("dir", b"plain file x\n");
    r.commit_all("dir file x");
    r.git_ok(&["checkout", "-q", "br_dir_a"]);
    let _ = r.git(&["merge", "-q", "--no-commit", "-s", "ours", "br_dir_b"]);
    r.write_file("dir", b"plain file x\n");
    r.commit_all("merge keeps file");
    r.git_ok(&["rm", "-q", "dir"]);
    r.write_file("dir/b.txt", b"later\n");
    r.commit_all("dir again");

    r.rebuild();
    r.par_all(&[
        &["log", "--oneline", "-S", "1234"],
        &["log", "--oneline", "-S", "2222222222", "--", "vendor/lib"],
        &["log", "--oneline", "-S", "2222222222", "--", "vendor/lib/"],
        &["log", "--oneline", "-S", "Subproject", "--", "vendor/lib/"],
        &["log", "--format=%s", "-S", "folder_entry_needle", "--", "dir/"],
        &["log", "--format=%s", "-S", "folder_entry_needle", "--", "dir/."],
        &["-C", "dir", "log", "--format=%s", "-S", "folder_entry_needle", "--", "."],
        &["log", "--oneline", "--stat=bogus", "-S", "zz_none_opt"],
        &["log", "--oneline", "--diff-algorithm=bogus", "-S", "zz_none_opt"],
        &["log", "--oneline", "-Uabc", "-S", "zz_none_opt"],
        &["log", "--oneline", "-Mxyz", "-S", "zz_none_opt"],
        &["log", "--oneline", "--name-only", "--name-status", "-S", "zz_none_opt"],
    ]);

    for cmd in [&["rev-parse", "HEAD"][..], &["log", "-S", "zz_none_opt"]] {
        let env = [("GIT_TEST_ASSUME_DIFFERENT_OWNER", "1")];
        let g = git_in(&r.root, cmd, &env);
        let z = zgit_in(&r.root, &r.cache, cmd, &env);
        assert_eq!((g.status.code(), g.stdout), (z.status.code(), z.stdout), "owner check {cmd:?}");
    }

    let shared_cache = r.root.parent().unwrap().join("shared_2775_cache");
    fs::create_dir_all(&shared_cache).unwrap();
    fs::write(shared_cache.join("foreign.txt"), b"keep\n").unwrap();
    fs::set_permissions(&shared_cache, fs::Permissions::from_mode(0o2775)).unwrap();
    assert!(
        zgit_in(&r.root, &shared_cache, &["log", "--oneline", "-S", "1234"], &[]).status.success()
    );
    assert_eq!(fs::metadata(&shared_cache).unwrap().permissions().mode() & 0o7777, 0o2775);
}

#[cfg(unix)]
#[test]
fn multi_parent_treesame_zero_hit_probe_and_pipefail() {
    use std::os::unix::fs::PermissionsExt;

    let r = TempRepo::new("multi-parent-treesame");
    r.write_file("dir/a.txt", b"base a\n");
    r.commit_all("c0");
    let base_oid = r.git_stdout(&["rev-parse", "HEAD"]);

    r.git_ok(&["checkout", "-q", "-b", "side1", &base_oid]);
    r.write_file("dir/b.c", b"side1 tok_pruned_side\n");
    r.commit_all("side1_hit");

    r.git_ok(&["checkout", "-q", "-b", "side2", &base_oid]);
    r.write_file("dir/b.c", b"side2 other\n");
    r.commit_all("side2_other");

    r.git_ok(&["checkout", "-q", "-B", "main", &base_oid]);
    r.write_file("dir/a.txt", b"main a updated\n");
    r.commit_all("main_advance");
    let (m_tree, s1, s2, m_head) = (
        r.git_stdout(&["rev-parse", "HEAD^{tree}"]),
        r.git_stdout(&["rev-parse", "side1"]),
        r.git_stdout(&["rev-parse", "side2"]),
        r.git_stdout(&["rev-parse", "HEAD"]),
    );
    let multi = r.git_stdout(&[
        "commit-tree",
        &m_tree,
        "-p",
        &m_head,
        "-p",
        &s1,
        "-p",
        &s2,
        "-m",
        "multi_parent_keep_main",
    ]);
    r.git_ok(&["reset", "--hard", "-q", &multi]);
    r.git_ok(&["commit-graph", "write", "--reachable", "--changed-paths"]);
    r.rebuild();

    r.par_all(&[
        &["log", "--format=%h %s", "-S", "tok_pruned_side", "--", "dir/b.c"],
        &[
            "-c",
            "color.ui=never",
            "log",
            "--format=%h %s",
            "-S",
            "tok_pruned_side",
            "--",
            "dir/b.c",
        ],
        &["log", "--format=%h %s", "-S", "x", "--", "dir/b.c"],
    ]);

    let zgidx = find_ext(&r.cache, "zgidx").unwrap();
    let mut raw = fs::read(&zgidx).unwrap();
    if raw.len() >= 136 {
        let off = raw.len() - 64;
        let w0 = u64::from_le_bytes(raw[off..off + 8].try_into().unwrap()) ^ (1u64 << 63);
        let w1 =
            u64::from_le_bytes(raw[off + 8..off + 16].try_into().unwrap()).wrapping_add(1u64 << 63);
        raw[off..off + 8].copy_from_slice(&w0.to_le_bytes());
        raw[off + 8..off + 16].copy_from_slice(&w1.to_le_bytes());
        fs::write(&zgidx, &raw).unwrap();
    }
    r.par(&["log", "--oneline", "-S", "updated"]);

    let key_path = r.cache.join("zgit.key");
    fs::set_permissions(&key_path, fs::Permissions::from_mode(0o644)).unwrap();
    r.par(&["log", "--oneline", "-S", "updated"]);
    assert_eq!(fs::symlink_metadata(&key_path).unwrap().permissions().mode() & 0o777, 0o600);

    // >34-bit `CDAT` timestamp wrap refresh when `commit-graph` is written after initial `.zgidx`.
    let rd = TempRepo::new("dates34");
    rd.write_file("f", b"seed\n");
    rd.commit_all("seed");
    let b0 = rd.git_stdout(&["rev-parse", "HEAD"]);
    rd.git_ok(&["checkout", "-q", "-b", "br_hi", &b0]);
    rd.write_file("f", b"needle_34bit hi\n");
    rd.commit_dated("hi_ts", "@17179869200 +0000", &["-a"], &[]);
    rd.git_ok(&["checkout", "-q", "-B", "main", &b0]);
    rd.write_file("f", b"needle_34bit mid\n");
    rd.commit_dated("mid_ts", "@5000000000 +0000", &["-a"], &[]);
    let _ = rd.git(&["merge", "-q", "--no-commit", "-s", "ours", "br_hi"]);
    rd.write_file("f", b"merged both\n");
    rd.commit_dated("merge_ts", "@6000000000 +0000", &["-a"], &[]);
    rd.rebuild();
    rd.par(&["log", "--format=%s", "-S", "needle_34bit", "--", "f"]);
    rd.par(&["log", "--format=%s", "-S", "needle_34bit"]);
    rd.git_ok(&["commit-graph", "write", "--reachable", "--changed-paths"]);
    rd.par(&["log", "--format=%s", "-S", "needle_34bit", "--", "f"]);
    rd.par(&["log", "--format=%s", "-S", "needle_34bit"]);

    let inner = r.root.join("nested_broken");
    fs::create_dir_all(&inner).unwrap();
    fs::write(inner.join(".git"), b"not a valid gitfile\n").unwrap();
    for cmd in [&["rev-parse", "HEAD"][..], &["log", "--oneline", "-S", "zz_none"]] {
        assert_eq!(
            git_in(&inner, cmd, &[]).status.code(),
            zgit_in(&inner, &r.cache, cmd, &[]).status.code(),
            "nested invalid .git file mismatch on {cmd:?}"
        );
    }
    fs::remove_dir_all(&inner).unwrap();

    let nproc_out = Command::new("python3")
        .args([
            "-c",
            "import resource, subprocess, sys; \
             r = subprocess.run([sys.argv[1], 'log', '--oneline', '-S', 'updated'], cwd=sys.argv[2], capture_output=True, \
             preexec_fn=lambda: resource.setrlimit(resource.RLIMIT_NPROC, (1, 1))); \
             sys.exit(r.returncode)",
        ])
        .arg(zgit_bin())
        .arg(&r.root)
        .env("ZGIT_GIT_BIN", stock_git())
        .env("ZGIT_CACHE_DIR", &r.cache)
        .status()
        .unwrap();
    assert!(nproc_out.success(), "zgit failed under RLIMIT_NPROC=1");

    let rc = TempRepo::new("copies_short");
    rc.git_ok(&["config", "diff.renames", "copies"]);
    let mut base_src: String =
        (0..20).map(|n| format!("line_{n:02}_padding_alpha_beta_gamma\n")).collect();
    base_src.push_str("unchanged_anchor q7 q7x tail\n");
    rc.write_file("orig.txt", base_src.as_bytes());
    rc.commit_all("seed_orig");
    rc.write_file("orig.txt", base_src.replacen("line_00", "line_00_edited", 1).as_bytes());
    rc.write_file("copied.txt", base_src.replace("q7 q7x ", "").as_bytes());
    rc.commit_all("copy_with_short_removed");
    rc.rebuild();
    for short_tok in ["q7", "q7x", "zz", "z9x"] {
        rc.par(&["log", "--oneline", "-S", short_tok]);
        rc.par(&["log", "-C", "--name-status", "-S", short_tok]);
    }

    let r_pipe = TempRepo::new("pipefail_trailing_chunks");
    r_pipe.write_file("seed.txt", b"initial\n");
    r_pipe.commit_all("c0");
    for k in 1..=60 {
        let body = if k >= 59 {
            format!("hit_marker_{k} needle_word\n")
        } else {
            format!("step_{k} need edle dle_ le_w e_wo _wor word\n")
        };
        r_pipe.write_file("f.txt", body.as_bytes());
        r_pipe.commit_all(&if k >= 59 { format!("hit_marker_{k}") } else { format!("step_{k}") });
    }
    r_pipe.rebuild();
    let pipe_cmd = format!(
        "set -o pipefail; {:?} log --oneline -S needle_word HEAD~59..HEAD | grep -q hit_marker",
        zgit_bin()
    );
    let st = Command::new("/bin/bash")
        .args(["-c", &pipe_cmd])
        .current_dir(&r_pipe.root)
        .env("ZGIT_GIT_BIN", stock_git())
        .env("ZGIT_CACHE_DIR", &r_pipe.cache)
        .status()
        .unwrap();
    assert!(st.success(), "pipefail regression: {st:?}");
}

#[cfg(unix)]
#[test]
fn wide_commit_graph_and_revision_walk_parity() {
    use std::io::Read;
    use std::os::unix::fs::PermissionsExt;

    let rgc = TempRepo::new("concurrent_gc");
    for i in 1..=36 {
        rgc.write_file(&format!("src/f{i}.txt"), format!("TOK_GC {i}\n").as_bytes());
        rgc.write_file("other/z.txt", format!("{i}\n").as_bytes());
        rgc.commit_all(&format!("c{i}"));
        if i == 24 {
            rgc.git_ok(&["repack", "-adq"]);
        }
    }
    let wrap = rgc.root.parent().unwrap().join("git_with_gc.sh");
    let flag = rgc.cache.join("gc_triggered");
    fs::write(
        &wrap,
        format!(
            "#!/usr/bin/env bash\n/usr/bin/git \"$@\"; rc=$?\ncase \" $* \" in *\" --no-notes --no-color --no-decorate --format=%H \"*) [ -e {:?} ] || {{ /usr/bin/git repack -adq; touch {:?}; }} ;; esac\nexit $rc\n",
            flag, flag
        ),
    )
    .unwrap();
    fs::set_permissions(&wrap, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(
        zgit_in(
            &rgc.root,
            &rgc.cache,
            &["log", "--oneline", "-S", "whole_repo_builds_idx"],
            &[("ZGIT_GIT_BIN", wrap.to_str().unwrap())]
        )
        .status
        .success()
    );
    rgc.par(&["log", "--oneline", "-S", "TOK_GC", "--", "src"]);
    rgc.write_file("src/post.txt", b"TOK_GC post\n");
    rgc.commit_all("post_gc");
    rgc.par(&["log", "--oneline", "-S", "TOK_GC", "--", "src"]);

    // Legacy Pack Index v1 (`pack.indexVersion=1`).
    let rv1 = TempRepo::new("pack_v1");
    for i in 1..=25 {
        rv1.write_file("a.rs", format!("fn v1_item_{i}() {{}}\n").as_bytes());
        rv1.commit_all(&format!("v1_{i}"));
    }
    rv1.git_ok(&["-c", "pack.indexVersion=1", "repack", "-adq"]);
    let v1_idx = find_ext(&rv1.root.join(".git/objects/pack"), "idx").unwrap();
    assert_ne!(&fs::read(&v1_idx).unwrap()[..4], b"\xfftOc");
    rv1.rebuild();
    assert!(rv1.zgit_stdout(&["--doctor"]).contains("1 packfile(s)"));
    rv1.par(&["log", "--oneline", "-S", "v1_item_12"]);
    rv1.par(&["log", "--oneline", "-S", "v1_item_1", "--", "a.rs"]);

    // 6-hop chained `git clone --shared` alternates + moved-away alternate parity.
    let alt_base = rv1.root.parent().unwrap().join("alt_chain");
    fs::create_dir_all(&alt_base).unwrap();
    let r0 = TempRepo::new("alt_r0");
    for i in 1..=15 {
        r0.write_file("src/a.txt", format!("ALT_TOK {i}\n").as_bytes());
        r0.commit_all(&format!("r0_{i}"));
    }
    let mut prev_dir = r0.root.clone();
    let mut r6_dir = r0.root.clone();
    for hop in 1..=6 {
        let cur = alt_base.join(format!("r{hop}"));
        git_in_ok(
            &r0.root,
            &["clone", "-q", "--shared", prev_dir.to_str().unwrap(), cur.to_str().unwrap()],
        );
        git_in_ok(&cur, &["config", "user.email", "t@e"]);
        git_in_ok(&cur, &["config", "user.name", "t"]);
        fs::write(cur.join("src/a.txt"), format!("ALT_TOK hop_{hop}\n")).unwrap();
        git_in_ok(&cur, &["commit", "-qam", "hop"]);
        prev_dir = cur.clone();
        r6_dir = cur;
    }
    assert!(
        zgit_in(
            &r6_dir,
            &r0.cache,
            &["--verify", "log", "--oneline", "-S", "ALT_TOK", "--", "src"],
            &[]
        )
        .status
        .success()
    );
    let moved_r0 = alt_base.join("r0_moved");
    fs::rename(&r0.root, &moved_r0).unwrap();
    let ver_broken =
        zgit_in(&r6_dir, &r0.cache, &["--verify", "log", "--oneline", "-S", "never_there"], &[]);
    let _ = fs::rename(&moved_r0, &r0.root);
    assert!(ver_broken.status.success(), "{}", String::from_utf8_lossy(&ver_broken.stderr));

    // > 150 KiB of child `stderr` warnings must never SIGPIPE-truncate `stdout`.
    let rf1 = TempRepo::new("big_stderr_warn");
    let mut fi = String::new();
    for c in 1..=900 {
        let d1 = format!("BIGWARN_TOK {c}\n");
        let attr = "*.txt text\n!*.snap text\n";
        fi.push_str(&format!(
            "commit refs/heads/main\nmark :{c}\ncommitter T <t@e> {} +0000\ndata 2\nc\n{}M 100644 inline pkg/a/.gitattributes\ndata {}\n{attr}M 100644 inline pkg/a/f.txt\ndata {}\n{d1}",
            1_700_000_000 + c * 60,
            if c > 1 { format!("from :{}\n", c - 1) } else { String::new() },
            attr.len(),
            d1.len(),
        ));
    }
    rf1.fast_import(fi.as_bytes());
    rf1.git_ok(&["reset", "-q", "--hard"]);
    rf1.rebuild();
    rf1.par(&["log", "--oneline", "-S", "BIGWARN_TOK"]);

    let rf2 = TempRepo::new("setup_errors");
    rf2.write_file("docs/a.md", b"hello\n");
    rf2.commit_all("init");
    for k in 1..=12 {
        rf2.write_file("src/x.rs", format!("step {k}\n").as_bytes());
        rf2.commit_all(&format!("s{k}"));
    }
    rf2.rebuild();
    rf2.par(&["log", "-s", "--name-only", "-S", "no_such_tok"]);
    rf2.git_ok(&["config", "diff.renames", "banana"]);
    rf2.par(&["log", "--oneline", "-S", "no_such_tok"]);
    rf2.par(&["log", "--oneline", "-S", "no_such_tok", "--", "docs"]);
    rf2.git_ok(&["config", "--unset", "diff.renames"]);
    rf2.par(&["log", "--oneline", "-S", "no_such_tok"]);

    // Non-blocking stdout pipe (`O_NONBLOCK`) and `/dev/full 2>&1` no-panic.
    unsafe {
        let mut fds = [0i32; 2];
        assert_eq!(libc::pipe(fds.as_mut_ptr()), 0);
        let fl = libc::fcntl(fds[1], libc::F_GETFL);
        assert_eq!(libc::fcntl(fds[1], libc::F_SETFL, fl | libc::O_NONBLOCK), 0);
        let writer: fs::File = std::os::unix::io::FromRawFd::from_raw_fd(fds[1]);
        let mut reader: fs::File = std::os::unix::io::FromRawFd::from_raw_fd(fds[0]);
        let mut ch = Command::new(zgit_bin())
            .args(["log", "-p", "-S", "BIGWARN_TOK"])
            .current_dir(&rf1.root)
            .env("ZGIT_GIT_BIN", stock_git())
            .env("ZGIT_CACHE_DIR", &rf1.cache)
            .stdout(Stdio::from(writer))
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut got = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            match reader.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    got.extend_from_slice(&chunk[..n]);
                    std::thread::sleep(std::time::Duration::from_micros(200));
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => panic!("pipe read failed: {e}"),
            }
        }
        let st = ch.wait().unwrap();
        assert!(st.success() && got == rf1.git(&["log", "-p", "-S", "BIGWARN_TOK"]).stdout);
    }
    if Path::new("/dev/full").exists() {
        let devfull = fs::OpenOptions::new().write(true).open("/dev/full").unwrap();
        let devfull2 = devfull.try_clone().unwrap();
        let st_full = Command::new(zgit_bin())
            .args(["log", "-p", "-S", "BIGWARN_TOK"])
            .current_dir(&rf1.root)
            .env("ZGIT_GIT_BIN", stock_git())
            .env("ZGIT_CACHE_DIR", &rf1.cache)
            .stdout(Stdio::from(devfull))
            .stderr(Stdio::from(devfull2))
            .status()
            .unwrap();
        assert_eq!(st_full.code(), Some(128));
    }

    let rg = TempRepo::new("graph_walk");
    for k in 1..=20 {
        rg.write_file("lib.rs", format!("pub fn item_{k}() {{}}\n").as_bytes());
        rg.commit_all(&format!("m{k}"));
        if k == 10 {
            rg.git_ok(&["tag", "v0.1"]);
            rg.git_ok(&["tag", "-a", "v0.1-ann", "-m", "annotated"]);
            rg.git_ok(&["pack-refs", "--all"]);
        }
        if k == 14 {
            rg.git_ok(&["checkout", "-q", "-b", "feat"]);
            rg.write_file("feat.rs", b"pub fn feat_tok() {}\n");
            rg.commit_all("feat_1");
            if !rg.git(&["checkout", "-q", "main"]).status.success() {
                rg.git_ok(&["checkout", "-q", "master"]);
            }
            rg.write_file("lib.rs", b"pub fn main_before_merge() {}\n");
            rg.commit_all("main_pre_merge");
            rg.git_ok(&["merge", "-q", "--no-ff", "-m", "merge_feat", "feat"]);
        }
    }
    rg.rebuild();
    rg.par_all(&[
        &["log", "--oneline", "-S", "item_18", "v0.1..HEAD"],
        &["log", "--oneline", "-S", "item_18", "v0.1-ann..HEAD"],
        &["log", "--oneline", "-S", "feat_tok", "HEAD~8..HEAD"],
        &["log", "--oneline", "--reverse", "-S", "item_", "HEAD~10..HEAD"],
        &["log", "--first-parent", "--oneline", "-S", "feat_tok"],
        &["log", "--oneline", "-S", "no_hit_anywhere", "v0.1..HEAD"],
    ]);
}

#[test]
fn monorepo_split_commit_graph_and_range_paths() {
    let r = TempRepo::new("split_cgph");
    let mut main_branch = "main";
    for step in 1..=36 {
        let path = if step % 3 == 0 { "docs/guide.md" } else { "src/core.rs" };
        r.write_file(path, format!("pub const STEP_{step}: usize = {step};\n").as_bytes());
        r.commit_all(&format!("c_{step}"));
        if step == 1 && r.git_stdout(&["rev-parse", "--abbrev-ref", "HEAD"]) == "master" {
            main_branch = "master";
        }
        if step == 12 {
            r.git_ok(&["tag", "v1"]);
            r.git_ok(&["commit-graph", "write", "--reachable", "--split=no-merge"]);
        }
        if step == 20 {
            r.git_ok(&["checkout", "-q", "-b", "side_docs"]);
            r.write_file("docs/side.md", b"side_only_doc_token\n");
            r.commit_all("side_doc_1");
            r.git_ok(&["checkout", "-q", main_branch]);
            r.write_file("src/core.rs", b"pub const MAIN_PRE_MERGE: usize = 1;\n");
            r.commit_all("main_pre");
            r.git_ok(&["merge", "-q", "--no-ff", "-m", "m_docs", "side_docs"]);
            r.git_ok(&[
                "commit-graph",
                "write",
                "--reachable",
                "--changed-paths",
                "--split=no-merge",
            ]);
        }
        if step == 28 {
            r.git_ok(&["checkout", "-q", "-b", "side_src"]);
            r.write_file("src/feature.rs", b"pub fn side_src_token() {}\n");
            r.commit_all("side_src_1");
            r.git_ok(&["checkout", "-q", main_branch]);
            r.write_file("src/core.rs", b"pub const MAIN_PRE_MERGE2: usize = 2;\n");
            r.commit_all("main_pre2");
            r.git_ok(&["merge", "-q", "--no-ff", "-m", "m_src", "side_src"]);
            r.git_ok(&["commit-graph", "write", "--reachable", "--split=no-merge"]);
        }
    }

    let chain_txt =
        fs::read_to_string(r.root.join(".git/objects/info/commit-graphs/commit-graph-chain"))
            .unwrap();
    assert!(chain_txt.lines().filter(|l| !l.trim().is_empty()).count() >= 3);
    r.rebuild();

    r.git_ok(&["config", "log.diffMerges", "first-parent"]);
    r.par_all(&[
        &["log", "--oneline", "--no-diff-merges", "-S", "STEP_25", "v1..HEAD", "--", "src"],
        &["log", "--oneline", "--diff-merges=off", "-S", "side_src_token", "v1..HEAD", "--", "src"],
        &[
            "log",
            "--oneline",
            "--diff-merges",
            "none",
            "-S",
            "side_only_doc_token",
            "v1..HEAD",
            "--",
            "src",
        ],
        &["log", "--oneline", "-m", "--no-diff-merges", "-S", "side_src_token", "--", "src"],
        &[
            "log",
            "--oneline",
            "--no-diff-merges",
            "--reverse",
            "-S",
            "STEP_",
            "v1..HEAD",
            "--",
            "src",
        ],
        &["log", "--oneline", "--first-parent", "-S", "side_src_token", "--", "src"],
        &["log", "--oneline", "--first-parent", "-S", "side_only_doc_token", "--", "src"],
        &[
            "log",
            "--oneline",
            "--no-diff-merges",
            "-S",
            "never_exists_tok",
            "v1..HEAD",
            "--",
            "src",
        ],
    ]);
    r.git_ok(&["config", "--unset", "log.diffMerges"]);

    for extra in 37..=78 {
        let big: String = (0..8_500).map(|u| format!("k{extra:02}{u:04x}\n")).collect();
        r.write_file(&format!("src/big_{extra}.txt"), big.as_bytes());
        r.commit_all(&format!("big_{extra}"));
    }
    r.rebuild();
    r.par(&["log", "--oneline", "-S", "k570123", "HEAD~5..HEAD", "--", "src"]);

    let zgidx = find_ext(&r.cache, "zgidx").unwrap();
    let mut raw = fs::read(&zgidx).unwrap();
    assert!(raw.len() > 270_000);
    let mid_word_byte = raw.len() / 2;
    raw[mid_word_byte] ^= 0x40;
    fs::write(&zgidx, &raw).unwrap();

    assert!(r.zgit_stdout(&["--doctor"]).contains("not built or invalid"));
    r.par(&["log", "--oneline", "-S", "STEP_15", "--", "src"]);
    assert!(r.zgit_stdout(&["--doctor"]).contains("full-body checksum verified"));

    r.git_ok(&["config", "diff.algorithm", "histogram"]);
    r.par(&["log", "--oneline", "-S", "never_exists_zz99", "HEAD~5..HEAD", "--", "src"]);
    r.par(&["log", "--oneline", "-S", "never_exists_zz99", "HEAD~5..HEAD", "--", "src"]);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let qs = r.cache.join("quiet-setups");
        assert!(qs.is_file());
        fs::set_permissions(&r.cache, fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(&qs, fs::Permissions::from_mode(0o644)).unwrap();
        r.par(&["log", "--oneline", "-S", "never_exists_zz99", "HEAD~5..HEAD", "--", "src"]);
        assert_eq!(fs::metadata(&r.cache).unwrap().permissions().mode() & 0o777, 0o700);
        assert_eq!(fs::metadata(&qs).unwrap().permissions().mode() & 0o777, 0o600);
    }
    r.git_ok(&["config", "log.date", "bogus_invalid_date_format"]);
    r.par(&["log", "--oneline", "-S", "never_exists_zz99", "HEAD~5..HEAD", "--", "src"]);
}

#[test]
fn regex_anchors_mass_renames_and_oversize_blobs() {
    let r = TempRepo::new("regex-anchors");
    let mut fi = String::with_capacity(64_000);
    fi.push_str("commit refs/heads/main\nmark :1\ncommitter a <a@a> 1700000000 +0000\ndata 4\nbase\nM 100644 inline f.txt\ndata 5\nbase\n\n");
    let (mut prev, mut mark) = (1usize, 1usize);
    for i in 1..=70 {
        mark += 1;
        let (msg, d) =
            (format!("pre_{i}"), format!("pre {i}\n    def alpha_handler_{i}(): pass\r\n"));
        fi.push_str(&format!(
            "commit refs/heads/main\nmark :{mark}\ncommitter a <a@a> {} +0000\ndata {}\n{msg}\nfrom :{prev}\nM 100644 inline pre.txt\ndata {}\n{d}\n",
            1_700_000_000 + i * 10,
            msg.len(),
            d.len()
        ));
        prev = mark;
    }
    let (fork_mark, side_add, side_rev) = (prev, mark + 1, mark + 2);
    mark += 2;
    fi.push_str(&format!(
        "commit refs/heads/side\nmark :{side_add}\ncommitter a <a@a> 1700001000 +0000\ndata 8\nside add\nfrom :{fork_mark}\nM 100644 inline f.txt\ndata 18\nbase\nBRANCHNEEDLE\n\n\
         commit refs/heads/side\nmark :{side_rev}\ncommitter a <a@a> 1700001010 +0000\ndata 11\nside revert\nfrom :{side_add}\nM 100644 inline f.txt\ndata 5\nbase\n\n"
    ));
    for i in 1..=3 {
        mark += 1;
        let d = format!("m {i}\n");
        fi.push_str(&format!(
            "commit refs/heads/main\nmark :{mark}\ncommitter a <a@a> {} +0000\ndata 3\nm_{i}\nfrom :{prev}\nM 100644 inline m.txt\ndata {}\n{d}",
            1_700_001_100 + i * 10,
            d.len()
        ));
        prev = mark;
    }
    let (pre_rel, rel_mark, merge_mark) = (prev, mark + 1, mark + 2);
    mark += 2;
    fi.push_str(&format!(
        "commit refs/heads/release\nmark :{rel_mark}\ncommitter a <a@a> 1700001200 +0000\ndata 3\nrel\nfrom :{pre_rel}\nM 100644 inline rel.txt\ndata 4\nrel\n\n\
         commit refs/heads/main\nmark :{merge_mark}\ncommitter a <a@a> 1700001300 +0000\ndata 5\nmerge\nfrom :{rel_mark}\nmerge :{side_rev}\n\n"
    ));
    prev = merge_mark;
    for i in 1..=3 {
        mark += 1;
        let d = format!("post {i}\n");
        fi.push_str(&format!(
            "commit refs/heads/main\nmark :{mark}\ncommitter a <a@a> {} +0000\ndata 6\npost_{i}\nfrom :{prev}\nM 100644 inline post.txt\ndata {}\n{d}",
            1_700_001_400 + i * 10,
            d.len()
        ));
        prev = mark;
    }
    r.fast_import(fi.as_bytes());
    r.git_ok(&["checkout", "-q", "-f", "main"]);
    r.rebuild();

    // Range + path when merge's first parent (`release`) is UNINTERESTING.
    r.par_all(&[
        &["log", "--oneline", "-S", "BRANCHNEEDLE", "release..main", "--", "f.txt"],
        &["log", "--oneline", "-G", "BRANCHNEEDLE", "^release", "main", "--", "f.txt"],
        &["log", "--oneline", "--no-merges", "-S", "BRANCHNEEDLE", "release..main", "--", "f.txt"],
        &["log", "--oneline", "--no-merges", "-S", "never_exists_zz99", "--"],
    ]);

    for bad in ["HEAD^A", "HEAD~2x", "HEAD~1}", "HEAD^A..HEAD", "HEAD~\u{00e9}"] {
        r.par(&["log", "--oneline", "-S", "BRANCHNEEDLE", bad, "--"]);
    }

    r.git_ok(&["branch", "dup"]);
    r.git_ok(&["tag", "dup"]);
    r.par(&["log", "--oneline", "-S", "BRANCHNEEDLE", "dup", "--"]);
    r.par(&["log", "--oneline", "-S", "never_exists_zz99", "dup", "--"]);

    for rgx in [
        r"\bBRANCHNEEDLE\b",
        r".*BRANCHNEEDLE",
        r"^\s*def alpha_handler_42",
        r"never_exists_[0-9]+_zz99",
    ] {
        r.par(&["log", "--oneline", "-G", rgx, "--"]);
        r.assert_route(&["log", "--oneline", "-G", rgx, "--"], "accelerated-log");
    }
    r.par(&[
        "log",
        "-p",
        "--ignore-cr-at-eol",
        "--irreversible-delete",
        "--inter-hunk-context=2",
        "-S",
        "alpha_handler_12",
        "--",
    ]);

    // Mass-rename warning (`diff.renameLimit` >= 1024) on hit and 0-hit + `-l5`.
    let r_ren = TempRepo::new("mass-renames");
    let mut fi_ren = String::with_capacity(220_000);
    fi_ren.push_str(
        "commit refs/heads/main\nmark :1\ncommitter a <a@a> 1700000000 +0000\ndata 4\nbase\n",
    );
    for i in 1..=1050 {
        let body = format!("file_seed_{i}_line1\nfile_seed_{i}_line2\n");
        fi_ren.push_str(&format!("M 100644 inline a/x{i}.txt\ndata {}\n{body}", body.len()));
    }
    fi_ren.push('\n');
    let (mut prev_r, mut mark_r) = (1usize, 1usize);
    for i in 1..=65 {
        mark_r += 1;
        let d = format!("fill {i}\n");
        fi_ren.push_str(&format!(
            "commit refs/heads/main\nmark :{mark_r}\ncommitter a <a@a> {} +0000\ndata 4\nfill\nfrom :{prev_r}\nM 100644 inline fill.txt\ndata {}\n{d}",
            1_700_000_000 + i * 10,
            d.len()
        ));
        prev_r = mark_r;
    }
    mark_r += 1;
    fi_ren.push_str(&format!(
        "commit refs/heads/main\nmark :{mark_r}\ncommitter a <a@a> 1700009000 +0000\ndata 4\nmove\nfrom :{prev_r}\n"
    ));
    for i in 1..=1050 {
        let body = format!("file_seed_{i}_line1\nfile_seed_{i}_edited\n");
        fi_ren.push_str(&format!(
            "D a/x{i}.txt\nM 100644 inline b/y{i}.txt\ndata {}\n{body}",
            body.len()
        ));
    }
    fi_ren.push('\n');
    prev_r = mark_r;
    mark_r += 1;
    fi_ren.push_str(&format!(
        "commit refs/heads/main\nmark :{mark_r}\ncommitter a <a@a> 1700009100 +0000\ndata 4\nlate\nfrom :{prev_r}\nM 100644 inline late.txt\ndata 11\nLATENEEDLE\n\n"
    ));
    r_ren.fast_import(fi_ren.as_bytes());
    r_ren.git_ok(&["checkout", "-q", "-f", "main"]);
    r_ren.rebuild();

    r_ren.par(&["log", "--oneline", "-S", "LATENEEDLE", "--"]);
    r_ren.par(&["log", "--oneline", "-S", "NOPE_MISSING_99", "--"]);
    r_ren.par(&["log", "--oneline", "-l5", "-S", "NOPE_MISSING_99", "--"]);
    r_ren.assert_route(&["log", "--oneline", "-S", "LATENEEDLE", "--"], "accelerated-log");

    // Committed subdirectory `sub/.gitattributes` `!*.txt diff` warning + `core.attributesFile` invalidation.
    let r_attr = TempRepo::new("custom-attrs");
    for i in 1..=70 {
        r_attr.write_file("fill.txt", format!("step {i}\n").as_bytes());
        r_attr.commit_all(&format!("c{i}"));
    }
    let ext_attr = r_attr.cache.parent().unwrap().join("ext_gitattributes");
    fs::write(&ext_attr, b"*.txt diff\n").unwrap();
    r_attr.git_ok(&["config", "core.attributesFile", ext_attr.to_str().unwrap()]);
    r_attr.rebuild();
    for _ in 0..3 {
        r_attr.par(&["log", "--oneline", "-S", "NOPE_ATTR_99", "--"]);
    }
    fs::write(&ext_attr, b"!*.txt diff\n").unwrap();
    r_attr.par(&["log", "--oneline", "-S", "NOPE_ATTR_99", "--"]);
    r_attr.git_ok(&["config", "--unset", "core.attributesFile"]);

    r_attr.write_file("sub/.gitattributes", b"!*.txt diff\n");
    r_attr.write_file("sub/a.txt", b"hello\n");
    r_attr.commit_all("sub-attr");
    r_attr.write_file("late.txt", b"ZNEEDLE_ATTR\n");
    r_attr.commit_all("late-attr");
    r_attr.rebuild();
    r_attr.par(&["log", "--oneline", "-S", "ZNEEDLE_ATTR", "--"]);
    r_attr.par(&["log", "--oneline", "-S", "NOPE_ATTR_99", "--"]);

    // Oversize (`> 64 MiB`) blob marks only that commit saturated without aborting `.zgidx` build.
    let r_big = TempRepo::new("oversize-blob");
    let mut ch_b = Command::new(stock_git())
        .args(["fast-import", "--force", "--quiet"])
        .current_dir(&r_big.root)
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let mut stdin = std::io::BufWriter::new(ch_b.stdin.take().unwrap());
        let big_len = 65 * 1024 * 1024 + 17;
        write!(
            stdin,
            "commit refs/heads/main\nmark :1\ncommitter a <a@a> 1700000000 +0000\ndata 3\nbig\nM 100644 inline huge.bin\ndata {big_len}\n"
        )
        .unwrap();
        let chunk = vec![b'X'; 1024 * 1024];
        let mut rem = big_len;
        while rem > 0 {
            let n = rem.min(chunk.len());
            stdin.write_all(&chunk[..n]).unwrap();
            rem -= n;
        }
        writeln!(stdin).unwrap();
        let mut prev_b = 1usize;
        for i in 1..=68 {
            let (mk, msg, d) = (i + 1, format!("c_{i}"), format!("normal_tok_{i}\n"));
            write!(
                stdin,
                "commit refs/heads/main\nmark :{mk}\ncommitter a <a@a> {} +0000\ndata {}\n{msg}\nfrom :{prev_b}\nM 100644 inline small.txt\ndata {}\n{d}\n",
                1_700_000_000 + i * 10,
                msg.len(),
                d.len()
            )
            .unwrap();
            prev_b = mk;
        }
        stdin.flush().unwrap();
    }
    assert!(ch_b.wait().unwrap().success());
    r_big.git_ok(&["checkout", "-q", "-f", "main"]);
    r_big.rebuild();
    let doc_big = r_big.zgit_stdout(&["--doctor"]);
    assert!(doc_big.contains("1 saturated") && doc_big.contains("full-body checksum verified"));
    r_big.assert_route(&["log", "--oneline", "-S", "normal_tok_42", "--"], "accelerated-log");
}

#[test]
fn grep_author_committer_notes_and_mailmap() {
    let r = TempRepo::new("grep-author-meta");
    let mut fi = Vec::with_capacity(128 * 1024);
    for i in 1..=600usize {
        let (author, committer, msg, body) = match i {
            120 => (
                "Old Alias <legacy@corp.test>",
                "Release Bot <relbot@corp.test>",
                "fix(parser): resolve CVE-2026-4242_alpha overflow",
                "payload_alpha_120\n",
            ),
            280 => (
                "Alice Security <alice@sec.test>",
                "Release Bot <relbot@corp.test>",
                "feat(auth): harden KeyedSip4 [tag+v2] check",
                "payload_beta_280\n",
            ),
            440 => (
                "Alex Architect <alex@zengit.test>",
                "CI Runner <ci@zengit.test>",
                "perf(index): fix Bloom folding & index compaction",
                "payload_gamma_440\n",
            ),
            _ => (
                "Builder <dev@zengit.test>",
                "Builder <dev@zengit.test>",
                "chore: routine incremental build step",
                "routine_line\n",
            ),
        };
        let ts = 1_700_000_000 + (i as u64) * 30;
        write!(
            &mut fi,
            "commit refs/heads/main\nmark :{i}\nauthor {author} {ts} +0000\ncommitter {committer} {ts} +0000\ndata {}\n{msg}\n{}M 100644 inline src/f_{}.rs\ndata {}\n{body}",
            msg.len(),
            if i > 1 { format!("from :{}\n", i - 1) } else { String::new() },
            i % 12,
            body.len()
        )
        .unwrap();
    }
    r.fast_import(&fi);
    r.git_ok(&["checkout", "-q", "-f", "main"]);

    r.git_ok(&["checkout", "-q", "-b", "side", "HEAD~5"]);
    r.write_file("src/side.rs", b"pub fn side_fn() {}\n");
    r.commit_all("feat(side): branch feature");
    r.git_ok(&["checkout", "-q", "main"]);
    r.git_ok(&["merge", "--no-ff", "-m", "Merge side: UNIQUE_MERGE_MSG_777", "side"]);
    r.rebuild();

    r.par_all(&[
        &["log", "--grep=CVE-2026-4242_alpha", "--oneline"],
        &["log", "-i", "--grep=keyedsip4", "--oneline"],
        &["log", "-F", "--grep=[tag+v2]", "--oneline"],
        &["log", "-E", "--grep=CVE-2026-4242|KeyedSip4", "--oneline"],
        &["log", "--grep=CVE-2026-4242\\|KeyedSip4", "--oneline"],
        &["log", "--all-match", "--grep=fix", "--grep=Bloom", "--oneline"],
        &["log", "--grep=UNIQUE_MERGE_MSG_777", "--oneline"],
        &["log", "--no-merges", "--grep=UNIQUE_MERGE_MSG_777", "--oneline"],
        &["log", "--grep=ZZZ_NO_SUCH_COMMIT_MSG_999", "--oneline"],
        &["log", "--author=Alice Security", "--oneline"],
        &["log", "--committer=Release Bot", "-n", "5", "--oneline"],
        &["log", "--all-match", "--author=Alice Security", "--author=Alex Architect", "--oneline"],
        &["log", "--author=Alex Architect", "--grep=Bloom", "--oneline"],
        &["log", "--grep=CVE-2026-4242", "-S", "payload_alpha_120", "--oneline"],
        &["log", "HEAD~250..HEAD", "--grep=Bloom", "--oneline"],
    ]);
    r.assert_route(&["log", "--grep=CVE-2026-4242_alpha", "--oneline"], "accelerated-log");

    r.write_file(".mailmap", b"Canonical Hero <hero@corp.test> <legacy@corp.test>\n");
    r.par(&["log", "--author=Canonical Hero", "--oneline"]);
    r.par(&["log", "--no-mailmap", "--author=Canonical Hero", "--oneline"]);

    r.git_ok(&["notes", "add", "-m", "SECRET_NOTE_MARKER_888", "HEAD~2"]);
    r.par(&["log", "--grep=SECRET_NOTE_MARKER_888", "--oneline"]);
    r.par(&["log", "--no-notes", "--grep=SECRET_NOTE_MARKER_888", "--oneline"]);
}

#[test]
fn standalone_path_history_evil_merges_and_ranges() {
    let r = TempRepo::new("standalone-path");
    r.write_file("src/core.rs", b"v1\n");
    r.write_file("src/other.rs", b"o1\n");
    r.commit_all("init");

    for i in 2..=80 {
        if i % 15 == 0 {
            r.write_file("src/core.rs", format!("v{i}\n").as_bytes());
        } else {
            r.write_file("src/other.rs", format!("o{i}\n").as_bytes());
        }
        r.commit_all(&format!("step-{i}"));
    }

    r.git_ok(&["checkout", "-q", "-b", "treesame-side", "HEAD~4"]);
    r.write_file("src/side_only.rs", b"side-other\n");
    r.commit_all("side-other-change");
    r.git_ok(&["checkout", "-q", "main"]);
    r.git_ok(&["merge", "--no-ff", "-m", "treesame-merge", "treesame-side"]);

    r.git_ok(&["checkout", "-q", "-b", "evil-side", "HEAD~3"]);
    r.write_file("src/evil_side_only.rs", b"evil-side-other\n");
    r.commit_all("evil-side-commit");
    r.git_ok(&["checkout", "-q", "main"]);
    r.git_ok(&["merge", "--no-ff", "--no-commit", "evil-side"]);
    r.write_file("src/core.rs", b"evil-merge-resolution-unique\n");
    r.git_ok(&["add", "src/core.rs"]);
    r.git_ok(&["commit", "-q", "-m", "evil-merge-core"]);

    for i in 81..=140 {
        r.write_file("src/other.rs", format!("post-{i}\n").as_bytes());
        r.commit_all(&format!("post-{i}"));
    }
    r.rebuild();

    r.par_all(&[
        &["log", "--oneline", "--", "src/core.rs"],
        &["log", "-p", "-n", "4", "--", "src/core.rs"],
        &["log", "--stat", "--", "src/core.rs"],
        &["log", "--name-status", "--", "src/core.rs"],
        &["log", "--no-merges", "--oneline", "--", "src/core.rs"],
        &["log", "--first-parent", "--oneline", "--", "src/core.rs"],
        &["log", "--reverse", "--oneline", "--", "src/core.rs"],
        &["log", "HEAD~80..HEAD", "--oneline", "--", "src/core.rs"],
        &["log", "--oneline", "--", "src/does_not_exist.rs"],
        &["log", "--oneline", "--", "src"],
    ]);
    r.assert_route(&["log", "--oneline", "--", "src/core.rs"], "accelerated-log");
}

#[test]
fn singleflight_status_diff_storm_and_stats_redaction() {
    let r = TempRepo::new("sf-and-stats");
    for i in 0..40 {
        r.write_file(&format!("pkg/mod_{i}.rs"), format!("pub const V: usize = {i};\n").as_bytes());
    }
    r.commit_all("seed");
    r.write_file("pkg/mod_0.rs", b"pub const V: usize = 999;\n");
    r.write_file("pkg/untracked_new.rs", b"// untracked\n");

    r.zgit_ok(&["--stats", "--enable"]);
    r.rebuild();

    let bar = Arc::new(Barrier::new(16));
    let expected_status = r.git(&["status", "--porcelain", "-b"]).stdout;
    std::thread::scope(|s| {
        let hs: Vec<_> = (0..16)
            .map(|_| {
                let (b, r_ref) = (Arc::clone(&bar), &r);
                s.spawn(move || {
                    b.wait();
                    r_ref.zgit(&["status", "--porcelain", "-b"])
                })
            })
            .collect();
        for h in hs {
            let out = h.join().unwrap();
            assert!(out.status.success() && out.stdout == expected_status);
        }
    });

    r.write_file("pkg/mod_1.rs", b"pub const V: usize = 7777;\n");
    r.par(&["status", "--porcelain", "-b"]);
    r.par(&["diff", "--numstat"]);

    let _ = r.zgit(&[
        "-c",
        "http.extraheader=BEARER_ULTRA_SECRET_TOKEN_XYZ",
        "log",
        "--oneline",
        "-S",
        "SUPER_SECRET_PICKAXE_NEEDLE_777",
        "--grep=SUPER_SECRET_GREP_PATTERN_888",
        "--",
        "secret_private_key_name.pem",
    ]);

    let stats_json = r.zgit_stdout(&["--stats", "--json"]);
    assert!(
        stats_json.contains("\"status_porcelain\":17")
            && stats_json.contains("\"singleflight_leader\":")
    );
    let raw_stats = fs::read(r.cache.join("stats.bin")).expect("read stats.bin");
    for forbidden in [
        &b"BEARER_ULTRA_SECRET_TOKEN_XYZ"[..],
        b"SUPER_SECRET_PICKAXE_NEEDLE_777",
        b"SUPER_SECRET_GREP_PATTERN_888",
        b"secret_private_key_name.pem",
    ] {
        assert!(!raw_stats.windows(forbidden.len()).any(|w| w == forbidden));
    }
}

#[test]
fn follow_with_until_cutoff_before_rename_matches_stock_git() {
    let r = TempRepo::new("follow-until-rename");
    let mut fi = String::with_capacity(64 * 1024);
    let c1_body =
        "pub fn legacy_entry() -> u32 {\n    let follow_until_tok = 91;\n    follow_until_tok\n}\n";
    let c2_body =
        "pub fn legacy_entry() -> u32 {\n    let follow_until_tok = 92;\n    follow_until_tok\n}\n";
    fi.push_str(&format!(
        "commit refs/heads/main\nmark :1\nauthor Dev <d@e.co> 1700000100 +0000\ncommitter Dev <d@e.co> 1700000100 +0000\ndata 4\nc001\nM 100644 inline src/legacy_name.rs\ndata {}\n{c1_body}\n\
         commit refs/heads/main\nmark :2\nauthor Dev <d@e.co> 1700000200 +0000\ncommitter Dev <d@e.co> 1700000200 +0000\ndata 4\nc002\nfrom :1\nM 100644 inline src/legacy_name.rs\ndata {}\n{c2_body}\n",
        c1_body.len(),
        c2_body.len()
    ));
    for i in 3..=525usize {
        let ts = 1_700_000_300u64 + (i as u64);
        let body = format!("pub const FILLER_{i}: usize = {i};\n");
        fi.push_str(&format!(
            "commit refs/heads/main\nmark :{i}\nauthor Dev <d@e.co> {ts} +0000\ncommitter Dev <d@e.co> {ts} +0000\ndata 4\nf{i:03}\nfrom :{}\nM 100644 inline src/filler.rs\ndata {}\n{body}\n",
            i - 1,
            body.len()
        ));
    }
    fi.push_str(&format!(
        "commit refs/heads/main\nmark :526\nauthor Dev <d@e.co> 1700050000 +0000\ncommitter Dev <d@e.co> 1700050000 +0000\ndata 6\nrename\nfrom :525\nD src/legacy_name.rs\nM 100644 inline src/modern_name.rs\ndata {}\n{c2_body}\n",
        c2_body.len()
    ));
    r.fast_import(fi.as_bytes());
    r.git_ok(&["checkout", "-q", "-f", "main"]);
    r.git_ok(&["tag", "base_tag", "HEAD~525"]);
    r.rebuild();

    r.par_all(&[
        &["log", "--oneline", "--until=@1700010000", "--follow", "--", "src/modern_name.rs"],
        &[
            "log",
            "--oneline",
            "--until=@1700010000",
            "--follow",
            "-S",
            "follow_until_tok",
            "--",
            "src/modern_name.rs",
        ],
        &[
            "log",
            "--oneline",
            "--until=@1700010000",
            "--follow",
            "base_tag..HEAD",
            "--",
            "src/modern_name.rs",
        ],
    ]);
}
