//! TREESAME merge simplification, revision graph ranges, regex anchors, author/grep filters, and storm deduplication.

use std::{
    fs,
    path::Path,
    process::{Command, Stdio},
    sync::{Arc, Barrier},
};

use super::harness::{TempRepo, stock_git, zgit_bin};

#[test]
fn path_treesame_merge_simplification_parity() {
    let r = TempRepo::new("path-treesame");
    assert!(r.git(&["checkout", "-b", "main"]).status.success());

    //Build >520 commits via single-process `git fast-import` (~5 ms instead of 1,060 forks!)
    //so warm/small-history thresholds never bypass the index.
    r.write_file(
        "src/core/planner.rs",
        b"pub fn plan() { let qz = 1; let xyz = 2; }\n",
    );
    r.write_file("docs/setup.md", b"initial setup line\n");
    r.commit_all("seed planner and docs");
    {
        use std::io::Write as _;
        let mut fi = Command::new(stock_git())
            .args(["fast-import", "--quiet"])
            .current_dir(&r.root)
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        let mut stream = Vec::with_capacity(64 * 1024);
        for i in 0..530usize {
            let body = format!("line {i} common_context_anchor\n");
            let msg = format!("noise {i}\n");
            let ts = 1_700_000_100usize + i;
            stream.extend_from_slice(b"commit refs/heads/main\n");
            stream.extend_from_slice(format!("committer T <t@e.com> {ts} +0000\n").as_bytes());
            stream.extend_from_slice(format!("data {}\n{}", msg.len(), msg).as_bytes());
            if i == 0 {
                stream.extend_from_slice(b"from refs/heads/main^0\n");
            }
            stream.extend_from_slice(b"M 100644 inline noise/log.txt\n");
            stream.extend_from_slice(format!("data {}\n{}", body.len(), body).as_bytes());
        }
        stream.extend_from_slice(b"done\n");
        fi.stdin.as_mut().unwrap().write_all(&stream).unwrap();
        assert!(fi.wait().unwrap().success());
        assert!(r.git(&["reset", "--hard", "HEAD"]).status.success());
    }

    //Side branch 1: edit then revert `src/core/planner.rs` (`TREESAME` on merge -> must prune!).
    assert!(r.git(&["checkout", "-b", "side-revert"]).status.success());
    r.write_file(
        "src/core/planner.rs",
        b"pub fn plan() { let reverted_tok = 99; }\n",
    );
    r.commit_all("temp planner edit");
    r.write_file(
        "src/core/planner.rs",
        b"pub fn plan() { let qz = 1; let xyz = 2; }\n",
    );
    r.commit_all("revert planner edit");
    assert!(r.git(&["checkout", "main"]).status.success());
    r.write_file("other.txt", b"main advance 1\n");
    r.commit_all("main advance 1");
    assert!(
        r.git(&["merge", "--no-ff", "side-revert", "-m", "merge side-revert"])
            .status
            .success()
    );

    //Side branch 2: real feature change in `src/core/planner.rs` + evil merge modification.
    assert!(r.git(&["checkout", "-b", "side-feat"]).status.success());
    r.write_file(
        "src/core/planner.rs",
        b"pub fn plan() { let qz = 1; let xyz = 2; let side_feat_tok = 7; }\n",
    );
    r.commit_all("side feature planner");
    assert!(r.git(&["checkout", "main"]).status.success());
    r.write_file("docs/setup.md", b"initial setup line\nalpha_or_beta_doc\n");
    r.commit_all("docs update on main");
    let _ = r.git(&["merge", "--no-ff", "--no-commit", "side-feat"]);
    //Evil merge: inject an extra token not present in either parent!
    r.write_file(
        "src/core/planner.rs",
        b"pub fn plan() { let qz = 1; let xyz = 2; let side_feat_tok = 7; let evil_merge_tok = 8; }\n",
    );
    r.commit_all("evil merge side-feat");

    // Context-only line match for `-U0 -G`: target line stays unchanged while neighbor changes.
    r.write_file(
        "docs/u0.txt",
        b"unchanged_u0_neighbor_line\nmutated_line_v1\n",
    );
    r.commit_all("seed u0 file");
    r.write_file(
        "docs/u0.txt",
        b"unchanged_u0_neighbor_line\nmutated_line_v2\n",
    );
    r.commit_all("mutate adjacent line");

    assert!(r.zgit(&["--rebuild-index"]).status.success());

    // 1. `-U0 -G` + `--reverse --reverse`:
    r.assert_parity(&[
        "log",
        "--oneline",
        "-U0",
        "-G",
        "unchanged_u0_neighbor_line",
    ]);
    r.assert_parity(&["log", "--oneline", "-G", "unchanged_u0_neighbor_line"]);
    r.assert_parity(&[
        "log",
        "--oneline",
        "--reverse",
        "--reverse",
        "-S",
        "common_context_anchor",
    ]);

    // 2.2-byte (`qz`) and 3-byte (`xyz`) `-S` needles + zero-hit needle:
    r.assert_parity(&["log", "--oneline", "-S", "qz"]);
    r.assert_parity(&["log", "--oneline", "-S", "xyz"]);
    r.assert_parity(&["log", "--oneline", "-S", "zz_nonexistent_2b"]);
    r.assert_parity(&["log", "--oneline", "-G", "[invalid_regex"]);

    // 3.Path-scoped `TREESAME` merge simplification (revert branch pruned, side-feat kept, evil merge handled,
    // directory pathspec, and unindexed `-G` alternation with pathspec):
    r.assert_parity(&[
        "log",
        "--oneline",
        "-S",
        "reverted_tok",
        "--",
        "src/core/planner.rs",
    ]);
    r.assert_parity(&[
        "log",
        "--oneline",
        "-S",
        "side_feat_tok",
        "--",
        "src/core/planner.rs",
    ]);
    r.assert_parity(&[
        "log",
        "--oneline",
        "-S",
        "evil_merge_tok",
        "--",
        "src/core/planner.rs",
    ]);
    r.assert_parity(&[
        "log",
        "--oneline",
        "--first-parent",
        "-S",
        "evil_merge_tok",
        "--",
        "src/core/planner.rs",
    ]);
    r.assert_parity(&["log", "--oneline", "-S", "qz", "--", "src/core"]);
    r.assert_parity(&[
        "log",
        "--oneline",
        "-G",
        "alpha|beta",
        "--",
        "docs/setup.md",
    ]);
    r.assert_parity(&[
        "log",
        "--oneline",
        "--reverse",
        "-S",
        "side_feat_tok",
        "--",
        "src/core/planner.rs",
    ]);

    // 4.Pending tip window (`<= 64` new linear commits without `--rebuild-index`):
    for j in 0..7 {
        r.write_file(
            "src/core/planner.rs",
            format!("pub fn tip_{j}() {{ let tip_win_tok = {j}; }}\n").as_bytes(),
        );
        r.commit_all(&format!("tip window {j}"));
    }
    r.assert_parity(&["log", "--oneline", "-S", "tip_win_tok"]);
    r.assert_parity(&[
        "log",
        "--oneline",
        "-S",
        "tip_win_tok",
        "--",
        "src/core/planner.rs",
    ]);

    // 5. Shallow `--rebuild-index` followed by `--unshallow`:
    let shallow_dir = r.root.parent().unwrap().join("shallow-clone");
    let file_url = format!("file://{}", r.root.display());
    assert!(
        Command::new(stock_git())
            .args([
                "clone",
                "--depth=5",
                &file_url,
                shallow_dir.to_str().unwrap()
            ])
            .status()
            .unwrap()
            .success()
    );
    let out_rb = Command::new(zgit_bin())
        .arg("--rebuild-index")
        .current_dir(&shallow_dir)
        .env("ZGIT_GIT_BIN", stock_git())
        .env("ZGIT_CACHE_DIR", &r.cache)
        .output()
        .unwrap();
    assert!(out_rb.status.success());
    assert!(
        Command::new(stock_git())
            .args(["fetch", "--unshallow"])
            .current_dir(&shallow_dir)
            .status()
            .unwrap()
            .success()
    );
    let g_unsh = Command::new(stock_git())
        .args(["--no-pager", "log", "--oneline", "-S", "qz"])
        .current_dir(&shallow_dir)
        .output()
        .unwrap();
    let z_unsh = Command::new(zgit_bin())
        .args(["--no-pager", "log", "--oneline", "-S", "qz"])
        .current_dir(&shallow_dir)
        .env("ZGIT_GIT_BIN", stock_git())
        .env("ZGIT_CACHE_DIR", &r.cache)
        .output()
        .unwrap();
    assert_eq!(g_unsh.stdout, z_unsh.stdout, "unshallow parity mismatch!");
}

#[cfg(unix)]
#[test]
fn treesame_merges_and_boundary_revisions() {
    use std::os::unix::fs::PermissionsExt;

    let r = TempRepo::new("treesame-boundary");

    // 1.F1: replacing 800 short 3-digit lines (`< 8` bytes/line) must never hang `LineDiff`:
    let a_short: String = (100..900).map(|i| format!("{i}\n")).collect();
    let b_short: String = (900..1700).map(|i| format!("{i}\n")).collect();
    r.write_file("nums.txt", a_short.as_bytes());
    r.commit_all("short lines base");
    r.write_file("nums.txt", b_short.as_bytes());
    r.commit_all("short lines replaced");

    // 2.F2: submodule gitlink (`160000`) queried with trailing slash `-- vendor/lib/`:
    assert!(
        r.git(&[
            "update-index",
            "--add",
            "--cacheinfo",
            "160000,1111111111111111111111111111111111111111,vendor/lib",
        ])
        .status
        .success()
    );
    assert!(
        r.git(&["commit", "-q", "-m", "add submodule"])
            .status
            .success()
    );
    assert!(
        r.git(&[
            "update-index",
            "--cacheinfo",
            "160000,2222222222222222222222222222222222222222,vendor/lib",
        ])
        .status
        .success()
    );
    assert!(
        r.git(&["commit", "-q", "-m", "bump submodule"])
            .status
            .success()
    );

    // 3.F5: `dir/.` and `-C dir -- .` across file <-> directory merge:
    let main_br = String::from_utf8(r.git(&["branch", "--show-current"]).stdout)
        .unwrap()
        .trim()
        .to_string();
    assert!(r.git(&["checkout", "-q", "-b", "f5_p1"]).status.success());
    r.write_file("dir/a.txt", b"f5_folder_needle\n");
    r.commit_all("f5 folder");
    assert!(r.git(&["rm", "-r", "-q", "dir"]).status.success());
    r.write_file("dir", b"plain file y\n");
    r.commit_all("f5 file y");
    assert!(
        r.git(&["checkout", "-q", "-b", "f5_p2", &main_br])
            .status
            .success()
    );
    r.write_file("dir", b"plain file x\n");
    r.commit_all("f5 file x");
    assert!(r.git(&["checkout", "-q", "f5_p1"]).status.success());
    let _ = r.git(&["merge", "-q", "--no-commit", "-s", "ours", "f5_p2"]);
    r.write_file("dir", b"plain file x\n");
    r.commit_all("f5 merge keeps file");
    assert!(r.git(&["rm", "-q", "dir"]).status.success());
    r.write_file("dir/b.txt", b"later\n");
    r.commit_all("f5 dir again");

    assert!(r.zgit(&["--rebuild-index"]).status.success());

    r.assert_parity(&["log", "--oneline", "-S", "1234"]);
    r.assert_parity(&["log", "--oneline", "-S", "2222222222", "--", "vendor/lib"]);
    r.assert_parity(&["log", "--oneline", "-S", "2222222222", "--", "vendor/lib/"]);
    r.assert_parity(&["log", "--oneline", "-S", "Subproject", "--", "vendor/lib/"]);
    r.assert_parity(&["log", "--format=%s", "-S", "f5_folder_needle", "--", "dir/"]);
    r.assert_parity(&[
        "log",
        "--format=%s",
        "-S",
        "f5_folder_needle",
        "--",
        "dir/.",
    ]);
    r.assert_parity(&[
        "-C",
        "dir",
        "log",
        "--format=%s",
        "-S",
        "f5_folder_needle",
        "--",
        ".",
    ]);

    // 4.F4: invalid option values on warm 0-hit queries must return Git's exact error code:
    for bad in [
        &["log", "--oneline", "--stat=bogus", "-S", "zz_none_r8"][..],
        &[
            "log",
            "--oneline",
            "--diff-algorithm=bogus",
            "-S",
            "zz_none_r8",
        ][..],
        &["log", "--oneline", "-Uabc", "-S", "zz_none_r8"][..],
        &["log", "--oneline", "-Mxyz", "-S", "zz_none_r8"][..],
        &[
            "log",
            "--oneline",
            "--name-only",
            "--name-status",
            "-S",
            "zz_none_r8",
        ][..],
    ] {
        r.assert_parity(bad);
    }

    // 5.F6: `GIT_TEST_ASSUME_DIFFERENT_OWNER=1` on `rev-parse HEAD` and warm 0-hit `log -S`:
    for cmd in [&["rev-parse", "HEAD"][..], &["log", "-S", "zz_none_r8"][..]] {
        let g = Command::new(stock_git())
            .args(cmd)
            .current_dir(&r.root)
            .env("GIT_TEST_ASSUME_DIFFERENT_OWNER", "1")
            .output()
            .unwrap();
        let z = Command::new(zgit_bin())
            .args(cmd)
            .current_dir(&r.root)
            .env("ZGIT_GIT_BIN", stock_git())
            .env("ZGIT_CACHE_DIR", &r.cache)
            .env("GIT_TEST_ASSUME_DIFFERENT_OWNER", "1")
            .output()
            .unwrap();
        assert_eq!(
            g.status.code(),
            z.status.code(),
            "F6 owner check mismatch on {cmd:?}"
        );
        assert_eq!(g.stdout, z.stdout);
    }

    // 6.F8: shared `2775` cache directory with non-zgit files keeps `2775` mode:
    let shared_cache = r.root.parent().unwrap().join("shared_2775_cache");
    fs::create_dir_all(&shared_cache).unwrap();
    fs::write(shared_cache.join("foreign.txt"), b"keep\n").unwrap();
    fs::set_permissions(&shared_cache, fs::Permissions::from_mode(0o2775)).unwrap();
    let out_sh = Command::new(zgit_bin())
        .args(["log", "--oneline", "-S", "1234"])
        .current_dir(&r.root)
        .env("ZGIT_GIT_BIN", stock_git())
        .env("ZGIT_CACHE_DIR", &shared_cache)
        .output()
        .unwrap();
    assert!(out_sh.status.success());
    assert_eq!(
        fs::metadata(&shared_cache).unwrap().permissions().mode() & 0o7777,
        0o2775,
        "shared 2775 cache dir mode was clobbered!"
    );
}

#[cfg(unix)]
#[test]
fn octopus_treesame_zero_hit_probe_and_pipefail() {
    use std::os::unix::fs::PermissionsExt;

    // 1.Octopus / side-branch TREESAME zero-hit probe (both zero-subprocess and fallback probe paths)
    // + legacy `100664` mode + empty subtree inside merged directory:
    let r = TempRepo::new("octopus-treesame");
    r.write_file("dir/a.txt", b"base a\n");
    r.commit_all("c0");
    let base_oid = String::from_utf8(r.git(&["rev-parse", "HEAD"]).stdout)
        .unwrap()
        .trim()
        .to_string();

    assert!(
        r.git(&["checkout", "-q", "-b", "side1", &base_oid])
            .status
            .success()
    );
    r.write_file("dir/b.c", b"side1 tok_pruned_r9\n");
    r.commit_all("side1_hit");

    assert!(
        r.git(&["checkout", "-q", "-b", "side2", &base_oid])
            .status
            .success()
    );
    r.write_file("dir/b.c", b"side2 other\n");
    r.commit_all("side2_other");

    assert!(
        r.git(&["checkout", "-q", "-B", "main", &base_oid])
            .status
            .success()
    );
    r.write_file("dir/a.txt", b"main a updated\n");
    r.commit_all("main_advance");
    let m_tree = String::from_utf8(r.git(&["rev-parse", "HEAD^{tree}"]).stdout)
        .unwrap()
        .trim()
        .to_string();
    let s1 = String::from_utf8(r.git(&["rev-parse", "side1"]).stdout)
        .unwrap()
        .trim()
        .to_string();
    let s2 = String::from_utf8(r.git(&["rev-parse", "side2"]).stdout)
        .unwrap()
        .trim()
        .to_string();
    let m_head = String::from_utf8(r.git(&["rev-parse", "HEAD"]).stdout)
        .unwrap()
        .trim()
        .to_string();
    let octo = String::from_utf8(
        r.git(&[
            "commit-tree",
            &m_tree,
            "-p",
            &m_head,
            "-p",
            &s1,
            "-p",
            &s2,
            "-m",
            "octopus_keep_main",
        ])
        .stdout,
    )
    .unwrap()
    .trim()
    .to_string();
    assert!(r.git(&["reset", "--hard", "-q", &octo]).status.success());
    assert!(
        r.git(&["commit-graph", "write", "--reachable", "--changed-paths"])
            .status
            .success()
    );
    assert!(r.zgit(&["--rebuild-index"]).status.success());

    r.assert_parity(&[
        "log",
        "--format=%h %s",
        "-S",
        "tok_pruned_r9",
        "--",
        "dir/b.c",
    ]);
    r.assert_parity(&[
        "-c",
        "color.ui=never",
        "log",
        "--format=%h %s",
        "-S",
        "tok_pruned_r9",
        "--",
        "dir/b.c",
    ]);
    r.assert_parity(&["log", "--format=%h %s", "-S", "x", "--", "dir/b.c"]);

    // 2.KeyedSip4 algebraic MSB differential tamper + exposed `0644` `zgit.key` replacement:
    let zgidx = fs::read_dir(&r.cache)
        .unwrap()
        .filter_map(Result::ok)
        .map(|e| e.path())
        .find(|p| p.extension().and_then(|s| s.to_str()) == Some("zgidx"))
        .unwrap();
    let mut raw = fs::read(&zgidx).unwrap();
    let len = raw.len();
    if len >= 136 {
        let off = len - 64;
        let w0 = u64::from_le_bytes(raw[off..off + 8].try_into().unwrap()) ^ (1u64 << 63);
        let w1 =
            u64::from_le_bytes(raw[off + 8..off + 16].try_into().unwrap()).wrapping_add(1u64 << 63);
        raw[off..off + 8].copy_from_slice(&w0.to_le_bytes());
        raw[off + 8..off + 16].copy_from_slice(&w1.to_le_bytes());
        fs::write(&zgidx, &raw).unwrap();
    }
    r.assert_parity(&["log", "--oneline", "-S", "updated"]);

    let key_path = r.cache.join("zgit.key");
    fs::set_permissions(&key_path, fs::Permissions::from_mode(0o644)).unwrap();
    r.assert_parity(&["log", "--oneline", "-S", "updated"]);
    assert_eq!(
        fs::symlink_metadata(&key_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600,
        "exposed 0644 zgit.key was not replaced with 0600!"
    );

    // 3.>34-bit `CDAT` timestamp wrap refresh when `commit-graph` is written after initial `.zgidx`:
    let rd = TempRepo::new("dates34");
    rd.write_file("f", b"seed\n");
    rd.commit_all("seed");
    let b0 = String::from_utf8(rd.git(&["rev-parse", "HEAD"]).stdout)
        .unwrap()
        .trim()
        .to_string();
    assert!(
        rd.git(&["checkout", "-q", "-b", "br_hi", &b0])
            .status
            .success()
    );
    rd.write_file("f", b"needle_34bit hi\n");
    assert!(
        Command::new(stock_git())
            .args(["commit", "-am", "hi_ts"])
            .current_dir(&rd.root)
            .env("GIT_COMMITTER_DATE", "@17179869200 +0000")
            .env("GIT_AUTHOR_DATE", "@17179869200 +0000")
            .status()
            .unwrap()
            .success()
    );
    assert!(
        rd.git(&["checkout", "-q", "-B", "main", &b0])
            .status
            .success()
    );
    rd.write_file("f", b"needle_34bit mid\n");
    assert!(
        Command::new(stock_git())
            .args(["commit", "-am", "mid_ts"])
            .current_dir(&rd.root)
            .env("GIT_COMMITTER_DATE", "@5000000000 +0000")
            .env("GIT_AUTHOR_DATE", "@5000000000 +0000")
            .status()
            .unwrap()
            .success()
    );
    let _ = rd.git(&["merge", "-q", "--no-commit", "-s", "ours", "br_hi"]);
    rd.write_file("f", b"merged both\n");
    assert!(
        Command::new(stock_git())
            .args(["commit", "-am", "merge_ts"])
            .current_dir(&rd.root)
            .env("GIT_COMMITTER_DATE", "@6000000000 +0000")
            .env("GIT_AUTHOR_DATE", "@6000000000 +0000")
            .status()
            .unwrap()
            .success()
    );
    assert!(rd.zgit(&["--rebuild-index"]).status.success());
    rd.assert_parity(&["log", "--format=%s", "-S", "needle_34bit", "--", "f"]);
    rd.assert_parity(&["log", "--format=%s", "-S", "needle_34bit"]);
    assert!(
        rd.git(&["commit-graph", "write", "--reachable", "--changed-paths"])
            .status
            .success()
    );
    rd.assert_parity(&["log", "--format=%s", "-S", "needle_34bit", "--", "f"]);
    rd.assert_parity(&["log", "--format=%s", "-S", "needle_34bit"]);

    // 4.Invalid `.git` file inside outer repo + broken `.git/config` + `RLIMIT_NPROC=1`:
    let inner = r.root.join("nested_broken");
    fs::create_dir_all(&inner).unwrap();
    fs::write(inner.join(".git"), b"not a valid gitfile\n").unwrap();
    for cmd in [
        &["rev-parse", "HEAD"][..],
        &["log", "--oneline", "-S", "zz_none"][..],
    ] {
        let g = Command::new(stock_git())
            .args(cmd)
            .current_dir(&inner)
            .output()
            .unwrap();
        let z = Command::new(zgit_bin())
            .args(cmd)
            .current_dir(&inner)
            .env("ZGIT_GIT_BIN", stock_git())
            .env("ZGIT_CACHE_DIR", &r.cache)
            .output()
            .unwrap();
        assert_eq!(
            g.status.code(),
            z.status.code(),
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
    assert!(
        nproc_out.success(),
        "zgit aborted or failed under RLIMIT_NPROC=1!"
    );

    // 5.2-byte / 3-byte `-S` line-domain soundness under `diff.renames = copies` when a commit
    //simultaneously modifies a copy-source file (leaving the 2B/3B token on an unchanged line)
    //and adds a copy destination with that token removed:
    let rc = TempRepo::new("copies_short");
    assert!(
        rc.git(&["config", "diff.renames", "copies"])
            .status
            .success()
    );
    let mut base_src = String::new();
    for line_no in 0..20 {
        base_src.push_str(&format!("line_{line_no:02}_padding_alpha_beta_gamma\n"));
    }
    base_src.push_str("unchanged_anchor q7 q7x tail\n");
    rc.write_file("orig.txt", base_src.as_bytes());
    rc.commit_all("seed_orig");
    let mod_orig = base_src.replacen("line_00", "line_00_edited", 1);
    let copy_dst = base_src.replace("q7 q7x ", "");
    rc.write_file("orig.txt", mod_orig.as_bytes());
    rc.write_file("copied.txt", copy_dst.as_bytes());
    rc.commit_all("copy_with_short_removed");
    assert!(rc.zgit(&["--rebuild-index"]).status.success());
    for short_tok in ["q7", "q7x", "zz", "z9x"] {
        rc.assert_parity(&["log", "--oneline", "-S", short_tok]);
        rc.assert_parity(&["log", "-C", "--name-status", "-S", short_tok]);
    }

    // 6. N3: `set -o pipefail; zgit log --oneline -S <tok> HEAD~N..HEAD | grep -q ...`
    //must exit `0` (not `141` SIGPIPE) when all real hits occur in chunk 0 and trailing chunks
    //have zero real output after the pipe reader closes:
    let rn3 = TempRepo::new("n3_pipefail");
    rn3.write_file("seed.txt", b"initial\n");
    rn3.commit_all("c0");
    for k in 1..=60 {
        //Create Bloom candidates via 4-gram overlap ("need" + "edle" + "dle_" + "le_w" + "e_wo" + "_wor" + "word")
        //on separate lines so Bloom matches `needle_word` while Git `-S needle_word` sees 0 hits on k=1..58!
        let body = if k >= 59 {
            format!("hit_marker_{k} needle_word\n")
        } else {
            format!("step_{k} need edle dle_ le_w e_wo _wor word\n")
        };
        rn3.write_file("f.txt", body.as_bytes());
        let msg = if k >= 59 {
            format!("hit_marker_{k}")
        } else {
            format!("step_{k}")
        };
        rn3.commit_all(&msg);
    }
    assert!(rn3.zgit(&["--rebuild-index"]).status.success());
    let pipe_cmd = format!(
        "set -o pipefail; {:?} log --oneline -S needle_word HEAD~59..HEAD | grep -q hit_marker",
        zgit_bin()
    );
    let st = Command::new("/bin/bash")
        .args(["-c", &pipe_cmd])
        .current_dir(&rn3.root)
        .env("ZGIT_GIT_BIN", stock_git())
        .env("ZGIT_CACHE_DIR", &rn3.cache)
        .status()
        .unwrap();
    assert!(
        st.success(),
        "N3 pipefail regression: expected exit 0 when no output remains after pipe close, got {st:?}"
    );
}

#[cfg(unix)]
#[test]
fn wide_commit_graph_and_revision_walk_parity() {
    use std::io::{Read, Write};
    use std::os::unix::fs::PermissionsExt;

    // 1.F0a: Concurrent `git repack -adq` during index build must never truncate `-- <path>` history!
    let rgc = TempRepo::new("f0_gc");
    for i in 1..=36 {
        rgc.write_file(&format!("src/f{i}.txt"), format!("TOK_GC {i}\n").as_bytes());
        rgc.write_file("other/z.txt", format!("{i}\n").as_bytes());
        rgc.commit_all(&format!("c{i}"));
        if i == 24 {
            assert!(rgc.git(&["repack", "-adq"]).status.success());
        }
    }
    let wrap = rgc.root.parent().unwrap().join("w1_git_with_gc.sh");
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
    let gc_build = Command::new(zgit_bin())
        .args(["log", "--oneline", "-S", "whole_repo_builds_idx"])
        .current_dir(&rgc.root)
        .env("ZGIT_GIT_BIN", &wrap)
        .env("ZGIT_CACHE_DIR", &rgc.cache)
        .output()
        .unwrap();
    assert!(gc_build.status.success());
    rgc.assert_parity(&["log", "--oneline", "-S", "TOK_GC", "--", "src"]);
    rgc.write_file("src/post.txt", b"TOK_GC post\n");
    rgc.commit_all("post_gc");
    rgc.assert_parity(&["log", "--oneline", "-S", "TOK_GC", "--", "src"]);

    // 2.F0b: Legacy Pack Index v1 (`git repack --index-version=1`) accelerated natively!
    let rv1 = TempRepo::new("pack_v1");
    for i in 1..=25 {
        rv1.write_file("a.rs", format!("fn v1_item_{i}() {{}}\n").as_bytes());
        rv1.commit_all(&format!("v1_{i}"));
    }
    assert!(
        rv1.git(&["-c", "pack.indexVersion=1", "repack", "-adq"])
            .status
            .success()
    );
    let pack_dir = rv1.root.join(".git/objects/pack");
    let v1_idx = fs::read_dir(&pack_dir)
        .unwrap()
        .filter_map(Result::ok)
        .map(|e| e.path())
        .find(|p| p.extension().and_then(|s| s.to_str()) == Some("idx"))
        .unwrap();
    assert!(
        !&fs::read(&v1_idx).unwrap()[..4].eq(b"\xfftOc"),
        "expected genuine v1 pack index without v2 magic"
    );
    assert!(rv1.zgit(&["--rebuild-index"]).status.success());
    let doc_v1 = String::from_utf8_lossy(&rv1.zgit(&["--doctor"]).stdout).into_owned();
    assert!(
        doc_v1.contains("1 packfile(s)"),
        "doctor missed v1 packfile:\n{doc_v1}"
    );
    rv1.assert_parity(&["log", "--oneline", "-S", "v1_item_12"]);
    rv1.assert_parity(&["log", "--oneline", "-S", "v1_item_1", "--", "a.rs"]);

    // 3.F0c + F3: 6-hop chained `git clone --shared` alternates + moved-away alternate parity!
    let alt_base = rv1.root.parent().unwrap().join("w1_alt_chain");
    let _ = fs::remove_dir_all(&alt_base);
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
        assert!(
            Command::new(stock_git())
                .args(["clone", "-q", "--shared"])
                .arg(&prev_dir)
                .arg(&cur)
                .status()
                .unwrap()
                .success()
        );
        assert!(
            Command::new(stock_git())
                .args(["config", "user.email", "t@e"])
                .current_dir(&cur)
                .status()
                .unwrap()
                .success()
        );
        assert!(
            Command::new(stock_git())
                .args(["config", "user.name", "t"])
                .current_dir(&cur)
                .status()
                .unwrap()
                .success()
        );
        fs::write(cur.join("src/a.txt"), format!("ALT_TOK hop_{hop}\n")).unwrap();
        assert!(
            Command::new(stock_git())
                .args(["commit", "-qam", "hop"])
                .current_dir(&cur)
                .status()
                .unwrap()
                .success()
        );
        prev_dir = cur.clone();
        r6_dir = cur;
    }
    let ver_r6 = Command::new(zgit_bin())
        .args([
            "-C",
            r6_dir.to_str().unwrap(),
            "--verify",
            "log",
            "--oneline",
            "-S",
            "ALT_TOK",
            "--",
            "src",
        ])
        .env("ZGIT_GIT_BIN", stock_git())
        .env("ZGIT_CACHE_DIR", &r0.cache)
        .output()
        .unwrap();
    assert!(
        ver_r6.status.success(),
        "6-hop shared clone parity failed:\n{}",
        String::from_utf8_lossy(&ver_r6.stderr)
    );
    let moved_r0 = alt_base.join("r0_moved");
    fs::rename(&r0.root, &moved_r0).unwrap();
    let ver_broken = Command::new(zgit_bin())
        .args([
            "-C",
            r6_dir.to_str().unwrap(),
            "--verify",
            "log",
            "--oneline",
            "-S",
            "never_there",
        ])
        .env("ZGIT_GIT_BIN", stock_git())
        .env("ZGIT_CACHE_DIR", &r0.cache)
        .output()
        .unwrap();
    let _ = fs::rename(&moved_r0, &r0.root);
    assert!(
        ver_broken.status.success(),
        "F3 broken alternate stderr/status mismatch:\n{}",
        String::from_utf8_lossy(&ver_broken.stderr)
    );

    // 4.F1: > 150 KiB of child `stderr` warnings must never SIGPIPE-truncate `stdout`!
    let rf1 = TempRepo::new("f1_big_stderr");
    let mut fi = String::new();
    for c in 1..=900 {
        fi.push_str(&format!(
            "commit refs/heads/main\nmark :{c}\ncommitter T <t@e> {} +0000\ndata 2\nc\n",
            1_700_000_000 + c * 60
        ));
        if c > 1 {
            fi.push_str(&format!("from :{}\n", c - 1));
        }
        let d1 = format!("BIGWARN_TOK {c}\n");
        let attr = b"*.txt text\n!*.snap text\n";
        fi.push_str(&format!(
            "M 100644 inline pkg/a/.gitattributes\ndata {}\n",
            attr.len()
        ));
        fi.push_str(std::str::from_utf8(attr).unwrap());
        fi.push_str(&format!(
            "M 100644 inline pkg/a/f.txt\ndata {}\n{d1}",
            d1.len()
        ));
    }
    let mut fi_ch = Command::new(stock_git())
        .args(["fast-import", "--quiet"])
        .current_dir(&rf1.root)
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    fi_ch
        .stdin
        .take()
        .unwrap()
        .write_all(fi.as_bytes())
        .unwrap();
    assert!(fi_ch.wait().unwrap().success());
    assert!(rf1.git(&["reset", "-q", "--hard"]).status.success());
    assert!(rf1.zgit(&["--rebuild-index"]).status.success());
    rf1.assert_parity(&["log", "--oneline", "-S", "BIGWARN_TOK"]);

    // 5.F2 + F8: Invalid config / env / contradicting options must fail identically on 0-hit searches!
    let rf2 = TempRepo::new("f2_setup_errors");
    rf2.write_file("docs/a.md", b"hello\n");
    rf2.commit_all("init");
    for k in 1..=12 {
        rf2.write_file("src/x.rs", format!("step {k}\n").as_bytes());
        rf2.commit_all(&format!("s{k}"));
    }
    assert!(rf2.zgit(&["--rebuild-index"]).status.success());
    rf2.assert_parity(&["log", "-s", "--name-only", "-S", "no_such_tok"]);
    assert!(
        rf2.git(&["config", "diff.renames", "banana"])
            .status
            .success()
    );
    rf2.assert_parity(&["log", "--oneline", "-S", "no_such_tok"]);
    rf2.assert_parity(&["log", "--oneline", "-S", "no_such_tok", "--", "docs"]);
    assert!(
        rf2.git(&["config", "--unset", "diff.renames"])
            .status
            .success()
    );
    rf2.assert_parity(&["log", "--oneline", "-S", "no_such_tok"]);

    // 6.F5 + F6 + F7: Non-blocking stdout pipe (`O_NONBLOCK`), `/dev/full 2>&1` no-panic, & `2>&1` empty-tree diff!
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
        let want = rf1.git(&["log", "-p", "-S", "BIGWARN_TOK"]).stdout;
        assert!(
            st.success() && got == want,
            "F5 non-blocking pipe mismatch: status={st:?}, got={} want={}",
            got.len(),
            want.len()
        );
    }
    if Path::new("/dev/full").exists() {
        let devfull = fs::OpenOptions::new()
            .write(true)
            .open("/dev/full")
            .unwrap();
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
        assert_eq!(
            st_full.code(),
            Some(128),
            "F6 /dev/full 2>&1 must exit 128 without SIGABRT, got {st_full:?}"
        );
    }

    // 7.Zero-spawn in-index range & `--first-parent` walks (`A..B`, `HEAD~N..HEAD`, `--reverse`, tags, `^2`):
    let rg = TempRepo::new("graph_walk");
    for k in 1..=20 {
        rg.write_file("lib.rs", format!("pub fn item_{k}() {{}}\n").as_bytes());
        rg.commit_all(&format!("m{k}"));
        if k == 10 {
            assert!(rg.git(&["tag", "v0.1"]).status.success());
            assert!(
                rg.git(&["tag", "-a", "v0.1-ann", "-m", "annotated"])
                    .status
                    .success()
            );
            assert!(rg.git(&["pack-refs", "--all"]).status.success());
        }
        if k == 14 {
            assert!(rg.git(&["checkout", "-q", "-b", "feat"]).status.success());
            rg.write_file("feat.rs", b"pub fn feat_tok() {}\n");
            rg.commit_all("feat_1");
            assert!(
                rg.git(&["checkout", "-q", "main"])
                    .status
                    .success()
                    .then_some(())
                    .or_else(|| rg
                        .git(&["checkout", "-q", "master"])
                        .status
                        .success()
                        .then_some(()))
                    .is_some()
            );
            rg.write_file("lib.rs", b"pub fn main_before_merge() {}\n");
            rg.commit_all("main_pre_merge");
            assert!(
                rg.git(&["merge", "-q", "--no-ff", "-m", "merge_feat", "feat"])
                    .status
                    .success()
            );
        }
    }
    assert!(rg.zgit(&["--rebuild-index"]).status.success());
    for q in [
        &["log", "--oneline", "-S", "item_18", "v0.1..HEAD"][..],
        &["log", "--oneline", "-S", "item_18", "v0.1-ann..HEAD"][..],
        &["log", "--oneline", "-S", "feat_tok", "HEAD~8..HEAD"][..],
        &[
            "log",
            "--oneline",
            "--reverse",
            "-S",
            "item_",
            "HEAD~10..HEAD",
        ][..],
        &["log", "--first-parent", "--oneline", "-S", "feat_tok"][..],
        &["log", "--oneline", "-S", "no_hit_anywhere", "v0.1..HEAD"][..],
    ] {
        rg.assert_parity(q);
    }
}

#[test]
fn monorepo_split_commit_graph_and_range_paths() {
    // 1.Multi-layer `--split` `commit-graph-chain` (3 split layers, cross-layer parent edges + merges,
    // and mixed BDAT vs non-BDAT chain layers):
    let r = TempRepo::new("split_cgph");
    let mut main_branch = "main";
    for step in 1..=36 {
        let path = if step % 3 == 0 {
            "docs/guide.md"
        } else {
            "src/core.rs"
        };
        r.write_file(
            path,
            format!("pub const STEP_{step}: usize = {step};\n").as_bytes(),
        );
        r.commit_all(&format!("c_{step}"));
        if step == 1 {
            let cur =
                String::from_utf8(r.git(&["rev-parse", "--abbrev-ref", "HEAD"]).stdout).unwrap();
            if cur.trim() == "master" {
                main_branch = "master";
            }
        }
        if step == 12 {
            assert!(r.git(&["tag", "v1"]).status.success());
            //Base layer WITHOUT --changed-paths (`BDAT`):
            assert!(
                r.git(&["commit-graph", "write", "--reachable", "--split=no-merge"])
                    .status
                    .success()
            );
        }
        if step == 20 {
            assert!(
                r.git(&["checkout", "-q", "-b", "side_docs"])
                    .status
                    .success()
            );
            r.write_file("docs/side.md", b"side_only_doc_token\n");
            r.commit_all("side_doc_1");
            assert!(r.git(&["checkout", "-q", main_branch]).status.success());
            r.write_file("src/core.rs", b"pub const MAIN_PRE_MERGE: usize = 1;\n");
            r.commit_all("main_pre");
            assert!(
                r.git(&["merge", "-q", "--no-ff", "-m", "m_docs", "side_docs"])
                    .status
                    .success()
            );
            //Second split layer WITH --changed-paths (mixed chain -> must NOT claim full-chain BDAT!):
            assert!(
                r.git(&[
                    "commit-graph",
                    "write",
                    "--reachable",
                    "--changed-paths",
                    "--split=no-merge"
                ])
                .status
                .success()
            );
        }
        if step == 28 {
            assert!(
                r.git(&["checkout", "-q", "-b", "side_src"])
                    .status
                    .success()
            );
            r.write_file("src/feature.rs", b"pub fn side_src_token() {}\n");
            r.commit_all("side_src_1");
            assert!(r.git(&["checkout", "-q", main_branch]).status.success());
            r.write_file("src/core.rs", b"pub const MAIN_PRE_MERGE2: usize = 2;\n");
            r.commit_all("main_pre2");
            assert!(
                r.git(&["merge", "-q", "--no-ff", "-m", "m_src", "side_src"])
                    .status
                    .success()
            );
            assert!(
                r.git(&["commit-graph", "write", "--reachable", "--split=no-merge"])
                    .status
                    .success()
            );
        }
    }

    let chain_txt = fs::read_to_string(
        r.root
            .join(".git/objects/info/commit-graphs/commit-graph-chain"),
    )
    .unwrap();
    assert!(
        chain_txt.lines().filter(|l| !l.trim().is_empty()).count() >= 3,
        "expected >= 3 split commit-graph layers, got:\n{chain_txt}"
    );
    assert!(r.zgit(&["--rebuild-index"]).status.success());

    // 2.Range + PathSet pruning (`A..B -- <path>`, `--first-parent -- <path>`, `--reverse A..B -- <path>`),
    // plus `--no-diff-merges` / `--diff-merges=off` overriding `-m` and `log.diffMerges`:
    assert!(
        r.git(&["config", "log.diffMerges", "first-parent"])
            .status
            .success()
    );
    for q in [
        &[
            "log",
            "--oneline",
            "--no-diff-merges",
            "-S",
            "STEP_25",
            "v1..HEAD",
            "--",
            "src",
        ][..],
        &[
            "log",
            "--oneline",
            "--diff-merges=off",
            "-S",
            "side_src_token",
            "v1..HEAD",
            "--",
            "src",
        ][..],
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
        ][..],
        &[
            "log",
            "--oneline",
            "-m",
            "--no-diff-merges",
            "-S",
            "side_src_token",
            "--",
            "src",
        ][..],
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
        ][..],
        &[
            "log",
            "--oneline",
            "--first-parent",
            "-S",
            "side_src_token",
            "--",
            "src",
        ][..],
        &[
            "log",
            "--oneline",
            "--first-parent",
            "-S",
            "side_only_doc_token",
            "--",
            "src",
        ][..],
        &[
            "log",
            "--oneline",
            "--no-diff-merges",
            "-S",
            "never_exists_tok",
            "v1..HEAD",
            "--",
            "src",
        ][..],
    ] {
        r.assert_parity(q);
    }
    assert!(
        r.git(&["config", "--unset", "log.diffMerges"])
            .status
            .success()
    );

    // 3.Incremental index update + >256 KiB multi-block per-block authentication & self-healing:
    for extra in 37..=78 {
        let mut big = String::with_capacity(96_000);
        for u in 0..8_500 {
            big.push_str(&format!("k{extra:02}{u:04x}\n"));
        }
        r.write_file(&format!("src/big_{extra}.txt"), big.as_bytes());
        r.commit_all(&format!("big_{extra}"));
    }
    assert!(r.zgit(&["--rebuild-index"]).status.success());
    r.assert_parity(&[
        "log",
        "--oneline",
        "-S",
        "k570123",
        "HEAD~5..HEAD",
        "--",
        "src",
    ]);

    //Flip a bit inside the middle of the `.zgidx` Bloom words region -> `--doctor` must reject,
    //and the next query must self-heal `.zgidx` with exact parity!
    let zgidx = fs::read_dir(&r.cache)
        .unwrap()
        .filter_map(Result::ok)
        .map(|e| e.path())
        .find(|p| p.extension().and_then(|s| s.to_str()) == Some("zgidx"))
        .unwrap();
    let mut raw = fs::read(&zgidx).unwrap();
    assert!(
        raw.len() > 270_000,
        "expected multi-block (>256 KiB) zgidx, got {} B",
        raw.len()
    );
    let mid_word_byte = raw.len() / 2;
    raw[mid_word_byte] ^= 0x40;
    fs::write(&zgidx, &raw).unwrap();

    let doc = String::from_utf8_lossy(&r.zgit(&["--doctor"]).stdout).into_owned();
    assert!(
        doc.contains("not built or invalid"),
        "doctor must reject mid-block bit flip:\n{doc}"
    );
    r.assert_parity(&["log", "--oneline", "-S", "STEP_15", "--", "src"]);
    let doc_healed = String::from_utf8_lossy(&r.zgit(&["--doctor"]).stdout).into_owned();
    assert!(
        doc_healed.contains("full-body checksum verified"),
        "expected healed zgidx after query:\n{doc_healed}"
    );

    // 4.Repo-level `diff.algorithm=histogram` vs invalid `log.date=bogus_fmt` + `quiet-setups` chmod healing:
    assert!(
        r.git(&["config", "diff.algorithm", "histogram"])
            .status
            .success()
    );
    r.assert_parity(&[
        "log",
        "--oneline",
        "-S",
        "never_exists_zz99",
        "HEAD~5..HEAD",
        "--",
        "src",
    ]);
    r.assert_parity(&[
        "log",
        "--oneline",
        "-S",
        "never_exists_zz99",
        "HEAD~5..HEAD",
        "--",
        "src",
    ]);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let qs = r.cache.join("quiet-setups");
        assert!(qs.is_file(), "expected quiet-setups cache file to exist");
        fs::set_permissions(&r.cache, fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(&qs, fs::Permissions::from_mode(0o644)).unwrap();
        r.assert_parity(&[
            "log",
            "--oneline",
            "-S",
            "never_exists_zz99",
            "HEAD~5..HEAD",
            "--",
            "src",
        ]);
        assert_eq!(
            fs::metadata(&r.cache).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(&qs).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    assert!(
        r.git(&["config", "log.date", "bogus_invalid_date_format"])
            .status
            .success()
    );
    r.assert_parity(&[
        "log",
        "--oneline",
        "-S",
        "never_exists_zz99",
        "HEAD~5..HEAD",
        "--",
        "src",
    ]);
}

#[test]
fn regex_anchors_mass_renames_and_oversize_blobs() {
    use std::io::Write;

    // 1.F1 (`release..main -- f.txt` with UNINTERESTING first parent + non-empty side branch add+revert),
    // F2/F3 (invalid/multibyte `HEAD^A`, `HEAD~2x`, `HEAD~1}`, `HEAD~é`), F4 (ambiguous branch+tag same OID),
    // (`-G '\bNEEDLE\b'`, `-G '.*NEEDLE'`, `-G '^\s*def '`), `--no-merges`, and diff flags:
    let r = TempRepo::new("regex-anchors");
    let mut fi = String::with_capacity(64_000);
    fi.push_str("commit refs/heads/main\nmark :1\ncommitter a <a@a> 1700000000 +0000\ndata 4\nbase\nM 100644 inline f.txt\ndata 5\nbase\n\n");
    let mut prev = 1usize;
    let mut mark = 1usize;
    for i in 1..=70 {
        mark += 1;
        let msg = format!("pre_{i}");
        let d = format!("pre {i}\n    def alpha_handler_{i}(): pass\r\n");
        fi.push_str(&format!(
            "commit refs/heads/main\nmark :{mark}\ncommitter a <a@a> {} +0000\ndata {}\n{msg}\nfrom :{prev}\nM 100644 inline pre.txt\ndata {}\n{d}\n",
            1700000000 + i * 10,
            msg.len(),
            d.len()
        ));
        prev = mark;
    }
    let fork_mark = prev;
    let side_add = mark + 1;
    let side_rev = mark + 2;
    mark += 2;
    fi.push_str(&format!(
        "commit refs/heads/side\nmark :{side_add}\ncommitter a <a@a> 1700001000 +0000\ndata 8\nside add\nfrom :{fork_mark}\nM 100644 inline f.txt\ndata 18\nbase\nBRANCHNEEDLE\n\n"
    ));
    fi.push_str(&format!(
        "commit refs/heads/side\nmark :{side_rev}\ncommitter a <a@a> 1700001010 +0000\ndata 11\nside revert\nfrom :{side_add}\nM 100644 inline f.txt\ndata 5\nbase\n\n"
    ));
    for i in 1..=3 {
        mark += 1;
        let d = format!("m {i}\n");
        fi.push_str(&format!(
            "commit refs/heads/main\nmark :{mark}\ncommitter a <a@a> {} +0000\ndata 3\nm_{i}\nfrom :{prev}\nM 100644 inline m.txt\ndata {}\n{d}",
            1700001100 + i * 10,
            d.len()
        ));
        prev = mark;
    }
    let pre_rel = prev;
    let rel_mark = mark + 1;
    mark += 1;
    fi.push_str(&format!(
        "commit refs/heads/release\nmark :{rel_mark}\ncommitter a <a@a> 1700001200 +0000\ndata 3\nrel\nfrom :{pre_rel}\nM 100644 inline rel.txt\ndata 4\nrel\n\n"
    ));
    let merge_mark = mark + 1;
    mark += 1;
    fi.push_str(&format!(
        "commit refs/heads/main\nmark :{merge_mark}\ncommitter a <a@a> 1700001300 +0000\ndata 5\nmerge\nfrom :{rel_mark}\nmerge :{side_rev}\n\n"
    ));
    prev = merge_mark;
    for i in 1..=3 {
        mark += 1;
        let d = format!("post {i}\n");
        fi.push_str(&format!(
            "commit refs/heads/main\nmark :{mark}\ncommitter a <a@a> {} +0000\ndata 6\npost_{i}\nfrom :{prev}\nM 100644 inline post.txt\ndata {}\n{d}",
            1700001400 + i * 10,
            d.len()
        ));
        prev = mark;
    }

    let mut ch = Command::new(stock_git())
        .args(["fast-import", "--force", "--quiet"])
        .current_dir(&r.root)
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    ch.stdin.as_mut().unwrap().write_all(fi.as_bytes()).unwrap();
    assert!(ch.wait().unwrap().success());
    assert!(r.git(&["checkout", "-q", "-f", "main"]).status.success());
    assert!(r.zgit(&["--rebuild-index"]).status.success());

    // Range + path when merge's first parent `p0` (`release`) is UNINTERESTING:
    r.assert_parity(&[
        "log",
        "--oneline",
        "-S",
        "BRANCHNEEDLE",
        "release..main",
        "--",
        "f.txt",
    ]);
    r.assert_parity(&[
        "log",
        "--oneline",
        "-G",
        "BRANCHNEEDLE",
        "^release",
        "main",
        "--",
        "f.txt",
    ]);
    r.assert_parity(&[
        "log",
        "--oneline",
        "--no-merges",
        "-S",
        "BRANCHNEEDLE",
        "release..main",
        "--",
        "f.txt",
    ]);
    r.assert_parity(&[
        "log",
        "--oneline",
        "--no-merges",
        "-S",
        "never_exists_zz99",
        "--",
    ]);

    //F2 + F3: garbage & multibyte revision suffixes must exit 128 without panicking:
    for bad in [
        "HEAD^A",
        "HEAD~2x",
        "HEAD~1}",
        "HEAD^A..HEAD",
        "HEAD~\u{00e9}",
    ] {
        r.assert_parity(&["log", "--oneline", "-S", "BRANCHNEEDLE", bad, "--"]);
    }

    //F4: ambiguous branch + tag pointing to the exact same commit must preserve Git's warning:
    assert!(r.git(&["branch", "dup"]).status.success());
    assert!(r.git(&["tag", "dup"]).status.success());
    r.assert_parity(&["log", "--oneline", "-S", "BRANCHNEEDLE", "dup", "--"]);
    r.assert_parity(&["log", "--oneline", "-S", "never_exists_zz99", "dup", "--"]);

    // wildcard / word-boundary / anchor `-G` regexes must use `accelerated-log`:
    for rgx in [
        r"\bBRANCHNEEDLE\b",
        r".*BRANCHNEEDLE",
        r"^\s*def alpha_handler_42",
        r"never_exists_[0-9]+_zz99",
    ] {
        r.assert_parity(&["log", "--oneline", "-G", rgx, "--"]);
        let v = String::from_utf8_lossy(
            &r.zgit(&["--verify", "log", "--oneline", "-G", rgx, "--"])
                .stdout,
        )
        .into_owned();
        assert!(
            v.contains("accelerated-log"),
            "expected accelerated-log for regex `{rgx}`, got:\n{v}"
        );
    }
    r.assert_parity(&[
        "log",
        "-p",
        "--ignore-cr-at-eol",
        "--irreversible-delete",
        "--inter-hunk-context=2",
        "-S",
        "alpha_handler_12",
        "--",
    ]);

    // 2.F5 (`diff.renameLimit` default >=1024 mass-rename warning on hit AND 0-hit) + (`-l5`):
    let r_ren = TempRepo::new("mass-renames");
    let mut fi_ren = String::with_capacity(220_000);
    fi_ren.push_str(
        "commit refs/heads/main\nmark :1\ncommitter a <a@a> 1700000000 +0000\ndata 4\nbase\n",
    );
    for i in 1..=1050 {
        let body = format!("file_seed_{i}_line1\nfile_seed_{i}_line2\n");
        fi_ren.push_str(&format!(
            "M 100644 inline a/x{i}.txt\ndata {}\n{body}",
            body.len()
        ));
    }
    fi_ren.push('\n');
    let mut prev_r = 1usize;
    let mut mark_r = 1usize;
    for i in 1..=65 {
        mark_r += 1;
        let d = format!("fill {i}\n");
        fi_ren.push_str(&format!(
            "commit refs/heads/main\nmark :{mark_r}\ncommitter a <a@a> {} +0000\ndata 4\nfill\nfrom :{prev_r}\nM 100644 inline fill.txt\ndata {}\n{d}",
            1700000000 + i * 10,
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
    let mut ch_r = Command::new(stock_git())
        .args(["fast-import", "--force", "--quiet"])
        .current_dir(&r_ren.root)
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    ch_r.stdin
        .as_mut()
        .unwrap()
        .write_all(fi_ren.as_bytes())
        .unwrap();
    assert!(ch_r.wait().unwrap().success());
    assert!(
        r_ren
            .git(&["checkout", "-q", "-f", "main"])
            .status
            .success()
    );
    assert!(r_ren.zgit(&["--rebuild-index"]).status.success());

    r_ren.assert_parity(&["log", "--oneline", "-S", "LATENEEDLE", "--"]);
    r_ren.assert_parity(&["log", "--oneline", "-S", "NOPE_MISSING_99", "--"]);
    r_ren.assert_parity(&["log", "--oneline", "-l5", "-S", "NOPE_MISSING_99", "--"]);
    let v_ren = String::from_utf8_lossy(
        &r_ren
            .zgit(&["--verify", "log", "--oneline", "-S", "LATENEEDLE", "--"])
            .stdout,
    )
    .into_owned();
    assert!(
        v_ren.contains("accelerated-log"),
        "expected accelerated-log on F5 hit, got:\n{v_ren}"
    );

    // 3.F6 (committed subdirectory `sub/.gitattributes` `!*.txt diff` warning) + F7 (`core.attributesFile` invalidation):
    let r_attr = TempRepo::new("custom-attrs");
    for i in 1..=70 {
        r_attr.write_file("fill.txt", format!("step {i}\n").as_bytes());
        r_attr.commit_all(&format!("c{i}"));
    }
    let ext_attr = r_attr.cache.parent().unwrap().join("ext_gitattributes");
    fs::write(&ext_attr, b"*.txt diff\n").unwrap();
    assert!(
        r_attr
            .git(&["config", "core.attributesFile", ext_attr.to_str().unwrap()])
            .status
            .success()
    );
    assert!(r_attr.zgit(&["--rebuild-index"]).status.success());
    for _ in 0..3 {
        r_attr.assert_parity(&["log", "--oneline", "-S", "NOPE_ATTR_99", "--"]);
    }
    fs::write(&ext_attr, b"!*.txt diff\n").unwrap();
    r_attr.assert_parity(&["log", "--oneline", "-S", "NOPE_ATTR_99", "--"]);
    assert!(
        r_attr
            .git(&["config", "--unset", "core.attributesFile"])
            .status
            .success()
    );

    r_attr.write_file("sub/.gitattributes", b"!*.txt diff\n");
    r_attr.write_file("sub/a.txt", b"hello\n");
    r_attr.commit_all("sub-attr");
    r_attr.write_file("late.txt", b"ZNEEDLE_ATTR\n");
    r_attr.commit_all("late-attr");
    assert!(r_attr.zgit(&["--rebuild-index"]).status.success());
    r_attr.assert_parity(&["log", "--oneline", "-S", "ZNEEDLE_ATTR", "--"]);
    r_attr.assert_parity(&["log", "--oneline", "-S", "NOPE_ATTR_99", "--"]);

    // 4. oversize (`> 64 MiB`) blob must NOT abort `.zgidx` build — marks only that commit saturated:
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
            let mk = i + 1;
            let msg = format!("c_{i}");
            let d = format!("normal_tok_{i}\n");
            write!(
                stdin,
                "commit refs/heads/main\nmark :{mk}\ncommitter a <a@a> {} +0000\ndata {}\n{msg}\nfrom :{prev_b}\nM 100644 inline small.txt\ndata {}\n{d}\n",
                1700000000 + i * 10,
                msg.len(),
                d.len()
            )
            .unwrap();
            prev_b = mk;
        }
        stdin.flush().unwrap();
    }
    assert!(ch_b.wait().unwrap().success());
    assert!(
        r_big
            .git(&["checkout", "-q", "-f", "main"])
            .status
            .success()
    );
    assert!(r_big.zgit(&["--rebuild-index"]).status.success());
    let doc_big = String::from_utf8_lossy(&r_big.zgit(&["--doctor"]).stdout).into_owned();
    assert!(
        doc_big.contains("1 saturated") && doc_big.contains("full-body checksum verified"),
        "expected oversize blob commit marked saturated with valid zgidx, got:\n{doc_big}"
    );
    let ver_big = String::from_utf8_lossy(
        &r_big
            .zgit(&["--verify", "log", "--oneline", "-S", "normal_tok_42", "--"])
            .stdout,
    )
    .into_owned();
    assert!(
        ver_big.contains("accelerated-log"),
        "expected accelerated-log with 65 MiB blob in history, got:\n{ver_big}"
    );
}

#[test]
fn grep_author_committer_notes_and_mailmap() {
    use std::io::Write;
    let r = TempRepo::new("grep-author-meta");
    let mut ch = Command::new(stock_git())
        .args(["fast-import", "--force", "--quiet"])
        .current_dir(&r.root)
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let mut stdin = std::io::BufWriter::new(ch.stdin.take().unwrap());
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
            let ts = 1700000000 + (i as u64) * 30;
            if i > 1 {
                write!(
                    stdin,
                    "commit refs/heads/main\nmark :{i}\nauthor {author} {ts} +0000\ncommitter {committer} {ts} +0000\ndata {}\n{msg}\nfrom :{}\nM 100644 inline src/f_{}.rs\ndata {}\n{body}",
                    msg.len(),
                    i - 1,
                    i % 12,
                    body.len()
                )
                .unwrap();
            } else {
                write!(
                    stdin,
                    "commit refs/heads/main\nmark :1\nauthor {author} {ts} +0000\ncommitter {committer} {ts} +0000\ndata {}\n{msg}\nM 100644 inline src/f_1.rs\ndata {}\n{body}",
                    msg.len(),
                    body.len()
                )
                .unwrap();
            }
        }
        stdin.flush().unwrap();
    }
    assert!(ch.wait().unwrap().success());
    assert!(r.git(&["checkout", "-q", "-f", "main"]).status.success());

    //Add a merge commit with a distinct merge commit message
    assert!(
        r.git(&["checkout", "-q", "-b", "side", "HEAD~5"])
            .status
            .success()
    );
    r.write_file("src/side.rs", b"pub fn side_fn() {}\n");
    r.commit_all("feat(side): branch feature");
    assert!(r.git(&["checkout", "-q", "main"]).status.success());
    assert!(
        r.git(&[
            "merge",
            "--no-ff",
            "-m",
            "Merge side: UNIQUE_MERGE_MSG_777",
            "side"
        ])
        .status
        .success()
    );

    assert!(r.zgit(&["--rebuild-index"]).status.success());

    for q in [
        &["log", "--grep=CVE-2026-4242_alpha", "--oneline"][..],
        &["log", "-i", "--grep=keyedsip4", "--oneline"],
        &["log", "-F", "--grep=[tag+v2]", "--oneline"],
        &["log", "-E", "--grep=CVE-2026-4242|KeyedSip4", "--oneline"],
        &["log", "--grep=CVE-2026-4242\\|KeyedSip4", "--oneline"],
        &[
            "log",
            "--all-match",
            "--grep=fix",
            "--grep=Bloom",
            "--oneline",
        ],
        &["log", "--grep=UNIQUE_MERGE_MSG_777", "--oneline"],
        &[
            "log",
            "--no-merges",
            "--grep=UNIQUE_MERGE_MSG_777",
            "--oneline",
        ],
        &["log", "--grep=ZZZ_NO_SUCH_COMMIT_MSG_999", "--oneline"],
        &["log", "--author=Alice Security", "--oneline"],
        &["log", "--committer=Release Bot", "-n", "5", "--oneline"],
        &[
            "log",
            "--all-match",
            "--author=Alice Security",
            "--author=Alex Architect",
            "--oneline",
        ],
        &[
            "log",
            "--author=Alex Architect",
            "--grep=Bloom",
            "--oneline",
        ],
        &[
            "log",
            "--grep=CVE-2026-4242",
            "-S",
            "payload_alpha_120",
            "--oneline",
        ],
        &["log", "HEAD~250..HEAD", "--grep=Bloom", "--oneline"],
    ] {
        r.assert_parity(q);
    }

    let ver = String::from_utf8_lossy(
        &r.zgit(&["--verify", "log", "--grep=CVE-2026-4242_alpha", "--oneline"])
            .stdout,
    )
    .into_owned();
    assert!(
        ver.contains("accelerated-log"),
        "expected accelerated-log on --grep, got:\n{ver}"
    );

    //.mailmap remapping parity: canonical author lookup must match stock git even when commit stores legacy alias
    r.write_file(
        ".mailmap",
        b"Canonical Hero <hero@corp.test> <legacy@corp.test>\n",
    );
    r.assert_parity(&["log", "--author=Canonical Hero", "--oneline"]);
    r.assert_parity(&[
        "log",
        "--no-mailmap",
        "--author=Canonical Hero",
        "--oneline",
    ]);

    //git notes parity: --grep searches notes by default unless --no-notes is passed
    assert!(
        r.git(&["notes", "add", "-m", "SECRET_NOTE_MARKER_888", "HEAD~2"])
            .status
            .success()
    );
    r.assert_parity(&["log", "--grep=SECRET_NOTE_MARKER_888", "--oneline"]);
    r.assert_parity(&[
        "log",
        "--no-notes",
        "--grep=SECRET_NOTE_MARKER_888",
        "--oneline",
    ]);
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

    // 1.TREESAME merge (side branch modifies src/side_only.rs, not src/core.rs)
    assert!(
        r.git(&["checkout", "-q", "-b", "treesame-side", "HEAD~4"])
            .status
            .success()
    );
    r.write_file("src/side_only.rs", b"side-other\n");
    r.commit_all("side-other-change");
    assert!(r.git(&["checkout", "-q", "main"]).status.success());
    assert!(
        r.git(&["merge", "--no-ff", "-m", "treesame-merge", "treesame-side"])
            .status
            .success()
    );

    // 2.Evil merge on src/core.rs (merge commit alters src/core.rs differently from BOTH parents!)
    assert!(
        r.git(&["checkout", "-q", "-b", "evil-side", "HEAD~3"])
            .status
            .success()
    );
    r.write_file("src/evil_side_only.rs", b"evil-side-other\n");
    r.commit_all("evil-side-commit");
    assert!(r.git(&["checkout", "-q", "main"]).status.success());
    assert!(
        r.git(&["merge", "--no-ff", "--no-commit", "evil-side"])
            .status
            .success()
    );
    r.write_file("src/core.rs", b"evil-merge-resolution-unique\n");
    assert!(r.git(&["add", "src/core.rs"]).status.success());
    assert!(
        r.git(&["commit", "-q", "-m", "evil-merge-core"])
            .status
            .success()
    );

    for i in 81..=140 {
        r.write_file("src/other.rs", format!("post-{i}\n").as_bytes());
        r.commit_all(&format!("post-{i}"));
    }

    assert!(r.zgit(&["--rebuild-index"]).status.success());

    for q in [
        &["log", "--oneline", "--", "src/core.rs"][..],
        &["log", "-p", "-n", "4", "--", "src/core.rs"],
        &["log", "--stat", "--", "src/core.rs"],
        &["log", "--name-status", "--", "src/core.rs"],
        &["log", "--no-merges", "--oneline", "--", "src/core.rs"],
        &["log", "--first-parent", "--oneline", "--", "src/core.rs"],
        &["log", "--reverse", "--oneline", "--", "src/core.rs"],
        &["log", "HEAD~80..HEAD", "--oneline", "--", "src/core.rs"],
        &["log", "--oneline", "--", "src/does_not_exist.rs"],
        &["log", "--oneline", "--", "src"],
    ] {
        r.assert_parity(q);
    }

    let ver = String::from_utf8_lossy(
        &r.zgit(&["--verify", "log", "--oneline", "--", "src/core.rs"])
            .stdout,
    )
    .into_owned();
    assert!(
        ver.contains("accelerated-log"),
        "expected standalone -- <path> acceleration, got:\n{ver}"
    );
}

#[test]
fn singleflight_status_diff_storm_and_stats_redaction() {
    let r = TempRepo::new("sf-and-stats");
    for i in 0..40 {
        r.write_file(
            &format!("pkg/mod_{i}.rs"),
            format!("pub const V: usize = {i};\n").as_bytes(),
        );
    }
    r.commit_all("seed");
    r.write_file("pkg/mod_0.rs", b"pub const V: usize = 999;\n");
    r.write_file("pkg/untracked_new.rs", b"// untracked\n");

    assert!(r.zgit(&["--stats", "--enable"]).status.success());
    assert!(r.zgit(&["--rebuild-index"]).status.success());

    //16-way concurrent `git status --porcelain -b` storm
    let bar = Arc::new(Barrier::new(16));
    let expected_status = r.git(&["status", "--porcelain", "-b"]).stdout;
    std::thread::scope(|s| {
        let mut hs = Vec::new();
        for _ in 0..16 {
            let b = Arc::clone(&bar);
            let r_ref = &r;
            hs.push(s.spawn(move || {
                b.wait();
                r_ref.zgit(&["status", "--porcelain", "-b"])
            }));
        }
        for h in hs {
            let out = h.join().unwrap();
            assert!(out.status.success());
            assert_eq!(out.stdout, expected_status);
        }
    });

    //Strict linearizability check: modify working tree immediately after storm and verify fresh output!
    r.write_file("pkg/mod_1.rs", b"pub const V: usize = 7777;\n");
    r.assert_parity(&["status", "--porcelain", "-b"]);
    r.assert_parity(&["diff", "--numstat"]);

    //Secret redaction check in stats.bin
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

    let stats_json = String::from_utf8_lossy(&r.zgit(&["--stats", "--json"]).stdout).into_owned();
    assert!(
        stats_json.contains("\"status_porcelain\":17")
            && stats_json.contains("\"singleflight_leader\":"),
        "unexpected stats json:\n{stats_json}"
    );
    let raw_stats = fs::read(r.cache.join("stats.bin")).expect("read stats.bin");
    for forbidden in [
        &b"BEARER_ULTRA_SECRET_TOKEN_XYZ"[..],
        b"SUPER_SECRET_PICKAXE_NEEDLE_777",
        b"SUPER_SECRET_GREP_PATTERN_888",
        b"secret_private_key_name.pem",
    ] {
        assert!(
            !raw_stats.windows(forbidden.len()).any(|w| w == forbidden),
            "stats.bin leaked secret bytes {:?}!",
            String::from_utf8_lossy(forbidden)
        );
    }
}

#[test]
fn follow_with_until_cutoff_before_rename_matches_stock_git() {
    use std::io::Write;

    let r = TempRepo::new("follow-until-rename");
    let mut fi = String::with_capacity(64 * 1024);
    // Commit 1 (ts = 1_700_000_100): create `legacy_name.rs` with target symbol.
    let c1_body =
        "pub fn legacy_entry() -> u32 {\n    let follow_until_tok = 91;\n    follow_until_tok\n}\n";
    fi.push_str(&format!(
        "commit refs/heads/main\nmark :1\nauthor Dev <d@e.co> 1700000100 +0000\ncommitter Dev <d@e.co> 1700000100 +0000\ndata 4\nc001\nM 100644 inline src/legacy_name.rs\ndata {}\n{c1_body}\n",
        c1_body.len()
    ));
    // Commit 2 (ts = 1_700_000_200): edit `legacy_name.rs` before the `--until` cutoff.
    let c2_body =
        "pub fn legacy_entry() -> u32 {\n    let follow_until_tok = 92;\n    follow_until_tok\n}\n";
    fi.push_str(&format!(
        "commit refs/heads/main\nmark :2\nauthor Dev <d@e.co> 1700000200 +0000\ncommitter Dev <d@e.co> 1700000200 +0000\ndata 4\nc002\nfrom :1\nM 100644 inline src/legacy_name.rs\ndata {}\n{c2_body}\n",
        c2_body.len()
    ));
    // Pad >520 unrelated commits (ts = 1_700_000_300..1_700_000_825) so warm index thresholds activate.
    for i in 3..=525usize {
        let ts = 1_700_000_300u64 + (i as u64);
        let body = format!("pub const FILLER_{i}: usize = {i};\n");
        fi.push_str(&format!(
            "commit refs/heads/main\nmark :{i}\nauthor Dev <d@e.co> {ts} +0000\ncommitter Dev <d@e.co> {ts} +0000\ndata 4\nf{i:03}\nfrom :{}\nM 100644 inline src/filler.rs\ndata {}\n{body}\n",
            i - 1,
            body.len()
        ));
    }
    // Commit 526 (ts = 1_700_050_000, strictly AFTER `--until=@1700010000`): rename `legacy_name.rs` -> `modern_name.rs`.
    fi.push_str(&format!(
        "commit refs/heads/main\nmark :526\nauthor Dev <d@e.co> 1700050000 +0000\ncommitter Dev <d@e.co> 1700050000 +0000\ndata 6\nrename\nfrom :525\nD src/legacy_name.rs\nM 100644 inline src/modern_name.rs\ndata {}\n{c2_body}\n",
        c2_body.len()
    ));

    let mut ch = Command::new(stock_git())
        .arg("-C")
        .arg(&r.root)
        .args(["fast-import", "--quiet"])
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    ch.stdin.as_mut().unwrap().write_all(fi.as_bytes()).unwrap();
    assert!(ch.wait().unwrap().success());
    assert!(r.git(&["checkout", "-q", "-f", "main"]).status.success());
    assert!(r.git(&["tag", "base_tag", "HEAD~525"]).status.success());
    assert!(r.zgit(&["--rebuild-index"]).status.success());

    // Both `HEAD` walk and `A..B` graph walk must traverse the newer rename at ts=1700050000
    // and emit the pre-rename commits on `src/legacy_name.rs` at ts <= 1700010000!
    r.assert_parity(&[
        "log",
        "--oneline",
        "--until=@1700010000",
        "--follow",
        "--",
        "src/modern_name.rs",
    ]);
    r.assert_parity(&[
        "log",
        "--oneline",
        "--until=@1700010000",
        "--follow",
        "-S",
        "follow_until_tok",
        "--",
        "src/modern_name.rs",
    ]);
    r.assert_parity(&[
        "log",
        "--oneline",
        "--until=@1700010000",
        "--follow",
        "base_tag..HEAD",
        "--",
        "src/modern_name.rs",
    ]);
}
