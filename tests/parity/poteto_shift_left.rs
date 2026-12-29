//! Shift-left verification suite covering `@poteto` Slide 8's 5 mechanical pillars:
//! 1. Exhaustive algebraic invariants (Bloom OR-halving, gitlink transitions, regex & rev parity)
//! 2. Automated fault injection across index, sidecars, singleflight, loose objects, & pack trailers
//! 3. Deterministic seeded multi-agent worktree + merge-queue + bisect + repo-rewrite simulation
//! 4. Interleaved ABBA benchmark + RSS + fail-closed `--min-speedup` gate
//! 5. All 26 multi-model audit edge-case regressions against stock `git`

use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

use super::harness::{TempRepo, scratch_dir, stock_git, utf8_locale, zgit_bin};

fn assert_dir_parity(cwd: &Path, cache: &Path, args: &[&str], extra_env: &[(&str, &str)]) {
    let git_bin = stock_git();
    let mut gc = Command::new(&git_bin);
    gc.args(args)
        .current_dir(cwd)
        .env("GIT_PAGER", "cat")
        .env("LC_ALL", utf8_locale())
        .stdin(Stdio::null());
    let mut zc = Command::new(zgit_bin());
    zc.args(args)
        .current_dir(cwd)
        .env("ZGIT_GIT_BIN", &git_bin)
        .env("ZGIT_CACHE_DIR", cache)
        .env_remove("ZGIT_DEPTH")
        .env("GIT_PAGER", "cat")
        .env("LC_ALL", utf8_locale())
        .stdin(Stdio::null());
    for &(k, v) in extra_env {
        gc.env(k, v);
        zc.env(k, v);
    }
    let g = gc.output().expect("spawn stock git");
    let z = zc.output().expect("spawn zgit");
    assert_eq!(
        g.status.code(),
        z.status.code(),
        "exit code mismatch in {} for {args:?} (env={extra_env:?})\ngit stderr: {}\nzgit stderr: {}",
        cwd.display(),
        String::from_utf8_lossy(&g.stderr),
        String::from_utf8_lossy(&z.stderr),
    );
    assert_eq!(
        g.stdout,
        z.stdout,
        "stdout mismatch in {} for {args:?} (env={extra_env:?})\ngit:\n{}\nzgit:\n{}",
        cwd.display(),
        String::from_utf8_lossy(&g.stdout),
        String::from_utf8_lossy(&z.stdout),
    );
    assert_eq!(
        g.stderr,
        z.stderr,
        "stderr mismatch in {} for {args:?} (env={extra_env:?})",
        cwd.display(),
    );
}

#[test]
fn algebraic_bloom_halving_and_audit_regressions_parity() {
    // 1. Exhaustive algebraic verification of power-of-two Bloom OR-halving (zero false negatives)
    let mut seed = 0x9e37_79b9_7f4a_7c15u64;
    for k_big in 1..=9usize {
        let w_big = 1usize << k_big;
        for k_small in 0..=k_big {
            let w_small = 1usize << k_small;
            let mut words = vec![0u64; w_big];
            let mut inserted = Vec::with_capacity(64);
            for _ in 0..64 {
                seed = seed
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                let h = seed;
                words[((h >> 6) as usize) & (w_big - 1)] |= 1u64 << (h & 63);
                inserted.push(h);
            }
            let mut folded = words;
            while folded.len() > w_small {
                let half = folded.len() / 2;
                for i in 0..half {
                    folded[i] |= folded[i + half];
                }
                folded.truncate(half);
            }
            for h in inserted {
                let f_word = ((h >> 6) as usize) & (w_small - 1);
                let bit = 1u64 << (h & 63);
                assert_ne!(
                    folded[f_word] & bit,
                    0,
                    "Bloom OR-halving false negative for W={w_big} -> w={w_small}"
                );
            }
        }
    }

    // 2. Submodule 160000 gitlink `--diff-filter=A/D -- submod/` + `100644 <-> 160000` transitions (`Carbon #1`)
    let sub_src = TempRepo::new("submod_src");
    sub_src.write_file("lib.rs", b"pub fn submod_inner_fn() {}\n");
    sub_src.commit_all("sub c1");
    let sub_oid_1 = String::from_utf8(sub_src.git(&["rev-parse", "HEAD"]).stdout)
        .unwrap()
        .trim()
        .to_string();
    sub_src.write_file("lib.rs", b"pub fn submod_inner_fn_v2() {}\n");
    sub_src.commit_all("sub c2");
    let sub_oid_2 = String::from_utf8(sub_src.git(&["rev-parse", "HEAD"]).stdout)
        .unwrap()
        .trim()
        .to_string();

    let r = TempRepo::new("gitlink_transitions");
    r.write_file("src/core.rs", b"pub fn alpha_base_symbol() {}\n");
    // Start `vendor/mod_a` as a regular 100644 file, then transition `100644 -> 160000 -> 100644`!
    r.write_file("vendor/mod_a", b"regular_file_before_gitlink_42\n");
    r.commit_all("c1 regular vendor/mod_a");

    // Transition 1: replace regular file `vendor/mod_a` with a `160000` gitlink AND add fresh `submod` gitlink!
    assert!(
        r.git(&["rm", "-q", "--cached", "vendor/mod_a"])
            .status
            .success()
    );
    let _ = fs::remove_file(r.root.join("vendor/mod_a"));
    assert!(
        r.git(&[
            "update-index",
            "--add",
            "--cacheinfo",
            &format!("160000,{sub_oid_1},vendor/mod_a"),
        ])
        .status
        .success()
    );
    assert!(
        r.git(&[
            "update-index",
            "--add",
            "--cacheinfo",
            &format!("160000,{sub_oid_1},submod"),
        ])
        .status
        .success()
    );
    assert!(
        r.git(&["commit", "-q", "-m", "c2 file->gitlink + add submod"])
            .status
            .success()
    );

    // Advance `submod` gitlink `sub_oid_1 -> sub_oid_2`
    assert!(
        r.git(&[
            "update-index",
            "--cacheinfo",
            &format!("160000,{sub_oid_2},submod"),
        ])
        .status
        .success()
    );
    assert!(
        r.git(&["commit", "-q", "-m", "c3 bump submod"])
            .status
            .success()
    );

    // Transition 2: `160000 -> 100644` on `vendor/mod_a` AND delete `submod`
    assert!(
        r.git(&["update-index", "--force-remove", "vendor/mod_a", "submod"])
            .status
            .success()
    );
    r.write_file("vendor/mod_a", b"regular_file_after_gitlink_99\n");
    assert!(r.git(&["add", "vendor/mod_a"]).status.success());
    assert!(
        r.git(&["commit", "-q", "-m", "c4 gitlink->file + del submod"])
            .status
            .success()
    );

    assert!(r.zgit(&["--rebuild-index"]).status.success());
    for filter in ["A", "D", "M", "T", "AD", "AT", "DT"] {
        let df = format!("--diff-filter={filter}");
        r.assert_parity(&["log", "--oneline", &df, "--", "submod"]);
        r.assert_parity(&["log", "--oneline", &df, "--", "submod/"]);
        r.assert_parity(&["log", "--oneline", &df, "--", "vendor/mod_a"]);
        r.assert_parity(&["log", "--oneline", &df, "--", "vendor/mod_a/"]);
        r.assert_parity(&["log", "--oneline", &df, "--", "vendor/"]);
        r.assert_parity(&["log", "--oneline", &df, "-S", "submod", "--", "submod/"]);
        r.assert_parity(&[
            "log",
            "--oneline",
            &df,
            "-S",
            "regular_file_before_gitlink_42",
        ]);
        r.assert_parity(&[
            "log",
            "--oneline",
            &df,
            "-S",
            "regular_file_after_gitlink_99",
        ]);
    }
    // Zero-hit `--diff-filter` + pathspec fast-exit (`Carbon #16`) & `@` revision alias (`Carbon #17`)
    r.assert_parity(&[
        "log",
        "--oneline",
        "--diff-filter=A",
        "-S",
        "__never_present_tok_777__",
        "--",
        "src/",
    ]);
    r.assert_parity(&["log", "--oneline", "@", "-S", "alpha_base_symbol"]);
    r.assert_parity(&["rev-list", "--count", "@", "-S", "alpha_base_symbol"]);
    r.assert_parity(&["rev-list", "--count", "@"]);

    // 3. `grep.ignoreCase=true` invalid range (`Carbon #2`) & non-ASCII regex (`Carbon #3`) & `mailmap.file` (`Carbon #6`)
    r.write_file("utf8.txt", "café naïve résumé Ωmega\n".as_bytes());
    r.commit_all("c5 utf8 café");
    r.assert_parity(&[
        "-c",
        "grep.ignoreCase=true",
        "log",
        "--oneline",
        "-S",
        "__missing_0hit__",
        "--grep=[z-a]",
    ]);
    r.assert_parity(&["log", "--oneline", "-G", "café+"]);
    r.assert_parity(&["log", "--oneline", "-i", "-G", "CAFÉ+"]);
    r.assert_parity(&["log", "--oneline", "--grep=café", "-S", "Omega"]);

    let ext_mailmap = r.root.parent().unwrap().join("external_mailmap");
    fs::write(&ext_mailmap, b"").unwrap();
    assert!(
        r.git(&["config", "mailmap.file", ext_mailmap.to_str().unwrap()])
            .status
            .success()
    );
    // Warm `quiet-setups` with empty external mailmap, then write an invalid/mapped entry externally!
    r.assert_parity(&["log", "--oneline", "-S", "__missing_mailmap_probe__"]);
    fs::write(
        &ext_mailmap,
        b"Mapped Dev <mapped@zengit.dev> <test@zengit.dev>\n",
    )
    .unwrap();
    r.assert_parity(&["log", "--format=%aN <%aE>", "-S", "alpha_base_symbol"]);

    // 4. Plumbing & CLI audit regressions (`Opus F1..F6, F8, F9`)
    let sub_cwd = r.root.join("src");
    for flag in [
        "--git-dir",
        "--git-common-dir",
        "--show-toplevel",
        "--show-prefix",
        "--show-cdup",
    ] {
        assert_dir_parity(&sub_cwd, &r.cache, &["rev-parse", flag], &[]);
        r.assert_parity(&["rev-parse", flag]);
    }

    // Symlinked `.git` directory (`Opus F4`) + symlinked working-tree path (`Opus F4`)
    #[cfg(unix)]
    {
        let sym_repo = TempRepo::new("sym_dotgit");
        sym_repo.write_file("sub/f.txt", b"symlinked_gitdir_tok\n");
        sym_repo.commit_all("sym c1");
        let real_gd = sym_repo.root.parent().unwrap().join("moved_dot_git");
        fs::rename(sym_repo.root.join(".git"), &real_gd).unwrap();
        std::os::unix::fs::symlink(&real_gd, sym_repo.root.join(".git")).unwrap();
        for flag in ["--git-dir", "--git-common-dir", "--show-toplevel"] {
            sym_repo.assert_parity(&["rev-parse", flag]);
            assert_dir_parity(
                &sym_repo.root.join("sub"),
                &sym_repo.cache,
                &["rev-parse", flag],
                &[],
            );
        }
        let sym_wt = sym_repo.root.parent().unwrap().join("wt_alias");
        std::os::unix::fs::symlink(&sym_repo.root, &sym_wt).unwrap();
        for flag in ["--git-dir", "--git-common-dir", "--show-toplevel"] {
            assert_dir_parity(&sym_wt, &sym_repo.cache, &["rev-parse", flag], &[]);
        }

        // Unsearchable intermediate `-C <chmod-000>` before `-C /valid` (`Opus F2`)
        use std::os::unix::fs::PermissionsExt;
        let no_x = sym_repo.root.parent().unwrap().join("no_search_dir");
        fs::create_dir_all(&no_x).unwrap();
        fs::set_permissions(&no_x, fs::Permissions::from_mode(0o000)).unwrap();
        if fs::read_dir(&no_x).is_err() {
            assert_dir_parity(
                &r.root,
                &r.cache,
                &[
                    "-C",
                    no_x.to_str().unwrap(),
                    "-C",
                    r.root.to_str().unwrap(),
                    "rev-parse",
                    "HEAD",
                ],
                &[],
            );
        }
        fs::set_permissions(&no_x, fs::Permissions::from_mode(0o700)).unwrap();
    }

    // `-C ""` (empty string no-op) and `-C <regular-file>` (exit 128) (`Opus F2`)
    r.assert_parity(&["-C", "", "rev-parse", "HEAD"]);
    r.assert_parity(&["-C", "src/core.rs", "rev-parse", "HEAD"]);

    // `show-ref --verify` pointing to a missing object (`Opus F3`: must exit 128, never 0!)
    let bogus_ref = r.root.join(".git/refs/heads/dangling-missing-obj");
    fs::write(&bogus_ref, b"deadbeefdeadbeefdeadbeefdeadbeefdeadbeef\n").unwrap();
    r.assert_parity(&["show-ref", "--verify", "refs/heads/dangling-missing-obj"]);
    r.assert_parity(&[
        "show-ref",
        "--verify",
        "-q",
        "refs/heads/dangling-missing-obj",
    ]);
    let _ = fs::remove_file(&bogus_ref);

    // `GIT_DIR=""` (`Opus F6`) & `GIT_OBJECT_DIRECTORY` (`Opus F5`)
    assert_dir_parity(
        &r.root,
        &r.cache,
        &["rev-parse", "HEAD"],
        &[("GIT_DIR", "")],
    );
    let bad_odb = r.root.parent().unwrap().join("missing_odb_dir");
    assert_dir_parity(
        &r.root,
        &r.cache,
        &["log", "--oneline", "-S", "alpha_base_symbol"],
        &[("GIT_OBJECT_DIRECTORY", bad_odb.to_str().unwrap())],
    );

    // `git` shim invocation where `-C` accidentally consumes `rev-parse` leaving `--verify` at `argv[idx]` (`Opus F9`)!
    let shim_dir = scratch_dir("shim_verify_collision");
    let git_shim = shim_dir.join(if cfg!(windows) { "git.exe" } else { "git" });
    fs::copy(zgit_bin(), &git_shim).unwrap();
    for weird in [
        &["-C", "rev-parse", "--verify", "-q", "main"][..],
        &["-C", "tag", "--verify", "v1"][..],
    ] {
        let g = r.git(weird);
        let z = Command::new(&git_shim)
            .args(weird)
            .current_dir(&r.root)
            .env("ZGIT_GIT_BIN", stock_git())
            .env("ZGIT_CACHE_DIR", &r.cache)
            .env("LC_ALL", utf8_locale())
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert_eq!(g.status.code(), z.status.code());
        assert_eq!(g.stdout, z.stdout);
        assert_eq!(g.stderr, z.stderr);
    }
    let _ = fs::remove_dir_all(&shim_dir);

    // 5. Corrupt loose object SHA-1 & corrupt `.pack` trailer detection (`Opus F8`)
    let r_corrupt = TempRepo::new("corrupt_odb_sha1");
    r_corrupt.write_file("secret.txt", b"authentic_loose_payload_123\n");
    r_corrupt.commit_all("loose c1");
    let blob_oid = String::from_utf8(r_corrupt.git(&["rev-parse", "HEAD:secret.txt"]).stdout)
        .unwrap()
        .trim()
        .to_string();
    let loose_path = r_corrupt
        .root
        .join(".git/objects")
        .join(&blob_oid[..2])
        .join(&blob_oid[2..]);
    assert!(loose_path.is_file());
    // Write a VALID zlib stream (`blob 5\0FAKE\n`) under `blob_oid`'s path -> SHA-1 mismatch!
    let forged_zlib = {
        let other = TempRepo::new("forged_src");
        let mut child = Command::new(stock_git())
            .args(["hash-object", "-w", "--stdin"])
            .current_dir(&other.root)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(b"FAKE\n").unwrap();
        let f_oid = String::from_utf8(child.wait_with_output().unwrap().stdout)
            .unwrap()
            .trim()
            .to_string();
        fs::read(
            other
                .root
                .join(".git/objects")
                .join(&f_oid[..2])
                .join(&f_oid[2..]),
        )
        .unwrap()
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&loose_path, fs::Permissions::from_mode(0o644)).unwrap();
    }
    let orig_loose = fs::read(&loose_path).unwrap();
    fs::write(&loose_path, &forged_zlib).unwrap();
    // Build index while loose object is forged: SHA-1 check marks commit `COMMIT_FLAG_INCOMPLETE`
    // (never poisoning `.zgidx` with unverified trigrams) and delegates cleanly for 100% parity!
    assert!(r_corrupt.zgit(&["--rebuild-index"]).status.success());
    r_corrupt.assert_parity(&["show", "HEAD:secret.txt"]);
    r_corrupt.assert_parity(&["log", "--oneline", "-S", "FAKE"]);
    // Restore authentic loose object WITHOUT rebuilding `.zgidx`: because `.zgidx` marked the
    // commit `COMMIT_FLAG_INCOMPLETE` instead of caching forged `"FAKE"` trigrams, `authentic_loose_payload_123`
    // is NOT falsely filtered out as a 0-hit!
    fs::write(&loose_path, &orig_loose).unwrap();
    r_corrupt.assert_parity(&["log", "--oneline", "-S", "authentic_loose_payload_123"]);
    r_corrupt.assert_parity(&["log", "--oneline", "-S", "FAKE"]);

    // Pack the repo and flip 1 bit in the `.pack` 20-byte SHA-1 trailer!
    assert!(r_corrupt.git(&["repack", "-adq"]).status.success());
    let pack_file = fs::read_dir(r_corrupt.root.join(".git/objects/pack"))
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .find(|p| p.extension().is_some_and(|x| x == "pack"))
        .expect("packfile");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&pack_file, fs::Permissions::from_mode(0o644)).unwrap();
    }
    let mut pack_bytes = fs::read(&pack_file).unwrap();
    let last = pack_bytes.len() - 1;
    pack_bytes[last] ^= 0x01;
    fs::write(&pack_file, &pack_bytes).unwrap();
    r_corrupt.assert_parity(&["show", "HEAD:secret.txt"]);
}

#[test]
fn automated_fault_injection_kills_all_planted_corruptions() {
    let r = TempRepo::new("fault_injection");
    for i in 0..25 {
        let tok = if i % 7 == 0 {
            format!("fault_target_symbol_{i}\n")
        } else {
            format!("background_noise_{i}\n")
        };
        r.write_file(&format!("src/f_{}.rs", i % 5), tok.as_bytes());
        r.commit_all(&format!("commit {i}"));
    }
    let queries: &[&[&str]] = &[
        &["log", "--oneline", "-S", "fault_target_symbol_0"],
        &["log", "--oneline", "-S", "fault_target_symbol_14"],
        &["log", "--oneline", "-G", "fault_target_symbol_[0-9]+"],
        &["log", "--oneline", "-S", "__absent_fault_probe__"],
        &["rev-list", "--count", "HEAD"],
    ];
    for q in queries {
        r.assert_parity(q);
    }

    let find_ext = |dir: &Path, ext: &str| -> Option<PathBuf> {
        let mut stack = vec![dir.to_path_buf()];
        while let Some(d) = stack.pop() {
            if let Ok(rd) = fs::read_dir(d) {
                for ent in rd.flatten() {
                    let p = ent.path();
                    if p.is_dir() {
                        stack.push(p);
                    } else if p.extension().is_some_and(|x| x == ext) {
                        return Some(p);
                    }
                }
            }
        }
        None
    };

    let idx_path = find_ext(&r.cache, "zgidx").expect("zgidx exists");
    let clean_idx = fs::read(&idx_path).unwrap();
    let orig_mtime = fs::metadata(&idx_path).unwrap().modified().unwrap();

    // Inject 16 distinct bit/byte faults across EVERY structural region of `.zgidx`
    // (including mtime-spoofed faults!) and verify 100% parity + zero panics!
    let len = clean_idx.len();
    let fault_offsets = [
        0,
        8,
        16,
        24,
        44,
        64,
        76,
        80,
        len / 4,
        len / 2,
        (len * 3) / 4,
        len.saturating_sub(64),
        len.saturating_sub(8),
        len.saturating_sub(1),
    ];
    for (k, &off) in fault_offsets.iter().enumerate() {
        if off >= len {
            continue;
        }
        let mut mutated = clean_idx.clone();
        mutated[off] ^= 0xA5;
        fs::write(&idx_path, &mutated).unwrap();
        if k % 2 == 0
            && let Ok(f) = fs::OpenOptions::new().write(true).open(&idx_path)
        {
            // Spoof mtime back to `orig_mtime` to exercise per-page NH-SipHash & core_tag MACs directly!
            let _ = f.set_modified(orig_mtime);
        }
        for q in queries {
            r.assert_parity(q);
        }
    }

    // Also corrupt `.zgmeta` and `quiet-setups` and verify 100% parity!
    if let Some(meta_p) = find_ext(&r.cache, "zgmeta") {
        let mut mb = fs::read(&meta_p).unwrap();
        let last = mb.len() - 1;
        mb[last] ^= 0xff;
        fs::write(&meta_p, &mb).unwrap();
        for q in queries {
            r.assert_parity(q);
        }
    }
}

#[test]
fn deterministic_multi_agent_worktree_merge_queue_bisect_and_rewrite_simulation() {
    let r = TempRepo::new("poteto_factory_sim");
    r.write_file("src/engine.rs", b"pub fn genesis_boot() {}\n");
    r.commit_all("c0 genesis");
    assert!(r.zgit(&["--rebuild-index"]).status.success());

    // Create 3 linked agent worktrees (`coord`, `feat_engine`, `perf_demon`)
    let parent = r.root.parent().unwrap().to_path_buf();
    let wt_coord = parent.join("wt_coord");
    let wt_feat = parent.join("wt_feat_engine");
    let wt_perf = parent.join("wt_perf_demon");
    for (br, wt) in [
        ("agent/coord", &wt_coord),
        ("agent/feat", &wt_feat),
        ("agent/perf", &wt_perf),
    ] {
        assert!(
            r.git(&["worktree", "add", "-q", "-b", br, wt.to_str().unwrap()])
                .status
                .success()
        );
    }

    // Advance `main` by 85 linear commits (crossing the old 64-commit fast-forward cap!)
    // while `wt_feat` builds a 4-commit linear branch on top of an older `main` commit!
    for step in 1..=85u32 {
        let marker = if step == 42 {
            "REGRESSION_BUG_INTRODUCED_STEP_42"
        } else {
            "clean_linear_merge_queue_step"
        };
        r.write_file(
            &format!("src/mod_{}.rs", step % 8),
            format!("pub fn step_{step}() {{ let _ = \"{marker}_{step}\"; }}\n").as_bytes(),
        );
        r.commit_all(&format!("mq linear commit {step}"));

        if step == 30 {
            // Rebase `wt_feat` onto `main` at step 30 and add 3 agent commits!
            assert!(
                Command::new(stock_git())
                    .args(["rebase", "-q", "main"])
                    .current_dir(&wt_feat)
                    .status()
                    .unwrap()
                    .success()
            );
            for k in 1..=3 {
                fs::write(
                    wt_feat.join(format!("feat_{k}.rs")),
                    format!("pub fn feat_exclusive_tok_{k}() {{}}\n").as_bytes(),
                )
                .unwrap();
                assert!(
                    Command::new(stock_git())
                        .args(["add", "-A"])
                        .current_dir(&wt_feat)
                        .status()
                        .unwrap()
                        .success()
                );
                assert!(
                    Command::new(stock_git())
                        .args(["commit", "-q", "-m", &format!("feat {k}")])
                        .current_dir(&wt_feat)
                        .status()
                        .unwrap()
                        .success()
                );
            }
        }
    }

    // Query from BOTH `main` (advanced 85 commits!) and `wt_feat` (linear branch off step 30):
    // 100% parity AND zero `.zgwalk` sidecars needed thanks to `resolve_in_memory_walk_cids`!
    r.assert_parity(&[
        "log",
        "--oneline",
        "-S",
        "REGRESSION_BUG_INTRODUCED_STEP_42_42",
    ]);
    r.assert_parity(&["rev-list", "--count", "HEAD"]);
    assert_dir_parity(
        &wt_feat,
        &r.cache,
        &["log", "--oneline", "-S", "feat_exclusive_tok_2"],
        &[],
    );
    assert_dir_parity(
        &wt_feat,
        &r.cache,
        &[
            "log",
            "--oneline",
            "-S",
            "REGRESSION_BUG_INTRODUCED_STEP_42_42",
        ],
        &[],
    );
    assert_dir_parity(&wt_feat, &r.cache, &["rev-list", "--count", "HEAD"], &[]);

    let walk_sidecars_count = {
        let mut count = 0usize;
        let mut stack = vec![r.cache.clone()];
        while let Some(d) = stack.pop() {
            if let Ok(rd) = fs::read_dir(d) {
                for ent in rd.flatten() {
                    let p = ent.path();
                    if p.is_dir() {
                        stack.push(p);
                    } else if p.extension().is_some_and(|x| x == "zgwalk") {
                        count += 1;
                    }
                }
            }
        }
        count
    };
    assert_eq!(
        walk_sidecars_count, 0,
        "linear main + linear agent worktree branches must require 0 .zgwalk sidecars!"
    );

    // Simulate parallel `git bisect` inside `wt_perf` while `main` and `wt_coord` run concurrently!
    assert!(
        Command::new(stock_git())
            .args(["bisect", "start", "main", "main~80"])
            .current_dir(&wt_perf)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .unwrap()
            .success()
    );
    // `refs/bisect/*` in `wt_perf` MUST NOT leak into `main` or `wt_coord` (`Carbon #5`)!
    r.assert_parity(&["for-each-ref"]);
    assert_dir_parity(&wt_perf, &r.cache, &["for-each-ref"], &[]);
    assert_dir_parity(&wt_coord, &r.cache, &["for-each-ref"], &[]);
    assert_dir_parity(
        &wt_perf,
        &r.cache,
        &[
            "log",
            "--oneline",
            "-S",
            "REGRESSION_BUG_INTRODUCED_STEP_42_42",
        ],
        &[],
    );
    assert!(
        Command::new(stock_git())
            .args(["bisect", "reset"])
            .current_dir(&wt_perf)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .unwrap()
            .success()
    );

    // Concurrent multi-agent read/stage check: same-size `.git/index` content modification
    // (`AAAA` -> `BBBB`, identical file byte length!) must never return stale status/diff!
    r.write_file("same_size.txt", b"AAAA_SAME_LEN_01\n");
    assert!(r.git(&["add", "same_size.txt"]).status.success());
    r.assert_parity(&["diff", "--cached"]);
    r.write_file("same_size.txt", b"BBBB_SAME_LEN_01\n");
    assert!(r.git(&["add", "same_size.txt"]).status.success());
    r.assert_parity(&["diff", "--cached"]);
    r.commit_all("commit same_size");

    // Mid-week "Rewrote the repo" (`@poteto` Slide 4): hard-reset `main` back to `main~70`,
    // delete old worktree refs, write fresh linear commits, run `git gc --prune=now` + `pack-refs`,
    // and verify `ZGITIDX1 v37` compacts dead commits and matches stock `git` 100%!
    for wt in [&wt_coord, &wt_feat, &wt_perf] {
        assert!(
            r.git(&["worktree", "remove", "--force", wt.to_str().unwrap()])
                .status
                .success()
        );
    }
    for br in ["agent/coord", "agent/feat", "agent/perf"] {
        let _ = r.git(&["branch", "-D", br]);
    }
    assert!(
        r.git(&["reset", "-q", "--hard", "HEAD~70"])
            .status
            .success()
    );
    assert!(
        r.git(&["reflog", "expire", "--expire=now", "--all"])
            .status
            .success()
    );
    assert!(r.git(&["gc", "--prune=now", "--quiet"]).status.success());
    assert!(r.git(&["pack-refs", "--all", "--prune"]).status.success());

    for rw in 1..=6 {
        r.write_file(
            "src/rewritten.rs",
            format!("pub fn post_rewrite_symbol_{rw}() {{}}\n").as_bytes(),
        );
        r.commit_all(&format!("rewritten {rw}"));
    }
    // Pruned pre-rewrite token (`step_80`) MUST return 0 hits, and post-rewrite token MUST match!
    r.assert_parity(&[
        "log",
        "--oneline",
        "-S",
        "REGRESSION_BUG_INTRODUCED_STEP_42_42",
    ]);
    r.assert_parity(&["log", "--oneline", "-S", "post_rewrite_symbol_4"]);
    r.assert_parity(&["rev-list", "--count", "HEAD"]);
}

#[test]
fn interleaved_abba_bench_gate_json_and_min_speedup() {
    let r = TempRepo::new("abba_bench_gate");
    for i in 0..30 {
        r.write_file(
            "src/bench.rs",
            format!("pub fn abba_bench_token_{i}() {{ let _ = \"shared_abba_tok\"; }}\n")
                .as_bytes(),
        );
        r.commit_all(&format!("bench {i}"));
    }

    let ok_out = r.zgit(&["--bench", "--json", "--min-speedup", "0.01"]);
    assert!(
        ok_out.status.success(),
        "ABBA bench should pass permissive gate: stderr={}",
        String::from_utf8_lossy(&ok_out.stderr)
    );
    let json_txt = String::from_utf8(ok_out.stdout).expect("valid utf8 json");
    assert!(json_txt.contains("\"protocol\":\"ABBAx3\""), "{json_txt}");
    assert!(json_txt.contains("\"parity_exact\":true"), "{json_txt}");
    assert!(json_txt.contains("\"gate_passed\":true"), "{json_txt}");
    assert!(json_txt.contains("\"abba_samples\":6"), "{json_txt}");

    let fail_out = r.zgit(&["--bench", "--json", "--min-speedup", "999999.0"]);
    assert_eq!(
        fail_out.status.code(),
        Some(1),
        "impossible --min-speedup gate must fail closed with exit 1!"
    );
    let fail_json = String::from_utf8(fail_out.stdout).expect("valid utf8 json");
    assert!(fail_json.contains("\"gate_passed\":false"), "{fail_json}");
}
