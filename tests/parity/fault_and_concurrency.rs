//! Algebraic Bloom invariants, automated fault injection, multi-worktree concurrency, and ABBA benchmark gates.

use std::{
    fs,
    process::{Command, Stdio},
};

use super::harness::{
    TempRepo, assert_dir_parity, count_ext, find_ext, git_in_ok, scratch_dir, stock_git,
    utf8_locale, zgit_bin,
};

#[test]
fn algebraic_bloom_halving_gitlink_transitions_and_cli_plumbing_parity() {
    let mut seed = 0x9e37_79b9_7f4a_7c15u64;
    for k_big in 1..=9usize {
        let w_big = 1usize << k_big;
        for k_small in 0..=k_big {
            let w_small = 1usize << k_small;
            let mut words = vec![0u64; w_big];
            let mut inserted = Vec::with_capacity(64);
            for _ in 0..64 {
                seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                words[((seed >> 6) as usize) & (w_big - 1)] |= 1u64 << (seed & 63);
                inserted.push(seed);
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
                assert_ne!(
                    folded[f_word] & (1u64 << (h & 63)),
                    0,
                    "OR-halving FN {w_big}->{w_small}"
                );
            }
        }
    }

    let sub_src = TempRepo::new("submod_src");
    sub_src.write_file("lib.rs", b"pub fn submod_inner_fn() {}\n");
    sub_src.commit_all("sub c1");
    let sub_oid_1 = sub_src.git_stdout(&["rev-parse", "HEAD"]);
    sub_src.write_file("lib.rs", b"pub fn submod_inner_fn_v2() {}\n");
    sub_src.commit_all("sub c2");
    let sub_oid_2 = sub_src.git_stdout(&["rev-parse", "HEAD"]);

    let r = TempRepo::new("gitlink_transitions");
    r.write_file("src/core.rs", b"pub fn alpha_base_symbol() {}\n");
    r.write_file("vendor/mod_a", b"regular_file_before_gitlink_42\n");
    r.commit_all("c1 regular vendor/mod_a");

    r.git_ok(&["rm", "-q", "--cached", "vendor/mod_a"]);
    let _ = fs::remove_file(r.root.join("vendor/mod_a"));
    r.git_ok(&[
        "update-index",
        "--add",
        "--cacheinfo",
        &format!("160000,{sub_oid_1},vendor/mod_a"),
    ]);
    r.git_ok(&["update-index", "--add", "--cacheinfo", &format!("160000,{sub_oid_1},submod")]);
    r.git_ok(&["commit", "-q", "-m", "c2 file->gitlink + add submod"]);

    r.git_ok(&["update-index", "--cacheinfo", &format!("160000,{sub_oid_2},submod")]);
    r.git_ok(&["commit", "-q", "-m", "c3 bump submod"]);

    r.git_ok(&["update-index", "--force-remove", "vendor/mod_a", "submod"]);
    r.write_file("vendor/mod_a", b"regular_file_after_gitlink_99\n");
    r.git_ok(&["add", "vendor/mod_a"]);
    r.git_ok(&["commit", "-q", "-m", "c4 gitlink->file + del submod"]);

    r.rebuild();
    for filter in ["A", "D", "M", "T", "AD", "AT", "DT"] {
        let df = format!("--diff-filter={filter}");
        for q in [
            &["log", "--oneline", &df, "--", "submod"][..],
            &["log", "--oneline", &df, "--", "submod/"],
            &["log", "--oneline", &df, "--", "vendor/mod_a"],
            &["log", "--oneline", &df, "--", "vendor/mod_a/"],
            &["log", "--oneline", &df, "--", "vendor/"],
            &["log", "--oneline", &df, "-S", "submod", "--", "submod/"],
            &["log", "--oneline", &df, "-S", "regular_file_before_gitlink_42"],
            &["log", "--oneline", &df, "-S", "regular_file_after_gitlink_99"],
        ] {
            r.par(q);
        }
    }
    r.par_all(&[
        &["log", "--oneline", "--diff-filter=A", "-S", "__never_present_tok_777__", "--", "src/"],
        &["log", "--oneline", "@", "-S", "alpha_base_symbol"],
        &["rev-list", "--count", "@", "-S", "alpha_base_symbol"],
        &["rev-list", "--count", "@"],
    ]);

    r.write_file("utf8.txt", "café naïve résumé Ωmega\n".as_bytes());
    r.commit_all("c5 utf8 café");
    r.par_all(&[
        &[
            "-c",
            "grep.ignoreCase=true",
            "log",
            "--oneline",
            "-S",
            "__missing_0hit__",
            "--grep=[z-a]",
        ],
        &["log", "--oneline", "-G", "café+"],
        &["log", "--oneline", "-i", "-G", "CAFÉ+"],
        &["log", "--oneline", "--grep=café", "-S", "Omega"],
    ]);

    let ext_mailmap = r.root.parent().unwrap().join("external_mailmap");
    fs::write(&ext_mailmap, b"").unwrap();
    r.git_ok(&["config", "mailmap.file", ext_mailmap.to_str().unwrap()]);
    r.par(&["log", "--oneline", "-S", "__missing_mailmap_probe__"]);
    fs::write(&ext_mailmap, b"Mapped Dev <mapped@zengit.dev> <test@zengit.dev>\n").unwrap();
    r.par(&["log", "--format=%aN <%aE>", "-S", "alpha_base_symbol"]);

    let sub_cwd = r.root.join("src");
    for flag in ["--git-dir", "--git-common-dir", "--show-toplevel", "--show-prefix", "--show-cdup"]
    {
        assert_dir_parity(&sub_cwd, &r.cache, &["rev-parse", flag], &[]);
        r.par(&["rev-parse", flag]);
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let sym_repo = TempRepo::new("sym_dotgit");
        sym_repo.write_file("sub/f.txt", b"symlinked_gitdir_tok\n");
        sym_repo.commit_all("sym c1");
        let real_gd = sym_repo.root.parent().unwrap().join("moved_dot_git");
        fs::rename(sym_repo.root.join(".git"), &real_gd).unwrap();
        std::os::unix::fs::symlink(&real_gd, sym_repo.root.join(".git")).unwrap();
        let sym_wt = sym_repo.root.parent().unwrap().join("wt_alias");
        std::os::unix::fs::symlink(&sym_repo.root, &sym_wt).unwrap();
        for flag in ["--git-dir", "--git-common-dir", "--show-toplevel"] {
            sym_repo.par(&["rev-parse", flag]);
            assert_dir_parity(
                &sym_repo.root.join("sub"),
                &sym_repo.cache,
                &["rev-parse", flag],
                &[],
            );
            assert_dir_parity(&sym_wt, &sym_repo.cache, &["rev-parse", flag], &[]);
        }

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

    r.par(&["-C", "", "rev-parse", "HEAD"]);
    r.par(&["-C", "src/core.rs", "rev-parse", "HEAD"]);

    let bogus_ref = r.root.join(".git/refs/heads/dangling-missing-obj");
    fs::write(&bogus_ref, b"deadbeefdeadbeefdeadbeefdeadbeefdeadbeef\n").unwrap();
    r.par(&["show-ref", "--verify", "refs/heads/dangling-missing-obj"]);
    r.par(&["show-ref", "--verify", "-q", "refs/heads/dangling-missing-obj"]);
    let _ = fs::remove_file(&bogus_ref);

    r.assert_env_parity(&["rev-parse", "HEAD"], &[("GIT_DIR", "")]);
    let bad_odb = r.root.parent().unwrap().join("missing_odb_dir");
    r.assert_env_parity(
        &["log", "--oneline", "-S", "alpha_base_symbol"],
        &[("GIT_OBJECT_DIRECTORY", bad_odb.to_str().unwrap())],
    );

    // Shim invocation where `-C` consumes `rev-parse`/`tag` leaving `--verify` as the subcommand position.
    let shim_dir = scratch_dir("shim_verify_collision");
    let git_shim = shim_dir.join(if cfg!(windows) { "git.exe" } else { "git" });
    fs::copy(zgit_bin(), &git_shim).unwrap();
    for weird in
        [&["-C", "rev-parse", "--verify", "-q", "main"][..], &["-C", "tag", "--verify", "v1"]]
    {
        let g = r.git(weird);
        let z = super::harness::exec_output(
            Command::new(&git_shim)
                .args(weird)
                .current_dir(&r.root)
                .env("ZGIT_GIT_BIN", stock_git())
                .env("ZGIT_CACHE_DIR", &r.cache)
                .env("LC_ALL", utf8_locale())
                .stdin(Stdio::null()),
        );
        assert_eq!(
            (g.status.code(), &g.stdout, &g.stderr),
            (z.status.code(), &z.stdout, &z.stderr)
        );
    }
    let _ = fs::remove_dir_all(&shim_dir);

    // Corrupt loose object SHA-1 and corrupt `.pack` trailer detection.
    let r_corrupt = TempRepo::new("corrupt_odb_sha1");
    r_corrupt.write_file("secret.txt", b"authentic_loose_payload_123\n");
    r_corrupt.commit_all("loose c1");
    let blob_oid = r_corrupt.git_stdout(&["rev-parse", "HEAD:secret.txt"]);
    let loose_path = r_corrupt.root.join(".git/objects").join(&blob_oid[..2]).join(&blob_oid[2..]);
    assert!(loose_path.is_file());
    let forged_zlib = {
        let other = TempRepo::new("forged_src");
        let f_oid = other.hash_object("blob", b"FAKE\n", false);
        fs::read(other.root.join(".git/objects").join(&f_oid[..2]).join(&f_oid[2..])).unwrap()
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&loose_path, fs::Permissions::from_mode(0o644)).unwrap();
    }
    let orig_loose = fs::read(&loose_path).unwrap();
    fs::write(&loose_path, &forged_zlib).unwrap();
    r_corrupt.rebuild();
    r_corrupt.par(&["show", "HEAD:secret.txt"]);
    r_corrupt.par(&["log", "--oneline", "-S", "FAKE"]);
    fs::write(&loose_path, &orig_loose).unwrap();
    r_corrupt.par(&["log", "--oneline", "-S", "authentic_loose_payload_123"]);
    r_corrupt.par(&["log", "--oneline", "-S", "FAKE"]);

    r_corrupt.git_ok(&["repack", "-adq"]);
    let pack_file = find_ext(&r_corrupt.root.join(".git/objects/pack"), "pack").expect("packfile");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&pack_file, fs::Permissions::from_mode(0o644)).unwrap();
    }
    let mut pack_bytes = fs::read(&pack_file).unwrap();
    let last = pack_bytes.len() - 1;
    pack_bytes[last] ^= 0x01;
    fs::write(&pack_file, &pack_bytes).unwrap();
    r_corrupt.par(&["show", "HEAD:secret.txt"]);
}

#[test]
fn automated_fault_injection_across_index_and_sidecars() {
    let r = TempRepo::new("fault_injection");
    for i in 0..25 {
        let tok = if i % 7 == 0 {
            format!("fault_target_symbol_{i}\n")
        } else {
            format!("noise_filler_{i}\n")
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
    r.par_all(queries);

    let idx_path = find_ext(&r.cache, "zgidx").expect("zgidx exists");
    let clean_idx = fs::read(&idx_path).unwrap();
    let orig_mtime = fs::metadata(&idx_path).unwrap().modified().unwrap();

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
            let _ = f.set_modified(orig_mtime);
        }
        r.par_all(queries);
    }

    if let Some(meta_p) = find_ext(&r.cache, "zgmeta") {
        let mut mb = fs::read(&meta_p).unwrap();
        let last = mb.len() - 1;
        mb[last] ^= 0xff;
        fs::write(&meta_p, &mb).unwrap();
        r.par_all(queries);
    }
}

#[test]
fn multi_worktree_merge_queue_bisect_and_history_rewrite_simulation() {
    let r = TempRepo::new("worktree_concurrency");
    r.write_file("src/engine.rs", b"pub fn genesis_boot() {}\n");
    r.commit_all("c0 genesis");
    r.rebuild();

    let parent = r.root.parent().unwrap().to_path_buf();
    let (wt_coord, wt_feat, wt_perf) =
        (parent.join("wt_coord"), parent.join("wt_feat_engine"), parent.join("wt_perf_lane"));
    for (br, wt) in [("agent/coord", &wt_coord), ("agent/feat", &wt_feat), ("agent/perf", &wt_perf)]
    {
        r.git_ok(&["worktree", "add", "-q", "-b", br, wt.to_str().unwrap()]);
    }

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
            git_in_ok(&wt_feat, &["rebase", "-q", "main"]);
            for k in 1..=3 {
                fs::write(
                    wt_feat.join(format!("feat_{k}.rs")),
                    format!("pub fn feat_exclusive_tok_{k}() {{}}\n").as_bytes(),
                )
                .unwrap();
                git_in_ok(&wt_feat, &["add", "-A"]);
                git_in_ok(&wt_feat, &["commit", "-q", "-m", &format!("feat {k}")]);
            }
        }
    }

    r.par(&["log", "--oneline", "-S", "REGRESSION_BUG_INTRODUCED_STEP_42_42"]);
    r.par(&["rev-list", "--count", "HEAD"]);
    assert_dir_parity(&wt_feat, &r.cache, &["log", "--oneline", "-S", "feat_exclusive_tok_2"], &[]);
    assert_dir_parity(
        &wt_feat,
        &r.cache,
        &["log", "--oneline", "-S", "REGRESSION_BUG_INTRODUCED_STEP_42_42"],
        &[],
    );
    assert_dir_parity(&wt_feat, &r.cache, &["rev-list", "--count", "HEAD"], &[]);
    assert_eq!(count_ext(&r.cache, "zgwalk"), 0, "linear branches must require 0 .zgwalk sidecars");

    git_in_ok(&wt_perf, &["bisect", "start", "main", "main~80"]);
    r.par(&["for-each-ref"]);
    assert_dir_parity(&wt_perf, &r.cache, &["for-each-ref"], &[]);
    assert_dir_parity(&wt_coord, &r.cache, &["for-each-ref"], &[]);
    assert_dir_parity(
        &wt_perf,
        &r.cache,
        &["log", "--oneline", "-S", "REGRESSION_BUG_INTRODUCED_STEP_42_42"],
        &[],
    );
    git_in_ok(&wt_perf, &["bisect", "reset"]);

    r.write_file("same_size.txt", b"AAAA_SAME_LEN_01\n");
    r.git_ok(&["add", "same_size.txt"]);
    r.par(&["diff", "--cached"]);
    r.write_file("same_size.txt", b"BBBB_SAME_LEN_01\n");
    r.git_ok(&["add", "same_size.txt"]);
    r.par(&["diff", "--cached"]);
    r.commit_all("commit same_size");

    // Hard-reset `main`, prune unreachable commits + worktrees, and write fresh linear commits.
    for wt in [&wt_coord, &wt_feat, &wt_perf] {
        r.git_ok(&["worktree", "remove", "--force", wt.to_str().unwrap()]);
    }
    for br in ["agent/coord", "agent/feat", "agent/perf"] {
        let _ = r.git(&["branch", "-D", br]);
    }
    r.git_ok(&["reset", "-q", "--hard", "HEAD~70"]);
    r.git_ok(&["reflog", "expire", "--expire=now", "--all"]);
    r.git_ok(&["gc", "--prune=now", "--quiet"]);
    r.git_ok(&["pack-refs", "--all", "--prune"]);

    for rw in 1..=6 {
        r.write_file(
            "src/rewritten.rs",
            format!("pub fn post_rewrite_symbol_{rw}() {{}}\n").as_bytes(),
        );
        r.commit_all(&format!("rewritten {rw}"));
    }
    r.par(&["log", "--oneline", "-S", "REGRESSION_BUG_INTRODUCED_STEP_42_42"]);
    r.par(&["log", "--oneline", "-S", "post_rewrite_symbol_4"]);
    r.par(&["rev-list", "--count", "HEAD"]);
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

    let ok_out = r.zgit_ok(&["--bench", "--json", "--min-speedup", "0.01"]);
    let json_txt = String::from_utf8(ok_out.stdout).expect("valid utf8 json");
    for needle in [
        "\"protocol\":\"ABBAx3\"",
        "\"parity_exact\":true",
        "\"gate_passed\":true",
        "\"abba_samples\":6",
    ] {
        assert!(json_txt.contains(needle), "missing {needle} in {json_txt}");
    }

    let fail_out = r.zgit(&["--bench", "--json", "--min-speedup", "999999.0"]);
    assert_eq!(fail_out.status.code(), Some(1), "impossible --min-speedup gate must exit 1");
    let fail_json = String::from_utf8(fail_out.stdout).expect("valid utf8 json");
    assert!(fail_json.contains("\"gate_passed\":false"), "{fail_json}");
}
