//! POSIX BRE/ERE regex parity, INI comment/continuation edge cases, rename/copy pair limits, and `--follow` range walks.

use std::{fs, process::Command};

use super::harness::{TempRepo, stock_git, zgit_in};

#[test]
fn posix_regex_parity_line_log_eisdir_packed_refs_and_stats() {
    let repo = TempRepo::new("posix-regex-line-log");
    repo.write_file("gone.txt", b"line_one_seed\n");
    repo.write_file("stay.txt", b"seed_stay\n");
    repo.commit_all("c1: add gone and stay");
    repo.git_ok(&["rm", "-q", "gone.txt"]);
    repo.git_ok(&["commit", "-q", "-m", "c2: remove gone.txt"]);

    for i in 0..25 {
        repo.write_file("stay.txt", format!("stay_iter_{i}_tok\n").as_bytes());
        repo.commit_all(&format!("c_stay_{i}"));
    }
    repo.rebuild();
    repo.par(&["log", "--oneline", "-G", "zzz_warmup_never"]);
    repo.par(&["log", "--oneline", "--basic-regexp", "--grep=zzz_warmup_never"]);
    repo.par(&["log", "-L", "1,1:gone.txt", "HEAD"]);

    for ere_pat in [
        "zzz_never$*",
        "zzz_never^*",
        "zzz_never\\`*",
        "zzz_never\\'+",
        "zzz_never\\b*",
        "zzz_never\\<+",
        "zzz_never\\1",
        "zzz_never[$*]+",
        "[!]zzz_never$*[0-9]",
        "zzz_never[a-b-c]",
        "zzz_never[+-[:digit:]]",
        "zzz_never[a-z--@]",
    ] {
        repo.par(&["diff", &format!("-G{ere_pat}"), "HEAD~1", "HEAD"]);
        repo.par(&["log", "--oneline", "-G", ere_pat]);
    }
    repo.par_all(&[
        &["log", "--oneline", "-i", "-G", "zzz_never[_-z]"],
        &["log", "--oneline", "-S", "zzz_missing", "--grep=fix"],
        &["log", "--oneline", "-S", "zzz_missing", "--grep=[a\nb]"],
    ]);
    for (flag, meta_pat) in [
        ("-E", "{foo}abc"),
        ("-E", "({foo})"),
        ("--basic-regexp", "\\(a\\1\\)"),
        ("--basic-regexp", "\\1\\(a\\)"),
    ] {
        repo.par(&["log", "--oneline", "-S", "zzz_missing", flag, &format!("--grep={meta_pat}")]);
    }
    repo.assert_route_file(&["log", "--oneline", "-G", "println[!]_{0,1}hit"], "accelerated-log");
    for bre_pat in [
        "zzz_never\\+*",
        "zzz_never\\+\\{2\\}",
        "zzz_never\\`\\{2\\}",
        "^\\{1\\}zzz_never",
        "zzz_never\\{1\\}*",
        "zzz_never\\{1\\}\\{1\\}",
    ] {
        repo.par(&["log", "--oneline", "--basic-regexp", &format!("--grep={bre_pat}")]);
    }

    let stats_dir = repo.root.parent().unwrap().join("pickaxe_flag_stats");
    fs::create_dir_all(&stats_dir).unwrap();
    assert!(zgit_in(&repo.root, &stats_dir, &["--stats", "--enable"], &[]).status.success());
    for flag in ["--branches", "--tags", "--remotes", "--notes", "--pretty"] {
        let _ = zgit_in(
            &repo.root,
            &stats_dir,
            &["log", "-1", flag, "-S", "stay_iter_5_tok"],
            &[("ZGIT_NO_AUTOWARM", "1")],
        );
    }
    let stats_json =
        String::from_utf8(zgit_in(&repo.root, &stats_dir, &["--stats", "--json"], &[]).stdout)
            .unwrap();
    assert!(stats_json.contains("\"pickaxe\":5"), "{stats_json}");

    // Empty `.git/refs/heads/main/` directory with `main` in `packed-refs` must resolve `HEAD`.
    repo.git_ok(&["pack-refs", "--all", "--prune"]);
    fs::create_dir_all(repo.root.join(".git/refs/heads/main")).unwrap();
    repo.rebuild();
    assert!(!repo.zgit_stdout(&["--doctor"]).contains("unborn branch"));
    repo.par(&["rev-parse", "HEAD"]);
    repo.assert_route_file(&["log", "--oneline", "-S", "stay_iter_10_tok"], "accelerated-log");

    repo.git_ok(&["checkout", "-q", "-b", "div_a"]);
    repo.write_file("only_a.txt", b"branch_a\n");
    repo.commit_all("div_a commit");
    repo.git_ok(&["checkout", "-q", "main"]);
    repo.git_ok(&["checkout", "-q", "-b", "div_b"]);
    repo.write_file("only_b.txt", b"branch_b\n");
    repo.commit_all("div_b commit");
    repo.rebuild();
    repo.par(&["log", "-L", "10,20:stay.txt", "div_a..div_b"]);
    repo.par(&["log", "-L", "1,1:stay.txt", "div_a..div_b"]);

    let r_ours = TempRepo::new("ours_rename");
    for k in 0..1005 {
        r_ours.write_file(&format!("old_{k}.txt"), format!("v_{k}\n").as_bytes());
    }
    r_ours.commit_all("base 1005 files");
    r_ours.git_ok(&["checkout", "-q", "-b", "side_heavy"]);
    for k in 0..1005 {
        fs::remove_file(r_ours.root.join(format!("old_{k}.txt"))).unwrap();
        r_ours.write_file(&format!("new_{k}.txt"), format!("v_{k}_mod\n").as_bytes());
    }
    r_ours.commit_all("side 1005 delete+add");
    r_ours.git_ok(&["checkout", "-q", "main"]);
    r_ours.git_ok(&["merge", "-q", "--no-ff", "-s", "ours", "side_heavy", "-m", "ours merge"]);
    r_ours.rebuild();
    r_ours.par(&["diff", "-Gzzz_never_ours", "side_heavy", "HEAD"]);

    for k in 0..1005 {
        r_ours
            .write_file(&format!("old_{k}.txt"), format!("rewritten_completely_{k}\n").as_bytes());
    }
    r_ours.commit_all("rewrite all 1005 files in-place");
    r_ours.rebuild();
    r_ours.par(&["diff", "-B", "-Gzzz_never_rew", "HEAD~1", "HEAD"]);
    r_ours.par(&["diff", "-B", "-Szzz_never_rew", "HEAD~1", "HEAD"]);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let sb = stats_dir.join("stats.bin");
        fs::set_permissions(&sb, fs::Permissions::from_mode(0o400)).unwrap();
        let ro_ok = zgit_in(&repo.root, &stats_dir, &["--stats", "--json"], &[]);
        assert!(
            ro_ok.status.success()
                && String::from_utf8_lossy(&ro_ok.stdout).contains("\"pickaxe\":5")
        );

        fs::set_permissions(&sb, fs::Permissions::from_mode(0o600)).unwrap();
        let mut oversized = fs::read(&sb).unwrap();
        oversized.extend_from_slice(&[0u8; 8]);
        fs::write(&sb, &oversized).unwrap();
        fs::set_permissions(&sb, fs::Permissions::from_mode(0o400)).unwrap();
        assert!(!zgit_in(&repo.root, &stats_dir, &["--stats", "--json"], &[]).status.success());
        fs::set_permissions(&sb, fs::Permissions::from_mode(0o600)).unwrap();
    }
}

#[test]
fn ini_comments_copy_limits_typechanges_and_standalone_midx() {
    let r_ini = TempRepo::new("ini_and_df");
    r_ini.write_file("f1.txt", b"one\n");
    r_ini.write_file("f2.txt", b"two\n");
    r_ini.commit_all("alpha_msg_ini");
    r_ini.git_ok(&["rm", "-q", "f2.txt"]);
    r_ini.git_ok(&["commit", "-q", "-m", "beta_msg_ini"]);

    let scratch_parent = r_ini.root.parent().unwrap();
    let (inc_hash, inc_semi) =
        (scratch_parent.join("inc_hash.cfg"), scratch_parent.join("inc_semi.cfg"));
    fs::write(&inc_hash, "[grep]\n\tpatternType = extended ; use ERE\n").unwrap();
    fs::write(&inc_semi, "[core]\n\tautocrlf = false # trailing hash\n").unwrap();
    let base_git_cfg = fs::read_to_string(r_ini.root.join(".git/config")).unwrap();
    let (hash_str, semi_str) = (inc_hash.to_str().unwrap(), inc_semi.to_str().unwrap());
    let (semi_a, semi_b) = semi_str.split_at(semi_str.len() / 2);
    fs::write(
        r_ini.root.join(".git/config"),
        format!("{base_git_cfg}[include]\n\tpath = {hash_str} # inline hash comment\n\tpath = {semi_a}\\\n{semi_b} ; continued inline semi\n"),
    )
    .unwrap();
    r_ini.rebuild();
    r_ini.par_all(&[
        &["log", "--oneline", "--grep=alpha_msg_ini|beta_msg_ini"],
        &["log", "--oneline", "--diff-filter=D", "--diff-filter="],
        &["log", "--oneline", "--diff-filter=D", "--diff-filter=", "--author=Test"],
        &["log", "--oneline", "--diff-filter=d", "--diff-filter=A"],
    ]);

    for bad_ini in [
        format!("{base_git_cfg}[core]\n\tfilemode # illegal comment before eq\n"),
        format!("{base_git_cfg}[core]\\\n\tfilemode = true\n"),
        format!("{base_git_cfg}[diff]\n\trenames \\\n= false\n"),
        format!("{base_git_cfg}[co\\\nre]\n\tfilemode = true\n"),
    ] {
        fs::write(r_ini.root.join(".git/config"), &bad_ini).unwrap();
        r_ini.par_all(&[
            ["log", "-1", "--oneline"].as_slice(),
            &["rev-parse", "HEAD"],
            &["log", "--oneline", "-S", "zzz_never_ini"],
        ]);
    }
    fs::write(
        r_ini.root.join(".git/config"),
        format!("{base_git_cfg}[remote \"a]b\"] promisor = \"true\" # inline note\n"),
    )
    .unwrap();
    r_ini.assert_route_file(&["log", "--oneline", "-S", "one"], "passthrough");
    fs::write(r_ini.root.join(".git/config"), &base_git_cfg).unwrap();

    // `-C`, gitlink (`0o160000`), and `-R` rename/copy pair limits on a >512-commit repo (`11`, `13`, `15`).
    let r_cp = TempRepo::new("copy_exact_moves");
    r_cp.git_ok(&["config", "diff.renames", "true"]);
    let mut fi_cp = String::with_capacity(64 * 1024);
    for n in 1..=530usize {
        let body = format!("cp_noise_{n}\n");
        fi_cp.push_str(&format!(
            "commit refs/heads/main\nmark :{n}\ncommitter t <t@t> {} +0000\ndata 6\nc{n:04}\n{}M 100644 inline cp_noise.txt\ndata {}\n{body}\n",
            1_700_000_000u64 + (n as u64) * 60,
            if n == 1 { String::new() } else { format!("from :{}\n", n - 1) },
            body.len()
        ));
    }
    r_cp.fast_import(fi_cp.as_bytes());
    r_cp.git_ok(&["checkout", "-f", "-q", "main"]);

    for k in 0..11 {
        r_cp.write_file(&format!("orig_{k}.txt"), format!("orig_payload_{k}\n").as_bytes());
    }
    r_cp.commit_all("base 11");
    for k in 0..11 {
        r_cp.git_ok(&["mv", &format!("orig_{k}.txt"), &format!("moved_{k}.txt")]);
        r_cp.write_file(&format!("added_{k}.txt"), format!("unrelated_new_{k}\n").as_bytes());
    }
    r_cp.commit_all("11 exact moves + 11 new files");
    r_cp.rebuild();
    r_cp.assert_route(
        &["log", "-C", "-l10", "--oneline", "-S", "NOPE_MISSING_CP11"],
        "accelerated-log",
    );
    assert!(
        String::from_utf8_lossy(
            &r_cp.git(&["log", "-C", "-l10", "--oneline", "-S", "NOPE_MISSING_CP11"]).stderr
        )
        .contains("at least 11")
    );
    r_cp.par(&["log", "-C", "-l10", "--oneline", "-S", "NOPE_MISSING_CP11"]);

    let base_sub_oid = r_cp.git_stdout(&["rev-parse", "HEAD"]);
    for k in 0..13 {
        r_cp.git_ok(&[
            "update-index",
            "--add",
            "--cacheinfo",
            &format!("160000,{base_sub_oid},sub_{k}"),
        ]);
    }
    r_cp.git_ok(&["commit", "-q", "-m", "add 13 gitlinks"]);
    for k in 0..13 {
        r_cp.write_file(&format!("nf_{k}.txt"), format!("nf_val_{k}\n").as_bytes());
        r_cp.git_ok(&["add", &format!("nf_{k}.txt")]);
        r_cp.git_ok(&[
            "update-index",
            "--cacheinfo",
            &format!("160000,1111111111111111111111111111111111111111,sub_{k}"),
        ]);
    }
    r_cp.git_ok(&["commit", "-q", "-m", "13 new files + 13 modified gitlinks"]);
    r_cp.rebuild();
    r_cp.assert_route(
        &["log", "-C", "-l10", "--oneline", "-S", "NOPE_MISSING_CP13"],
        "accelerated-log",
    );
    assert!(
        String::from_utf8_lossy(
            &r_cp.git(&["log", "-C", "-l10", "--oneline", "-S", "NOPE_MISSING_CP13"]).stderr
        )
        .contains("at least 13")
    );
    r_cp.par(&["log", "-C", "-l10", "--oneline", "-S", "NOPE_MISSING_CP13"]);

    for k in 0..13 {
        r_cp.git_ok(&["update-index", "--force-remove", &format!("sub_{k}")]);
    }
    for k in 0..15 {
        r_cp.write_file(&format!("after_sub_{k}.txt"), format!("after_{k}\n").as_bytes());
        r_cp.git_ok(&["add", &format!("after_sub_{k}.txt")]);
    }
    r_cp.git_ok(&["commit", "-q", "-m", "13 deleted gitlinks + 15 added files"]);
    r_cp.rebuild();
    r_cp.assert_route(&["log", "-l10", "--oneline", "-S", "NOPE_MISSING_CP15"], "accelerated-log");
    assert!(
        String::from_utf8_lossy(
            &r_cp.git(&["log", "-l10", "--oneline", "-S", "NOPE_MISSING_CP15"]).stderr
        )
        .contains("at least 15")
    );
    r_cp.par(&["log", "-l10", "--oneline", "-S", "NOPE_MISSING_CP15"]);

    #[cfg(unix)]
    {
        let r_tc = TempRepo::new("typechange_follow");
        r_tc.git_ok(&["config", "diff.renames", "true"]);
        let commit_at = |repo: &TempRepo, ts: u64, msg: &str| {
            repo.commit_dated(msg, &format!("@{ts} +0000"), &[], &[]);
        };
        r_tc.write_file("root_tracked.rs", b"root_line_init\n");
        r_tc.git_ok(&["add", "-A"]);
        commit_at(&r_tc, 1_700_000_100, "root seed");

        r_tc.write_file("tracked.rs", b"line_init\n");
        r_tc.write_file("doomed.rs", b"bye\n");
        for k in 0..19 {
            r_tc.write_file(&format!("a_{k}"), format!("unique_reg_{k}\n").as_bytes());
            std::os::unix::fs::symlink(format!("sym_tgt_{k}"), r_tc.root.join(format!("d_{k}")))
                .unwrap();
        }
        r_tc.git_ok(&["add", "-A"]);
        commit_at(&r_tc, 1_700_000_200, "pre-range add tracked + tc base");
        r_tc.git_ok(&["tag", "v1_base"]);

        for k in 0..19 {
            fs::remove_file(r_tc.root.join(format!("a_{k}"))).unwrap();
            std::os::unix::fs::symlink(format!("sym_tgt_{k}"), r_tc.root.join(format!("a_{k}")))
                .unwrap();
            r_tc.write_file(&format!("c_{k}"), format!("unique_reg_{k}\n").as_bytes());
            fs::remove_file(r_tc.root.join(format!("d_{k}"))).unwrap();
        }
        r_tc.git_ok(&["add", "-A"]);
        commit_at(&r_tc, 1_700_000_300, "tc non-cancelling under diff.renames=true");

        r_tc.write_file("tracked.rs", b"line_init\nline_edit_1\n");
        r_tc.write_file("root_tracked.rs", b"root_line_init\nroot_line_edit_1\n");
        fs::remove_file(r_tc.root.join("doomed.rs")).unwrap();
        r_tc.write_file("side.rs", b"unrelated_new_file\n");
        r_tc.git_ok(&["add", "-A"]);
        commit_at(&r_tc, 1_700_000_400, "edit tracked + delete doomed + add side");

        r_tc.git_ok(&["checkout", "-q", "-b", "side_edit"]);
        r_tc.write_file("tracked.rs", b"line_init\nline_edit_side\n");
        r_tc.git_ok(&["add", "tracked.rs"]);
        commit_at(&r_tc, 1_700_000_500, "side branch edit tracked");
        r_tc.git_ok(&["checkout", "-q", "main"]);
        assert!(
            Command::new(stock_git())
                .args(["merge", "-q", "-s", "ours", "-m", "ours merge side_edit", "side_edit"])
                .current_dir(&r_tc.root)
                .env("GIT_AUTHOR_DATE", "@1700000600 +0000")
                .env("GIT_COMMITTER_DATE", "@1700000600 +0000")
                .status()
                .unwrap()
                .success()
        );

        r_tc.git_ok(&["checkout", "-q", "-b", "clean_merge_br"]);
        r_tc.write_file("root_tracked.rs", b"root_line_init\nroot_line_edit_1\nclean_br_tail\n");
        r_tc.git_ok(&["add", "root_tracked.rs"]);
        commit_at(&r_tc, 1_700_000_650, "clean branch edit root_tracked");
        r_tc.git_ok(&["checkout", "-q", "main"]);
        assert!(
            Command::new(stock_git())
                .args([
                    "merge",
                    "-q",
                    "--no-ff",
                    "-m",
                    "clean merge root_tracked",
                    "clean_merge_br"
                ])
                .current_dir(&r_tc.root)
                .env("GIT_AUTHOR_DATE", "@1700000700 +0000")
                .env("GIT_COMMITTER_DATE", "@1700000700 +0000")
                .status()
                .unwrap()
                .success()
        );

        r_tc.git_ok(&["checkout", "-q", "-b", "conflict_br"]);
        r_tc.write_file("tracked.rs", b"line_init\nconflict_side_variant\n");
        r_tc.write_file("root_tracked.rs", b"root_line_init\nconflict_side_root\n");
        r_tc.git_ok(&["add", "tracked.rs", "root_tracked.rs"]);
        commit_at(&r_tc, 1_700_000_750, "conflict branch edit");
        r_tc.git_ok(&["checkout", "-q", "main"]);
        r_tc.write_file("tracked.rs", b"line_init\nconflict_main_variant\n");
        r_tc.write_file("root_tracked.rs", b"root_line_init\nconflict_main_root\n");
        r_tc.git_ok(&["add", "tracked.rs", "root_tracked.rs"]);
        commit_at(&r_tc, 1_700_000_800, "conflict main edit");
        let _ = r_tc.git(&["merge", "-q", "--no-commit", "conflict_br"]);
        r_tc.write_file("tracked.rs", b"line_init\nresolved_conflict_tracked\n");
        r_tc.write_file("root_tracked.rs", b"root_line_init\nresolved_conflict_root\n");
        r_tc.git_ok(&["add", "tracked.rs", "root_tracked.rs"]);
        commit_at(&r_tc, 1_700_000_850, "resolved conflicted merge");

        let tip_oid = r_tc.git_stdout(&["rev-parse", "HEAD"]);
        let mut fi = String::with_capacity(64 * 1024);
        for n in 1..=530usize {
            let body = format!("noise_{n}\n");
            fi.push_str(&format!(
                "commit refs/heads/main\nmark :{n}\ncommitter t <t@t> {} +0000\ndata 6\nn{n:04}\n{}M 100644 inline noise.txt\ndata {}\n{body}\n",
                1_700_010_000u64 + (n as u64) * 60,
                if n == 1 { format!("from {tip_oid}\n") } else { format!("from :{}\n", n - 1) },
                body.len()
            ));
        }
        r_tc.fast_import(fi.as_bytes());
        r_tc.git_ok(&["checkout", "-f", "-q", "main"]);

        r_tc.git_ok(&["checkout", "-q", "-b", "ren_in_range"]);
        r_tc.git_ok(&["mv", "tracked.rs", "renamed_in_range.rs"]);
        commit_at(&r_tc, 1_700_100_000, "rename tracked inside range");
        r_tc.git_ok(&["checkout", "-q", "main"]);
        r_tc.rebuild();

        for tc_args in [
            &["log", "-l10", "--oneline", "-S", "NOPE_MISSING_TC19"][..],
            &["log", "-R", "-l10", "--oneline", "-S", "NOPE_MISSING_TC19"],
        ] {
            assert!(String::from_utf8_lossy(&r_tc.git(tc_args).stderr).contains("at least 19"));
            r_tc.assert_route(tc_args, "accelerated-log");
            r_tc.par(tc_args);
        }

        let r_fch = TempRepo::new("fch_config_and_noren");
        r_fch.git_ok(&["config", "diff.renames", "copies"]);
        r_fch.git_ok(&["config", "diff.renameLimit", "400"]);
        let mut fi_fch = String::with_capacity(64 * 1024);
        let src_body = "keep1\nkeep2\nkeep3\nNEEDLE_FCH_NOREN\n";
        fi_fch.push_str(&format!(
            "commit refs/heads/main\nmark :1\ncommitter t <t@t> 1700000100 +0000\ndata 2\nc1\nM 100644 inline src.txt\ndata {}\n{src_body}\n",
            src_body.len()
        ));
        for i in 0..410usize {
            let b = format!("unmod_fch_{i}\n");
            fi_fch.push_str(&format!("M 100644 inline u_{i}.txt\ndata {}\n{b}\n", b.len()));
        }
        let cp_body = "keep1\nkeep2\nkeep3\n";
        fi_fch.push_str(&format!(
            "commit refs/heads/main\nmark :2\ncommitter t <t@t> 1700000200 +0000\ndata 2\nc2\nfrom :1\nM 100644 inline copy.txt\ndata {}\n{cp_body}\n",
            cp_body.len()
        ));
        for i in 0..410usize {
            let b = format!("added_fch_{i}\n");
            fi_fch.push_str(&format!("M 100644 inline n_{i}.txt\ndata {}\n{b}\n", b.len()));
        }
        r_fch.fast_import(fi_fch.as_bytes());
        r_fch.git_ok(&["checkout", "-f", "-q", "main"]);
        r_fch.rebuild();

        r_fch
            .assert_route(&["diff", "-S", "NOPE_MISSING_FCH", "HEAD~1", "HEAD"], "accelerated-log");
        assert!(
            String::from_utf8_lossy(
                &r_fch.git(&["diff", "-C", "-S", "NOPE_MISSING_FCH", "HEAD~1", "HEAD"]).stderr
            )
            .contains("at least 411")
        );
        r_fch.par(&["diff", "-C", "-S", "NOPE_MISSING_FCH", "HEAD~1", "HEAD"]);

        r_fch.git_ok(&["config", "diff.renameLimit", "1000"]);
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
            &["diff", "-C", "-C", "--no-renames", "-S", "NEEDLE_FCH_NOREN", "HEAD~1", "HEAD"],
            &["diff", "-C", "--no-renames", "-S", "NEEDLE_FCH_NOREN", "HEAD~1", "HEAD"],
        ] {
            assert!(!r_fch.git(args).stdout.is_empty());
            r_fch.par(args);
        }

        r_tc.assert_route(
            &["log", "--follow", "--oneline", "v1_base..HEAD", "--", "tracked.rs"],
            "accelerated-log",
        );
        r_tc.assert_route(
            &["log", "--follow", "--since=@1700000250", "--oneline", "--", "tracked.rs"],
            "accelerated-log",
        );
        r_tc.assert_route(
            &["log", "--follow", "--oneline", "--", "root_tracked.rs"],
            "accelerated-log",
        );
        r_tc.par_all(&[
            &["log", "--follow", "--oneline", "v1_base..HEAD", "--", "tracked.rs"],
            &[
                "log",
                "--follow",
                "--oneline",
                "-S",
                "resolved_conflict_tracked",
                "v1_base..HEAD",
                "--",
                "tracked.rs",
            ],
            &[
                "log",
                "--follow",
                "--first-parent",
                "--oneline",
                "v1_base..HEAD",
                "--",
                "tracked.rs",
            ],
            &["log", "--follow", "--first-parent", "--oneline", "--", "root_tracked.rs"],
            &["log", "--follow", "--since=@1700000250", "--oneline", "--", "tracked.rs"],
            &[
                "log",
                "--follow",
                "--until=@1700050000",
                "--oneline",
                "v1_base..ren_in_range",
                "--",
                "renamed_in_range.rs",
            ],
            &["log", "--follow", "--oneline", "v1_base..ren_in_range", "--", "renamed_in_range.rs"],
            &[
                "log",
                "--follow",
                "--oneline",
                "-S",
                "line_edit_1",
                "v1_base..ren_in_range",
                "--",
                "renamed_in_range.rs",
            ],
            &["log", "--follow", "--oneline", "--", "root_tracked.rs"],
            &["log", "--follow", "--oneline", "--", "tracked.rs"],
            &["log", "-R", "--follow", "--oneline", "--", "tracked.rs"],
        ]);
    }

    r_ini.git_ok(&["repack", "-d", "-q"]);
    r_ini.git_ok(&["multi-pack-index", "write"]);
    let midx_file = r_ini.root.join(".git/objects/pack/multi-pack-index");
    if midx_file.is_file() {
        let mut midx_bytes = fs::read(&midx_file).unwrap();
        if midx_bytes.len() > 32 {
            midx_bytes[7] = 1;
            fs::write(&midx_file, &midx_bytes).unwrap();
            r_ini.par(&["log", "--oneline", "-S", "one"]);
            r_ini.par(&["rev-parse", "HEAD"]);
        }
    }
}
