//! Cache integrity, interactive PTY/pager behaviour, wrapper loop prevention, and orphan reaping.

use std::{
    fs,
    path::PathBuf,
    process::{Command, Stdio},
    time::Duration,
};

use super::harness::{TempRepo, stock_git, zgit_bin};

#[test]
fn corrupt_cache_recovery_and_worktree_sidecars() {
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;

    // 1.Unborn / orphan `--rebuild-index` must NEVER poison the cache with 0 commits (`C01`)!
    let unborn = TempRepo::new("unborn");
    let rb = unborn.zgit(&["--rebuild-index"]);
    assert!(rb.status.success());
    unborn.write_file("hello.rs", b"pub fn unborn_first_commit_token() {}\n");
    unborn.commit_all("first commit after unborn rebuild");
    unborn.assert_parity(&["log", "--oneline", "-S", "unborn_first_commit_token"]);

    // 2.`-C ../..` lexical traversal across nested/sibling repos (`C02`) + `GIT_CEILING_DIRECTORIES`!
    let outer = TempRepo::new("outer");
    outer.write_file("outer.txt", b"outer_repo_unique_needle\n");
    outer.commit_all("outer c1");
    let sub_non_repo = outer.root.join("a/b/c");
    fs::create_dir_all(&sub_non_repo).unwrap();
    //Run `-C ../..` from `outer/a/b/c` -> lands in `outer/a` (inside `outer`), must match `git`!
    let g_rel = Command::new(stock_git())
        .args([
            "-C",
            "../..",
            "log",
            "--oneline",
            "-S",
            "outer_repo_unique_needle",
        ])
        .current_dir(&sub_non_repo)
        .output()
        .unwrap();
    let z_rel = Command::new(zgit_bin())
        .args([
            "-C",
            "../..",
            "log",
            "--oneline",
            "-S",
            "outer_repo_unique_needle",
        ])
        .current_dir(&sub_non_repo)
        .env("ZGIT_GIT_BIN", stock_git())
        .env("ZGIT_CACHE_DIR", &outer.cache)
        .output()
        .unwrap();
    assert_eq!(g_rel.status.code(), z_rel.status.code());
    assert_eq!(g_rel.stdout, z_rel.stdout);

    //Ceiling directory blocks discovery -> both exit 128!
    let ceil = outer.root.join("a").canonicalize().unwrap();
    let g_ceil = Command::new(stock_git())
        .args(["log", "--oneline", "-S", "outer_repo_unique_needle"])
        .current_dir(&sub_non_repo)
        .env("GIT_CEILING_DIRECTORIES", &ceil)
        .output()
        .unwrap();
    let z_ceil = Command::new(zgit_bin())
        .args(["log", "--oneline", "-S", "outer_repo_unique_needle"])
        .current_dir(&sub_non_repo)
        .env("ZGIT_GIT_BIN", stock_git())
        .env("ZGIT_CACHE_DIR", &outer.cache)
        .env("GIT_CEILING_DIRECTORIES", &ceil)
        .output()
        .unwrap();
    assert_eq!(g_ceil.status.code(), Some(128));
    assert_eq!(z_ceil.status.code(), Some(128));

    // 3.`[include]` textconv, `[diff.drv]` dot header, `GIT_CONFIG_COUNT` (`C03`), `{,3}` (`C04`),
    // `--pickaxe-regex` multiline `\s+` (`C05`), `notes` + `--grep` (`C11`), `.mailmap` (`C12`),
    // `--simplify-by-decoration` (`C13`), `%+S` (`C14`), `-c diff.renames=copies -C` (`C15`), `-R -C` (`C16`).
    let r = TempRepo::new("matrix");
    r.write_file(
        "doc.txt",
        b"header_stay\np1\np2\np3\nmid_section\np4\np5\np6\n",
    );
    r.write_file("secret.enc", b"RAW_CIPHERTEXT_BLOB\n");
    r.write_file(".gitattributes", b"*.enc diff=enc\n");
    r.write_file(
        ".mailmap",
        b"Mapped Author <mapped@zengit.dev> <test@zengit.dev>\n",
    );
    r.commit_all("c1 base");

    //Add a commit note to c1 for `C11` (`--grep` searches notes!)
    assert!(
        r.git(&["notes", "add", "-m", "NOTE_ONLY_MARKER_77"])
            .status
            .success()
    );

    //c2: insert blank lines between `header_stay` and `p1`? Modify `p3` AND create `header_stay\n\n\np1` across trimmed prefix?
    //Even sharper for `C05`: c2 has `hdr_tok\n\n\nbody_tok` across 3 lines, c3 deletes the middle blank lines or modifies distant tail while adding an unmodified copy (`C15`)!
    r.write_file("span.txt", b"hdr_tok\n\n\nbody_tok\ns1\ns2\ns3\ns4\n");
    r.commit_all("c2 span");

    //c3: copy `doc.txt` (UNMODIFIED in c3!) to `doc_copy.txt` with `header_stay` stripped (`C15`!),
    //AND modify `span.txt` tail + remove `\n\n` between `hdr_tok` and `body_tok`!
    r.write_file("doc_copy.txt", b"p1\np2\np3\nmid_section\np4\np5\np6\n");
    r.write_file("span.txt", b"hdr_tok\nbody_tok\ns1\ns2\ns3\ns4_mod\n");
    r.commit_all("c3 unmodified copy source + span change");

    //Build warm index BEFORE adding included textconv config!
    r.assert_parity(&["log", "--oneline", "-S", "mid_section"]);

    //Configure `[include]` pointing to an external config file that uses legacy `[diff.enc]` dot syntax!
    let inc_cfg = r.root.parent().unwrap().join("extra_inc.gitconfig");
    fs::write(
        &inc_cfg,
        b"[diff.enc]\n\ttextconv = printf 'DECRYPTED_SECRET_VIEW\\n'\n",
    )
    .unwrap();
    r.git(&["config", "include.path", inc_cfg.to_str().unwrap()]);

    for q in &[
        //`[include]` + `[diff.enc]` textconv (`C03`)
        &["log", "--oneline", "-S", "DECRYPTED_SECRET_VIEW"][..],
        &[
            "log",
            "--oneline",
            "--no-textconv",
            "-S",
            "DECRYPTED_SECRET_VIEW",
        ],
        //`{,3}` ERE interval quantifier (`C04`)
        &["log", "--oneline", "-G", "mid_sectioz{,3}"],
        &["log", "--oneline", "-G", "midz{,3}"],
        //`--pickaxe-regex` multiline `\s+` (`C05`)
        &[
            "log",
            "--oneline",
            "--pickaxe-regex",
            "-S",
            "hdr_tok\\s+body_tok",
        ],
        //0-hit & `-n 0` option/regex validation (`C10` — must NOT silently exit 0!)
        &[
            "log",
            "--diff-algorithm=bogus",
            "-S",
            "__absent_needle_999__",
        ],
        &[
            "log",
            "-n",
            "0",
            "--diff-algorithm=bogus",
            "-S",
            "mid_section",
        ],
        &["log", "-G", "mid_section[unclosed"],
        //`--grep` matching commit notes (`C11`)
        &[
            "log",
            "--oneline",
            "--grep=NOTE_ONLY_MARKER_77",
            "-S",
            "mid_section",
        ],
        //`--mailmap` + `--author` (`C12`)
        &[
            "log",
            "--oneline",
            "--mailmap",
            "--author=Mapped Author",
            "-S",
            "mid_section",
        ],
        //`--simplify-by-decoration` (`C13`)
        &[
            "log",
            "--oneline",
            "--simplify-by-decoration",
            "-S",
            "mid_section",
        ],
        //`%+S` modifier (`C14`)
        &["log", "--source", "--format=%+S %H", "-S", "mid_section"],
        //`diff.renames=copies` + CLI `-C` upgrades to `COPY_HARDER` on unmodified `doc.txt` (`C15`)!
        &[
            "-c",
            "diff.renames=copies",
            "log",
            "--oneline",
            "-C",
            "-S",
            "header_stay",
        ],
        //`-R` + `-C` (`C16`)
        &["log", "--oneline", "-R", "-C", "-S", "header_stay"],
        //Positional branch rev `main` without `--` (`S5`)
        &["log", "--oneline", "-S", "mid_section", "main"],
    ] {
        r.assert_parity(q);
    }

    //`GIT_CONFIG_COUNT` env-injected config (`C03`)
    let g_env = Command::new(stock_git())
        .args(["log", "--oneline", "-S", "header_stay", "-C"])
        .current_dir(&r.root)
        .env("GIT_CONFIG_COUNT", "1")
        .env("GIT_CONFIG_KEY_0", "diff.renames")
        .env("GIT_CONFIG_VALUE_0", "copies")
        .output()
        .unwrap();
    let z_env = Command::new(zgit_bin())
        .args(["log", "--oneline", "-S", "header_stay", "-C"])
        .current_dir(&r.root)
        .env("ZGIT_GIT_BIN", stock_git())
        .env("ZGIT_CACHE_DIR", &r.cache)
        .env("GIT_CONFIG_COUNT", "1")
        .env("GIT_CONFIG_KEY_0", "diff.renames")
        .env("GIT_CONFIG_VALUE_0", "copies")
        .output()
        .unwrap();
    assert_eq!(g_env.status.code(), z_env.status.code());
    assert_eq!(g_env.stdout, z_env.stdout);

    // 4.Ambiguous worktree file named `HEAD` without `--` (`C21`) -> both exit 128!
    r.write_file("HEAD", b"worktree file named HEAD\n");
    r.assert_parity(&["log", "--oneline", "-S", "mid_section", "HEAD"]);
    fs::remove_file(r.root.join("HEAD")).unwrap();

    // 5.Piped `stdin` preservation (`echo HEAD | zgit cat-file --batch-check`, `C06`)!
    let mut cat_child = Command::new(zgit_bin())
        .args(["cat-file", "--batch-check"])
        .current_dir(&r.root)
        .env("ZGIT_GIT_BIN", stock_git())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    cat_child
        .stdin
        .take()
        .unwrap()
        .write_all(b"HEAD\n")
        .unwrap();
    let cat_out = cat_child.wait_with_output().unwrap();
    assert!(cat_out.status.success());
    assert!(String::from_utf8_lossy(&cat_out.stdout).contains(" commit "));

    // 6.`/dev/full` write error parity
    if let Ok(dev_full) = fs::OpenOptions::new().write(true).open("/dev/full") {
        let df_status = Command::new(zgit_bin())
            .args(["log", "--oneline", "-S", "mid_section"])
            .current_dir(&r.root)
            .env("ZGIT_GIT_BIN", stock_git())
            .env("ZGIT_CACHE_DIR", &r.cache)
            .stdout(Stdio::from(dev_full))
            .stderr(Stdio::null())
            .status()
            .unwrap();
        assert_eq!(df_status.code(), Some(128));
    }

    // 7.Shell-wrapper `git -> exec zgit "$@"` loop breaker (`C20`) + Git alias acceleration (`C28`)!
    let wrap_dir = r.root.parent().unwrap().join("wrap_bin");
    fs::create_dir_all(&wrap_dir).unwrap();
    let wrap_git = wrap_dir.join("git");
    fs::write(
        &wrap_git,
        format!("#!/bin/sh\nexec \"{}\" \"$@\"\n", zgit_bin().display()),
    )
    .unwrap();
    fs::set_permissions(&wrap_git, fs::Permissions::from_mode(0o755)).unwrap();
    r.git(&["config", "alias.findmid", "log --oneline -S mid_section"]);
    let new_path = format!("{}:/usr/bin:/bin", wrap_dir.display());
    let alias_out = Command::new(&wrap_git)
        .arg("findmid")
        .current_dir(&r.root)
        .env("PATH", &new_path)
        .env("ZGIT_CACHE_DIR", &r.cache)
        .env_remove("ZGIT_GIT_BIN")
        .output()
        .unwrap();
    assert!(
        alias_out.status.success(),
        "wrapper + alias failed: {:?}",
        alias_out
    );
    assert_eq!(
        alias_out.stdout,
        r.git(&["log", "--oneline", "-S", "mid_section"]).stdout
    );

    // 8.Linked `git worktree` sidecar (`S7` / `C08`) + Corrupt `.zgidx` auto-healing !
    let wt_dir = r.root.parent().unwrap().join("linked_wt");
    assert!(
        r.git(&[
            "worktree",
            "add",
            "-q",
            "-b",
            "wt-branch",
            wt_dir.to_str().unwrap()
        ])
        .status
        .success()
    );
    fs::write(wt_dir.join("wt_only.txt"), b"worktree_exclusive_token_88\n").unwrap();
    assert!(
        Command::new(stock_git())
            .args(["add", "-A"])
            .current_dir(&wt_dir)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new(stock_git())
            .args(["commit", "-q", "-m", "wt commit"])
            .current_dir(&wt_dir)
            .status()
            .unwrap()
            .success()
    );

    for _ in 0..2 {
        let wt_z = Command::new(zgit_bin())
            .args(["log", "--oneline", "-S", "worktree_exclusive_token_88"])
            .current_dir(&wt_dir)
            .env("ZGIT_GIT_BIN", stock_git())
            .env("ZGIT_CACHE_DIR", &r.cache)
            .output()
            .unwrap();
        let wt_g = Command::new(stock_git())
            .args(["log", "--oneline", "-S", "worktree_exclusive_token_88"])
            .current_dir(&wt_dir)
            .output()
            .unwrap();
        assert_eq!(wt_z.stdout, wt_g.stdout);
        //Alternating right back to main worktree must NOT see `wt_only.txt`!
        r.assert_parity(&["log", "--oneline", "-S", "worktree_exclusive_token_88"]);
    }

    //Corrupt `.zgidx` (flip bytes in metadata table AND truncate) -> zero panic, auto-rebuilds & matches!
    for ent in fs::read_dir(&r.cache).unwrap().flatten() {
        if ent.path().extension().and_then(|s| s.to_str()) == Some("zgidx") {
            let mut raw = fs::read(ent.path()).unwrap();
            if raw.len() > 80 {
                raw[72] ^= 0xFF;
                fs::write(ent.path(), &raw).unwrap();
            }
        }
    }
    r.assert_parity(&["log", "--oneline", "-S", "mid_section"]);
    for ent in fs::read_dir(&r.cache).unwrap().flatten() {
        if ent.path().extension().and_then(|s| s.to_str()) == Some("zgidx") {
            fs::write(ent.path(), b"ZGITIDX1corrupt_short").unwrap();
        }
    }
    r.assert_parity(&["log", "--oneline", "-S", "mid_section"]);

    // 9.`-c format.pretty=%S` + `-c include.path=...` + `commit-graph` (`CDAT`) + `MIDX` (with `.idx` pruned)!
    let midx_repo = TempRepo::new("cg_midx");
    midx_repo.write_file("alpha.rs", b"pub fn cg_midx_probe_one() -> u32 { 1 }\n");
    midx_repo.commit_all("m1");
    midx_repo.write_file("beta.rs", b"pub fn cg_midx_probe_two() -> u32 { 2 }\n");
    midx_repo.commit_all("m2");
    assert!(midx_repo.git(&["repack", "-adq"]).status.success());
    assert!(
        midx_repo
            .git(&["commit-graph", "write", "--reachable", "--changed-paths"])
            .status
            .success()
    );
    assert!(
        midx_repo
            .git(&["multi-pack-index", "write"])
            .status
            .success()
    );
    //Delete individual `.idx` so `MIDX` is the ONLY pack index!
    for ent in fs::read_dir(midx_repo.root.join(".git/objects/pack"))
        .unwrap()
        .flatten()
    {
        if ent.path().extension().and_then(|s| s.to_str()) == Some("idx") {
            fs::remove_file(ent.path()).unwrap();
        }
    }
    let reb = midx_repo.zgit(&["--rebuild-index"]);
    assert!(reb.status.success(), "rebuild failed: {:?}", reb);
    let doc = String::from_utf8_lossy(&midx_repo.zgit(&["--doctor"]).stdout).into_owned();
    assert!(
        doc.contains("0 saturated"),
        "expected 0 saturated commits under MIDX+CGPH, got:\n{doc}"
    );
    midx_repo.assert_parity(&["log", "--oneline", "-S", "cg_midx_probe_one"]);
    midx_repo.assert_parity(&[
        "-c",
        "format.pretty=%S %h",
        "log",
        "-S",
        "cg_midx_probe_two",
    ]);
}

#[test]
fn bloom_bitflip_notes_and_utf8_bom_config() {
    use std::os::unix::fs::PermissionsExt;

    let r = TempRepo::new("reg");
    r.write_file("f.txt", b"alpha_tok_0\nbeta_tok_0\n");
    r.commit_all("c1");
    assert!(r.git(&["tag", "v1"]).status.success());
    assert!(
        r.git(&["notes", "add", "-m", "NOTE_BODY_99"])
            .status
            .success()
    );

    for i in 1..75 {
        r.write_file(
            "f.txt",
            format!("alpha_tok_{i}\nshared_needle_tok\n").as_bytes(),
        );
        r.commit_all(&format!("c_{i}"));
    }

    //Warm the index
    r.assert_parity(&["log", "--oneline", "-S", "shared_needle_tok"]);

    // 1.Single-bit flip in the Bloom words region :
    // `--doctor` must flag invalid, and next query must auto-rebuild with 0 lost commits!
    for ent in fs::read_dir(&r.cache).unwrap().flatten() {
        if ent.path().extension().and_then(|s| s.to_str()) == Some("zgidx") {
            let mut raw = fs::read(ent.path()).unwrap();
            let last_idx = raw.len() - 4;
            raw[last_idx] ^= 0xFF;
            fs::write(ent.path(), &raw).unwrap();
        }
    }
    let doc_bad = String::from_utf8_lossy(&r.zgit(&["--doctor"]).stdout).into_owned();
    assert!(
        doc_bad.contains("not built or invalid"),
        "doctor should reject Bloom-corrupted zgidx, got:\n{doc_bad}"
    );
    r.assert_parity(&["log", "--oneline", "-S", "shared_needle_tok"]);

    // 2.Bare `--pretty v1`, bare `--format` error, `--color=always --author`/`--grep` highlights, `%N` notes
    for q in &[
        &["log", "--pretty", "v1", "-S", "alpha_tok_0"][..],
        &["log", "--format", "-S", "alpha_tok_0"],
        &[
            "log",
            "--color=always",
            "--author=ZenGit",
            "-S",
            "shared_needle_tok",
        ],
        &[
            "log",
            "--color=always",
            "--grep=c_1",
            "-S",
            "shared_needle_tok",
        ],
        &[
            "log",
            "--grep=NOTE_BODY_99",
            "--format=%h %N",
            "-S",
            "alpha_tok_0",
        ],
        &["log", "-n", "1", "--oneline", "-S", "shared_needle_tok"],
    ] {
        r.assert_parity(q);
    }

    // 3.Wrapper script that ADDS `--no-pager` + `ZGIT_BYPASS=1`
    // + `textconv` calling `git` via shim & checking zero `ZGIT_*` env leakage !
    let shim_dir = r.root.parent().unwrap().join("shim_bin");
    let wrap_dir = r.root.parent().unwrap().join("wrap_arg_bin");
    fs::create_dir_all(&shim_dir).unwrap();
    fs::create_dir_all(&wrap_dir).unwrap();
    std::os::unix::fs::symlink(zgit_bin(), shim_dir.join("git")).unwrap();
    let wrap_git = wrap_dir.join("git");
    fs::write(
        &wrap_git,
        format!(
            "#!/bin/sh\nexec \"{}\" --no-pager \"$@\"\n",
            zgit_bin().display()
        ),
    )
    .unwrap();
    fs::set_permissions(&wrap_git, fs::Permissions::from_mode(0o755)).unwrap();

    let wrap_path = format!("{}:/usr/bin:/bin", wrap_dir.display());
    let st_out = loop {
        match Command::new(&wrap_git)
            .arg("status")
            .current_dir(&r.root)
            .env("PATH", &wrap_path)
            .env_remove("ZGIT_GIT_BIN")
            .output()
        {
            Err(e) if e.raw_os_error() == Some(26) => {
                std::thread::sleep(Duration::from_millis(5));
                continue;
            }
            res => break res.unwrap(),
        }
    };
    assert!(
        st_out.status.success(),
        "arg-adding wrapper failed: {:?}",
        st_out
    );

    let bypass_out = Command::new(shim_dir.join("git"))
        .args(["rev-parse", "HEAD"])
        .current_dir(&r.root)
        .env("PATH", format!("{}:/usr/bin:/bin", shim_dir.display()))
        .env("ZGIT_BYPASS", "1")
        .env_remove("ZGIT_GIT_BIN")
        .output()
        .unwrap();
    assert!(
        bypass_out.status.success(),
        "ZGIT_BYPASS shim failed: {:?}",
        bypass_out
    );

    //`textconv` script that invokes `git` through the `zgit` shim AND prints any `ZGIT_*` env vars!
    let tc_script = r.root.parent().unwrap().join("tc_probe.sh");
    fs::write(
        &tc_script,
        b"#!/bin/sh\nenv | grep -E '^ZGIT_(SEEN_BINS|HOP|WRAP_PROBE|SKIP_BINS)=' || echo 'CLEAN_INTERNAL_ENV'\ngit rev-parse --short HEAD\n",
    )
    .unwrap();
    fs::set_permissions(&tc_script, fs::Permissions::from_mode(0o755)).unwrap();
    let r_tc = TempRepo::new("tc_env");
    r_tc.write_file(".gitattributes", b"*.tc diff=tcprobe\n");
    r_tc.write_file("x.tc", b"payload\n");
    r_tc.commit_all("tc1");
    //Prepend UTF-8 BOM to `.git/config` !
    let orig_cfg = fs::read(r_tc.root.join(".git/config")).unwrap();
    let mut bom_cfg = b"\xef\xbb\xbf".to_vec();
    bom_cfg.extend_from_slice(&orig_cfg);
    bom_cfg.extend_from_slice(
        format!("[diff \"tcprobe\"]\n\ttextconv = {}\n", tc_script.display()).as_bytes(),
    );
    fs::write(r_tc.root.join(".git/config"), bom_cfg).unwrap();

    let shim_path = format!("{}:/usr/bin:/bin", shim_dir.display());
    let g_tc = Command::new(stock_git())
        .args([
            "log",
            "--textconv",
            "-p",
            "--oneline",
            "-S",
            "CLEAN_INTERNAL_ENV",
        ])
        .current_dir(&r_tc.root)
        .env("PATH", &shim_path)
        .output()
        .unwrap();
    assert!(r_tc.zgit(&["--rebuild-index"]).status.success());
    let z_tc = Command::new(zgit_bin())
        .args([
            "log",
            "--textconv",
            "-p",
            "--oneline",
            "-S",
            "CLEAN_INTERNAL_ENV",
        ])
        .current_dir(&r_tc.root)
        .env("PATH", &shim_path)
        .env("ZGIT_CACHE_DIR", &r_tc.cache)
        .env_remove("ZGIT_GIT_BIN")
        .output()
        .unwrap();
    assert_eq!(g_tc.stdout, z_tc.stdout);
    assert!(
        !g_tc.stdout.is_empty(),
        "expected non-empty textconv output; git stderr: {}",
        String::from_utf8_lossy(&g_tc.stderr)
    );

    // 4.Corrupt `commit-graph` with invalid SHA-1 -> `zgit` refuses to trust or cache a
    //poisoned CGPH, falls back to stock git while damaged, and stays exact after deletion OR repair!
    let r_cg = TempRepo::new("bad_cg");
    r_cg.write_file("a.txt", b"only_alpha_tok\n");
    r_cg.commit_all("a");
    r_cg.write_file("b.txt", b"only_beta_tok\n");
    r_cg.commit_all("b");
    assert!(
        r_cg.git(&["commit-graph", "write", "--reachable"])
            .status
            .success()
    );
    assert!(r_cg.zgit(&["--rebuild-index"]).status.success());
    let cg_file = r_cg.root.join(".git/objects/info/commit-graph");
    fs::set_permissions(&cg_file, fs::Permissions::from_mode(0o644)).unwrap();
    let mut cg_bytes = fs::read(&cg_file).unwrap();
    //Corrupt tree OID inside CDAT without updating trailing SHA-1!
    let mid = cg_bytes.len() / 2;
    cg_bytes[mid] ^= 0x55;
    fs::write(&cg_file, &cg_bytes).unwrap();
    assert!(!r_cg.zgit(&["--rebuild-index"]).status.success());
    let doc_bad = String::from_utf8_lossy(&r_cg.zgit(&["--doctor"]).stdout).into_owned();
    assert!(
        doc_bad.contains("CORRUPT"),
        "expected doctor to flag corrupt commit-graph: {doc_bad}"
    );
    //Deleting the bad commit-graph and repairing must both be byte-identical:
    fs::remove_file(&cg_file).unwrap();
    r_cg.assert_parity(&["log", "--oneline", "-S", "only_beta_tok"]);
    assert!(
        r_cg.git(&["commit-graph", "write", "--reachable"])
            .status
            .success()
    );
    assert!(r_cg.zgit(&["--rebuild-index"]).status.success());
    r_cg.assert_parity(&["log", "--oneline", "-S", "only_beta_tok"]);

    // 5.Background pipeline `cmd1 | cmd2 &` outliving launching shell !
    let bg_out = r.root.parent().unwrap().join("bg_pipe.out");
    let _ = Command::new("python3")
        .args([
            "-c",
            "import os, sys; os.setsid(); os.execvp('bash', ['bash', '-c', sys.argv[1]])",
            &format!(
                "\"{}\" log -p -S shared_needle_tok | (sleep 0.25; cat > \"{}\") & sleep 0.05; exit 0",
                zgit_bin().display(),
                bg_out.display()
            ),
        ])
        .current_dir(&r.root)
        .env("ZGIT_GIT_BIN", stock_git())
        .env("ZGIT_CACHE_DIR", &r.cache)
        .stdin(Stdio::null())
        .status()
        .unwrap();
    std::thread::sleep(Duration::from_millis(600));
    let expected_bg = r.git(&["log", "-p", "-S", "shared_needle_tok"]).stdout;
    assert_eq!(fs::read(&bg_out).unwrap().len(), expected_bg.len());
}

///Copy detection pairs an added file with ANY changed file, including one whose only change is its mode.
///Dropping a line in the near-copy is then a pickaxe hit on text that exists only in the mode-only file.

#[test]
fn interactive_pty_pager_and_nested_wrappers() {
    use std::os::unix::fs::PermissionsExt;

    let r = TempRepo::new("conv");
    for i in 0..45 {
        let tok = if i % 2 == 0 {
            "r3_needle_alpha"
        } else {
            "r3_needle_beta"
        };
        r.write_file(
            "src/mod.rs",
            format!("fn {tok}() {{ let x = {i}; }}\n").as_bytes(),
        );
        r.write_file(
            "src/other.rs",
            format!("pub const V: usize = {i};\n").as_bytes(),
        );
        r.commit_all(&format!("r3 commit {i}"));
    }
    assert!(
        r.git(&["notes", "add", "-m", "R3_NOTE_TAG"])
            .status
            .success()
    );
    // Create an "ours" merge with `nw == 0` so invalid regex on empty-bloom commits is exercised.
    assert!(
        r.git(&["checkout", "-q", "-b", "side", "HEAD~2"])
            .status
            .success()
    );
    r.write_file("side.txt", b"side_only_tok\n");
    r.commit_all("side c");
    assert!(r.git(&["checkout", "-q", "main"]).status.success());
    assert!(
        r.git(&[
            "merge",
            "-q",
            "-s",
            "ours",
            "-m",
            "ours empty merge",
            "side"
        ])
        .status
        .success()
    );

    //Warm the index
    r.assert_parity(&["log", "--oneline", "-S", "r3_needle_alpha"]);

    // 1.Real interactive PTY + `less` pager :
    // Must NOT freeze in SIGTTOU/SIGTTIN (`T` state); `q` exits cleanly with rc=0!
    let pty_py = r#"
import fcntl, os, pty, select, struct, sys, termios, time
zgit, repo, cache = sys.argv[1], sys.argv[2], sys.argv[3]
master, slave = pty.openpty()
fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 10, 80, 0, 0))
pid = os.fork()
if pid == 0:
    os.setsid()
    os.close(master)
    fcntl.ioctl(slave, termios.TIOCSCTTY, 0)
    os.dup2(slave, 0); os.dup2(slave, 1); os.dup2(slave, 2)
    if slave > 2: os.close(slave)
    env = dict(os.environ, ZGIT_GIT_BIN=sys.argv[4], ZGIT_CACHE_DIR=cache, GIT_PAGER="less -R", LESS="", TERM="xterm-256color")
    env.pop("ZGIT_NO_GUARD", None)
    os.chdir(repo)
    os.execvpe(zgit, [zgit, "log", "--oneline", "-S", "r3_needle_alpha"], env)
os.close(slave)
buf = bytearray()
deadline = time.time() + 30.0
sent_q = False
def descendants(root_pid):
    out = [str(root_pid)]
    q = [str(root_pid)]
    while q:
        cur = q.pop()
        try:
            kids = open(f"/proc/{cur}/task/{cur}/children").read().split()
            out.extend(kids)
            q.extend(kids)
        except FileNotFoundError:
            pass
    return out
while time.time() < deadline:
    rd, _, _ = select.select([master], [], [], 0.05)
    if rd:
        try:
            chunk = os.read(master, 4096)
            if not chunk: break
            buf.extend(chunk)
        except OSError:
            break
    if not sent_q and b"r3 commit" in buf:
        for p in descendants(pid):
            try:
                raw = open(f"/proc/{p}/stat").read()
                after = raw[raw.rfind(")") + 2:].split()
                if int(after[2]) == pid:
                    assert after[0] != "T", f"stopped child in PTY: {p} {after[:6]}"
                    assert after[2] == after[5], f"pgrp != tpgid: {p} {after[:6]}"
            except FileNotFoundError:
                pass
        os.write(master, b"q")
        sent_q = True
    wpid, status = os.waitpid(pid, os.WNOHANG)
    if wpid == pid:
        os.close(master)
        sys.exit(0 if sent_q and os.waitstatus_to_exitcode(status) in (0, -13, 141) else 98)
os.close(master)
for _ in range(40):
    wpid, status = os.waitpid(pid, os.WNOHANG)
    if wpid == pid:
        sys.exit(0 if sent_q and os.waitstatus_to_exitcode(status) in (0, -13, 141) else 98)
    time.sleep(0.05)
os.kill(pid, 9)
sys.exit(99)
"#;
    let pty_st = Command::new("python3")
        .args([
            "-c",
            pty_py,
            zgit_bin().to_str().unwrap(),
            r.root.to_str().unwrap(),
            r.cache.to_str().unwrap(),
            stock_git().to_str().unwrap(),
        ])
        .stdin(Stdio::null())
        .status()
        .unwrap();
    assert!(
        pty_st.success(),
        "interactive PTY pager froze or failed: {pty_st:?}"
    );

    // 2. D3-8: `format.pretty` (%S, %m, %N, %d) x (--oneline, --pretty=short, --format=%H, no-flag)
    for fp in [
        "format:%S %H",
        "format:%m %h",
        "format:%h %N",
        "format:%d %H",
    ] {
        for extra in [
            &[][..],
            &["--oneline"],
            &["--pretty=short"],
            &["--format=%H"],
        ] {
            let mut argv = vec!["-c", "", "log"];
            let kv = format!("format.pretty={fp}");
            argv[1] = &kv;
            argv.extend_from_slice(extra);
            argv.extend_from_slice(&["-S", "r3_needle_alpha"]);
            r.assert_parity(&argv);
        }
    }

    // 3. `--grep` + notes, `--sparse --full-diff`, bare `-U rev`, and invalid `-G` regex:
    for q in &[
        &[
            "log",
            "--pretty",
            "--invert-grep",
            "--grep=R3_NOTE_TAG",
            "-S",
            "r3_needle_alpha",
        ][..],
        &[
            "log",
            "--notes=other",
            "--invert-grep",
            "--grep=R3_NOTE_TAG",
            "-S",
            "r3_needle_alpha",
        ],
        &[
            "-c",
            "pretty.p3=%H %N",
            "log",
            "--pretty=p3",
            "--grep=R3_NOTE_TAG",
            "-S",
            "r3_needle_alpha",
        ],
        &[
            "--sparse",
            "log",
            "--full-diff",
            "-S",
            "r3_needle_alpha",
            "--",
            "src/mod.rs",
        ],
        &["log", "-U", "HEAD~10", "--oneline", "-S", "r3_needle_alpha"],
        &["log", "--oneline", "-G", "foobar[z-a]"],
    ] {
        //Note: first `--sparse` is a log option, test `log --sparse --full-diff`:
        if q[0] == "--sparse" {
            r.assert_parity(&[
                "log",
                "--sparse",
                "--full-diff",
                "-S",
                "r3_needle_alpha",
                "--",
                "src/mod.rs",
            ]);
        } else {
            r.assert_parity(q);
        }
    }

    // 4. empty or relative `XDG_CACHE_HOME` must NEVER pollute working tree!
    let rel_out = Command::new(zgit_bin())
        .args(["log", "--oneline", "-S", "r3_needle_alpha"])
        .current_dir(&r.root)
        .env("ZGIT_GIT_BIN", stock_git())
        .env_remove("ZGIT_CACHE_DIR")
        .env("XDG_CACHE_HOME", "rel_cache_pollution")
        .env("HOME", r.root.parent().unwrap())
        .output()
        .unwrap();
    assert!(rel_out.status.success());
    assert!(
        !r.root.join("rel_cache_pollution").exists(),
        "relative XDG_CACHE_HOME created files inside repository working tree!"
    );

    // 5. nested `git` call inside a logging wrapper must NOT skip the wrapper via ZGIT_SEEN_BINS!
    let log_file = r.root.parent().unwrap().join("wrap_calls.log");
    let wrap_dir = r.root.parent().unwrap().join("audit_wrap");
    let shim_dir = r.root.parent().unwrap().join("zgit_shim");
    fs::create_dir_all(&wrap_dir).unwrap();
    fs::create_dir_all(&shim_dir).unwrap();
    std::os::unix::fs::symlink(zgit_bin(), shim_dir.join("git")).unwrap();
    let wrap_git = wrap_dir.join("git");
    fs::write(
        &wrap_git,
        format!(
            "#!/bin/sh\n# zgit-aware policy wrapper\necho call >> \"{}\"\nexec /usr/bin/git \"$@\"\n",
            log_file.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&wrap_git, fs::Permissions::from_mode(0o755)).unwrap();
    let nested_path = format!(
        "{}:{}:/usr/bin:/bin",
        shim_dir.display(),
        wrap_dir.display()
    );
    let alias_cmd = format!(
        "alias.nested=!PATH=\"{}:{}:$PATH\" git rev-parse --short HEAD",
        shim_dir.display(),
        wrap_dir.display()
    );
    let alias_out = Command::new(shim_dir.join("git"))
        .args(["-c", &alias_cmd, "nested"])
        .current_dir(&r.root)
        .env("PATH", &nested_path)
        .env_remove("ZGIT_GIT_BIN")
        .output()
        .unwrap();
    assert!(alias_out.status.success());
    let calls = fs::read_to_string(&log_file)
        .unwrap_or_default()
        .lines()
        .count();
    assert_eq!(
        calls, 2,
        "expected outer + nested git calls to both pass through audit wrapper, got {calls}"
    );

    //And an actual mutual-`exec` wrapper loop (`shim/git` -> `loop_wrap/git` -> `exec shim/git`)
    //must break cleanly via `<pid>=` ZGIT_SEEN_BINS and succeed via `/usr/bin/git`!
    let loop_dir = r.root.parent().unwrap().join("loop_wrap");
    fs::create_dir_all(&loop_dir).unwrap();
    let loop_git = loop_dir.join("git");
    fs::write(
        &loop_git,
        format!("#!/bin/sh\nexec \"{}/git\" \"$@\"\n", shim_dir.display()),
    )
    .unwrap();
    fs::set_permissions(&loop_git, fs::Permissions::from_mode(0o755)).unwrap();
    let loop_path = format!(
        "{}:{}:/usr/bin:/bin",
        shim_dir.display(),
        loop_dir.display()
    );
    let loop_out = Command::new(shim_dir.join("git"))
        .args(["rev-parse", "--short", "HEAD"])
        .current_dir(&r.root)
        .env("PATH", &loop_path)
        .env_remove("ZGIT_GIT_BIN")
        .output()
        .unwrap();
    assert!(
        loop_out.status.success(),
        "mutual-exec loop failed: {loop_out:?}"
    );
}

#[cfg(unix)]
#[test]
fn split_commit_graph_permissions_and_systemd_parent() {
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;
    const EMPTY_TREE: &str = "4b825dc642cb6eb9a060e54bf8d69288fbee4904";

    // 1.Reversed `diff --numstat HEAD <empty>` + commit + `.gitattributes` + `diff.*` config
    let r = TempRepo::new("sf_rev");
    r.write_file("a.txt", b"alpha\n");
    r.commit_all("c1");
    r.assert_parity(&["diff", "--numstat", "HEAD", EMPTY_TREE]);
    r.write_file("b.txt", b"beta1\nbeta2\n");
    r.commit_all("c2");
    r.assert_parity(&["diff", "--numstat", "HEAD", EMPTY_TREE]);
    r.assert_parity(&["diff", "--numstat", EMPTY_TREE, "HEAD"]);
    r.write_file(".gitattributes", b"* binary\n");
    r.assert_parity(&["diff", "--numstat", EMPTY_TREE, "HEAD"]);
    fs::remove_file(r.root.join(".gitattributes")).unwrap();
    assert!(r.git(&["config", "diff.noprefix", "true"]).status.success());
    r.assert_parity(&["diff", "--name-only", EMPTY_TREE, "HEAD"]);

    // 2.Non-`exec` (`fork`) plain `#!` wrapper loop
    let fork_wrap_dir = r.root.parent().unwrap().join("fork_wrap");
    let fork_shim_dir = r.root.parent().unwrap().join("fork_shim");
    fs::create_dir_all(&fork_wrap_dir).unwrap();
    fs::create_dir_all(&fork_shim_dir).unwrap();
    std::os::unix::fs::symlink(zgit_bin(), fork_shim_dir.join("git")).unwrap();
    let plain_wrap = fork_wrap_dir.join("git");
    //Plain `#!` wrapper without "zgit" bytes in body that forks `git` on PATH instead of `exec`:
    fs::write(
        &plain_wrap,
        "#!/bin/sh\nD=$((${D:-0}+1)); export D\n[ $D -gt 12 ] && exit 99\ngit \"$@\"\nrc=$?\nexit $rc\n",
    )
    .unwrap();
    fs::set_permissions(&plain_wrap, fs::Permissions::from_mode(0o755)).unwrap();
    //`fork_shim` (`zgit`) first, `fork_wrap` (`#!` script calling `git "$@"`) second:
    let fork_path = format!(
        "{}:{}:/usr/bin:/bin",
        fork_shim_dir.display(),
        fork_wrap_dir.display()
    );
    let fork_out = Command::new(fork_shim_dir.join("git"))
        .args(["status"])
        .current_dir(&r.root)
        .env("PATH", &fork_path)
        .env_remove("ZGIT_GIT_BIN")
        .output()
        .unwrap();
    assert!(
        fork_out.status.success(),
        "forking plain wrapper failed: {fork_out:?}"
    );

    // 3.Living parent with `comm=systemd` must NOT be reaped on silence!
    #[cfg(target_os = "linux")]
    {
        let fake_slow_git = r.root.parent().unwrap().join("slow_git.sh");
        fs::write(&fake_slow_git, "#!/bin/sh\nsleep 2.2\necho ALIVE_OK\n").unwrap();
        fs::set_permissions(&fake_slow_git, fs::Permissions::from_mode(0o755)).unwrap();
        let systemd_out = Command::new("python3")
            .args([
                "-c",
                &format!(
                    "import ctypes, subprocess, os\n\
                     libc = ctypes.CDLL('libc.so.6')\n\
                     libc.prctl(15, b'systemd\\x00', 0, 0, 0)\n\
                     env = dict(os.environ, ZGIT_GIT_BIN={:?}, ZGIT_ORPHAN_STALL_SECS='1')\n\
                     p = subprocess.run([{:?}, 'status'], cwd={:?}, env=env, capture_output=True, text=True)\n\
                     assert p.returncode == 0 and 'ALIVE_OK' in p.stdout, (p.returncode, p.stdout, p.stderr)\n",
                    fake_slow_git.display().to_string(),
                    zgit_bin().display().to_string(),
                    r.root.display().to_string(),
                ),
            ])
            .output()
            .unwrap();
        assert!(
            systemd_out.status.success(),
            "living parent comm=systemd was killed prematurely: {}",
            String::from_utf8_lossy(&systemd_out.stderr)
        );
    }

    // 4.`log -m -n 15 -S` on >512 merge commits + `0600` `.zgidx` permissions
    let rm = TempRepo::new("merge_n");
    let mut fi = String::from(
        "commit refs/heads/master\nmark :1\ncommitter a <a@a> 1700000000 +0000\ndata 4\nroot\nM 100644 inline base\ndata 2\nx\n\n",
    );
    let mut mark = 1usize;
    let mut main_m = 1usize;
    let mut ts = 1700000060u64;
    for i in 0..160 {
        mark += 1;
        ts += 60;
        let m1 = mark;
        let d1 = format!("timeout = {i}\n");
        fi.push_str(&format!(
            "commit refs/heads/master\nmark :{m1}\ncommitter a <a@a> {ts} +0000\ndata 6\nmain_a\nfrom :{main_m}\nM 100644 inline m{i}\ndata {}\n{d1}\n",
            d1.len()
        ));
        mark += 1;
        ts += 60;
        let tb = mark;
        let d2 = format!("timeout = t{i}\n");
        fi.push_str(&format!(
            "commit refs/heads/topic\nmark :{tb}\ncommitter a <a@a> {ts} +0000\ndata 5\ntopic\nfrom :{m1}\nM 100644 inline t{i}\ndata {}\n{d2}\n",
            d2.len()
        ));
        mark += 1;
        ts += 60;
        let m2 = mark;
        let d3 = format!("timeout = n{i}\n");
        fi.push_str(&format!(
            "commit refs/heads/master\nmark :{m2}\ncommitter a <a@a> {ts} +0000\ndata 6\nmain_b\nfrom :{m1}\nM 100644 inline n{i}\ndata {}\n{d3}\n",
            d3.len()
        ));
        mark += 1;
        ts += 60;
        main_m = mark;
        fi.push_str(&format!(
            "commit refs/heads/master\nmark :{main_m}\ncommitter a <a@a> {ts} +0000\ndata 5\nmerge\nfrom :{m2}\nmerge :{tb}\nM 100644 inline t{i}\ndata {}\n{d2}\n",
            d2.len()
        ));
    }
    let mut fi_child = Command::new("git")
        .args(["fast-import", "--quiet"])
        .current_dir(&rm.root)
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    fi_child
        .stdin
        .take()
        .unwrap()
        .write_all(fi.as_bytes())
        .unwrap();
    assert!(fi_child.wait().unwrap().success());
    assert!(rm.git(&["checkout", "-f", "master"]).status.success());
    rm.assert_parity(&["log", "--oneline", "-S", "warm_absent_zzz"]);
    rm.assert_parity(&["log", "--oneline", "-m", "-n", "15", "-S", "time"]);
    rm.assert_parity(&[
        "log",
        "--oneline",
        "-m",
        "--no-diff-merges",
        "-S",
        "time",
        "--",
        "t10",
    ]);

    //Verify `.zgidx` and `.zgwalk` are created mode 0600 :
    let mut saw_idx = false;
    for ent in fs::read_dir(&rm.cache).unwrap().flatten() {
        let meta = ent.metadata().unwrap();
        if meta.is_dir() {
            continue;
        }
        let mode = meta.permissions().mode() & 0o777;
        assert_eq!(
            mode,
            0o600,
            "expected 0600 on cache artifact {:?}, got {:o}",
            ent.path(),
            mode
        );
        if ent.path().extension().and_then(|s| s.to_str()) == Some("zgidx") {
            saw_idx = true;
        }
    }
    assert!(saw_idx, "expected .zgidx file in {:?}", rm.cache);

    // 5.Split `commit-graph-chain` `--doctor` + `--verify` true route
    let rs = TempRepo::new("split_cg");
    rs.write_file("f.txt", b"layer_one_needle\n");
    rs.commit_all("l1");
    assert!(
        rs.git(&[
            "commit-graph",
            "write",
            "--reachable",
            "--split",
            "--changed-paths"
        ])
        .status
        .success()
    );
    rs.write_file("f.txt", b"layer_two_needle\n");
    rs.commit_all("l2");
    assert!(
        rs.git(&[
            "commit-graph",
            "write",
            "--reachable",
            "--split=no-merge",
            "--changed-paths"
        ])
        .status
        .success()
    );
    let doc_split = String::from_utf8_lossy(&rs.zgit(&["--doctor"]).stdout).into_owned();
    assert!(
        doc_split.contains("valid split chain (2 layers"),
        "expected valid 2-layer split chain in --doctor, got:\n{doc_split}"
    );
    let ver_small = String::from_utf8_lossy(
        &rs.zgit(&["--verify", "log", "--oneline", "-S", "layer_two_needle"])
            .stdout,
    )
    .into_owned();
    assert!(
        ver_small.contains("PASS [guarded-passthrough"),
        "expected --verify to report actual guarded-passthrough route on 2-commit repo, got: {ver_small}"
    );
}

#[cfg(unix)]
#[test]
fn gitattributes_warnings_singleflight_and_midx_v2() {
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;
    const EMPTY_TREE: &str = "4b825dc642cb6eb9a060e54bf8d69288fbee4904";

    // 1. ~240-candidate repo on >512 commits with `-n 48`, `-n 64`, `-n 128`, negative `.gitattributes` warning,
    // escaped-backslash `\\` config, and out-of-i32 `-n 3000000000`:
    let rn = TempRepo::new("ncap_parity");
    let mut fi = String::with_capacity(128 * 1024);
    let mut ts = 1700000000u64;
    for i in 1..=650usize {
        ts += 60;
        let payload = if i % 3 != 0 {
            format!("target_band_marker = {i}\nfiller_{i}\n")
        } else {
            format!("other_line = {i}\n")
        };
        let from_line = if i > 1 {
            format!("from :{}\n", i - 1)
        } else {
            String::new()
        };
        fi.push_str(&format!(
            "commit refs/heads/master\nmark :{i}\ncommitter a <a@a> {ts} +0000\ndata 6\nc{i:04}\n{from_line}M 100644 inline f.txt\ndata {}\n{payload}\n",
            payload.len()
        ));
    }
    let mut fi_c = Command::new("git")
        .args(["fast-import", "--quiet"])
        .current_dir(&rn.root)
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    fi_c.stdin.take().unwrap().write_all(fi.as_bytes()).unwrap();
    assert!(fi_c.wait().unwrap().success());
    assert!(rn.git(&["checkout", "-f", "master"]).status.success());
    rn.assert_parity(&["log", "--oneline", "-S", "warm_absent_zzz"]);
    for n in ["48", "64", "96", "128"] {
        rn.assert_parity(&["log", "--oneline", "-n", n, "-S", "target_band_marker"]);
        rn.assert_parity(&["log", "--format=%H", "-n", n, "-G", "target_band_marker"]);
    }
    rn.assert_parity(&["log", "-p", "-n", "64", "-S", "target_band_marker"]);
    rn.assert_parity(&[
        "log",
        "--oneline",
        "-n",
        "3000000000",
        "-S",
        "target_band_marker",
    ]);

    // negative pattern in `.gitattributes` emits exact 1x warning on stderr (not repeated per chunk!)
    rn.write_file(".gitattributes", b"!*badpat text\n");
    rn.assert_parity(&["log", "--oneline", "-S", "target_band_marker"]);
    rn.assert_parity(&["log", "-p", "-n", "80", "-S", "target_band_marker"]);
    fs::remove_file(rn.root.join(".gitattributes")).unwrap();

    // config value ending in `\\` must NOT swallow the next `[format]` section!
    let cfg_path = rn.root.join(".git/config");
    let mut cfg_txt = fs::read_to_string(&cfg_path).unwrap();
    cfg_txt.push_str("\n[user]\n\tname = foo\\\\\n[format]\n\tpretty = %m%h %s\n");
    fs::write(&cfg_path, cfg_txt).unwrap();
    rn.assert_parity(&["log", "-S", "target_band_marker"]);

    // 2. Start-after-arrival linearizable singleflight (`ZGITFLT6`)!
    //Edit worktree file AND nested `sub/.gitattributes` WHILE an earlier slow diff is in flight;
    //a follower arriving after the edit must NEVER return the pre-edit leader's output!
    let rsf = TempRepo::new("sf_start_after_arrival");
    rsf.write_file("sub/data.txt", b"line1\n");
    rsf.commit_all("init");
    assert!(
        rsf.git(&["config", "filter.slowf.clean", "sleep 0.6; cat"])
            .status
            .success()
    );
    rsf.write_file(".gitattributes", b"slow.trig filter=slowf\n");
    rsf.write_file("slow.trig", b"x\n");
    let zbin = zgit_bin();
    let root_c = rsf.root.clone();
    let cache_c = rsf.cache.clone();
    let leader = std::thread::spawn(move || {
        Command::new(&zbin)
            .args(["diff", "--numstat", EMPTY_TREE])
            .current_dir(&root_c)
            .env("ZGIT_GIT_BIN", stock_git())
            .env("ZGIT_CACHE_DIR", &cache_c)
            .stdin(Stdio::null())
            .output()
            .unwrap()
    });
    std::thread::sleep(Duration::from_millis(150));
    //Mutate worktree + nested `.gitattributes` while `leader` is still mid-flight:
    rsf.write_file("sub/data.txt", b"line1\nline2\nline3\nline4\n");
    rsf.write_file("sub/.gitattributes", b"data.txt binary\n");
    let follower = rsf.zgit(&["diff", "--numstat", EMPTY_TREE]);
    let expected_now = rsf.git(&["diff", "--numstat", EMPTY_TREE]);
    let _ = leader.join().unwrap();
    assert_eq!(
        follower.stdout,
        expected_now.stdout,
        "follower replayed pre-edit flight!\nfollower: {}\nexpected: {}",
        String::from_utf8_lossy(&follower.stdout),
        String::from_utf8_lossy(&expected_now.stdout)
    );

    // 3. (padded >3 MiB second `zgit` copy on PATH) + (`env -i` `#!` wrapper)
    let copy_a = rsf.root.parent().unwrap().join("copy_a");
    let copy_b = rsf.root.parent().unwrap().join("copy_b");
    let env_i_dir = rsf.root.parent().unwrap().join("env_i_wrap");
    fs::create_dir_all(&copy_a).unwrap();
    fs::create_dir_all(&copy_b).unwrap();
    fs::create_dir_all(&env_i_dir).unwrap();
    std::os::unix::fs::symlink(zgit_bin(), copy_a.join("git")).unwrap();
    let mut padded = fs::read(zgit_bin()).unwrap();
    padded.resize(padded.len() + 3 * 1024 * 1024, 0);
    let padded_git = copy_b.join("git");
    fs::write(&padded_git, padded).unwrap();
    fs::set_permissions(&padded_git, fs::Permissions::from_mode(0o755)).unwrap();
    let two_copy_path = format!("{}:{}:/usr/bin:/bin", copy_a.display(), copy_b.display());
    let two_out = Command::new(copy_a.join("git"))
        .args(["--version"])
        .current_dir(&rsf.root)
        .env("PATH", &two_copy_path)
        .env_remove("ZGIT_GIT_BIN")
        .output()
        .unwrap();
    assert!(
        two_out.status.success(),
        "two-copy zgit PATH looped or failed: {two_out:?}"
    );

    let env_i_git = env_i_dir.join("git");
    fs::write(
        &env_i_git,
        format!(
            "#!/bin/sh\n/usr/bin/env -i PATH=\"{}:{}:/usr/bin:/bin\" git \"$@\"\n",
            copy_a.display(),
            env_i_dir.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&env_i_git, fs::Permissions::from_mode(0o755)).unwrap();
    let env_i_path = format!("{}:{}:/usr/bin:/bin", copy_a.display(), env_i_dir.display());
    let env_i_out = Command::new(copy_a.join("git"))
        .args(["rev-parse", "--short", "HEAD"])
        .current_dir(&rsf.root)
        .env("PATH", &env_i_path)
        .env_remove("ZGIT_GIT_BIN")
        .output()
        .unwrap();
    assert!(
        env_i_out.status.success(),
        "env -i wrapper failed: {env_i_out:?}"
    );

    // 4. (MIDX version 2) + (`-C <repo> --doctor extra`) + (permission healing)
    let rmidx = TempRepo::new("midx_v2");
    for i in 0..3 {
        rmidx.write_file(
            &format!("m{i}.txt"),
            format!("midx_v2_tok_{i}\n").as_bytes(),
        );
        rmidx.commit_all(&format!("m{i}"));
        assert!(rmidx.git(&["repack", "-d", "-q"]).status.success());
    }
    assert!(
        rmidx
            .git(&["-c", "midx.version=2", "multi-pack-index", "write"])
            .status
            .success()
    );
    fs::set_permissions(&rmidx.cache, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(rmidx.zgit(&["--rebuild-index"]).status.success());
    assert_eq!(
        fs::metadata(&rmidx.cache).unwrap().permissions().mode() & 0o777,
        0o700
    );
    let doc_m2 = String::from_utf8_lossy(&rmidx.zgit(&["--doctor"]).stdout).into_owned();
    assert!(
        doc_m2.contains("valid multi-pack-index"),
        "expected MIDX v2 to be reported valid, got:\n{doc_m2}"
    );
    rmidx.assert_parity(&["log", "--oneline", "-S", "midx_v2_tok_1"]);
    let bad_meta = rmidx.zgit(&["-C", rmidx.root.to_str().unwrap(), "--doctor", "extra"]);
    assert_eq!(
        bad_meta.status.code(),
        Some(2),
        "expected exit 2 on prefixed --doctor extra, got {bad_meta:?}"
    );
}

#[cfg(unix)]
#[test]
fn padded_shim_startup_and_launcher_trampolines() {
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;
    use std::time::Instant;

    let r = TempRepo::new("conv");
    let mut fi = String::from(
        "commit refs/heads/master\nmark :1\ncommitter a <a@a> 1700000000 +0000\ndata 4\nroot\nM 100644 inline f.txt\ndata 5\ninit\n\n",
    );
    for i in 2..=60 {
        let msg = format!("c{i}\n");
        let body = format!("line_{i}\n");
        fi.push_str(&format!(
            "commit refs/heads/master\nmark :{i}\ncommitter a <a@a> {} +0000\ndata {}\n{msg}from :{}\nM 100644 inline f.txt\ndata {}\n{body}\n",
            1700000000 + i * 60,
            msg.len(),
            i - 1,
            body.len()
        ));
    }
    let mut ch = Command::new(stock_git())
        .args(["fast-import", "--force", "--quiet"])
        .current_dir(&r.root)
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    ch.stdin.as_mut().unwrap().write_all(fi.as_bytes()).unwrap();
    assert!(ch.wait().unwrap().success());
    assert!(r.git(&["checkout", "-f", "master"]).status.success());

    // 1. Sub-2.5ms startup even with a large (>16 MiB / 256 MiB) padded `git` binary:
    let real_git_path = stock_git();
    let pad_dir = r.root.parent().unwrap().join("padded_real_git");
    fs::create_dir_all(&pad_dir).unwrap();
    let pad_git = pad_dir.join("git");
    #[cfg(not(target_os = "macos"))]
    {
        fs::copy(&real_git_path, &pad_git).unwrap();
        let f = fs::OpenOptions::new().append(true).open(&pad_git).unwrap();
        let len = f.metadata().unwrap().len();
        f.set_len(len + 256 * 1024 * 1024).unwrap(); // sparse: takes no disk space
        fs::set_permissions(&pad_git, fs::Permissions::from_mode(0o755)).unwrap();
    }
    #[cfg(target_os = "macos")]
    {
        // Apple Silicon XNU kills Mach-O binaries with raw bytes appended past `__LINKEDIT`;
        // compile a validly signed 32 MiB (>16 MiB cap) Mach-O launcher instead.
        let pad_c = pad_dir.join("pad.c");
        fs::write(
            &pad_c,
            format!(
                "#include <unistd.h>\n\
                 static volatile const char big_pad[32 * 1024 * 1024] = {{1}};\n\
                 int main(int c, char **v){{ (void)c; if(!big_pad[0]) return 99; execv({:?}, v); return 127; }}\n",
                real_git_path.display().to_string()
            ),
        )
        .unwrap();
        assert!(
            Command::new("cc")
                .args([
                    "-O1",
                    pad_c.to_str().unwrap(),
                    "-o",
                    pad_git.to_str().unwrap()
                ])
                .status()
                .unwrap()
                .success()
        );
    }
    let _ = Command::new(zgit_bin())
        .args(["rev-parse", "HEAD"])
        .current_dir(&r.root)
        .env("ZGIT_GIT_BIN", &pad_git)
        .output();
    let (mut padded, mut plain) = (Vec::new(), Vec::new());
    for _ in 0..15 {
        for (bin, samples) in [
            (pad_git.as_path(), &mut padded),
            (real_git_path.as_path(), &mut plain),
        ] {
            let t0 = Instant::now();
            let out = Command::new(zgit_bin())
                .args(["rev-parse", "HEAD"])
                .current_dir(&r.root)
                .env("ZGIT_GIT_BIN", bin)
                .output()
                .unwrap();
            assert!(out.status.success());
            samples.push(t0.elapsed().as_secs_f64() * 1000.0);
        }
    }
    padded.sort_by(|a, b| a.partial_cmp(b).unwrap());
    plain.sort_by(|a, b| a.partial_cmp(b).unwrap());
    assert!(
        padded[7] < plain[7] * 2.0 + 1.0,
        "median startup {:.2} ms with git padded by 256 MiB, {:.2} ms with the normal one",
        padded[7],
        plain[7]
    );

    // 2. ancestor process with `/usr/bin/git` in argv must NOT break PATH resolution!
    let tool_sh = r.root.parent().unwrap().join("tool_arg.sh");
    fs::write(
        &tool_sh,
        format!(
            "#!/bin/sh\n\"{}\" rev-parse --is-inside-work-tree\n",
            zgit_bin().display()
        ),
    )
    .unwrap();
    fs::set_permissions(&tool_sh, fs::Permissions::from_mode(0o755)).unwrap();
    let arg_out = Command::new("sh")
        .args([tool_sh.to_str().unwrap(), "/usr/bin/git"])
        .current_dir(&r.root)
        .env("PATH", "/usr/bin:/bin")
        .env_remove("ZGIT_GIT_BIN")
        .output()
        .unwrap();
    assert!(
        arg_out.status.success() && String::from_utf8_lossy(&arg_out.stdout).trim() == "true",
        "ancestor git argv caused failure: {arg_out:?}"
    );

    // 3. compiled launcher stub (`execv("/usr/bin/git")`) must keep `accelerated-log` active!
    if Command::new("cc")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success())
    {
        let stub_dir = r.root.parent().unwrap().join("c_launcher");
        fs::create_dir_all(&stub_dir).unwrap();
        let stub_c = stub_dir.join("stub.c");
        let stub_git = stub_dir.join("git");
        fs::write(
            &stub_c,
            format!(
                "#include <unistd.h>\nint main(int c, char **v){{ (void)c; execv({:?}, v); return 127; }}\n",
                real_git_path.display().to_string()
            ),
        )
        .unwrap();
        assert!(
            Command::new("cc")
                .args([
                    "-O2",
                    stub_c.to_str().unwrap(),
                    "-o",
                    stub_git.to_str().unwrap()
                ])
                .status()
                .unwrap()
                .success()
        );
        let ver_out = Command::new(zgit_bin())
            .args(["--verify", "log", "--oneline", "-S", "missing_needle_xyz"])
            .current_dir(&r.root)
            .env("PATH", format!("{}:/usr/bin:/bin", stub_dir.display()))
            .env("ZGIT_CACHE_DIR", &r.cache)
            .env_remove("ZGIT_GIT_BIN")
            .output()
            .unwrap();
        let ver_txt = String::from_utf8_lossy(&ver_out.stdout);
        assert!(
            ver_out.status.success() && ver_txt.contains("accelerated-log"),
            "compiled C launcher disabled acceleration:\n{ver_txt}"
        );
    }

    // 4. `ZGIT_GIT_BIN` pointing at a `#!` script that calls `git` on PATH must NOT loop!
    let shim_dir = r.root.parent().unwrap().join("r6_shim");
    fs::create_dir_all(&shim_dir).unwrap();
    std::os::unix::fs::symlink(zgit_bin(), shim_dir.join("git")).unwrap();
    let wrap_bin = r.root.parent().unwrap().join("zgit_bin_wrap.sh");
    fs::write(&wrap_bin, "#!/bin/sh\nexec git \"$@\"\n").unwrap();
    fs::set_permissions(&wrap_bin, fs::Permissions::from_mode(0o755)).unwrap();
    let zb_out = Command::new(shim_dir.join("git"))
        .args(["rev-parse", "--short", "HEAD"])
        .current_dir(&r.root)
        .env("PATH", format!("{}:/usr/bin:/bin", shim_dir.display()))
        .env("ZGIT_GIT_BIN", &wrap_bin)
        .output()
        .unwrap();
    assert!(
        zb_out.status.success(),
        "ZGIT_GIT_BIN=#! script looped: {zb_out:?}"
    );

    // 5. live parent named `systemd` with a full unread stdout pipe must NOT be killed!
    #[cfg(target_os = "linux")]
    {
        let full_git = r.root.parent().unwrap().join("full_pipe_git.sh");
        fs::write(
            &full_git,
            "#!/bin/sh\npython3 -c 'import sys, time; sys.stdout.write(\"X\" * 262144); sys.stdout.flush(); time.sleep(0.2); print(\"TAIL_OK\")'\n",
        )
        .unwrap();
        fs::set_permissions(&full_git, fs::Permissions::from_mode(0o755)).unwrap();
        let full_systemd = Command::new("python3")
            .args([
                "-c",
                &format!(
                    "import ctypes, subprocess, os, time\n\
                     libc = ctypes.CDLL('libc.so.6')\n\
                     libc.prctl(15, b'systemd\\x00', 0, 0, 0)\n\
                     env = dict(os.environ, ZGIT_GIT_BIN={:?}, ZGIT_ORPHAN_STALL_SECS='1')\n\
                     p = subprocess.Popen([{:?}, 'status'], cwd={:?}, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True)\n\
                     time.sleep(1.8)\n\
                     out, err = p.communicate(timeout=5)\n\
                     assert p.returncode == 0 and b'TAIL_OK' in out, (p.returncode, len(out), err)\n",
                    full_git.display().to_string(),
                    zgit_bin().display().to_string(),
                    r.root.display().to_string(),
                ),
            ])
            .output()
            .unwrap();
        assert!(
            full_systemd.status.success(),
            "live comm=systemd parent with full pipe was killed: {}",
            String::from_utf8_lossy(&full_systemd.stderr)
        );
    }

    // 6. warm `log -S` and `--doctor` both heal loosened `0755`/`0644` cache permissions!
    assert!(r.zgit(&["--rebuild-index"]).status.success());
    let zgidx: PathBuf = fs::read_dir(&r.cache)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .find(|p| p.extension().and_then(|s| s.to_str()) == Some("zgidx"))
        .unwrap();
    fs::set_permissions(&r.cache, fs::Permissions::from_mode(0o755)).unwrap();
    fs::set_permissions(&zgidx, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(
        r.zgit(&["log", "--oneline", "-S", "line_10"])
            .status
            .success()
    );
    assert_eq!(
        fs::metadata(&r.cache).unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert_eq!(
        fs::metadata(&zgidx).unwrap().permissions().mode() & 0o777,
        0o600
    );
    fs::set_permissions(&r.cache, fs::Permissions::from_mode(0o755)).unwrap();
    fs::set_permissions(&zgidx, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(r.zgit(&["--doctor"]).status.success());
    assert_eq!(
        fs::metadata(&r.cache).unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert_eq!(
        fs::metadata(&zgidx).unwrap().permissions().mode() & 0o777,
        0o600
    );
}

#[cfg(unix)]
#[test]
fn orphan_reaping_rename_warnings_and_ramdisk_guard() {
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;

    let r = TempRepo::new("conv");
    r.write_file("a.txt", b"init\n");
    r.commit_all("init");

    // 1. (a) A double-forked headless orphan (`ppid == systemd --user` / `1`) with a held-open
    // unread full pipe must be reaped within <4.5s at `ZGIT_ORPHAN_STALL_SECS=1`.
    // (b) A live parent with `--user systemd-foo` in argv and a full unread pipe must survive.
    let flood_git = r.root.parent().unwrap().join("flood_git.sh");
    fs::write(
        &flood_git,
        "#!/bin/sh\npython3 -c 'import sys, time; sys.stdout.write(\"Y\" * 524288); sys.stdout.flush(); time.sleep(10); print(\"END\")'\n",
    )
    .unwrap();
    fs::set_permissions(&flood_git, fs::Permissions::from_mode(0o755)).unwrap();

    let orphan_reap = Command::new("python3")
        .args([
            "-c",
            &format!(
                r#"import os, time
rfd, wfd = os.pipe()
pr, pw = os.pipe()
pid = os.fork()
if pid == 0:
    os.setsid()
    pid2 = os.fork()
    if pid2 == 0:
        os.dup2(wfd, 1)
        os.close(rfd); os.close(wfd); os.close(pr); os.close(pw)
        os.environ['ZGIT_GIT_BIN'] = {:?}
        os.environ['ZGIT_ORPHAN_STALL_SECS'] = '1'
        os.chdir({:?})
        os.execv({:?}, [{:?}, 'status'])
    os.write(pw, str(pid2).encode())
    os._exit(0)
os.close(wfd); os.close(pw)
os.waitpid(pid, 0)
pid2 = int(os.read(pr, 32).decode())
os.close(pr)
t0 = time.monotonic()
dead = False
while time.monotonic() - t0 < 4.5:
    try:
        os.kill(pid2, 0)
    except ProcessLookupError:
        dead = True
        break
    time.sleep(0.1)
os.close(rfd)
assert dead, f'reparented orphan pid={{pid2}} with full unread pipe hung past {{time.monotonic()-t0:.2f}}s!'
"#,
                flood_git.display().to_string(),
                r.root.display().to_string(),
                zgit_bin().display().to_string(),
                zgit_bin().display().to_string(),
            ),
        ])
        .output()
        .unwrap();
    assert!(
        orphan_reap.status.success(),
        "orphan reap failed: {}",
        String::from_utf8_lossy(&orphan_reap.stderr)
    );

    let live_impostor_git = r.root.parent().unwrap().join("impostor_git.sh");
    fs::write(
        &live_impostor_git,
        "#!/bin/sh\npython3 -c 'import sys, time; sys.stdout.write(\"Z\" * 262144); sys.stdout.flush(); time.sleep(0.2); print(\"IMPOSTOR_ALIVE_OK\")'\n",
    )
    .unwrap();
    fs::set_permissions(&live_impostor_git, fs::Permissions::from_mode(0o755)).unwrap();
    let impostor_parent = Command::new("python3")
        .args([
            "-c",
            &format!(
                r#"import subprocess, os, time
env = dict(os.environ, ZGIT_GIT_BIN={:?}, ZGIT_ORPHAN_STALL_SECS='1')
p = subprocess.Popen([{:?}, 'status'], cwd={:?}, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True)
time.sleep(1.8)
out, err = p.communicate(timeout=5)
assert p.returncode == 0 and b'IMPOSTOR_ALIVE_OK' in out, (p.returncode, len(out), err)
"#,
                live_impostor_git.display().to_string(),
                zgit_bin().display().to_string(),
                r.root.display().to_string(),
            ),
            "--user",
            "systemd-foo",
        ])
        .output()
        .unwrap();
    assert!(
        impostor_parent.status.success(),
        "live parent with --user systemd-foo died: {}",
        String::from_utf8_lossy(&impostor_parent.stderr)
    );

    // 2. compiled skip-self launcher & PATH trampoline must NEVER loop,
    // while compiled direct launcher stays accelerated!
    if Command::new("cc")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success())
    {
        let zshim = r.root.parent().unwrap().join("zshim");
        let skip_dir = r.root.parent().unwrap().join("skipself_dir");
        let tramp_dir = r.root.parent().unwrap().join("tramp_dir");
        fs::create_dir_all(&zshim).unwrap();
        fs::create_dir_all(&skip_dir).unwrap();
        fs::create_dir_all(&tramp_dir).unwrap();
        std::os::unix::fs::symlink(zgit_bin(), zshim.join("git")).unwrap();

        let skip_c = skip_dir.join("skip.c");
        fs::write(
            &skip_c,
            "#include <stdio.h>\n#include <stdlib.h>\n#include <string.h>\n#include <sys/stat.h>\n#include <unistd.h>\n\
             #ifdef __APPLE__\n#include <mach-o/dyld.h>\n#include <stdint.h>\n#endif\n\
             int main(int c, char **v){\n\
               (void)c; struct stat me;\n\
               #ifdef __APPLE__\n\
               char self_p[4096]; uint32_t sz = sizeof(self_p);\n\
               if(_NSGetExecutablePath(self_p, &sz)!=0 || stat(self_p, &me)!=0) return 127;\n\
               #else\n\
               if(stat(\"/proc/self/exe\", &me)!=0) return 127;\n\
               #endif\n\
               char *d = getenv(\"EXT_DEPTH\"); int n = d ? atoi(d) : 0;\n\
               if(n >= 12) return 99;\n\
               char buf[16]; snprintf(buf, sizeof(buf), \"%d\", n+1); setenv(\"EXT_DEPTH\", buf, 1);\n\
               char *path = strdup(getenv(\"PATH\") ? getenv(\"PATH\") : \"\");\n\
               for(char *tok = strtok(path, \":\"); tok; tok = strtok(NULL, \":\")){\n\
                 char cand[1024]; snprintf(cand, sizeof(cand), \"%s/git\", tok);\n\
                 struct stat st; if(stat(cand, &st)==0 && !(st.st_dev==me.st_dev && st.st_ino==me.st_ino) && access(cand, X_OK)==0){\n\
                   execv(cand, v);\n\
                 }\n\
               }\n\
               return 127;\n\
             }\n",
        )
        .unwrap();
        let skip_git = skip_dir.join("git");
        assert!(
            Command::new("cc")
                .args([
                    "-O2",
                    skip_c.to_str().unwrap(),
                    "-o",
                    skip_git.to_str().unwrap()
                ])
                .status()
                .unwrap()
                .success()
        );

        let tramp_c = tramp_dir.join("tramp.c");
        let tramp_git = tramp_dir.join("git");
        fs::write(
            &tramp_c,
            "#include <stdio.h>\n#include <stdlib.h>\n#include <unistd.h>\n\
             int main(int c, char **v){\n\
               (void)c; char *d = getenv(\"EXT_DEPTH\"); int n = d ? atoi(d) : 0;\n\
               if(n >= 12) return 99;\n\
               char buf[16]; snprintf(buf, sizeof(buf), \"%d\", n+1); setenv(\"EXT_DEPTH\", buf, 1);\n\
               execvp(\"git\", v); return 127;\n\
             }\n",
        )
        .unwrap();
        assert!(
            Command::new("cc")
                .args([
                    "-O2",
                    tramp_c.to_str().unwrap(),
                    "-o",
                    tramp_git.to_str().unwrap()
                ])
                .status()
                .unwrap()
                .success()
        );

        //Row 1: zgit first, skipself second
        let p1 = format!("{}:{}:/usr/bin:/bin", zshim.display(), skip_dir.display());
        let o1 = Command::new(zshim.join("git"))
            .args(["rev-parse", "HEAD"])
            .current_dir(&r.root)
            .env("PATH", &p1)
            .env_remove("ZGIT_GIT_BIN")
            .output()
            .unwrap();
        assert!(o1.status.success(), "zgit:skipself looped: {o1:?}");

        //Row 2: skipself first, zgit second
        let p2 = format!("{}:{}:/usr/bin:/bin", skip_dir.display(), zshim.display());
        let o2 = Command::new(skip_dir.join("git"))
            .args(["rev-parse", "HEAD"])
            .current_dir(&r.root)
            .env("PATH", &p2)
            .env_remove("ZGIT_GIT_BIN")
            .output()
            .unwrap();
        assert!(o2.status.success(), "skipself:zgit looped: {o2:?}");

        //Row 3: ZGIT_GIT_BIN = trampoline with zgit first on PATH
        let p3 = format!("{}:/usr/bin:/bin", zshim.display());
        let o3 = Command::new(zshim.join("git"))
            .args(["rev-parse", "HEAD"])
            .current_dir(&r.root)
            .env("PATH", &p3)
            .env("ZGIT_GIT_BIN", &tramp_git)
            .output()
            .unwrap();
        assert!(
            o3.status.success(),
            "ZGIT_GIT_BIN=trampoline looped: {o3:?}"
        );

        //Row 4: PATH = zgit : trampoline : /usr/bin
        let p4 = format!("{}:{}:/usr/bin:/bin", zshim.display(), tramp_dir.display());
        let o4 = Command::new(zshim.join("git"))
            .args(["rev-parse", "HEAD"])
            .current_dir(&r.root)
            .env("PATH", &p4)
            .env_remove("ZGIT_GIT_BIN")
            .output()
            .unwrap();
        assert!(o4.status.success(), "zgit:trampoline looped: {o4:?}");
    }

    // 3. P3-1 & Git 2.42+ `exhaustive rename detection` warning
    // must stay on `accelerated-log (parallel-render)` AND match `at least <MAX>` byte-for-byte!
    let rw = TempRepo::new("renwarn");
    let mut fi = String::from(
        "commit refs/heads/main\nmark :1\ncommitter a <a@a> 1700000000 +0000\ndata 4\nroot\n",
    );
    for k in 0..30 {
        let d = format!("NeedleRenHit init_{k}\n");
        fi.push_str(&format!("M 100644 inline a{k}.txt\ndata {}\n{d}", d.len()));
    }
    fi.push('\n');
    let mut mark = 1usize;
    //Commit 2: rename+modify all 30 files (`at least 30`)
    mark += 1;
    fi.push_str(&format!("commit refs/heads/main\nmark :{mark}\ncommitter a <a@a> 1700000060 +0000\ndata 6\nren30\nfrom :1\n"));
    for k in 0..30 {
        let d = format!("NeedleRenHit mod30_{k}\n");
        fi.push_str(&format!(
            "D a{k}.txt\nM 100644 inline b{k}.txt\ndata {}\n{d}",
            d.len()
        ));
    }
    fi.push('\n');
    //600 single-file hit commits so parallel-render chunks (>= 256 candidates) run!
    for i in 0..600 {
        let prev = mark;
        mark += 1;
        let msg = format!("c{i}\n");
        let d = format!("NeedleRenHit filler_{i}\n");
        fi.push_str(&format!(
            "commit refs/heads/main\nmark :{mark}\ncommitter a <a@a> {} +0000\ndata {}\n{msg}from :{prev}\nM 100644 inline fill.txt\ndata {}\n{d}\n",
            1700000120 + i * 60,
            msg.len(),
            d.len()
        ));
    }
    //Final HEAD commit: smaller 8-file rename+modify (`at least 8`, in chunk 0 while `30` is in last chunk!)
    let prev = mark;
    mark += 1;
    fi.push_str(&format!("commit refs/heads/main\nmark :{mark}\ncommitter a <a@a> 1700090000 +0000\ndata 5\nren8\nfrom :{prev}\n"));
    for k in 0..8 {
        let d = format!("NeedleRenHit mod8_{k}\n");
        fi.push_str(&format!(
            "D b{k}.txt\nM 100644 inline z{k}.txt\ndata {}\n{d}",
            d.len()
        ));
    }
    fi.push('\n');

    let mut ch = Command::new(stock_git())
        .args(["fast-import", "--force", "--quiet"])
        .current_dir(&rw.root)
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    ch.stdin.as_mut().unwrap().write_all(fi.as_bytes()).unwrap();
    assert!(ch.wait().unwrap().success());
    assert!(rw.git(&["checkout", "-f", "main"]).status.success());
    assert!(
        rw.git(&["config", "diff.renameLimit", "1"])
            .status
            .success()
    );
    assert!(rw.zgit(&["--rebuild-index"]).status.success());

    let ver_rw = rw.zgit(&["--verify", "log", "--stat", "-S", "NeedleRenHit"]);
    let ver_rw_txt = String::from_utf8_lossy(&ver_rw.stdout);
    assert!(
        ver_rw.status.success() && ver_rw_txt.contains("accelerated-log (parallel-render)"),
        "expected parallel-render + byte-identical stderr on exhaustive rename warning, got:\n{ver_rw_txt}\nstderr:\n{}",
        String::from_utf8_lossy(&ver_rw.stderr)
    );

    // 4. unrelated `notes.tmp.txt` preserved + `/dev/shm` cache rejected!
    let notes = rw.cache.join("notes.tmp.txt");
    fs::write(&notes, b"keep me").unwrap();
    let old = std::time::SystemTime::now() - std::time::Duration::from_secs(7200);
    fs::File::options()
        .write(true)
        .open(&notes)
        .unwrap()
        .set_modified(old)
        .unwrap();
    assert!(rw.zgit(&["--rebuild-index"]).status.success());
    assert!(notes.exists(), "unrelated notes.tmp.txt was swept!");

    let shm_doc = Command::new(zgit_bin())
        .args(["--doctor"])
        .current_dir(&rw.root)
        .env("ZGIT_CACHE_DIR", "/dev/shm/zgit_forbid_test")
        .output()
        .unwrap();
    let shm_txt = String::from_utf8_lossy(&shm_doc.stdout);
    assert!(
        !shm_txt.contains("/dev/shm/zgit_forbid_test"),
        "/dev/shm cache root was accepted:\n{shm_txt}"
    );
}

#[cfg(unix)]
#[test]
fn large_launcher_loop_custom_git_prefix_and_pid_ns() {
    use std::os::unix::fs::PermissionsExt;

    let r = TempRepo::new("conv");
    r.write_file("a.txt", b"hello\n");
    r.commit_all("init");

    if Command::new("cc")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success())
    {
        let zshim = r.root.parent().unwrap().join("r8_zshim");
        let big_skip = r.root.parent().unwrap().join("r8_big_skip");
        let nix_dir = r.root.parent().unwrap().join("r8_nix_git");
        fs::create_dir_all(&zshim).unwrap();
        fs::create_dir_all(&big_skip).unwrap();
        fs::create_dir_all(&nix_dir).unwrap();
        std::os::unix::fs::symlink(zgit_bin(), zshim.join("git")).unwrap();

        // 1. >=2 MiB compiled skip-self launcher must still break loop in 2 hops!
        let skip_c = big_skip.join("skip.c");
        let skip_git = big_skip.join("git");
        fs::write(
            &skip_c,
            "#include <stdio.h>\n#include <stdlib.h>\n#include <string.h>\n#include <sys/stat.h>\n#include <unistd.h>\n\
             #ifdef __APPLE__\n#include <mach-o/dyld.h>\n#include <stdint.h>\n#endif\n\
             static volatile const char big_pad[2 * 1024 * 1024] = {1};\n\
             int main(int c, char **v){\n\
               (void)c; if(!big_pad[0]) return 98; struct stat me;\n\
               #ifdef __APPLE__\n\
               char self_p[4096]; uint32_t sz = sizeof(self_p);\n\
               if(_NSGetExecutablePath(self_p, &sz)!=0 || stat(self_p, &me)!=0) return 127;\n\
               #else\n\
               if(stat(\"/proc/self/exe\", &me)!=0) return 127;\n\
               #endif\n\
               char *d = getenv(\"EXT_DEPTH\"); int n = d ? atoi(d) : 0;\n\
               if(n >= 12) return 99;\n\
               char buf[16]; snprintf(buf, sizeof(buf), \"%d\", n+1); setenv(\"EXT_DEPTH\", buf, 1);\n\
               char *path = strdup(getenv(\"PATH\") ? getenv(\"PATH\") : \"\");\n\
               for(char *tok = strtok(path, \":\"); tok; tok = strtok(NULL, \":\")){\n\
                 char cand[1024]; snprintf(cand, sizeof(cand), \"%s/git\", tok);\n\
                 struct stat st; if(stat(cand, &st)==0 && !(st.st_dev==me.st_dev && st.st_ino==me.st_ino) && access(cand, X_OK)==0){\n\
                   execv(cand, v);\n\
                 }\n\
               }\n\
               return 127;\n\
             }\n",
        )
        .unwrap();
        assert!(
            Command::new("cc")
                .args([
                    "-O2",
                    skip_c.to_str().unwrap(),
                    "-o",
                    skip_git.to_str().unwrap()
                ])
                .status()
                .unwrap()
                .success()
        );
        let p_big = format!("{}:{}:/usr/bin:/bin", zshim.display(), big_skip.display());
        let o_big = Command::new(zshim.join("git"))
            .args(["rev-parse", "HEAD"])
            .current_dir(&r.root)
            .env("PATH", &p_big)
            .env_remove("ZGIT_GIT_BIN")
            .output()
            .unwrap();
        assert!(
            o_big.status.success(),
            "2 MiB compiled skipself looped: {o_big:?}"
        );

        // 2. real Git outside `/usr/bin` (e.g. Nix/Homebrew/Conda) must NOT be skipped
        // on the 1st re-entry when an alias or hook invokes `zgit`!
        let nix_log = r.root.parent().unwrap().join("nix_git.log");
        let nix_c = nix_dir.join("nix_git.c");
        let nix_git = nix_dir.join("git");
        let real_git_s = stock_git().display().to_string();
        fs::write(
            &nix_c,
            format!(
                "#include <stdio.h>\n#include <unistd.h>\n\
                 static volatile const char big_pad[2 * 1024 * 1024] = {{1}};\n\
                 int main(int c, char **v){{\n\
                   (void)c; if(!big_pad[0]) return 98;\n\
                   FILE *f = fopen({:?}, \"a\"); if(f){{ fprintf(f, \"hit\\n\"); fclose(f); }}\n\
                   execv({:?}, v); return 127;\n\
                 }}\n",
                nix_log.display().to_string(),
                real_git_s
            ),
        )
        .unwrap();
        let nix_git_tmp = nix_dir.join("git.tmp");
        assert!(
            Command::new("cc")
                .args([
                    "-O2",
                    nix_c.to_str().unwrap(),
                    "-o",
                    nix_git_tmp.to_str().unwrap()
                ])
                .status()
                .unwrap()
                .success()
        );
        fs::rename(&nix_git_tmp, &nix_git).unwrap();
        let nix_path = format!("{}:{}:/usr/bin:/bin", zshim.display(), nix_dir.display());
        let alias_arg = format!("alias.hk=!PATH=\"{nix_path}\" git rev-parse --short HEAD");
        let o_nix = Command::new(zshim.join("git"))
            .args(["-c", &alias_arg, "hk"])
            .current_dir(&r.root)
            .env("PATH", &nix_path)
            .env_remove("ZGIT_GIT_BIN")
            .output()
            .unwrap();
        assert!(o_nix.status.success(), "Nix git alias failed: {o_nix:?}");
        let nix_hits = fs::read_to_string(&nix_log)
            .unwrap_or_default()
            .lines()
            .count();
        assert_eq!(
            nix_hits, 2,
            "expected outer + alias calls to both use Nix git (not switch to /usr/bin/git), got {nix_hits}"
        );
    }

    // 3. container PID namespace (`ppid == 0` / non-init PID 1) with a paused reader
    // on a full pipe must NOT cut output short!
    if Command::new("unshare")
        .args(["--user", "--pid", "--fork", "true"])
        .status()
        .is_ok_and(|s| s.success())
    {
        let ctr_git = r.root.parent().unwrap().join("ctr_full_git.sh");
        fs::write(
            &ctr_git,
            "#!/bin/sh\npython3 -c 'import sys, time; sys.stdout.write(\"C\" * 262144); sys.stdout.flush(); time.sleep(0.2); print(\"CONTAINER_FULL_OK\")'\n",
        )
        .unwrap();
        fs::set_permissions(&ctr_git, fs::Permissions::from_mode(0o755)).unwrap();
        let ctr_out = Command::new("unshare")
            .args([
                "--user",
                "--pid",
                "--fork",
                "python3",
                "-c",
                &format!(
                    r#"import subprocess, os, time
env = dict(os.environ, ZGIT_GIT_BIN={:?}, ZGIT_ORPHAN_STALL_SECS='1')
p = subprocess.Popen([{:?}, 'status'], cwd={:?}, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
time.sleep(1.8)
out, err = p.communicate(timeout=5)
assert p.returncode == 0 and b'CONTAINER_FULL_OK' in out, (p.returncode, len(out), err)
"#,
                    ctr_git.display().to_string(),
                    zgit_bin().display().to_string(),
                    r.root.display().to_string(),
                ),
            ])
            .output()
            .unwrap();
        assert!(
            ctr_out.status.success(),
            "container PID 1 full-pipe reader was cut short: {}",
            String::from_utf8_lossy(&ctr_out.stderr)
        );
    }
}

#[test]
fn interactive_pty_zero_hit_fast_path() {
    let r = TempRepo::new("pty_zero_hit_fast");
    r.write_file("a.rs", b"pub fn alpha_one() {}\n");
    r.commit_all("c1");
    r.write_file("a.rs", b"pub fn alpha_two() {}\n");
    r.commit_all("c2");
    r.assert_parity(&["log", "--oneline", "-S", "zzz_never_present_404"]);

    #[cfg(unix)]
    if Command::new("python3")
        .arg("-c")
        .arg("import pty")
        .status()
        .is_ok_and(|s| s.success())
    {
        let py = r#"
import fcntl, os, pty, select, subprocess, sys, termios
zgit, git_bin, repo, cache = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]

def run_pty(bin_path, args, extra_env):
    m, s = pty.openpty()
    fcntl.ioctl(s, termios.TIOCSWINSZ, b"\x18\x00\x50\x00\x00\x00\x00\x00")
    pid = os.fork()
    if pid == 0:
        os.setsid()
        os.close(m)
        fcntl.ioctl(s, termios.TIOCSCTTY, 0)
        os.dup2(s, 0); os.dup2(s, 1); os.dup2(s, 2)
        if s > 2: os.close(s)
        os.chdir(repo)
        env = dict(os.environ, ZGIT_GIT_BIN=git_bin, ZGIT_CACHE_DIR=cache, TERM="xterm-256color", **extra_env)
        os.execvpe(bin_path, [bin_path, *args], env)
    os.close(s)
    out = bytearray()
    while True:
        rd, _, _ = select.select([m], [], [], 5.0)
        if not rd:
            os.kill(pid, 9)
            raise RuntimeError(f"PTY timed out for {bin_path} {args}")
        try:
            chunk = os.read(m, 4096)
            if not chunk: break
            out.extend(chunk)
        except OSError:
            break
    os.close(m)
    _, st = os.waitpid(pid, 0)
    return os.waitstatus_to_exitcode(st), bytes(out)

for pager_env in [{"LESS": "FRX"}, {"GIT_PAGER": "printf PAGER_ZERO_OK"}]:
    g = run_pty(git_bin, ["log", "--oneline", "-S", "zzz_never_present_404"], pager_env)
    z = run_pty(zgit, ["log", "--oneline", "-S", "zzz_never_present_404"], pager_env)
    assert g == z, f"0-hit PTY mismatch under {pager_env}: git={g} vs zgit={z}"

g_err = run_pty(git_bin, ["log", "--oneline", "-G", "[invalid"], {"GIT_PAGER": "cat"})
z_err = run_pty(zgit, ["log", "--oneline", "-G", "[invalid"], {"GIT_PAGER": "cat"})
assert g_err[0] == z_err[0] == 128 and b"invalid regex" in z_err[1], (g_err, z_err)
"#;
        let st = Command::new("python3")
            .args([
                "-c",
                py,
                zgit_bin().to_str().unwrap(),
                stock_git().to_str().unwrap(),
                r.root.to_str().unwrap(),
                r.cache.to_str().unwrap(),
            ])
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert!(
            st.status.success(),
            "interactive PTY 0-hit parity failed: {}",
            String::from_utf8_lossy(&st.stderr)
        );
    }
}
