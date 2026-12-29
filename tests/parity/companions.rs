//! Companion tool (`ZenFind` and `ZenGrep`) co-warming, doctor diagnostics, and agent wiring.

use std::{
    env, fs,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
};

use super::harness::{TempRepo, init_git_repo, stock_git as find_stock_git, zgit_bin};

#[test]
fn zenfind_and_zengrep_companion_integrations() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let stock_git_buf = find_stock_git();
    let stock_git = stock_git_buf.as_path();
    let zgit = zgit_bin();
    let anchor = TempRepo::new("companions");
    let base = anchor.root.parent().unwrap().join("companions-suite");
    fs::create_dir_all(&base).unwrap();

    let run_zgit =
        |cwd: Option<&Path>, envs: &[(&str, &str)], unset: &[&str], args: &[&str]| -> Output {
            let mut c = Command::new(&zgit);
            if let Some(d) = cwd {
                c.current_dir(d);
            }
            c.env("ZGIT_GIT_BIN", stock_git).args(args);
            for &(k, v) in envs {
                c.env(k, v);
            }
            for &k in unset {
                c.env_remove(k);
            }
            c.output().unwrap()
        };

    let ws = base.join("ws");
    let deep_repo = ws.join("org/team/group/deep-repo");
    let outer_repo = ws.join("outer-repo");
    let nested_sub = outer_repo.join("nested-subrepo");
    let nm_repo = ws.join("node_modules/ignored-pkg");
    let hidden_repo = ws.join(".hidden_grp/secret-repo");
    let outside_target = base.join("outside-escaped-repo");
    for (d, tok) in [
        (&deep_repo, "deep_tok"),
        (&outer_repo, "outer_tok"),
        (&nested_sub, "nested_tok"),
        (&nm_repo, "nm_tok"),
        (&hidden_repo, "hid_tok"),
        (&outside_target, "esc_tok"),
    ] {
        init_git_repo(d, Some(("lib.rs", format!("pub fn {tok}() -> u32 {{ 7 }}\n").as_bytes())));
    }
    symlink(&outside_target, ws.join("symlink_escape")).unwrap();

    // 1. `ZGIT_NO_COMPANIONS=1` keeps `--doctor`, `--audit-agents`, and `--cache --warm` standalone.
    let cache_standalone = base.join("cache-standalone");
    fs::create_dir_all(&cache_standalone).unwrap();
    let cs = cache_standalone.to_str().unwrap();
    let doc_off = run_zgit(
        Some(&outer_repo),
        &[("ZGIT_CACHE_DIR", cs), ("ZGIT_NO_COMPANIONS", "1")],
        &[],
        &["--doctor"],
    );
    assert!(doc_off.status.success());
    assert!(!String::from_utf8_lossy(&doc_off.stdout).contains("companion "));

    let warm_off = run_zgit(
        None,
        &[("ZGIT_CACHE_DIR", cs), ("ZGIT_NO_COMPANIONS", "1")],
        &[],
        &["--cache", "--warm", ws.to_str().unwrap()],
    );
    assert!(warm_off.status.success());
    let json_off = String::from_utf8_lossy(
        &run_zgit(
            None,
            &[("ZGIT_CACHE_DIR", cs), ("ZGIT_NO_COMPANIONS", "1")],
            &[],
            &["--cache", "--json"],
        )
        .stdout,
    )
    .into_owned();
    assert!(
        json_off.contains("\"repo\":\"outer-repo\"")
            && !json_off.contains("\"repo\":\"deep-repo\"")
    );

    // 2. Reject non-ZenFind `zf` (missing `ZFNIDX`), world-writable `0o777` `zrg`, and relative PATH/HOME/CWD binaries.
    let bad_bin_dir = base.join("bad-bins");
    fs::create_dir_all(&bad_bin_dir).unwrap();
    let sentinel = base.join("MUST_NOT_EXIST_SENTINEL");
    let fake_fuzzy_zf = bad_bin_dir.join("zf");
    fs::write(&fake_fuzzy_zf, format!("#!/bin/sh\ntouch '{}'\nexit 0\n", sentinel.display()))
        .unwrap();
    fs::set_permissions(&fake_fuzzy_zf, fs::Permissions::from_mode(0o755)).unwrap();

    let world_writable_zrg = bad_bin_dir.join("zrg");
    fs::write(
        &world_writable_zrg,
        format!("#!/bin/sh\n# zrg-warm\ntouch '{}'\nexit 0\n", sentinel.display()),
    )
    .unwrap();
    fs::set_permissions(&world_writable_zrg, fs::Permissions::from_mode(0o777)).unwrap();

    let sec_doc = run_zgit(
        Some(&outer_repo),
        &[
            ("ZGIT_CACHE_DIR", cs),
            ("ZGIT_ZF_BIN", fake_fuzzy_zf.to_str().unwrap()),
            ("ZGIT_ZRG_BIN", world_writable_zrg.to_str().unwrap()),
        ],
        &[],
        &["--doctor"],
    );
    assert!(sec_doc.status.success() && !sentinel.exists());
    assert!(!String::from_utf8_lossy(&sec_doc.stdout).contains("companion "));

    let untrusted_cwd = base.join("untrusted-cwd");
    fs::create_dir_all(untrusted_cwd.join(".local/bin")).unwrap();
    for rel_cand in [untrusted_cwd.join("zrg"), untrusted_cwd.join(".local/bin/zrg")] {
        fs::write(
            &rel_cand,
            format!("#!/bin/sh\n# zrg-warm\ntouch '{}'\nexit 0\n", sentinel.display()),
        )
        .unwrap();
        fs::set_permissions(&rel_cand, fs::Permissions::from_mode(0o755)).unwrap();
    }
    let no_zf = base.join("nonexistent-zf");
    for bare_override in [None, Some("zrg"), Some("./zrg")] {
        let mut envs = vec![
            ("HOME", ""),
            ("USERPROFILE", ""),
            ("PATH", ".:./.local/bin:/usr/bin:/bin"),
            ("ZGIT_CACHE_DIR", cs),
            ("ZGIT_ZF_BIN", no_zf.to_str().unwrap()),
        ];
        let mut unset = Vec::new();
        if let Some(ov) = bare_override {
            envs.push(("ZGIT_INSTALL_DIR", untrusted_cwd.to_str().unwrap()));
            envs.push(("ZGIT_ZRG_BIN", ov));
        } else {
            unset.extend_from_slice(&["ZGIT_INSTALL_DIR", "ZGIT_ZRG_BIN"]);
        }
        let rel_doc = run_zgit(
            Some(&untrusted_cwd),
            &envs,
            &unset,
            &["-C", outer_repo.to_str().unwrap(), "--doctor"],
        );
        assert!(rel_doc.status.success() && !sentinel.exists(), "override={bare_override:?}");
    }

    let empty_home_fix = run_zgit(
        Some(&untrusted_cwd),
        &[("HOME", ""), ("USERPROFILE", ""), ("ZGIT_NO_COMPANIONS", "1")],
        &["ZGIT_INSTALL_DIR"],
        &["--audit-agents", "--fix"],
    );
    assert_eq!(empty_home_fix.status.code(), Some(1));
    assert!(!untrusted_cwd.join(".local/bin/git").exists());

    let rel_install_fix = run_zgit(
        Some(&untrusted_cwd),
        &[("ZGIT_INSTALL_DIR", "rel-shim-dir"), ("ZGIT_NO_COMPANIONS", "1")],
        &[],
        &["--audit-agents", "--fix"],
    );
    assert_eq!(rel_install_fix.status.code(), Some(1));
    assert!(!untrusted_cwd.join("rel-shim-dir").exists());

    if unsafe { libc::geteuid() } == 0 {
        return;
    }

    // 3. Hermetic `zf` + `zrg` mocks verify discovery, boundaries, cache isolation, co-warming, `--doctor`, and `--audit-agents`.
    let mock_bin = base.join("mock-bins");
    fs::create_dir_all(&mock_bin).unwrap();
    let (zrg_log, zf_log) = (base.join("zrg-invocations.log"), base.join("zf-invocations.log"));
    let mock_zf = mock_bin.join("zf");
    let ws_canon = fs::canonicalize(&ws).unwrap();
    fs::write(
        &mock_zf,
        format!(
            "#!/bin/sh\n# ZFNIDX\nprintf 'TEL=%s ARGS=%s\\n' \"$ZENFIND_TELEMETRY\" \"$*\" >> '{zf_log}'\nif [ \"$1\" = \"status\" ]; then\n  if [ \"$MOCK_ZF_MODE\" = \"offline_empty\" ]; then\n    printf '{{\"daemon_online\":false,\"index_exists\":false}}\\n'\n    exit 0\n  elif [ \"$MOCK_ZF_MODE\" = \"offline_mmap\" ]; then\n    printf '{{\"daemon_online\":false,\"index_exists\":true,\"entry_count\":4200}}\\n'\n    exit 0\n  fi\n  printf '{{\"daemon_online\":true,\"entry_count\":123456,\"watcher\":{{\"active\":true}}}}\\n'\n  exit 0\nfi\nif [ \"$1\" = \"--audit-agents\" ]; then\n  if [ \"$MOCK_ZF_MODE\" = \"offline_wired\" ]; then\n    printf 'ZenFind Agent & PATH Audit\\n  Daemon: [OFFLINE]\\n    find [SHIMMED]\\n    fd [SHIMMED]\\nCoding Agents:\\n    OpenCode      [WIRED]\\n'\n    exit 1\n  elif [ \"$MOCK_ZF_MODE\" = \"bypassed_wired\" ]; then\n    printf 'ZenFind Agent & PATH Audit\\n  Daemon: [LIVE]\\n    find [SHIMMED]\\n    fd [SHIMMED]\\nCoding Agents:\\n    OpenCode      [BYPASSED] (PATH resolves find/fd/plocate -> zf-shim)\\n'\n    exit 0\n  fi\n  printf 'ZenFind Agent & PATH Audit\\n  Daemon: [LIVE]\\n    find [SHIMMED]\\n'\n  if [ \"$2\" = \"--fix\" ]; then\n    printf '    fd [SHIMMED]\\n'\n    exit 0\n  else\n    printf '    fd [UNWIRED]\\nRun `zf --audit-agents --fix` to wire shims\\n'\n    exit 1\n  fi\nfi\nprintf '%s/.git\\0%s/.git\\0%s/.git\\0%s/.git\\0%s/.git\\0%s/.git\\0' '{deep}' '{outer}' '{nested}' '{nm}' '{hid}' '{sym}'\n",
            zf_log = zf_log.display(),
            deep = ws_canon.join("org/team/group/deep-repo").display(),
            outer = ws_canon.join("outer-repo").display(),
            nested = ws_canon.join("outer-repo/nested-subrepo").display(),
            nm = ws_canon.join("node_modules/ignored-pkg").display(),
            hid = ws_canon.join(".hidden_grp/secret-repo").display(),
            sym = ws_canon.join("symlink_escape").display(),
        ),
    )
    .unwrap();
    fs::set_permissions(&mock_zf, fs::Permissions::from_mode(0o755)).unwrap();

    let mock_zrg = mock_bin.join("zrg");
    fs::write(
        &mock_zrg,
        format!(
            "#!/bin/sh\n# zrg-warm\nprintf 'WATCH=%s TEL=%s ARGS=%s\\n' \"$ZRG_WATCH\" \"$ZRG_TELEMETRY\" \"$*\" >> '{zrg_log}'\ncase \"$*\" in\n  *--zrg-warm*)\n    for a in \"$@\"; do\n      case \"$a\" in\n        -*|-- ) ;;\n        * )\n          if [ \"$MOCK_ZRG_SKIP_OUTER\" = \"1\" ] && printf '%s' \"$a\" | grep -q 'outer-repo'; then\n            printf 'No eligible directories found to warm.\\n'\n            exit 0\n          fi\n          printf 'Warmed repo (%s) -> 1 files\\n' \"$a\" ;;\n      esac\n    done\n    exit 0 ;;\n  *--zrg-status*)\n    printf 'Target root: /repo -> arrow -> INDEXED (1 files, 1 chunks, 9 trigrams, 0.01 MiB at /var/cache/x.zidx)\\n'\n    exit 0 ;;\n  *--audit-agents*--fix*)\n    printf 'paste: claude=ok cursor=ok codex=ok antigravity=off windsurf=off path=zrg simd=avx2\\n'\n    exit 0 ;;\n  *--audit-agents*)\n    if [ \"$MOCK_ZRG_MODE\" = \"stock_rg_agent_off\" ]; then\n      printf 'paste: claude=off cursor=stock codex=stock path=stock simd=avx2\\n'\n      exit 0\n    elif [ \"$MOCK_ZRG_MODE\" = \"agents_ok_stock_rg\" ]; then\n      printf 'paste: claude=ok cursor=ok codex=ok path=stock simd=avx2\\n'\n      exit 0\n    fi\n    printf 'paste: claude=ok cursor=priv codex=ok antigravity=off windsurf=off path=zrg simd=avx2\\n'\n    exit 0 ;;\nesac\nexit 0\n",
            zrg_log = zrg_log.display(),
        ),
    )
    .unwrap();
    fs::set_permissions(&mock_zrg, fs::Permissions::from_mode(0o755)).unwrap();
    symlink(&mock_zrg, mock_bin.join("rg")).unwrap();

    let nonexec_dir = base.join("nonexec-rg-dir");
    fs::create_dir_all(&nonexec_dir).unwrap();
    let nonexec_rg = nonexec_dir.join("rg");
    fs::write(&nonexec_rg, b"not executable\n").unwrap();
    fs::set_permissions(&nonexec_rg, fs::Permissions::from_mode(0o644)).unwrap();

    let (cache_comp, zrg_cache_comp) = (base.join("cache-comp"), base.join("zrg-cache-comp"));
    fs::create_dir_all(&cache_comp).unwrap();
    fs::create_dir_all(&zrg_cache_comp).unwrap();
    let (cc, zc) = (cache_comp.to_str().unwrap(), zrg_cache_comp.to_str().unwrap());
    let (mzf, mzrg) = (mock_zf.to_str().unwrap(), mock_zrg.to_str().unwrap());

    let warm_zf_only = run_zgit(
        None,
        &[("ZGIT_CACHE_DIR", cc), ("ZGIT_ZF_BIN", mzf), ("ZGIT_ZRG_BIN", mzrg)],
        &["ZRG_CACHE_DIR", "ZENFIND_TELEMETRY"],
        &["--cache", "--warm", ws.to_str().unwrap()],
    );
    assert!(warm_zf_only.status.success());
    let warm_zf_s = String::from_utf8_lossy(&warm_zf_only.stdout);
    assert!(warm_zf_s.contains("ZenFind deep discovery") && !warm_zf_s.contains("ZenGrep"));
    assert!(!zrg_log.exists());
    let logged_zf = fs::read_to_string(&zf_log).unwrap();
    assert!(
        logged_zf.contains("TEL=0 ARGS=-0 -n 4096 --in ") && logged_zf.contains("regex:^\\.git$")
    );

    let json_comp = String::from_utf8_lossy(
        &run_zgit(None, &[("ZGIT_CACHE_DIR", cc)], &[], &["--cache", "--json"]).stdout,
    )
    .into_owned();
    assert!(
        json_comp.contains("\"repo\":\"deep-repo\"")
            && json_comp.contains("\"repo\":\"outer-repo\"")
    );
    for excluded in
        ["nested-subrepo", "ignored-pkg", "secret-repo", "outside-escaped-repo", "symlink_escape"]
    {
        assert!(!json_comp.contains(excluded), "unexpected {excluded} in {json_comp}");
    }

    let warm_both = run_zgit(
        None,
        &[
            ("ZGIT_CACHE_DIR", cc),
            ("ZRG_CACHE_DIR", zc),
            ("ZGIT_ZF_BIN", mzf),
            ("ZGIT_ZRG_BIN", mzrg),
        ],
        &["ZRG_WATCH", "ZRG_TELEMETRY"],
        &["--cache", "--warm", ws.to_str().unwrap()],
    );
    assert!(warm_both.status.success());
    assert!(
        String::from_utf8_lossy(&warm_both.stdout)
            .contains("ZenFind deep discovery + 2 ZenGrep .zidx warmed")
    );
    let logged_zrg = fs::read_to_string(&zrg_log).unwrap();
    assert!(logged_zrg.contains("WATCH=0 TEL=0") && logged_zrg.contains("--zrg-warm"));

    let warm_partial = String::from_utf8_lossy(
        &run_zgit(
            None,
            &[
                ("ZGIT_CACHE_DIR", cc),
                ("ZRG_CACHE_DIR", zc),
                ("ZGIT_ZF_BIN", mzf),
                ("ZGIT_ZRG_BIN", mzrg),
                ("MOCK_ZRG_SKIP_OUTER", "1"),
            ],
            &[],
            &["--cache", "--warm", ws.to_str().unwrap()],
        )
        .stdout,
    )
    .into_owned();
    assert!(warm_partial.contains("ZenFind deep discovery + 1 ZenGrep .zidx warmed"));

    let orig_path = env::var_os("PATH").unwrap_or_default();
    let mut mock_first_path = vec![nonexec_dir, mock_bin.clone()];
    mock_first_path.extend(env::split_paths(&orig_path));
    let joined_path = env::join_paths(mock_first_path).unwrap();
    let jp = joined_path.to_str().unwrap();

    let doc_wt = String::from_utf8_lossy(
        &run_zgit(
            Some(&deep_repo),
            &[("PATH", jp), ("ZGIT_CACHE_DIR", cc), ("ZGIT_ZF_BIN", mzf), ("ZGIT_ZRG_BIN", mzrg)],
            &[],
            &["--doctor"],
        )
        .stdout,
    )
    .into_owned();
    for want in [
        "companion zrg",
        "PATH rg -> zrg; INDEXED (1 files, 1 chunks, 9 trigrams, 0.01 MiB)",
        "companion zf",
        "daemon live (123456 entries, live watcher active)",
    ] {
        assert!(doc_wt.contains(want), "missing {want} in:\n{doc_wt}");
    }

    for (mode, expected_zf_label) in [
        ("offline_empty", "daemon offline (no index yet)"),
        ("offline_mmap", "daemon offline (direct mmap, 4200 entries)"),
    ] {
        let doc_off_zf = String::from_utf8_lossy(
            &run_zgit(
                Some(&deep_repo),
                &[
                    ("PATH", jp),
                    ("MOCK_ZF_MODE", mode),
                    ("ZGIT_CACHE_DIR", cc),
                    ("ZGIT_ZF_BIN", mzf),
                    ("ZGIT_ZRG_BIN", mzrg),
                ],
                &[],
                &["--doctor"],
            )
            .stdout,
        )
        .into_owned();
        assert!(doc_off_zf.contains(expected_zf_label) && !doc_off_zf.contains("daemon live"));
    }

    let bare_repo = base.join("bare.git");
    assert!(
        Command::new(stock_git)
            .args(["init", "--bare", "-q"])
            .arg(&bare_repo)
            .status()
            .unwrap()
            .success()
    );
    let doc_bare = String::from_utf8_lossy(
        &run_zgit(
            None,
            &[("PATH", jp), ("ZGIT_CACHE_DIR", cc), ("ZGIT_ZF_BIN", mzf), ("ZGIT_ZRG_BIN", mzrg)],
            &[],
            &["-C", bare_repo.to_str().unwrap(), "--doctor"],
        )
        .stdout,
    )
    .into_owned();
    assert!(doc_bare.contains("bare repository (working-tree index N/A)"));

    let install_dir = base.join("shim-install");
    fs::create_dir_all(&install_dir).unwrap();
    let inst = install_dir.to_str().unwrap();
    let audit_ro = String::from_utf8_lossy(
        &run_zgit(
            None,
            &[
                ("PATH", jp),
                ("ZGIT_INSTALL_DIR", inst),
                ("ZGIT_ZF_BIN", mzf),
                ("ZGIT_ZRG_BIN", mzrg),
            ],
            &[],
            &["--audit-agents"],
        )
        .stdout,
    )
    .into_owned();
    assert!(
        audit_ro.contains("companion zrg")
            && audit_ro.contains("PARTIAL")
            && audit_ro.contains("cursor=priv")
            && !audit_ro.contains("antigravity=off")
            && audit_ro.contains("companion zf")
    );

    let audit_fix = String::from_utf8_lossy(
        &run_zgit(
            None,
            &[
                ("PATH", jp),
                ("ZGIT_INSTALL_DIR", inst),
                ("ZGIT_ALLOW_COMPANION_FIX", "1"),
                ("ZGIT_ZF_BIN", mzf),
                ("ZGIT_ZRG_BIN", mzrg),
            ],
            &[],
            &["--audit-agents", "--fix"],
        )
        .stdout,
    )
    .into_owned();
    assert!(
        audit_fix.contains("companion zrg        : ACTIVE")
            && audit_fix.contains("(3 agent(s) + PATH rg wired to zrg)")
            && audit_fix.contains("companion zf         : ACTIVE")
    );

    let no_zrg = base.join("nonexistent-zrg");
    let audit_zf_offline = String::from_utf8_lossy(
        &run_zgit(
            None,
            &[
                ("PATH", jp),
                ("MOCK_ZF_MODE", "offline_wired"),
                ("ZGIT_INSTALL_DIR", inst),
                ("ZGIT_ZF_BIN", mzf),
                ("ZGIT_ZRG_BIN", no_zrg.to_str().unwrap()),
            ],
            &[],
            &["--audit-agents"],
        )
        .stdout,
    )
    .into_owned();
    assert!(audit_zf_offline.contains("start zenfindd") && !audit_zf_offline.contains("--fix"));

    // `[BYPASSED]` with wired shims and `path=stock` (both with agent wiring off and wired) must not recommend `--fix`.
    for zrg_mode in ["stock_rg_agent_off", "agents_ok_stock_rg"] {
        let audit_bypassed = String::from_utf8_lossy(
            &run_zgit(
                None,
                &[
                    ("PATH", jp),
                    ("MOCK_ZF_MODE", "bypassed_wired"),
                    ("MOCK_ZRG_MODE", zrg_mode),
                    ("ZGIT_INSTALL_DIR", inst),
                    ("ZGIT_ZF_BIN", mzf),
                    ("ZGIT_ZRG_BIN", mzrg),
                ],
                &[],
                &["--audit-agents"],
            )
            .stdout,
        )
        .into_owned();
        assert!(
            audit_bypassed.contains("prepend dir with rg -> zrg to PATH")
                && audit_bypassed.contains("shadowed find/fd in private agent bin dir")
                && !audit_bypassed.contains("--fix")
        );
    }

    // 4. Timeout & SIGTERM process-group reaping on a wedged companion (`sleep 30`).
    let slow_zf = mock_bin.join("zf-slow");
    let sig_pid_file = base.join("zf-sig-sleep.pid");
    fs::write(
        &slow_zf,
        format!("#!/bin/sh\n# ZFNIDX\nsleep 30 &\necho $! > '{}'\nwait\n", sig_pid_file.display()),
    )
    .unwrap();
    fs::set_permissions(&slow_zf, fs::Permissions::from_mode(0o755)).unwrap();

    let mut sig_child = Command::new(&zgit)
        .env("ZGIT_GIT_BIN", stock_git)
        .env("ZGIT_CACHE_DIR", &cache_comp)
        .env("ZGIT_ZF_BIN", &slow_zf)
        .env("ZGIT_NO_COMPANIONS", "0")
        .env("ZGIT_ZRG_BIN", &no_zrg)
        .args(["--cache", "--warm", ws.to_str().unwrap()])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut sleep_pid: Option<libc::pid_t> = None;
    for _ in 0..100 {
        if let Ok(s) = fs::read_to_string(&sig_pid_file)
            && let Ok(p) = s.trim().parse::<libc::pid_t>()
        {
            sleep_pid = Some(p);
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(15));
    }
    let sleep_pid = sleep_pid.expect("companion grandchild pid file never appeared");
    unsafe { libc::kill(sig_child.id() as libc::pid_t, libc::SIGTERM) };
    let sig_st = sig_child.wait().unwrap();
    {
        use std::os::unix::process::ExitStatusExt;
        assert!(sig_st.signal() == Some(libc::SIGTERM) || sig_st.code() == Some(143));
    }
    let mut grandchild_dead = false;
    for _ in 0..50 {
        let dead_or_zombie = unsafe { libc::kill(sleep_pid, 0) } != 0
            || fs::read_to_string(format!("/proc/{sleep_pid}/stat"))
                .is_ok_and(|s| s.contains(") Z "));
        if dead_or_zombie {
            grandchild_dead = true;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    assert!(grandchild_dead, "companion grandchild {sleep_pid} leaked after SIGTERM");
    let _ = fs::remove_file(&sig_pid_file);

    let t0 = std::time::Instant::now();
    let warm_timeout = run_zgit(
        None,
        &[
            ("ZGIT_CACHE_DIR", cc),
            ("ZGIT_ZF_BIN", slow_zf.to_str().unwrap()),
            ("ZGIT_NO_COMPANIONS", "0"),
            ("ZGIT_ZRG_BIN", no_zrg.to_str().unwrap()),
        ],
        &[],
        &["--cache", "--warm", ws.to_str().unwrap()],
    );
    assert!(warm_timeout.status.success());
    let elapsed_s = t0.elapsed().as_secs_f64();
    assert!(
        (2.0..10.0).contains(&elapsed_s),
        "expected ~2.5s companion timeout, got {elapsed_s:.2}s"
    );

    // 5. Installed `~/.local/bin/zrg` end-to-end check when present, isolated inside `real_zrg_cache`.
    let real_zrg =
        env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/bin/zrg")).unwrap_or_default();
    if real_zrg.is_file() {
        let real_zrg_cache = base.join("real-zrg-cache");
        fs::create_dir_all(&real_zrg_cache).unwrap();
        let real_envs = [
            ("ZGIT_CACHE_DIR", cc),
            ("ZRG_CACHE_DIR", real_zrg_cache.to_str().unwrap()),
            ("ZGIT_ZRG_BIN", real_zrg.to_str().unwrap()),
            ("ZGIT_ZF_BIN", no_zf.to_str().unwrap()),
        ];
        let rb = run_zgit(Some(&deep_repo), &real_envs, &[], &["--rebuild-index"]);
        assert!(rb.status.success());
        assert!(String::from_utf8_lossy(&rb.stdout).contains("(+ ZenGrep .zidx warmed)"));
        assert!(
            fs::read_dir(&real_zrg_cache).unwrap().flatten().any(|e| e
                .path()
                .extension()
                .and_then(|x| x.to_str())
                == Some("zidx"))
        );
        let real_doc = String::from_utf8_lossy(
            &run_zgit(Some(&deep_repo), &real_envs, &[], &["--doctor"]).stdout,
        )
        .into_owned();
        assert!(real_doc.contains("INDEXED (1 files"));
    }
}
