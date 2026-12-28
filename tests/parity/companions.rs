//! Companion tool (`ZenFind` and `ZenGrep`) co-warming, doctor diagnostics, and agent wiring.

use std::{
    env, fs,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

use super::harness::{TempRepo, stock_git as find_stock_git, zgit_bin};

#[test]
fn zenfind_and_zengrep_companion_integrations() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let stock_git_buf = find_stock_git();
    let stock_git = stock_git_buf.as_path();
    let zgit = zgit_bin();
    let anchor = TempRepo::new("companions");
    let base = anchor.root.parent().unwrap().join("companions-suite");
    fs::create_dir_all(&base).unwrap();

    let init_repo = |dir: &Path, tok: &str| {
        fs::create_dir_all(dir).unwrap();
        assert!(
            Command::new(stock_git)
                .arg("-C")
                .arg(dir)
                .args(["init", "-q"])
                .status()
                .unwrap()
                .success()
        );
        assert!(
            Command::new(stock_git)
                .arg("-C")
                .arg(dir)
                .args(["config", "user.name", "T"])
                .status()
                .unwrap()
                .success()
        );
        assert!(
            Command::new(stock_git)
                .arg("-C")
                .arg(dir)
                .args(["config", "user.email", "t@t"])
                .status()
                .unwrap()
                .success()
        );
        fs::write(
            dir.join("lib.rs"),
            format!("pub fn {tok}() -> u32 {{ 7 }}\n"),
        )
        .unwrap();
        assert!(
            Command::new(stock_git)
                .arg("-C")
                .arg(dir)
                .args(["add", "."])
                .status()
                .unwrap()
                .success()
        );
        assert!(
            Command::new(stock_git)
                .arg("-C")
                .arg(dir)
                .args(["commit", "-qm", "init"])
                .status()
                .unwrap()
                .success()
        );
    };

    //Workspace layout testing deep ZenFind discovery + boundary exclusions:
    let ws = base.join("ws");
    let deep_repo = ws.join("org/team/group/deep-repo"); // depth 4 (> depth 2 bounded walk)
    let outer_repo = ws.join("outer-repo"); // depth 1
    let nested_sub = outer_repo.join("nested-subrepo"); // inside outer_repo -> must skip
    let nm_repo = ws.join("node_modules/ignored-pkg"); // skipped dir name -> must skip
    let hidden_repo = ws.join(".hidden_grp/secret-repo"); // hidden dir -> must skip
    let outside_target = base.join("outside-escaped-repo");
    for (d, tok) in [
        (&deep_repo, "deep_tok"),
        (&outer_repo, "outer_tok"),
        (&nested_sub, "nested_tok"),
        (&nm_repo, "nm_tok"),
        (&hidden_repo, "hid_tok"),
        (&outside_target, "esc_tok"),
    ] {
        init_repo(d, tok);
    }
    symlink(&outside_target, ws.join("symlink_escape")).unwrap();

    // 1.`ZGIT_NO_COMPANIONS=1` keeps `--doctor`, `--audit-agents`, and `--cache --warm` standalone:
    let cache_standalone = base.join("cache-standalone");
    fs::create_dir_all(&cache_standalone).unwrap();
    let doc_off = Command::new(&zgit)
        .current_dir(&outer_repo)
        .env("ZGIT_GIT_BIN", stock_git)
        .env("ZGIT_CACHE_DIR", &cache_standalone)
        .env("ZGIT_NO_COMPANIONS", "1")
        .arg("--doctor")
        .output()
        .unwrap();
    assert!(doc_off.status.success());
    let doc_off_s = String::from_utf8_lossy(&doc_off.stdout);
    assert!(
        !doc_off_s.contains("companion "),
        "unexpected companion line when disabled:\n{doc_off_s}"
    );

    let warm_off = Command::new(&zgit)
        .env("ZGIT_GIT_BIN", stock_git)
        .env("ZGIT_CACHE_DIR", &cache_standalone)
        .env("ZGIT_NO_COMPANIONS", "1")
        .args(["--cache", "--warm", ws.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(warm_off.status.success());
    let json_off = String::from_utf8_lossy(
        &Command::new(&zgit)
            .env("ZGIT_GIT_BIN", stock_git)
            .env("ZGIT_CACHE_DIR", &cache_standalone)
            .env("ZGIT_NO_COMPANIONS", "1")
            .args(["--cache", "--json"])
            .output()
            .unwrap()
            .stdout,
    )
    .into_owned();
    assert!(
        json_off.contains("\"repo\":\"outer-repo\"")
            && !json_off.contains("\"repo\":\"deep-repo\"")
    );

    // 2.Security, marker, & relative-path verification: non-ZenFind `zf` (no `ZFNIDX`),
    // world-writable `0o777` `zrg`, relative `PATH="."`, empty `HOME=""`, and bare
    // `ZGIT_ZRG_BIN="zrg"` must NEVER execute untrusted binaries!
    let bad_bin_dir = base.join("bad-bins");
    fs::create_dir_all(&bad_bin_dir).unwrap();
    let sentinel = base.join("MUST_NOT_EXIST_SENTINEL");
    let fake_fuzzy_zf = bad_bin_dir.join("zf");
    fs::write(
        &fake_fuzzy_zf,
        format!("#!/bin/sh\ntouch '{}'\nexit 0\n", sentinel.display()),
    )
    .unwrap();
    fs::set_permissions(&fake_fuzzy_zf, fs::Permissions::from_mode(0o755)).unwrap();

    let world_writable_zrg = bad_bin_dir.join("zrg");
    fs::write(
        &world_writable_zrg,
        format!(
            "#!/bin/sh\n# zrg-warm\ntouch '{}'\nexit 0\n",
            sentinel.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&world_writable_zrg, fs::Permissions::from_mode(0o777)).unwrap();

    let sec_doc = Command::new(&zgit)
        .current_dir(&outer_repo)
        .env("ZGIT_GIT_BIN", stock_git)
        .env("ZGIT_CACHE_DIR", &cache_standalone)
        .env("ZGIT_ZF_BIN", &fake_fuzzy_zf)
        .env("ZGIT_ZRG_BIN", &world_writable_zrg)
        .arg("--doctor")
        .output()
        .unwrap();
    assert!(sec_doc.status.success());
    assert!(
        !sentinel.exists(),
        "untrusted or non-Zen companion binary was executed!"
    );
    assert!(!String::from_utf8_lossy(&sec_doc.stdout).contains("companion "));

    //Plant malicious `./zrg` and `./.local/bin/zrg` inside an untrusted CWD and run with
    //`HOME=""`, relative `PATH=".:./.local/bin"`, and bare `ZGIT_ZRG_BIN="zrg"`:
    let untrusted_cwd = base.join("untrusted-cwd");
    fs::create_dir_all(untrusted_cwd.join(".local/bin")).unwrap();
    for rel_cand in [
        untrusted_cwd.join("zrg"),
        untrusted_cwd.join(".local/bin/zrg"),
    ] {
        fs::write(
            &rel_cand,
            format!(
                "#!/bin/sh\n# zrg-warm\ntouch '{}'\nexit 0\n",
                sentinel.display()
            ),
        )
        .unwrap();
        fs::set_permissions(&rel_cand, fs::Permissions::from_mode(0o755)).unwrap();
    }
    for bare_override in [None, Some("zrg"), Some("./zrg")] {
        let mut cmd = Command::new(&zgit);
        cmd.current_dir(&untrusted_cwd)
            .arg("-C")
            .arg(&outer_repo)
            .env("HOME", "")
            .env("USERPROFILE", "")
            .env("PATH", ".:./.local/bin:/usr/bin:/bin")
            .env("ZGIT_INSTALL_DIR", &untrusted_cwd)
            .env("ZGIT_GIT_BIN", stock_git)
            .env("ZGIT_CACHE_DIR", &cache_standalone)
            .env("ZGIT_ZF_BIN", base.join("nonexistent-zf"))
            .arg("--doctor");
        if let Some(ov) = bare_override {
            cmd.env("ZGIT_ZRG_BIN", ov);
        } else {
            cmd.env_remove("ZGIT_INSTALL_DIR");
            cmd.env_remove("ZGIT_ZRG_BIN");
        }
        let rel_doc = cmd.output().unwrap();
        assert!(rel_doc.status.success());
        assert!(
            !sentinel.exists(),
            "relative PATH/HOME/override executed untrusted CWD binary (override={bare_override:?})!"
        );
    }

    //Empty/relative `HOME` or relative `ZGIT_INSTALL_DIR` on `--audit-agents --fix` must fail
    //cleanly without creating shims inside CWD:
    let empty_home_fix = Command::new(&zgit)
        .current_dir(&untrusted_cwd)
        .env("HOME", "")
        .env("USERPROFILE", "")
        .env_remove("ZGIT_INSTALL_DIR")
        .env("ZGIT_NO_COMPANIONS", "1")
        .env("ZGIT_GIT_BIN", stock_git)
        .args(["--audit-agents", "--fix"])
        .output()
        .unwrap();
    assert_eq!(empty_home_fix.status.code(), Some(1));
    assert!(!untrusted_cwd.join(".local/bin/git").exists());

    let rel_install_fix = Command::new(&zgit)
        .current_dir(&untrusted_cwd)
        .env("ZGIT_INSTALL_DIR", "rel-shim-dir")
        .env("ZGIT_NO_COMPANIONS", "1")
        .env("ZGIT_GIT_BIN", stock_git)
        .args(["--audit-agents", "--fix"])
        .output()
        .unwrap();
    assert_eq!(rel_install_fix.status.code(), Some(1));
    assert!(!untrusted_cwd.join("rel-shim-dir").exists());

    //Under root (`euid == 0`), `is_privileged()` intentionally ignores unprivileged env overrides:
    if unsafe { libc::geteuid() } == 0 {
        return;
    }

    // 3.Hermetic `zf` + `zrg` mocks verify deep discovery, boundary filtering,
    // cache-isolation guard, co-warming, `--doctor` (worktree + bare + offline daemon),
    // and `--audit-agents --fix` (including `=off` absent agents & offline daemon):
    let mock_bin = base.join("mock-bins");
    fs::create_dir_all(&mock_bin).unwrap();
    let zrg_log = base.join("zrg-invocations.log");
    let zf_log = base.join("zf-invocations.log");

    let mock_zf = mock_bin.join("zf");
    let ws_canon = fs::canonicalize(&ws).unwrap();
    fs::write(
        &mock_zf,
        format!(
            "#!/bin/sh\n# ZFNIDX\nprintf 'TEL=%s ARGS=%s\\n' \"$ZENFIND_TELEMETRY\" \"$*\" >> '{zf_log}'\nif [ \"$1\" = \"status\" ]; then\n  if [ \"$MOCK_ZF_MODE\" = \"offline_empty\" ]; then\n    printf '{{\"daemon_online\":false,\"index_exists\":false}}\\n'\n    exit 0\n  elif [ \"$MOCK_ZF_MODE\" = \"offline_mmap\" ]; then\n    printf '{{\"daemon_online\":false,\"index_exists\":true,\"entry_count\":4200}}\\n'\n    exit 0\n  fi\n  printf '{{\"daemon_online\":true,\"entry_count\":123456,\"watcher\":{{\"active\":true}}}}\\n'\n  exit 0\nfi\nif [ \"$1\" = \"--audit-agents\" ]; then\n  if [ \"$MOCK_ZF_MODE\" = \"offline_wired\" ]; then\n    printf 'ZenFind Agent & PATH Audit\\n  Daemon: [OFFLINE]\\n    find [SHIMMED]\\n    fd [SHIMMED]\\nCoding Agents:\\n    Claude Code   [WIRED]\\n'\n    exit 1\n  elif [ \"$MOCK_ZF_MODE\" = \"bypassed_wired\" ]; then\n    printf 'ZenFind Agent & PATH Audit\\n  Daemon: [LIVE]\\n    find [SHIMMED]\\n    fd [SHIMMED]\\nCoding Agents:\\n    OpenCode      [BYPASSED] (PATH resolves find/fd/plocate -> zf-shim)\\n'\n    exit 0\n  fi\n  printf 'ZenFind Agent & PATH Audit\\n  Daemon: [LIVE]\\n    find [SHIMMED]\\n'\n  if [ \"$2\" = \"--fix\" ]; then\n    printf '    fd [SHIMMED]\\n'\n    exit 0\n  else\n    printf '    fd [UNWIRED]\\nRun `zf --audit-agents --fix` to wire shims\\n'\n    exit 1\n  fi\nfi\nprintf '%s/.git\\0%s/.git\\0%s/.git\\0%s/.git\\0%s/.git\\0%s/.git\\0' '{deep}' '{outer}' '{nested}' '{nm}' '{hid}' '{sym}'\n",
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
            "#!/bin/sh\n# zrg-warm\nprintf 'WATCH=%s TEL=%s ARGS=%s\\n' \"$ZRG_WATCH\" \"$ZRG_TELEMETRY\" \"$*\" >> '{zrg_log}'\ncase \"$*\" in\n  *--zrg-warm*)\n    for a in \"$@\"; do\n      case \"$a\" in\n        -*|-- ) ;;\n        * )\n          if [ \"$MOCK_ZRG_SKIP_OUTER\" = \"1\" ] && printf '%s' \"$a\" | grep -q 'outer-repo'; then\n            printf 'No eligible directories found to warm.\\n'\n            exit 0\n          fi\n          printf 'Warmed repo (%s) -> 1 files\\n' \"$a\" ;;\n      esac\n    done\n    exit 0 ;;\n  *--zrg-status*)\n    printf 'Target root: /repo -> arrow -> INDEXED (1 files, 1 chunks, 9 trigrams, 0.01 MiB at /tmp/x.zidx)\\n'\n    exit 0 ;;\n  *--audit-agents*--fix*)\n    printf 'paste: claude=ok cursor=ok codex=ok antigravity=off windsurf=off path=zrg simd=avx2\\n'\n    exit 0 ;;\n  *--audit-agents*)\n    if [ \"$MOCK_ZRG_MODE\" = \"stock_rg_no_claude\" ]; then\n      printf 'paste: claude=off cursor=stock codex=stock path=stock simd=avx2\\n'\n      exit 0\n    elif [ \"$MOCK_ZRG_MODE\" = \"claude_ok_stock_rg\" ]; then\n      printf 'paste: claude=ok cursor=ok codex=ok path=stock simd=avx2\\n'\n      exit 0\n    fi\n    printf 'paste: claude=ok cursor=priv codex=ok antigravity=off windsurf=off path=zrg simd=avx2\\n'\n    exit 0 ;;\nesac\nexit 0\n",
            zrg_log = zrg_log.display(),
        ),
    )
    .unwrap();
    fs::set_permissions(&mock_zrg, fs::Permissions::from_mode(0o755)).unwrap();
    symlink(&mock_zrg, mock_bin.join("rg")).unwrap();

    //Non-executable `0o644` `rg` earlier in PATH must be skipped like POSIX `execvp`:
    let nonexec_dir = base.join("nonexec-rg-dir");
    fs::create_dir_all(&nonexec_dir).unwrap();
    let nonexec_rg = nonexec_dir.join("rg");
    fs::write(&nonexec_rg, b"not executable\n").unwrap();
    fs::set_permissions(&nonexec_rg, fs::Permissions::from_mode(0o644)).unwrap();

    let cache_comp = base.join("cache-comp");
    let zrg_cache_comp = base.join("zrg-cache-comp");
    fs::create_dir_all(&cache_comp).unwrap();
    fs::create_dir_all(&zrg_cache_comp).unwrap();

    //3a. With `ZGIT_CACHE_DIR` set and `ZRG_CACHE_DIR` UNSET, `zrg --zrg-warm` is NOT called,
    // while `zf` deep discovery finds `deep-repo` + `outer-repo` and rejects all 4 invalid paths!
    let warm_zf_only = Command::new(&zgit)
        .env("ZGIT_GIT_BIN", stock_git)
        .env("ZGIT_CACHE_DIR", &cache_comp)
        .env("ZGIT_ZF_BIN", &mock_zf)
        .env("ZGIT_ZRG_BIN", &mock_zrg)
        .env_remove("ZRG_CACHE_DIR")
        .env_remove("ZENFIND_TELEMETRY")
        .args(["--cache", "--warm", ws.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(warm_zf_only.status.success());
    let warm_zf_s = String::from_utf8_lossy(&warm_zf_only.stdout);
    assert!(
        warm_zf_s.contains("ZenFind deep discovery") && !warm_zf_s.contains("ZenGrep"),
        "expected ZenFind discovery without unisolated ZenGrep warm, got:\n{warm_zf_s}"
    );
    assert!(
        !zrg_log.exists(),
        "zrg should not be invoked when ZGIT_CACHE_DIR is isolated without ZRG_CACHE_DIR"
    );
    let logged_zf = fs::read_to_string(&zf_log).unwrap();
    assert!(
        logged_zf.contains("TEL=0 ARGS=-0 -n 4096 --in ") && logged_zf.contains("regex:^\\.git$"),
        "expected ZENFIND_TELEMETRY=0 and exact -0 -n 4096 --in flags in zf log, got:\n{logged_zf}"
    );

    let json_comp = String::from_utf8_lossy(
        &Command::new(&zgit)
            .env("ZGIT_GIT_BIN", stock_git)
            .env("ZGIT_CACHE_DIR", &cache_comp)
            .args(["--cache", "--json"])
            .output()
            .unwrap()
            .stdout,
    )
    .into_owned();
    assert!(
        json_comp.contains("\"repo\":\"deep-repo\"")
            && json_comp.contains("\"repo\":\"outer-repo\"")
            && !json_comp.contains("nested-subrepo")
            && !json_comp.contains("ignored-pkg")
            && !json_comp.contains("secret-repo")
            && !json_comp.contains("outside-escaped-repo")
            && !json_comp.contains("symlink_escape"),
        "unexpected repo set in --cache --json:\n{json_comp}"
    );

    //3b. With `ZRG_CACHE_DIR` explicitly set, `--cache --warm` co-warms `zrg` per repo with `ZRG_WATCH=0`!
    let warm_both = Command::new(&zgit)
        .env("ZGIT_GIT_BIN", stock_git)
        .env("ZGIT_CACHE_DIR", &cache_comp)
        .env("ZRG_CACHE_DIR", &zrg_cache_comp)
        .env("ZGIT_ZF_BIN", &mock_zf)
        .env("ZGIT_ZRG_BIN", &mock_zrg)
        .env_remove("ZRG_WATCH")
        .env_remove("ZRG_TELEMETRY")
        .args(["--cache", "--warm", ws.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(warm_both.status.success());
    let warm_both_s = String::from_utf8_lossy(&warm_both.stdout);
    assert!(
        warm_both_s.contains("ZenFind deep discovery + 2 ZenGrep .zidx warmed"),
        "expected both ZenFind and 2 ZenGrep warms, got:\n{warm_both_s}"
    );
    let logged_zrg = fs::read_to_string(&zrg_log).unwrap();
    assert!(
        logged_zrg.contains("WATCH=0 TEL=0") && logged_zrg.contains("--zrg-warm"),
        "expected ZRG_WATCH=0 and ZRG_TELEMETRY=0 in zrg warm log, got:\n{logged_zrg}"
    );

    //When one repo prints `"No eligible directories found to warm."`, only actually warmed
    //repos are counted (no batch-count inflation):
    let warm_partial = String::from_utf8_lossy(
        &Command::new(&zgit)
            .env("ZGIT_GIT_BIN", stock_git)
            .env("ZGIT_CACHE_DIR", &cache_comp)
            .env("ZRG_CACHE_DIR", &zrg_cache_comp)
            .env("ZGIT_ZF_BIN", &mock_zf)
            .env("ZGIT_ZRG_BIN", &mock_zrg)
            .env("MOCK_ZRG_SKIP_OUTER", "1")
            .args(["--cache", "--warm", ws.to_str().unwrap()])
            .output()
            .unwrap()
            .stdout,
    )
    .into_owned();
    assert!(
        warm_partial.contains("ZenFind deep discovery + 1 ZenGrep .zidx warmed"),
        "expected exact 1 ZenGrep warm when outer-repo had no eligible files, got:\n{warm_partial}"
    );

    //3c. `--doctor` (worktree + bare + offline daemon modes) and `--audit-agents` (`PARTIAL` -> `--fix` -> `ACTIVE`):
    let orig_path = env::var_os("PATH").unwrap_or_default();
    let mut mock_first_path = vec![nonexec_dir, mock_bin.clone()];
    mock_first_path.extend(env::split_paths(&orig_path));
    let joined_path = env::join_paths(mock_first_path).unwrap();

    let doc_wt = String::from_utf8_lossy(
        &Command::new(&zgit)
            .current_dir(&deep_repo)
            .env("PATH", &joined_path)
            .env("ZGIT_GIT_BIN", stock_git)
            .env("ZGIT_CACHE_DIR", &cache_comp)
            .env("ZGIT_ZF_BIN", &mock_zf)
            .env("ZGIT_ZRG_BIN", &mock_zrg)
            .arg("--doctor")
            .output()
            .unwrap()
            .stdout,
    )
    .into_owned();
    assert!(
        doc_wt.contains("companion zrg")
            && doc_wt.contains("PATH rg -> zrg; INDEXED (1 files, 1 chunks, 9 trigrams, 0.01 MiB)")
            && doc_wt.contains("companion zf")
            && doc_wt.contains("daemon live (123456 entries, live watcher active)"),
        "unexpected --doctor companion output:\n{doc_wt}"
    );

    for (mode, expected_zf_label) in [
        ("offline_empty", "daemon offline (no index yet)"),
        ("offline_mmap", "daemon offline (direct mmap, 4200 entries)"),
    ] {
        let doc_off_zf = String::from_utf8_lossy(
            &Command::new(&zgit)
                .current_dir(&deep_repo)
                .env("PATH", &joined_path)
                .env("MOCK_ZF_MODE", mode)
                .env("ZGIT_GIT_BIN", stock_git)
                .env("ZGIT_CACHE_DIR", &cache_comp)
                .env("ZGIT_ZF_BIN", &mock_zf)
                .env("ZGIT_ZRG_BIN", &mock_zrg)
                .arg("--doctor")
                .output()
                .unwrap()
                .stdout,
        )
        .into_owned();
        assert!(
            doc_off_zf.contains(expected_zf_label) && !doc_off_zf.contains("daemon live"),
            "expected '{expected_zf_label}' for mode {mode}, got:\n{doc_off_zf}"
        );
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
        &Command::new(&zgit)
            .arg("-C")
            .arg(&bare_repo)
            .env("PATH", &joined_path)
            .env("ZGIT_GIT_BIN", stock_git)
            .env("ZGIT_CACHE_DIR", &cache_comp)
            .env("ZGIT_ZF_BIN", &mock_zf)
            .env("ZGIT_ZRG_BIN", &mock_zrg)
            .arg("--doctor")
            .output()
            .unwrap()
            .stdout,
    )
    .into_owned();
    assert!(
        doc_bare.contains("bare repository (working-tree index N/A)"),
        "expected bare repo note in --doctor, got:\n{doc_bare}"
    );

    let install_dir = base.join("shim-install");
    fs::create_dir_all(&install_dir).unwrap();
    let audit_ro = String::from_utf8_lossy(
        &Command::new(&zgit)
            .env("PATH", &joined_path)
            .env("ZGIT_GIT_BIN", stock_git)
            .env("ZGIT_INSTALL_DIR", &install_dir)
            .env("ZGIT_ZF_BIN", &mock_zf)
            .env("ZGIT_ZRG_BIN", &mock_zrg)
            .arg("--audit-agents")
            .output()
            .unwrap()
            .stdout,
    )
    .into_owned();
    assert!(
        audit_ro.contains("companion zrg")
            && audit_ro.contains("PARTIAL")
            && audit_ro.contains("cursor=priv")
            && !audit_ro.contains("antigravity=off")
            && audit_ro.contains("companion zf")
            && audit_ro.contains("PARTIAL"),
        "expected PARTIAL companion status before --fix, got:\n{audit_ro}"
    );

    //Note: `mock_zf` has NO sibling `zf-shim` in `mock_bin`, proving `zgit --audit-agents --fix`
    //forwards `--fix` without requiring `zf-shim` to live in the same directory as `zf`:
    let audit_fix = String::from_utf8_lossy(
        &Command::new(&zgit)
            .env("PATH", &joined_path)
            .env("ZGIT_GIT_BIN", stock_git)
            .env("ZGIT_INSTALL_DIR", &install_dir)
            .env("ZGIT_ALLOW_COMPANION_FIX", "1")
            .env("ZGIT_ZF_BIN", &mock_zf)
            .env("ZGIT_ZRG_BIN", &mock_zrg)
            .args(["--audit-agents", "--fix"])
            .output()
            .unwrap()
            .stdout,
    )
    .into_owned();
    assert!(
        audit_fix.contains("companion zrg        : ACTIVE")
            && audit_fix.contains("(3 agent(s) + PATH rg wired to zrg)")
            && audit_fix.contains("companion zf         : ACTIVE"),
        "expected ACTIVE companion status after --fix (ignoring =off agents), got:\n{audit_fix}"
    );

    //When `zenfindd` is offline while shims are wired, `--audit-agents` says `start zenfindd`
    //instead of misleadingly asking for `--fix`:
    let audit_zf_offline = String::from_utf8_lossy(
        &Command::new(&zgit)
            .env("PATH", &joined_path)
            .env("MOCK_ZF_MODE", "offline_wired")
            .env("ZGIT_GIT_BIN", stock_git)
            .env("ZGIT_INSTALL_DIR", &install_dir)
            .env("ZGIT_ZF_BIN", &mock_zf)
            .env("ZGIT_ZRG_BIN", base.join("nonexistent-zrg"))
            .arg("--audit-agents")
            .output()
            .unwrap()
            .stdout,
    )
    .into_owned();
    assert!(
        audit_zf_offline.contains("start zenfindd") && !audit_zf_offline.contains("--fix"),
        "expected 'start zenfindd' without '--fix' when shims are wired and daemon is offline, got:\n{audit_zf_offline}"
    );

    //`[BYPASSED]` with wired shims and `path=stock` (both without Claude Code `cursor=stock`
    //and with Claude already wired `claude=ok`) must NOT recommend `--fix`:
    for zrg_mode in ["stock_rg_no_claude", "claude_ok_stock_rg"] {
        let audit_bypassed = String::from_utf8_lossy(
            &Command::new(&zgit)
                .env("PATH", &joined_path)
                .env("MOCK_ZF_MODE", "bypassed_wired")
                .env("MOCK_ZRG_MODE", zrg_mode)
                .env("ZGIT_GIT_BIN", stock_git)
                .env("ZGIT_INSTALL_DIR", &install_dir)
                .env("ZGIT_ZF_BIN", &mock_zf)
                .env("ZGIT_ZRG_BIN", &mock_zrg)
                .arg("--audit-agents")
                .output()
                .unwrap()
                .stdout,
        )
        .into_owned();
        assert!(
            audit_bypassed.contains("prepend dir with rg -> zrg to PATH")
                && audit_bypassed.contains("shadowed find/fd in private agent bin dir")
                && !audit_bypassed.contains("--fix"),
            "expected non-fixable PATH/BYPASSED hints without '--fix' (mode={zrg_mode}), got:\n{audit_bypassed}"
        );
    }

    // 4.Timeout & SIGTERM process-group reaping on a wedged companion (`sleep 30`):
    let slow_zf = mock_bin.join("zf-slow");
    let sig_pid_file = base.join("zf-sig-sleep.pid");
    fs::write(
        &slow_zf,
        format!(
            "#!/bin/sh\n# ZFNIDX\nsleep 30 &\necho $! > '{}'\nwait\n",
            sig_pid_file.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&slow_zf, fs::Permissions::from_mode(0o755)).unwrap();

    //4a. `SIGTERM` sent to `zgit` during a companion call kills & reaps the companion group
    // and re-raises `SIGTERM`:
    let mut sig_child = Command::new(&zgit)
        .env("ZGIT_GIT_BIN", stock_git)
        .env("ZGIT_CACHE_DIR", &cache_comp)
        .env("ZGIT_ZF_BIN", &slow_zf)
        .env("ZGIT_NO_COMPANIONS", "0")
        .env("ZGIT_ZRG_BIN", base.join("nonexistent-zrg"))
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
    unsafe {
        libc::kill(sig_child.id() as libc::pid_t, libc::SIGTERM);
    }
    let sig_st = sig_child.wait().unwrap();
    {
        use std::os::unix::process::ExitStatusExt;
        assert!(
            sig_st.signal() == Some(libc::SIGTERM) || sig_st.code() == Some(143),
            "expected SIGTERM termination, got {sig_st:?}"
        );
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
    assert!(
        grandchild_dead,
        "companion grandchild sleep pid {sleep_pid} leaked after SIGTERM!"
    );
    let _ = fs::remove_file(&sig_pid_file);

    //4b. Timeout (`~2.5s`) also kills & reaps the companion group cleanly:
    let t0 = std::time::Instant::now();
    let warm_timeout = Command::new(&zgit)
        .env("ZGIT_GIT_BIN", stock_git)
        .env("ZGIT_CACHE_DIR", &cache_comp)
        .env("ZGIT_ZF_BIN", &slow_zf)
        .env("ZGIT_NO_COMPANIONS", "0")
        .env("ZGIT_ZRG_BIN", base.join("nonexistent-zrg"))
        .args(["--cache", "--warm", ws.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(warm_timeout.status.success());
    let elapsed_s = t0.elapsed().as_secs_f64();
    assert!(
        (2.0..10.0).contains(&elapsed_s),
        "expected ~2.5s companion timeout & reap, got {elapsed_s:.2}s"
    );

    // 5.Installed `~/.local/bin/zrg` end-to-end check (when present on host),
    // strictly isolated inside `real_zrg_cache`:
    let real_zrg_buf = env::var_os("HOME")
        .map(|h| PathBuf::from(h).join(".local/bin/zrg"))
        .unwrap_or_default();
    let real_zrg = real_zrg_buf.as_path();
    if real_zrg.is_file() {
        let real_zrg_cache = base.join("real-zrg-cache");
        fs::create_dir_all(&real_zrg_cache).unwrap();
        let rb = Command::new(&zgit)
            .current_dir(&deep_repo)
            .env("ZGIT_GIT_BIN", stock_git)
            .env("ZGIT_CACHE_DIR", &cache_comp)
            .env("ZRG_CACHE_DIR", &real_zrg_cache)
            .env("ZGIT_ZRG_BIN", real_zrg)
            .env("ZGIT_ZF_BIN", base.join("nonexistent-zf"))
            .arg("--rebuild-index")
            .output()
            .unwrap();
        assert!(rb.status.success());
        let rb_s = String::from_utf8_lossy(&rb.stdout);
        assert!(
            rb_s.contains("(+ ZenGrep .zidx warmed)"),
            "expected real zrg co-warm on --rebuild-index, got:\n{rb_s}"
        );
        let has_zidx = fs::read_dir(&real_zrg_cache)
            .unwrap()
            .flatten()
            .any(|e| e.path().extension().and_then(|x| x.to_str()) == Some("zidx"));
        assert!(
            has_zidx,
            "expected real .zidx file created in isolated ZRG_CACHE_DIR"
        );

        let real_doc = String::from_utf8_lossy(
            &Command::new(&zgit)
                .current_dir(&deep_repo)
                .env("ZGIT_GIT_BIN", stock_git)
                .env("ZGIT_CACHE_DIR", &cache_comp)
                .env("ZRG_CACHE_DIR", &real_zrg_cache)
                .env("ZGIT_ZRG_BIN", real_zrg)
                .env("ZGIT_ZF_BIN", base.join("nonexistent-zf"))
                .arg("--doctor")
                .output()
                .unwrap()
                .stdout,
        )
        .into_owned();
        assert!(
            real_doc.contains("INDEXED (1 files"),
            "expected real zrg INDEXED status in --doctor, got:\n{real_doc}"
        );
    }
}
