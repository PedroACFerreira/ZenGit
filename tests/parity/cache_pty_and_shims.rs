//! Cache integrity, interactive PTY/pager behaviour, wrapper loop prevention, and orphan reaping.

use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::Duration,
};

use super::harness::{TempRepo, find_ext, git_in, git_in_ok, stock_git, zgit_bin, zgit_in};

#[cfg(unix)]
fn compile_skipself_git(dir: &Path, pad_mb: usize) -> PathBuf {
    fs::create_dir_all(dir).unwrap();
    let skip_c = dir.join("skip.c");
    let skip_git = dir.join("git");
    let pad_decl = if pad_mb > 0 {
        format!("static volatile const char big_pad[{} * 1024 * 1024] = {{1}};\n", pad_mb)
    } else {
        String::new()
    };
    let pad_chk = if pad_mb > 0 { "if(!big_pad[0]) return 98; " } else { "" };
    fs::write(
        &skip_c,
        format!(
            "#include <stdio.h>\n#include <stdlib.h>\n#include <string.h>\n#include <sys/stat.h>\n#include <unistd.h>\n\
             #ifdef __APPLE__\n#include <mach-o/dyld.h>\n#include <stdint.h>\n#endif\n\
             {pad_decl}int main(int c, char **v){{\n\
               (void)c; {pad_chk}struct stat me;\n\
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
               for(char *tok = strtok(path, \":\"); tok; tok = strtok(NULL, \":\")){{\n\
                 char cand[1024]; snprintf(cand, sizeof(cand), \"%s/git\", tok);\n\
                 struct stat st; if(stat(cand, &st)==0 && !(st.st_dev==me.st_dev && st.st_ino==me.st_ino) && access(cand, X_OK)==0){{\n\
                   execv(cand, v);\n\
                 }}\n\
               }}\n\
               return 127;\n\
             }}\n"
        ),
    )
    .unwrap();
    assert!(
        Command::new("cc")
            .args(["-O2", skip_c.to_str().unwrap(), "-o", skip_git.to_str().unwrap()])
            .status()
            .unwrap()
            .success()
    );
    skip_git
}

#[test]
fn corrupt_cache_recovery_and_worktree_sidecars() {
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;

    let unborn = TempRepo::new("unborn");
    unborn.rebuild();
    unborn.write_file("hello.rs", b"pub fn unborn_first_commit_token() {}\n");
    unborn.commit_all("first commit after unborn rebuild");
    unborn.par(&["log", "--oneline", "-S", "unborn_first_commit_token"]);

    let outer = TempRepo::new("outer");
    outer.write_file("outer.txt", b"outer_repo_unique_needle\n");
    outer.commit_all("outer c1");
    let sub_non_repo = outer.root.join("a/b/c");
    fs::create_dir_all(&sub_non_repo).unwrap();
    let rel_q = ["-C", "../..", "log", "--oneline", "-S", "outer_repo_unique_needle"];
    let g_rel = git_in(&sub_non_repo, &rel_q, &[]);
    let z_rel = zgit_in(&sub_non_repo, &outer.cache, &rel_q, &[]);
    assert_eq!((g_rel.status.code(), g_rel.stdout), (z_rel.status.code(), z_rel.stdout));

    let ceil = outer.root.join("a").canonicalize().unwrap();
    let ceil_env = [("GIT_CEILING_DIRECTORIES", ceil.to_str().unwrap())];
    let ceil_q = ["log", "--oneline", "-S", "outer_repo_unique_needle"];
    assert_eq!(git_in(&sub_non_repo, &ceil_q, &ceil_env).status.code(), Some(128));
    assert_eq!(zgit_in(&sub_non_repo, &outer.cache, &ceil_q, &ceil_env).status.code(), Some(128));

    let r = TempRepo::new("matrix");
    r.write_file("doc.txt", b"header_stay\nl1\nl2\nl3\nmid_section\nl4\nl5\nl6\n");
    r.write_file("secret.enc", b"RAW_CIPHERTEXT_BLOB\n");
    r.write_file(".gitattributes", b"*.enc diff=enc\n");
    r.write_file(".mailmap", b"Mapped Author <mapped@zengit.dev> <test@zengit.dev>\n");
    r.commit_all("c1 base");
    r.git_ok(&["notes", "add", "-m", "NOTE_ONLY_MARKER_77"]);

    r.write_file("span.txt", b"hdr_tok\n\n\nbody_tok\ns1\ns2\ns3\ns4\n");
    r.commit_all("c2 span");

    r.write_file("doc_copy.txt", b"l1\nl2\nl3\nmid_section\nl4\nl5\nl6\n");
    r.write_file("span.txt", b"hdr_tok\nbody_tok\ns1\ns2\ns3\ns4_mod\n");
    r.commit_all("c3 unmodified copy source + span change");

    r.par(&["log", "--oneline", "-S", "mid_section"]);

    let inc_cfg = r.root.parent().unwrap().join("extra_inc.gitconfig");
    fs::write(&inc_cfg, b"[diff.enc]\n\ttextconv = printf 'DECRYPTED_SECRET_VIEW\\n'\n").unwrap();
    r.git_ok(&["config", "include.path", inc_cfg.to_str().unwrap()]);

    r.par_all(&[
        &["log", "--oneline", "-S", "DECRYPTED_SECRET_VIEW"],
        &["log", "--oneline", "--no-textconv", "-S", "DECRYPTED_SECRET_VIEW"],
        &["log", "--oneline", "-G", "mid_sectioz{,3}"],
        &["log", "--oneline", "-G", "midz{,3}"],
        &["log", "--oneline", "--pickaxe-regex", "-S", "hdr_tok\\s+body_tok"],
        &["log", "--diff-algorithm=bogus", "-S", "__absent_needle_999__"],
        &["log", "-n", "0", "--diff-algorithm=bogus", "-S", "mid_section"],
        &["log", "-G", "mid_section[unclosed"],
        &["log", "--oneline", "--grep=NOTE_ONLY_MARKER_77", "-S", "mid_section"],
        &["log", "--oneline", "--mailmap", "--author=Mapped Author", "-S", "mid_section"],
        &["log", "--oneline", "--simplify-by-decoration", "-S", "mid_section"],
        &["log", "--source", "--format=%+S %H", "-S", "mid_section"],
        &["-c", "diff.renames=copies", "log", "--oneline", "-C", "-S", "header_stay"],
        &["log", "--oneline", "-R", "-C", "-S", "header_stay"],
        &["log", "--oneline", "-S", "mid_section", "main"],
    ]);

    r.assert_env_parity(
        &["log", "--oneline", "-S", "header_stay", "-C"],
        &[
            ("GIT_CONFIG_COUNT", "1"),
            ("GIT_CONFIG_KEY_0", "diff.renames"),
            ("GIT_CONFIG_VALUE_0", "copies"),
        ],
    );

    r.write_file("HEAD", b"worktree file named HEAD\n");
    r.par(&["log", "--oneline", "-S", "mid_section", "HEAD"]);
    fs::remove_file(r.root.join("HEAD")).unwrap();

    let mut cat_child = Command::new(zgit_bin())
        .args(["cat-file", "--batch-check"])
        .current_dir(&r.root)
        .env("ZGIT_GIT_BIN", stock_git())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    cat_child.stdin.take().unwrap().write_all(b"HEAD\n").unwrap();
    let cat_out = cat_child.wait_with_output().unwrap();
    assert!(
        cat_out.status.success() && String::from_utf8_lossy(&cat_out.stdout).contains(" commit ")
    );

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

    let wrap_dir = r.root.parent().unwrap().join("wrap_bin");
    fs::create_dir_all(&wrap_dir).unwrap();
    let wrap_git = wrap_dir.join("git");
    fs::write(&wrap_git, format!("#!/bin/sh\nexec \"{}\" \"$@\"\n", zgit_bin().display())).unwrap();
    fs::set_permissions(&wrap_git, fs::Permissions::from_mode(0o755)).unwrap();
    r.git_ok(&["config", "alias.findmid", "log --oneline -S mid_section"]);
    let alias_out = super::harness::exec_output(
        Command::new(&wrap_git)
            .arg("findmid")
            .current_dir(&r.root)
            .env("PATH", format!("{}:/usr/bin:/bin", wrap_dir.display()))
            .env("ZGIT_CACHE_DIR", &r.cache)
            .env_remove("ZGIT_GIT_BIN"),
    );
    assert!(alias_out.status.success());
    assert_eq!(alias_out.stdout, r.git(&["log", "--oneline", "-S", "mid_section"]).stdout);

    let wt_dir = r.root.parent().unwrap().join("linked_wt");
    r.git_ok(&["worktree", "add", "-q", "-b", "wt-branch", wt_dir.to_str().unwrap()]);
    fs::write(wt_dir.join("wt_only.txt"), b"worktree_exclusive_token_88\n").unwrap();
    git_in_ok(&wt_dir, &["add", "-A"]);
    git_in_ok(&wt_dir, &["commit", "-q", "-m", "wt commit"]);

    for _ in 0..2 {
        assert_eq!(
            zgit_in(
                &wt_dir,
                &r.cache,
                &["log", "--oneline", "-S", "worktree_exclusive_token_88"],
                &[]
            )
            .stdout,
            git_in(&wt_dir, &["log", "--oneline", "-S", "worktree_exclusive_token_88"], &[]).stdout,
        );
        r.par(&["log", "--oneline", "-S", "worktree_exclusive_token_88"]);
    }

    if let Some(idx_p) = find_ext(&r.cache, "zgidx") {
        let mut raw = fs::read(&idx_p).unwrap();
        if raw.len() > 80 {
            raw[72] ^= 0xFF;
            fs::write(&idx_p, &raw).unwrap();
        }
    }
    r.par(&["log", "--oneline", "-S", "mid_section"]);
    if let Some(idx_p) = find_ext(&r.cache, "zgidx") {
        fs::write(idx_p, b"ZGITIDX1corrupt_short").unwrap();
    }
    r.par(&["log", "--oneline", "-S", "mid_section"]);

    let midx_repo = TempRepo::new("cg_midx");
    midx_repo.write_file("alpha.rs", b"pub fn cg_midx_probe_one() -> u32 { 1 }\n");
    midx_repo.commit_all("m1");
    midx_repo.write_file("beta.rs", b"pub fn cg_midx_probe_two() -> u32 { 2 }\n");
    midx_repo.commit_all("m2");
    midx_repo.git_ok(&["repack", "-adq"]);
    midx_repo.git_ok(&["commit-graph", "write", "--reachable", "--changed-paths"]);
    midx_repo.git_ok(&["multi-pack-index", "write"]);
    for ent in fs::read_dir(midx_repo.root.join(".git/objects/pack")).unwrap().flatten() {
        if ent.path().extension().and_then(|s| s.to_str()) == Some("idx") {
            fs::remove_file(ent.path()).unwrap();
        }
    }
    midx_repo.rebuild();
    assert!(midx_repo.zgit_stdout(&["--doctor"]).contains("0 saturated"));
    midx_repo.par(&["log", "--oneline", "-S", "cg_midx_probe_one"]);
    midx_repo.par(&["-c", "format.pretty=%S %h", "log", "-S", "cg_midx_probe_two"]);
}

#[test]
fn bloom_bitflip_notes_and_utf8_bom_config() {
    use std::os::unix::fs::PermissionsExt;

    let r = TempRepo::new("reg");
    r.write_file("f.txt", b"alpha_tok_0\nbeta_tok_0\n");
    r.commit_all("c1");
    r.git_ok(&["tag", "v1"]);
    r.git_ok(&["notes", "add", "-m", "NOTE_BODY_99"]);
    for i in 1..75 {
        r.write_file("f.txt", format!("alpha_tok_{i}\nshared_needle_tok\n").as_bytes());
        r.commit_all(&format!("c_{i}"));
    }

    r.par(&["log", "--oneline", "-S", "shared_needle_tok"]);

    if let Some(idx_p) = find_ext(&r.cache, "zgidx") {
        let mut raw = fs::read(&idx_p).unwrap();
        let last_idx = raw.len() - 4;
        raw[last_idx] ^= 0xFF;
        fs::write(&idx_p, &raw).unwrap();
    }
    assert!(r.zgit_stdout(&["--doctor"]).contains("not built or invalid"));
    r.par(&["log", "--oneline", "-S", "shared_needle_tok"]);

    r.par_all(&[
        &["log", "--pretty", "v1", "-S", "alpha_tok_0"],
        &["log", "--format", "-S", "alpha_tok_0"],
        &["log", "--color=always", "--author=ZenGit", "-S", "shared_needle_tok"],
        &["log", "--color=always", "--grep=c_1", "-S", "shared_needle_tok"],
        &["log", "--grep=NOTE_BODY_99", "--format=%h %N", "-S", "alpha_tok_0"],
        &["log", "-n", "1", "--oneline", "-S", "shared_needle_tok"],
    ]);

    let shim_dir = r.root.parent().unwrap().join("shim_bin");
    let wrap_dir = r.root.parent().unwrap().join("wrap_arg_bin");
    fs::create_dir_all(&shim_dir).unwrap();
    fs::create_dir_all(&wrap_dir).unwrap();
    std::os::unix::fs::symlink(zgit_bin(), shim_dir.join("git")).unwrap();
    let wrap_git = wrap_dir.join("git");
    fs::write(
        &wrap_git,
        format!("#!/bin/sh\nexec \"{}\" --no-pager \"$@\"\n", zgit_bin().display()),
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
    assert!(st_out.status.success());

    let bypass_out = Command::new(shim_dir.join("git"))
        .args(["rev-parse", "HEAD"])
        .current_dir(&r.root)
        .env("PATH", format!("{}:/usr/bin:/bin", shim_dir.display()))
        .env("ZGIT_BYPASS", "1")
        .env_remove("ZGIT_GIT_BIN")
        .output()
        .unwrap();
    assert!(bypass_out.status.success());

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
    let orig_cfg = fs::read(r_tc.root.join(".git/config")).unwrap();
    let mut bom_cfg = b"\xef\xbb\xbf".to_vec();
    bom_cfg.extend_from_slice(&orig_cfg);
    bom_cfg.extend_from_slice(
        format!("[diff \"tcprobe\"]\n\ttextconv = {}\n", tc_script.display()).as_bytes(),
    );
    fs::write(r_tc.root.join(".git/config"), bom_cfg).unwrap();

    let shim_path = format!("{}:/usr/bin:/bin", shim_dir.display());
    let g_tc = git_in(
        &r_tc.root,
        &["log", "--textconv", "-p", "--oneline", "-S", "CLEAN_INTERNAL_ENV"],
        &[("PATH", &shim_path)],
    );
    r_tc.rebuild();
    let z_tc = Command::new(zgit_bin())
        .args(["log", "--textconv", "-p", "--oneline", "-S", "CLEAN_INTERNAL_ENV"])
        .current_dir(&r_tc.root)
        .env("PATH", &shim_path)
        .env("ZGIT_CACHE_DIR", &r_tc.cache)
        .env_remove("ZGIT_GIT_BIN")
        .output()
        .unwrap();
    assert_eq!(g_tc.stdout, z_tc.stdout);
    assert!(!g_tc.stdout.is_empty());

    let r_cg = TempRepo::new("bad_cg");
    r_cg.write_file("a.txt", b"only_alpha_tok\n");
    r_cg.commit_all("a");
    r_cg.write_file("b.txt", b"only_beta_tok\n");
    r_cg.commit_all("b");
    r_cg.git_ok(&["commit-graph", "write", "--reachable"]);
    r_cg.rebuild();
    let cg_file = r_cg.root.join(".git/objects/info/commit-graph");
    fs::set_permissions(&cg_file, fs::Permissions::from_mode(0o644)).unwrap();
    let mut cg_bytes = fs::read(&cg_file).unwrap();
    let mid = cg_bytes.len() / 2;
    cg_bytes[mid] ^= 0x55;
    fs::write(&cg_file, &cg_bytes).unwrap();
    assert!(!r_cg.zgit(&["--rebuild-index"]).status.success());
    assert!(r_cg.zgit_stdout(&["--doctor"]).contains("CORRUPT"));
    fs::remove_file(&cg_file).unwrap();
    r_cg.par(&["log", "--oneline", "-S", "only_beta_tok"]);
    r_cg.git_ok(&["commit-graph", "write", "--reachable"]);
    r_cg.rebuild();
    r_cg.par(&["log", "--oneline", "-S", "only_beta_tok"]);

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
    assert_eq!(
        fs::read(&bg_out).unwrap().len(),
        r.git(&["log", "-p", "-S", "shared_needle_tok"]).stdout.len()
    );
}

#[test]
fn interactive_pty_pager_and_nested_wrappers() {
    use std::os::unix::fs::PermissionsExt;

    let r = TempRepo::new("conv_pty");
    for i in 0..45 {
        let tok = if i % 2 == 0 { "pty_needle_alpha" } else { "pty_needle_beta" };
        r.write_file("src/mod.rs", format!("fn {tok}() {{ let x = {i}; }}\n").as_bytes());
        r.write_file("src/other.rs", format!("pub const V: usize = {i};\n").as_bytes());
        r.commit_all(&format!("pty commit {i}"));
    }
    r.git_ok(&["notes", "add", "-m", "PTY_NOTE_TAG"]);
    r.git_ok(&["checkout", "-q", "-b", "side", "HEAD~2"]);
    r.write_file("side.txt", b"side_only_tok\n");
    r.commit_all("side c");
    r.git_ok(&["checkout", "-q", "main"]);
    r.git_ok(&["merge", "-q", "-s", "ours", "-m", "ours empty merge", "side"]);

    r.par(&["log", "--oneline", "-S", "pty_needle_alpha"]);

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
    os.execvpe(zgit, [zgit, "log", "--oneline", "-S", "pty_needle_alpha"], env)
os.close(slave)
buf = bytearray()
deadline = time.time() + 30.0
sent_q = False
def descendants(root_pid):
    out, q = [str(root_pid)], [str(root_pid)]
    while q:
        cur = q.pop()
        try:
            kids = open(f"/proc/{cur}/task/{cur}/children").read().split()
            out.extend(kids); q.extend(kids)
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
    if not sent_q and b"pty commit" in buf:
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
    assert!(pty_st.success(), "interactive PTY pager froze or failed: {pty_st:?}");

    for fp in ["format:%S %H", "format:%m %h", "format:%h %N", "format:%d %H"] {
        let kv = format!("format.pretty={fp}");
        for extra in [&[][..], &["--oneline"], &["--pretty=short"], &["--format=%H"]] {
            let mut argv = vec!["-c", &kv, "log"];
            argv.extend_from_slice(extra);
            argv.extend_from_slice(&["-S", "pty_needle_alpha"]);
            r.par(&argv);
        }
    }

    r.par_all(&[
        &["log", "--pretty", "--invert-grep", "--grep=PTY_NOTE_TAG", "-S", "pty_needle_alpha"],
        &["log", "--notes=other", "--invert-grep", "--grep=PTY_NOTE_TAG", "-S", "pty_needle_alpha"],
        &[
            "-c",
            "pretty.notesfmt=%H %N",
            "log",
            "--pretty=notesfmt",
            "--grep=PTY_NOTE_TAG",
            "-S",
            "pty_needle_alpha",
        ],
        &["log", "--sparse", "--full-diff", "-S", "pty_needle_alpha", "--", "src/mod.rs"],
        &["log", "-U", "HEAD~10", "--oneline", "-S", "pty_needle_alpha"],
        &["log", "--oneline", "-G", "foobar[z-a]"],
    ]);

    let rel_out = Command::new(zgit_bin())
        .args(["log", "--oneline", "-S", "pty_needle_alpha"])
        .current_dir(&r.root)
        .env("ZGIT_GIT_BIN", stock_git())
        .env_remove("ZGIT_CACHE_DIR")
        .env("XDG_CACHE_HOME", "rel_cache_pollution")
        .env("HOME", r.root.parent().unwrap())
        .output()
        .unwrap();
    assert!(rel_out.status.success() && !r.root.join("rel_cache_pollution").exists());

    let log_file = r.root.parent().unwrap().join("wrap_calls.log");
    let wrap_dir = r.root.parent().unwrap().join("audit_wrap");
    let shim_dir = r.root.parent().unwrap().join("zgit_shim");
    fs::create_dir_all(&wrap_dir).unwrap();
    fs::create_dir_all(&shim_dir).unwrap();
    std::os::unix::fs::symlink(zgit_bin(), shim_dir.join("git")).unwrap();
    let wrap_git = wrap_dir.join("git");
    fs::write(
        &wrap_git,
        format!("#!/bin/sh\necho call >> \"{}\"\nexec /usr/bin/git \"$@\"\n", log_file.display()),
    )
    .unwrap();
    fs::set_permissions(&wrap_git, fs::Permissions::from_mode(0o755)).unwrap();
    let nested_path = format!("{}:{}:/usr/bin:/bin", shim_dir.display(), wrap_dir.display());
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
    assert_eq!(fs::read_to_string(&log_file).unwrap_or_default().lines().count(), 2);

    let loop_dir = r.root.parent().unwrap().join("loop_wrap");
    fs::create_dir_all(&loop_dir).unwrap();
    let loop_git = loop_dir.join("git");
    fs::write(&loop_git, format!("#!/bin/sh\nexec \"{}/git\" \"$@\"\n", shim_dir.display()))
        .unwrap();
    fs::set_permissions(&loop_git, fs::Permissions::from_mode(0o755)).unwrap();
    let loop_out = Command::new(shim_dir.join("git"))
        .args(["rev-parse", "--short", "HEAD"])
        .current_dir(&r.root)
        .env("PATH", format!("{}:{}:/usr/bin:/bin", shim_dir.display(), loop_dir.display()))
        .env_remove("ZGIT_GIT_BIN")
        .output()
        .unwrap();
    assert!(loop_out.status.success());
}

#[cfg(unix)]
#[test]
fn split_commit_graph_permissions_and_systemd_parent() {
    use std::os::unix::fs::PermissionsExt;
    const EMPTY_TREE: &str = "4b825dc642cb6eb9a060e54bf8d69288fbee4904";

    let r = TempRepo::new("sf_rev");
    r.write_file("a.txt", b"alpha\n");
    r.commit_all("c1");
    r.par(&["diff", "--numstat", "HEAD", EMPTY_TREE]);
    r.write_file("b.txt", b"beta1\nbeta2\n");
    r.commit_all("c2");
    r.par(&["diff", "--numstat", "HEAD", EMPTY_TREE]);
    r.par(&["diff", "--numstat", EMPTY_TREE, "HEAD"]);
    r.write_file(".gitattributes", b"* binary\n");
    r.par(&["diff", "--numstat", EMPTY_TREE, "HEAD"]);
    fs::remove_file(r.root.join(".gitattributes")).unwrap();
    r.git_ok(&["config", "diff.noprefix", "true"]);
    r.par(&["diff", "--name-only", EMPTY_TREE, "HEAD"]);

    let (fork_wrap_dir, fork_shim_dir) =
        (r.root.parent().unwrap().join("fork_wrap"), r.root.parent().unwrap().join("fork_shim"));
    fs::create_dir_all(&fork_wrap_dir).unwrap();
    fs::create_dir_all(&fork_shim_dir).unwrap();
    std::os::unix::fs::symlink(zgit_bin(), fork_shim_dir.join("git")).unwrap();
    let plain_wrap = fork_wrap_dir.join("git");
    fs::write(
        &plain_wrap,
        "#!/bin/sh\nD=$((${D:-0}+1)); export D\n[ $D -gt 12 ] && exit 99\ngit \"$@\"\nexit $?\n",
    )
    .unwrap();
    fs::set_permissions(&plain_wrap, fs::Permissions::from_mode(0o755)).unwrap();
    let fork_out = Command::new(fork_shim_dir.join("git"))
        .args(["status"])
        .current_dir(&r.root)
        .env(
            "PATH",
            format!("{}:{}:/usr/bin:/bin", fork_shim_dir.display(), fork_wrap_dir.display()),
        )
        .env_remove("ZGIT_GIT_BIN")
        .output()
        .unwrap();
    assert!(fork_out.status.success());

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
                     ctypes.CDLL('libc.so.6').prctl(15, b'systemd\\x00', 0, 0, 0)\n\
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
        assert!(systemd_out.status.success(), "{}", String::from_utf8_lossy(&systemd_out.stderr));
    }

    let rm = TempRepo::new("merge_n");
    let mut fi = String::from(
        "commit refs/heads/master\nmark :1\ncommitter a <a@a> 1700000000 +0000\ndata 4\nroot\nM 100644 inline base\ndata 2\nx\n\n",
    );
    let (mut mark, mut main_m, mut ts) = (1usize, 1usize, 1_700_000_060u64);
    for i in 0..160 {
        let (m1, tb, m2, mm) = (mark + 1, mark + 2, mark + 3, mark + 4);
        mark = mm;
        let (d1, d2, d3) =
            (format!("timeout = {i}\n"), format!("timeout = t{i}\n"), format!("timeout = n{i}\n"));
        fi.push_str(&format!(
            "commit refs/heads/master\nmark :{m1}\ncommitter a <a@a> {} +0000\ndata 6\nmain_a\nfrom :{main_m}\nM 100644 inline m{i}\ndata {}\n{d1}\n\
             commit refs/heads/topic\nmark :{tb}\ncommitter a <a@a> {} +0000\ndata 5\ntopic\nfrom :{m1}\nM 100644 inline t{i}\ndata {}\n{d2}\n\
             commit refs/heads/master\nmark :{m2}\ncommitter a <a@a> {} +0000\ndata 6\nmain_b\nfrom :{m1}\nM 100644 inline n{i}\ndata {}\n{d3}\n\
             commit refs/heads/master\nmark :{mm}\ncommitter a <a@a> {} +0000\ndata 5\nmerge\nfrom :{m2}\nmerge :{tb}\nM 100644 inline t{i}\ndata {}\n{d2}\n",
            ts + 60, d1.len(), ts + 120, d2.len(), ts + 180, d3.len(), ts + 240, d2.len(),
        ));
        ts += 240;
        main_m = mm;
    }
    rm.fast_import(fi.as_bytes());
    rm.git_ok(&["checkout", "-f", "master"]);
    rm.par(&["log", "--oneline", "-S", "warm_absent_zzz"]);
    rm.par(&["log", "--oneline", "-m", "-n", "15", "-S", "time"]);
    rm.par(&["log", "--oneline", "-m", "--no-diff-merges", "-S", "time", "--", "t10"]);

    let mut saw_idx = false;
    for ent in fs::read_dir(&rm.cache).unwrap().flatten() {
        let meta = ent.metadata().unwrap();
        if !meta.is_dir() {
            assert_eq!(meta.permissions().mode() & 0o777, 0o600);
            saw_idx |= ent.path().extension().and_then(|s| s.to_str()) == Some("zgidx");
        }
    }
    assert!(saw_idx);

    let rs = TempRepo::new("split_cg");
    rs.write_file("f.txt", b"layer_one_needle\n");
    rs.commit_all("l1");
    rs.git_ok(&["commit-graph", "write", "--reachable", "--split", "--changed-paths"]);
    rs.write_file("f.txt", b"layer_two_needle\n");
    rs.commit_all("l2");
    rs.git_ok(&["commit-graph", "write", "--reachable", "--split=no-merge", "--changed-paths"]);
    assert!(rs.zgit_stdout(&["--doctor"]).contains("valid split chain (2 layers"));
    rs.assert_route(&["log", "--oneline", "-S", "layer_two_needle"], "PASS [guarded-passthrough");
}

#[cfg(unix)]
#[test]
fn gitattributes_warnings_singleflight_and_midx_v2() {
    use std::os::unix::fs::PermissionsExt;
    const EMPTY_TREE: &str = "4b825dc642cb6eb9a060e54bf8d69288fbee4904";

    let rn = TempRepo::new("ncap_parity");
    let mut fi = String::with_capacity(128 * 1024);
    for i in 1..=650usize {
        let payload = if i % 3 != 0 {
            format!("target_band_marker = {i}\nfiller_{i}\n")
        } else {
            format!("other_line = {i}\n")
        };
        fi.push_str(&format!(
            "commit refs/heads/master\nmark :{i}\ncommitter a <a@a> {} +0000\ndata 6\nc{i:04}\n{}M 100644 inline f.txt\ndata {}\n{payload}\n",
            1_700_000_000u64 + (i as u64) * 60,
            if i > 1 { format!("from :{}\n", i - 1) } else { String::new() },
            payload.len()
        ));
    }
    rn.fast_import(fi.as_bytes());
    rn.git_ok(&["checkout", "-f", "master"]);
    rn.par(&["log", "--oneline", "-S", "warm_absent_zzz"]);
    for n in ["48", "64", "96", "128"] {
        rn.par(&["log", "--oneline", "-n", n, "-S", "target_band_marker"]);
        rn.par(&["log", "--format=%H", "-n", n, "-G", "target_band_marker"]);
    }
    rn.par(&["log", "-p", "-n", "64", "-S", "target_band_marker"]);
    rn.par(&["log", "--oneline", "-n", "3000000000", "-S", "target_band_marker"]);

    rn.write_file(".gitattributes", b"!*badpat text\n");
    rn.par(&["log", "--oneline", "-S", "target_band_marker"]);
    rn.par(&["log", "-p", "-n", "80", "-S", "target_band_marker"]);
    fs::remove_file(rn.root.join(".gitattributes")).unwrap();

    let cfg_path = rn.root.join(".git/config");
    let mut cfg_txt = fs::read_to_string(&cfg_path).unwrap();
    cfg_txt.push_str("\n[user]\n\tname = foo\\\\\n[format]\n\tpretty = %m%h %s\n");
    fs::write(&cfg_path, cfg_txt).unwrap();
    rn.par(&["log", "-S", "target_band_marker"]);

    let rsf = TempRepo::new("sf_start_after_arrival");
    rsf.write_file("sub/data.txt", b"line1\n");
    rsf.commit_all("init");
    rsf.git_ok(&["config", "filter.slowf.clean", "sleep 0.6; cat"]);
    rsf.write_file(".gitattributes", b"slow.trig filter=slowf\n");
    rsf.write_file("slow.trig", b"x\n");
    let (root_c, cache_c) = (rsf.root.clone(), rsf.cache.clone());
    let leader = std::thread::spawn(move || {
        zgit_in(&root_c, &cache_c, &["diff", "--numstat", EMPTY_TREE], &[])
    });
    std::thread::sleep(Duration::from_millis(150));
    rsf.write_file("sub/data.txt", b"line1\nline2\nline3\nline4\n");
    rsf.write_file("sub/.gitattributes", b"data.txt binary\n");
    let follower = rsf.zgit(&["diff", "--numstat", EMPTY_TREE]);
    let expected_now = rsf.git(&["diff", "--numstat", EMPTY_TREE]);
    let _ = leader.join().unwrap();
    assert_eq!(follower.stdout, expected_now.stdout);

    let (copy_a, copy_b, env_i_dir) = (
        rsf.root.parent().unwrap().join("copy_a"),
        rsf.root.parent().unwrap().join("copy_b"),
        rsf.root.parent().unwrap().join("env_i_wrap"),
    );
    for d in [&copy_a, &copy_b, &env_i_dir] {
        fs::create_dir_all(d).unwrap();
    }
    std::os::unix::fs::symlink(zgit_bin(), copy_a.join("git")).unwrap();
    let mut padded = fs::read(zgit_bin()).unwrap();
    padded.resize(padded.len() + 3 * 1024 * 1024, 0);
    let padded_git = copy_b.join("git");
    fs::write(&padded_git, padded).unwrap();
    fs::set_permissions(&padded_git, fs::Permissions::from_mode(0o755)).unwrap();
    let two_out = Command::new(copy_a.join("git"))
        .args(["--version"])
        .current_dir(&rsf.root)
        .env("PATH", format!("{}:{}:/usr/bin:/bin", copy_a.display(), copy_b.display()))
        .env_remove("ZGIT_GIT_BIN")
        .output()
        .unwrap();
    assert!(two_out.status.success());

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
    let env_i_out = Command::new(copy_a.join("git"))
        .args(["rev-parse", "--short", "HEAD"])
        .current_dir(&rsf.root)
        .env("PATH", format!("{}:{}:/usr/bin:/bin", copy_a.display(), env_i_dir.display()))
        .env_remove("ZGIT_GIT_BIN")
        .output()
        .unwrap();
    assert!(env_i_out.status.success());

    let rmidx = TempRepo::new("midx_v2");
    for i in 0..3 {
        rmidx.write_file(&format!("m{i}.txt"), format!("midx_v2_tok_{i}\n").as_bytes());
        rmidx.commit_all(&format!("m{i}"));
        rmidx.git_ok(&["repack", "-d", "-q"]);
    }
    rmidx.git_ok(&["-c", "midx.version=2", "multi-pack-index", "write"]);
    fs::set_permissions(&rmidx.cache, fs::Permissions::from_mode(0o755)).unwrap();
    rmidx.rebuild();
    assert_eq!(fs::metadata(&rmidx.cache).unwrap().permissions().mode() & 0o777, 0o700);
    assert!(rmidx.zgit_stdout(&["--doctor"]).contains("valid multi-pack-index"));
    rmidx.par(&["log", "--oneline", "-S", "midx_v2_tok_1"]);
    assert_eq!(
        rmidx.zgit(&["-C", rmidx.root.to_str().unwrap(), "--doctor", "extra"]).status.code(),
        Some(2)
    );
}

#[cfg(unix)]
#[test]
fn padded_shim_startup_and_launcher_trampolines() {
    use std::os::unix::fs::PermissionsExt;
    use std::time::Instant;

    let r = TempRepo::new("padded_trampolines");
    let mut fi = String::from(
        "commit refs/heads/master\nmark :1\ncommitter a <a@a> 1700000000 +0000\ndata 4\nroot\nM 100644 inline f.txt\ndata 5\ninit\n\n",
    );
    for i in 2..=60 {
        let (msg, body) = (format!("c{i}\n"), format!("line_{i}\n"));
        fi.push_str(&format!(
            "commit refs/heads/master\nmark :{i}\ncommitter a <a@a> {} +0000\ndata {}\n{msg}from :{}\nM 100644 inline f.txt\ndata {}\n{body}\n",
            1_700_000_000 + i * 60, msg.len(), i - 1, body.len()
        ));
    }
    r.fast_import(fi.as_bytes());
    r.git_ok(&["checkout", "-f", "master"]);

    let real_git_path = stock_git();
    let pad_dir = r.root.parent().unwrap().join("padded_real_git");
    fs::create_dir_all(&pad_dir).unwrap();
    let pad_git = pad_dir.join("git");
    #[cfg(not(target_os = "macos"))]
    {
        fs::copy(&real_git_path, &pad_git).unwrap();
        let f = fs::OpenOptions::new().append(true).open(&pad_git).unwrap();
        let len = f.metadata().unwrap().len();
        f.set_len(len + 256 * 1024 * 1024).unwrap();
        fs::set_permissions(&pad_git, fs::Permissions::from_mode(0o755)).unwrap();
    }
    #[cfg(target_os = "macos")]
    {
        let pad_c = pad_dir.join("pad.c");
        fs::write(
            &pad_c,
            format!(
                "#include <unistd.h>\nstatic volatile const char big_pad[32 * 1024 * 1024] = {{1}};\n\
                 int main(int c, char **v){{ (void)c; if(!big_pad[0]) return 99; execv({:?}, v); return 127; }}\n",
                real_git_path.display().to_string()
            ),
        )
        .unwrap();
        assert!(
            Command::new("cc")
                .args(["-O1", pad_c.to_str().unwrap(), "-o", pad_git.to_str().unwrap()])
                .status()
                .unwrap()
                .success()
        );
    }
    let _ = zgit_in(
        &r.root,
        &r.cache,
        &["rev-parse", "HEAD"],
        &[("ZGIT_GIT_BIN", pad_git.to_str().unwrap())],
    );
    let (mut padded, mut plain) = (Vec::new(), Vec::new());
    for _ in 0..15 {
        for (bin, samples) in
            [(pad_git.as_path(), &mut padded), (real_git_path.as_path(), &mut plain)]
        {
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
    assert!(padded[7] < plain[7] * 2.0 + 1.0, "padded={:.2}ms plain={:.2}ms", padded[7], plain[7]);

    let tool_sh = r.root.parent().unwrap().join("tool_arg.sh");
    fs::write(
        &tool_sh,
        format!("#!/bin/sh\n\"{}\" rev-parse --is-inside-work-tree\n", zgit_bin().display()),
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
    assert!(arg_out.status.success() && String::from_utf8_lossy(&arg_out.stdout).trim() == "true");

    if Command::new("cc").arg("--version").output().is_ok_and(|o| o.status.success()) {
        let stub_dir = r.root.parent().unwrap().join("c_launcher");
        fs::create_dir_all(&stub_dir).unwrap();
        let (stub_c, stub_git) = (stub_dir.join("stub.c"), stub_dir.join("git"));
        fs::write(
            &stub_c,
            format!("#include <unistd.h>\nint main(int c, char **v){{ (void)c; execv({:?}, v); return 127; }}\n", real_git_path.display().to_string()),
        )
        .unwrap();
        assert!(
            Command::new("cc")
                .args(["-O2", stub_c.to_str().unwrap(), "-o", stub_git.to_str().unwrap()])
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
        assert!(
            ver_out.status.success()
                && String::from_utf8_lossy(&ver_out.stdout).contains("accelerated-log")
        );
    }

    let shim_dir = r.root.parent().unwrap().join("script_shim");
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
    assert!(zb_out.status.success());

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
                     ctypes.CDLL('libc.so.6').prctl(15, b'systemd\\x00', 0, 0, 0)\n\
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
        assert!(full_systemd.status.success(), "{}", String::from_utf8_lossy(&full_systemd.stderr));
    }

    r.rebuild();
    let zgidx = find_ext(&r.cache, "zgidx").unwrap();
    for heal_cmd in [&["log", "--oneline", "-S", "line_10"][..], &["--doctor"]] {
        fs::set_permissions(&r.cache, fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(&zgidx, fs::Permissions::from_mode(0o644)).unwrap();
        r.zgit_ok(heal_cmd);
        assert_eq!(fs::metadata(&r.cache).unwrap().permissions().mode() & 0o777, 0o700);
        assert_eq!(fs::metadata(&zgidx).unwrap().permissions().mode() & 0o777, 0o600);
    }
}

#[cfg(unix)]
#[test]
fn orphan_reaping_rename_warnings_and_ramdisk_guard() {
    use std::os::unix::fs::PermissionsExt;

    let r = TempRepo::new("orphan_and_renwarn");
    r.write_file("a.txt", b"init\n");
    r.commit_all("init");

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
assert dead, f'reparented orphan pid={{pid2}} hung past {{time.monotonic()-t0:.2f}}s'
"#,
                flood_git.display().to_string(),
                r.root.display().to_string(),
                zgit_bin().display().to_string(),
                zgit_bin().display().to_string(),
            ),
        ])
        .output()
        .unwrap();
    assert!(orphan_reap.status.success(), "{}", String::from_utf8_lossy(&orphan_reap.stderr));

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
                "import subprocess, os, time\n\
                 env = dict(os.environ, ZGIT_GIT_BIN={:?}, ZGIT_ORPHAN_STALL_SECS='1')\n\
                 p = subprocess.Popen([{:?}, 'status'], cwd={:?}, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True)\n\
                 time.sleep(1.8)\n\
                 out, err = p.communicate(timeout=5)\n\
                 assert p.returncode == 0 and b'IMPOSTOR_ALIVE_OK' in out, (p.returncode, len(out), err)\n",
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
        "{}",
        String::from_utf8_lossy(&impostor_parent.stderr)
    );

    if Command::new("cc").arg("--version").output().is_ok_and(|o| o.status.success()) {
        let parent = r.root.parent().unwrap();
        let (zshim, skip_dir, tramp_dir) =
            (parent.join("zshim"), parent.join("skipself_dir"), parent.join("tramp_dir"));
        fs::create_dir_all(&zshim).unwrap();
        fs::create_dir_all(&tramp_dir).unwrap();
        std::os::unix::fs::symlink(zgit_bin(), zshim.join("git")).unwrap();
        let skip_git = compile_skipself_git(&skip_dir, 0);

        let (tramp_c, tramp_git) = (tramp_dir.join("tramp.c"), tramp_dir.join("git"));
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
                .args(["-O2", tramp_c.to_str().unwrap(), "-o", tramp_git.to_str().unwrap()])
                .status()
                .unwrap()
                .success()
        );

        let zshim_git = zshim.join("git");
        let cases = [
            (&zshim_git, format!("{}:{}:/usr/bin:/bin", zshim.display(), skip_dir.display()), None),
            (&skip_git, format!("{}:{}:/usr/bin:/bin", skip_dir.display(), zshim.display()), None),
            (&zshim_git, format!("{}:/usr/bin:/bin", zshim.display()), Some(tramp_git.as_path())),
            (
                &zshim_git,
                format!("{}:{}:/usr/bin:/bin", zshim.display(), tramp_dir.display()),
                None,
            ),
        ];
        for (bin, path_val, git_bin_override) in cases {
            let mut cmd = Command::new(bin);
            cmd.args(["rev-parse", "HEAD"]).current_dir(&r.root).env("PATH", &path_val);
            if let Some(gb) = git_bin_override {
                cmd.env("ZGIT_GIT_BIN", gb);
            } else {
                cmd.env_remove("ZGIT_GIT_BIN");
            }
            let out = cmd.output().unwrap();
            assert!(out.status.success(), "launcher row failed for {path_val}: {out:?}");
        }
    }

    // Git 2.42+ `exhaustive rename detection` warning stays on `accelerated-log (parallel-render)` and matches `at least <MAX>`.
    let rw = TempRepo::new("renwarn");
    let mut fi = String::from(
        "commit refs/heads/main\nmark :1\ncommitter a <a@a> 1700000000 +0000\ndata 4\nroot\n",
    );
    for k in 0..30 {
        let d = format!("NeedleRenHit init_{k}\n");
        fi.push_str(&format!("M 100644 inline a{k}.txt\ndata {}\n{d}", d.len()));
    }
    fi.push('\n');
    let mut mark = 2usize;
    fi.push_str(&format!("commit refs/heads/main\nmark :{mark}\ncommitter a <a@a> 1700000060 +0000\ndata 6\nren30\nfrom :1\n"));
    for k in 0..30 {
        let d = format!("NeedleRenHit mod30_{k}\n");
        fi.push_str(&format!("D a{k}.txt\nM 100644 inline b{k}.txt\ndata {}\n{d}", d.len()));
    }
    fi.push('\n');
    for i in 0..600 {
        let prev = mark;
        mark += 1;
        let (msg, d) = (format!("c{i}\n"), format!("NeedleRenHit filler_{i}\n"));
        fi.push_str(&format!(
            "commit refs/heads/main\nmark :{mark}\ncommitter a <a@a> {} +0000\ndata {}\n{msg}from :{prev}\nM 100644 inline fill.txt\ndata {}\n{d}\n",
            1_700_000_120 + i * 60, msg.len(), d.len()
        ));
    }
    let prev = mark;
    mark += 1;
    fi.push_str(&format!("commit refs/heads/main\nmark :{mark}\ncommitter a <a@a> 1700090000 +0000\ndata 5\nren8\nfrom :{prev}\n"));
    for k in 0..8 {
        let d = format!("NeedleRenHit mod8_{k}\n");
        fi.push_str(&format!("D b{k}.txt\nM 100644 inline z{k}.txt\ndata {}\n{d}", d.len()));
    }
    fi.push('\n');

    rw.fast_import(fi.as_bytes());
    rw.git_ok(&["checkout", "-f", "main"]);
    rw.git_ok(&["config", "diff.renameLimit", "1"]);
    rw.rebuild();
    rw.assert_route(&["log", "--stat", "-S", "NeedleRenHit"], "accelerated-log (parallel-render)");

    let notes = rw.cache.join("notes.tmp.txt");
    fs::write(&notes, b"keep me").unwrap();
    let old = std::time::SystemTime::now() - Duration::from_secs(7200);
    fs::File::options().write(true).open(&notes).unwrap().set_modified(old).unwrap();
    rw.rebuild();
    assert!(notes.exists());

    let shm_doc = Command::new(zgit_bin())
        .args(["--doctor"])
        .current_dir(&rw.root)
        .env("ZGIT_CACHE_DIR", "/dev/shm/zgit_forbid_test")
        .output()
        .unwrap();
    assert!(!String::from_utf8_lossy(&shm_doc.stdout).contains("/dev/shm/zgit_forbid_test"));
}

#[cfg(unix)]
#[test]
fn large_launcher_loop_custom_git_prefix_and_pid_ns() {
    use std::os::unix::fs::PermissionsExt;

    let r = TempRepo::new("large_launcher_ns");
    r.write_file("a.txt", b"hello\n");
    r.commit_all("init");

    if Command::new("cc").arg("--version").output().is_ok_and(|o| o.status.success()) {
        let parent = r.root.parent().unwrap();
        let (zshim, big_skip, nix_dir) =
            (parent.join("big_zshim"), parent.join("big_skip"), parent.join("nix_git_dir"));
        fs::create_dir_all(&zshim).unwrap();
        fs::create_dir_all(&nix_dir).unwrap();
        std::os::unix::fs::symlink(zgit_bin(), zshim.join("git")).unwrap();
        let _ = compile_skipself_git(&big_skip, 2);

        let o_big = Command::new(zshim.join("git"))
            .args(["rev-parse", "HEAD"])
            .current_dir(&r.root)
            .env("PATH", format!("{}:{}:/usr/bin:/bin", zshim.display(), big_skip.display()))
            .env_remove("ZGIT_GIT_BIN")
            .output()
            .unwrap();
        assert!(o_big.status.success(), "2 MiB compiled skipself looped: {o_big:?}");

        let (nix_log, nix_c, nix_git, nix_git_tmp) = (
            parent.join("nix_git.log"),
            nix_dir.join("nix_git.c"),
            nix_dir.join("git"),
            nix_dir.join("git.tmp"),
        );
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
                stock_git().display().to_string()
            ),
        )
        .unwrap();
        assert!(
            Command::new("cc")
                .args(["-O2", nix_c.to_str().unwrap(), "-o", nix_git_tmp.to_str().unwrap()])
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
        assert!(o_nix.status.success());
        assert_eq!(fs::read_to_string(&nix_log).unwrap_or_default().lines().count(), 2);
    }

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
                    "import subprocess, os, time\n\
                     env = dict(os.environ, ZGIT_GIT_BIN={:?}, ZGIT_ORPHAN_STALL_SECS='1')\n\
                     p = subprocess.Popen([{:?}, 'status'], cwd={:?}, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)\n\
                     time.sleep(1.8)\n\
                     out, err = p.communicate(timeout=5)\n\
                     assert p.returncode == 0 and b'CONTAINER_FULL_OK' in out, (p.returncode, len(out), err)\n",
                    ctr_git.display().to_string(),
                    zgit_bin().display().to_string(),
                    r.root.display().to_string(),
                ),
            ])
            .output()
            .unwrap();
        assert!(ctr_out.status.success(), "{}", String::from_utf8_lossy(&ctr_out.stderr));
    }
}

#[test]
fn interactive_pty_zero_hit_fast_path() {
    let r = TempRepo::new("pty_zero_hit_fast");
    r.write_file("a.rs", b"pub fn alpha_one() {}\n");
    r.commit_all("c1");
    r.write_file("a.rs", b"pub fn alpha_two() {}\n");
    r.commit_all("c2");
    r.par(&["log", "--oneline", "-S", "zzz_never_present_404"]);

    #[cfg(unix)]
    if Command::new("python3").arg("-c").arg("import pty").status().is_ok_and(|s| s.success()) {
        let py = r#"
import fcntl, os, pty, select, sys, termios
zgit, git_bin, repo, cache = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]

def run_pty(bin_path, args, extra_env):
    m, s = pty.openpty()
    fcntl.ioctl(s, termios.TIOCSWINSZ, b"\x18\x00\x50\x00\x00\x00\x00\x00")
    pid = os.fork()
    if pid == 0:
        os.setsid(); os.close(m)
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
        assert!(st.status.success(), "{}", String::from_utf8_lossy(&st.stderr));
    }
}
