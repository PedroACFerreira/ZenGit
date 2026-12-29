//! Core adversarial parity, self-repository sweep, singleflight linearizability, and randomized fuzzing.

use std::{
    env, fs,
    path::PathBuf,
    process::{Command, Stdio},
    sync::{
        Arc, Barrier,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use super::harness::{TempRepo, find_ext, scratch_dir, stock_git, zgit_bin};

#[test]
fn adversarial_edge_cases_match_stock_git_byte_for_byte() {
    let r = TempRepo::new("adversarial");

    r.write_file(
        "src/lib.rs",
        b"header_secret_alpha\nh2\nh3\nh4\nalpha_line\nDELETE_ME_MIDDLE\nbeta_line\nt1\nt2\nt3\n",
    );
    r.write_file("assets/blob.bin", b"\x00\x01BIN_MAGIC_TOKEN\x00\xff\n");
    r.commit_all("c1: initial files");

    r.write_file(
        "src/lib.rs",
        b"header_secret_alpha\nh2\nh3\nh4\nalpha_line\nbeta_line\nt1\nt2\nt3\n",
    );
    r.commit_all("c2: delete middle line");

    r.git_ok(&["mv", "src/lib.rs", "src/engine.rs"]);
    r.commit_all("c3: pure rename");

    r.write_file(
        "src/engine.rs",
        b"header_secret_alpha\nh2\nh3\nh4\nalpha_line\nbeta_line\nt1\nt2\nt3_modified\n",
    );
    r.write_file("src/copied.rs", b"h2\nh3\nh4\nalpha_line\nbeta_line\nt1\nt2\nt3\n");
    r.commit_all("c4: copy with header removed");

    r.git_ok(&[
        "update-index",
        "--add",
        "--cacheinfo",
        "160000,1111111111111111111111111111111111111111,vendor/submod",
    ]);
    r.git_ok(&["commit", "-q", "-m", "c5: add gitlink"]);

    r.write_file("src/unicode.txt", "turkish yazı and archaic maſs\n".as_bytes());
    r.commit_all("c6: unicode icase targets");

    r.git_ok(&["checkout", "-q", "-b", "feat"]);
    r.write_file("src/feat.rs", b"pub fn branch_only_feature() {}\n");
    r.commit_all("c7: feature branch commit");

    r.git_ok(&["checkout", "-q", "main"]);
    r.write_file("src/main_side.rs", b"pub fn head_sentinel_token() {}\n");
    r.commit_all("c8: main side commit");
    r.git_ok(&["merge", "-q", "--no-ff", "feat", "-m", "c9: merge feat"]);

    r.git_ok(&["gc", "-q"]);
    r.par(&["log", "--oneline", "-S", "alpha_line"]);

    r.write_file("src/loose.rs", b"pub fn fresh_loose_commit_symbol() {}\n");
    r.commit_all("c10: loose commit after index build");

    r.par_all(&[
        &["log", "--oneline", "-S", "__definitely_absent_needle_xyz__"],
        &["log", "--oneline", "-S", "head_sentinel_token"],
        &["log", "--oneline", "-S", "fresh_loose_commit_symbol"],
        &["log", "--oneline", "-S", "alpha_line\nbeta_line"],
        &["log", "--oneline", "-S", "h4\nalpha_line\nbeta_line\nt1"],
        &["log", "--oneline", "-S", "header_secret_alpha"],
        &["-c", "diff.renames=copies", "log", "--oneline", "-S", "header_secret_alpha"],
        &["log", "--oneline", "-C", "-S", "header_secret_alpha"],
        &["log", "--oneline", "--find-copies-harder", "-S", "header_secret_alpha"],
        &["log", "--oneline", "-S", "BIN_MAGIC_TOKEN"],
        &["log", "--oneline", "-G", "BIN_MAGIC_TOKEN"],
        &["log", "--oneline", "-a", "-G", "BIN_MAGIC_TOKEN"],
        &["log", "--oneline", "-S", "Subproject commit"],
        &["log", "--oneline", "-S", "1111111111111111111111111111111111111111"],
        &["log", "--oneline", "-G", "Subproject commit 111111"],
        &["log", "--oneline", "-i", "-G", "yazi"],
        &["log", "--oneline", "-i", "-G", "mass"],
        &["log", "--oneline", "-S", "branch_only_feature"],
        &["log", "--oneline", "--first-parent", "-S", "branch_only_feature"],
        &["log", "--oneline", "-m", "-S", "branch_only_feature"],
        &["log", "--oneline", "-n", "1", "-S", "alpha_line"],
        &["log", "--oneline", "--skip=1", "-S", "alpha_line"],
        &["log", "--oneline", "--reverse", "-S", "alpha_line"],
        &["log", "--oneline", "--reverse", "-n", "2", "-S", "alpha_line"],
        &["log", "--oneline", "--reverse", "-n", "5", "-S", "alpha_line"],
        &["log", "-p", "-S", "DELETE_ME_MIDDLE"],
        &["log", "--stat", "--pickaxe-all", "-S", "DELETE_ME_MIDDLE"],
        &["log", "--oneline", "--full-diff", "-S", "BIN_MAGIC_TOKEN", "--", "src/"],
        &["log", "-z", "--oneline", "-G", "alpha_line|branch_only"],
        &["log", "--oneline", "-S", "h2"],
        &["log", "--oneline", "-G", "[unclosed_bracket"],
        &["log", "--oneline", "-G", "alpha", "--pickaxe-regex"],
    ]);

    for entry in fs::read_dir(r.root.join(".git")).unwrap() {
        let s = entry.unwrap().file_name().to_string_lossy().into_owned();
        assert!(!s.contains("zgit") && !s.contains("zgidx"), "unexpected file in .git: {s}");
    }
}

#[test]
fn self_repo_differential_parity_sweep() {
    let target_repo = env::var_os("ZGIT_REAL_REPO_SWEEP")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")));
    if !target_repo.join(".git").exists() {
        return;
    }
    let cache = scratch_dir("self-repo-sweep-cache");
    let git_bin = stock_git();

    for q in [
        &["log", "--oneline", "-S", "MappedIndex"][..],
        &["log", "-p", "-n", "3", "-S", "MappedIndex"],
        &["log", "--stat", "-G", "fn execute_accelerated_log"],
        &["log", "--oneline", "-i", "-S", "mappedindex"],
        &["log", "--oneline", "--skip=1", "-n", "4", "-S", "MappedIndex"],
        &["log", "--oneline", "--reverse", "-n", "50", "-S", "pub fn"],
        &["log", "--oneline", "--first-parent", "-S", "ZGITIDX1"],
        &["log", "--oneline", "-S", "nonexistent_symbol_zz99"],
        &["log", "--oneline", "-G", "MappedIndex|execute_accelerated_log", "--", "src/"],
    ] {
        let g = Command::new(&git_bin)
            .args(q)
            .current_dir(&target_repo)
            .env("GIT_PAGER", "cat")
            .output()
            .unwrap();
        let z = Command::new(zgit_bin())
            .args(q)
            .current_dir(&target_repo)
            .env("ZGIT_GIT_BIN", &git_bin)
            .env("ZGIT_CACHE_DIR", &cache)
            .env_remove("ZGIT_DEPTH")
            .env("GIT_PAGER", "cat")
            .output()
            .unwrap();
        assert_eq!(g.status.code(), z.status.code(), "exit mismatch on {q:?}");
        assert_eq!(g.stdout, z.stdout, "stdout mismatch on {q:?}");
    }
    let _ = fs::remove_dir_all(&cache);
}

#[test]
fn sigpipe_and_linearizable_singleflight_work() {
    let r = TempRepo::new("guard");
    for idx in 0..10 {
        r.write_file(&format!("f{idx}.txt"), format!("line {idx}\npayload\n").as_bytes());
        r.commit_all(&format!("commit {idx}"));
    }

    let mut child = Command::new(zgit_bin())
        .args(["log", "-p"])
        .current_dir(&r.root)
        .env("ZGIT_GIT_BIN", stock_git())
        .env("ZGIT_CACHE_DIR", &r.cache)
        .env_remove("ZGIT_DEPTH")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    drop(child.stdout.take());
    let out = child.wait_with_output().unwrap();
    let stderr_str = String::from_utf8_lossy(&out.stderr);
    assert!(!stderr_str.contains("Broken pipe"), "unexpected Broken pipe on stderr: {stderr_str}");

    const EMPTY_TREE: &str = "4b825dc642cb6eb9a060e54bf8d69288fbee4904";
    r.write_file("f0.txt", b"dirty line 1\ndirty line 2\ndirty line 3\n");
    let expected = r.git(&["diff", "--numstat", EMPTY_TREE]);
    assert!(expected.status.success());

    let n_threads = 24usize;
    let barrier = Arc::new(Barrier::new(n_threads));
    let ok_count = Arc::new(AtomicUsize::new(0));
    let handles: Vec<_> = (0..n_threads)
        .map(|_| {
            let (b, ok) = (Arc::clone(&barrier), Arc::clone(&ok_count));
            let (root, cache, exp_stdout) =
                (r.root.clone(), r.cache.clone(), expected.stdout.clone());
            std::thread::spawn(move || {
                b.wait();
                let z = Command::new(zgit_bin())
                    .args(["diff", "--numstat", EMPTY_TREE])
                    .current_dir(&root)
                    .env("ZGIT_GIT_BIN", stock_git())
                    .env("ZGIT_CACHE_DIR", &cache)
                    .env_remove("ZGIT_DEPTH")
                    .stdin(Stdio::null())
                    .output()
                    .unwrap();
                if z.status.success() && z.stdout == exp_stdout {
                    ok.fetch_add(1, Ordering::Relaxed);
                }
            })
        })
        .collect();
    for h in handles {
        h.join().unwrap();
    }
    assert_eq!(ok_count.load(Ordering::Relaxed), n_threads);

    r.write_file("f0.txt", b"single line after edit\n");
    r.par(&["diff", "--numstat", EMPTY_TREE]);

    r.write_file("huge.txt", &vec![b'X'; 512 * 1024]);
    r.commit_all("huge commit");

    let t0 = Instant::now();
    let mut stalled_child = Command::new("python3")
        .args(["-c", "import os, sys; os.setsid(); os.execv(sys.argv[1], sys.argv[1:])"])
        .arg(zgit_bin())
        .args(["log", "-p"])
        .current_dir(&r.root)
        .env("ZGIT_GIT_BIN", stock_git())
        .env("ZGIT_CACHE_DIR", &r.cache)
        .env("ZGIT_PIPE_STALL_SECS", "1")
        .env_remove("ZGIT_DEPTH")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let _held_pipe = stalled_child.stdout.take().unwrap();
    let status = stalled_child.wait().unwrap();
    assert!(t0.elapsed() < Duration::from_secs(5), "stall watchdog did not reap blocked child");
    assert_eq!(status.code(), Some(143));

    let t_orphan = Instant::now();
    let py_out = Command::new("python3")
        .args([
            "-c",
            r#"
import os, subprocess, sys, time
os.setsid()
r_fd, w_fd = os.pipe()
pid = os.fork()
if pid == 0:
    os.close(r_fd)
    p = subprocess.Popen(
        [sys.argv[1], "log", "-p"],
        cwd=sys.argv[2],
        stdin=subprocess.DEVNULL,
        stdout=w_fd,
        stderr=subprocess.DEVNULL,
        env={**os.environ, "ZGIT_GIT_BIN": sys.argv[4], "ZGIT_CACHE_DIR": sys.argv[3], "ZGIT_PIPE_STALL_SECS": "300", "ZGIT_ORPHAN_STALL_SECS": "1"},
    )
    time.sleep(0.08)
    sys.stdout.write(f"{p.pid}\n")
    sys.stdout.flush()
    os._exit(0)
else:
    os.close(w_fd)
    os.waitpid(pid, 0)
    time.sleep(2)
    os.close(r_fd)
"#,
            zgit_bin().to_str().unwrap(),
            r.root.to_str().unwrap(),
            r.cache.to_str().unwrap(),
            stock_git().to_str().unwrap(),
        ])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    let zgit_pid: i32 = String::from_utf8_lossy(&py_out.stdout).trim().parse().expect("parse pid");
    let alive = unsafe { libc::kill(zgit_pid, 0) == 0 };
    assert!(!alive && t_orphan.elapsed() < Duration::from_secs(5), "orphan {zgit_pid} not reaped");
}

#[test]
fn randomized_differential_fuzz_against_stock_git() {
    let r = TempRepo::new("fuzz");
    let tokens = ["alpha", "beta", "gamma_tok", "delta_99", "", "brace_{}", "dup_line"];
    let mut state: u64 = 0x1234_5678_9abc_def0;
    let mut next_u64 = || -> u64 {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };

    let mut lines: Vec<String> =
        (0..18).map(|i| tokens[(i * 3) % tokens.len()].to_string()).collect();
    for c in 0..30 {
        let op = next_u64() % 3;
        let idx = (next_u64() as usize) % lines.len().max(1);
        let tok = tokens[(next_u64() as usize) % tokens.len()];
        match op {
            0 if lines.len() > 2 => {
                lines.remove(idx);
            }
            1 => lines.insert(idx, tok.to_string()),
            _ if !lines.is_empty() => lines[idx] = format!("{tok}_{}", c % 5),
            _ => lines.push(tok.to_string()),
        }
        let mut body = lines.join("\n");
        if (next_u64() & 3) != 0 {
            body.push('\n');
        }
        r.write_file("fuzz.txt", body.as_bytes());
        if !r.git(&["status", "--porcelain"]).stdout.is_empty() {
            r.commit_all(&format!("fuzz {c}"));
        }
    }

    r.par_all(&[
        &["log", "--oneline", "-S", "alpha"],
        &["log", "--oneline", "-S", "gamma_tok"],
        &["log", "--oneline", "-S", "delta_99"],
        &["log", "--oneline", "-S", "brace_{}"],
        &["log", "--oneline", "-S", "alpha\nbeta"],
        &["log", "--oneline", "-S", "dup_line\nalpha"],
        &["log", "--oneline", "-G", "gamma_tok|delta_99"],
        &["log", "-U0", "--oneline", "-G", "brace_"],
    ]);
}

#[test]
fn permission_only_change_is_a_copy_source() {
    use std::os::unix::fs::PermissionsExt;

    let r = TempRepo::new("chmod-copy");
    let body: String = (0..40).map(|i| format!("shared body line {i}\n")).collect();
    r.write_file("tool.sh", format!("chmod_copy_needle\n{body}").as_bytes());
    r.commit_all("add tool");
    for i in 0..20 {
        r.write_file("other.txt", format!("filler {i}\n").as_bytes());
        r.commit_all(&format!("filler {i}"));
    }
    fs::set_permissions(r.root.join("tool.sh"), fs::Permissions::from_mode(0o755)).unwrap();
    r.write_file("near_copy.sh", body.as_bytes());
    r.commit_all("chmod source and add near-copy");

    for pick in
        [["-S", "chmod_copy_needle"], ["-G", "chmod_copy_needle"], ["-G", "chmod_copy_ne+dle"]]
    {
        let q = ["-c", "diff.renames=copies", "log", "--format=%s", pick[0], pick[1]];
        assert!(r.git_stdout(&q).contains("chmod source and add near-copy"));
        r.par(&q);
    }
    r.git_ok(&["config", "diff.renames", "copies"]);
    for pick in [["-S", "chmod_copy_needle"], ["-G", "chmod_copy_needle"]] {
        r.par(&["log", "--format=%s", pick[0], pick[1]]);
    }
}

#[test]
fn zeroed_filter_data_is_rebuilt_not_trusted() {
    let r = TempRepo::new("zeroed-filter");
    r.write_file("a.txt", b"zeroed_filter_needle\n");
    r.commit_all("needle");
    for i in 0..20 {
        r.write_file("other.txt", format!("filler {i}\n").as_bytes());
        r.commit_all(&format!("filler {i}"));
    }
    let q = ["log", "--format=%s", "-S", "zeroed_filter_needle"];
    r.par(&q);

    let idx = find_ext(&r.cache, "zgidx").expect("index was built");
    let good = fs::read(&idx).unwrap();
    let n_words = u32::from_le_bytes(good[20..24].try_into().unwrap()) as usize;
    assert!(n_words > 0);
    let mut bad = good.clone();
    let words_off = bad.len() - n_words * 8;
    bad[words_off..].fill(0);
    fs::write(&idx, &bad).unwrap();

    assert_eq!(r.zgit(&q).stdout, b"needle\n");
    assert_eq!(fs::read(&idx).unwrap(), good, "damaged index should have been rebuilt on disk");
}

const ORPHAN_HARNESS: &str = r#"
import os, subprocess, sys, time
zgit, repo, cache, chunk, args = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4]), sys.argv[5:]
r_fd, w_fd = os.pipe()
p_r, p_w = os.pipe()
pid = os.fork()
if pid == 0:
    os.close(r_fd)
    p = subprocess.Popen([zgit, *args], cwd=repo, stdin=subprocess.DEVNULL, stdout=w_fd, stderr=subprocess.DEVNULL,
        env={**os.environ, "ZGIT_CACHE_DIR": cache, "ZGIT_ORPHAN_STALL_SECS": "1"})
    time.sleep(0.2)
    os.write(p_w, str(p.pid).encode())
    os._exit(0)
os.close(w_fd)
os.waitpid(pid, 0)
zpid = int(os.read(p_r, 32))

def running():
    if os.path.isdir("/proc"):
        try:
            with open(f"/proc/{zpid}/stat") as f:
                return f.read().rsplit(")", 1)[1].split()[0] != "Z"
        except (FileNotFoundError, ProcessLookupError):
            return False
    ps = subprocess.run(["ps", "-o", "state=", "-p", str(zpid)], capture_output=True, text=True)
    st = ps.stdout.strip()
    return bool(st) and not st.startswith("Z")

total, end = 0, time.time() + 8
if chunk == 0:
    while running() and time.time() < end:
        time.sleep(0.05)
else:
    while True:
        want = chunk
        while want and (b := os.read(r_fd, want)):
            total += len(b)
            want -= len(b)
        if want:
            break
        time.sleep(0.1)
print(total, running())
"#;

fn run_orphaned(r: &TempRepo, chunk: usize, args: &[&str]) -> String {
    let script = format!("import os\nos.setsid()\n{ORPHAN_HARNESS}");
    let out = Command::new("python3")
        .args(["-c", &script, zgit_bin().to_str().unwrap()])
        .args([r.root.to_str().unwrap(), r.cache.to_str().unwrap(), &chunk.to_string()])
        .args(args)
        .env("ZGIT_GIT_BIN", stock_git())
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8(out.stdout).unwrap().trim().to_string()
}

#[test]
fn caller_exit_never_truncates_a_draining_reader() {
    let r = TempRepo::new("orphan-drain");
    let big: String = (0..300_000).map(|i| format!("line {i}\n")).collect();
    r.write_file("big.txt", big.as_bytes());
    r.commit_all("orphan_drain_needle big file");
    for i in 0..20 {
        r.write_file("other.txt", format!("filler {i}\n").as_bytes());
        r.commit_all(&format!("filler {i}"));
    }

    let log_q = ["log", "-p", "-S", "line 299999"];
    let show_q = ["show", "HEAD:big.txt"];
    r.par(&log_q);
    std::thread::scope(|s| {
        for q in [&show_q[..], &log_q[..]] {
            let r = &r;
            s.spawn(move || {
                let want = r.git(q).stdout.len();
                assert!(want > 3_000_000);
                let got = run_orphaned(r, 128 * 1024, q);
                assert!(got.starts_with(&format!("{want} ")), "{q:?}: wanted {want}, got `{got}`");
            });
            s.spawn(move || {
                assert_eq!(run_orphaned(r, 0, q), "0 False", "{q:?}: zgit wedged on unread pipe");
            });
        }
    });
}
