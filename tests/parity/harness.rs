//! Shared test harness for differential parity suites against stock `git`.

use std::{
    env, fs,
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    sync::atomic::{AtomicUsize, Ordering},
};

static NEXT_SCRATCH_ID: AtomicUsize = AtomicUsize::new(1);

pub(crate) fn zgit_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_zgit"))
}

pub(crate) fn stock_git() -> PathBuf {
    #[cfg(target_os = "macos")]
    let cands = ["/opt/homebrew/bin/git", "/usr/local/bin/git", "/usr/bin/git"];
    #[cfg(not(target_os = "macos"))]
    let cands = ["/usr/bin/git", "/opt/homebrew/bin/git", "/usr/local/bin/git"];
    for cand in cands {
        let p = PathBuf::from(cand);
        if p.is_file() {
            return p;
        }
    }
    if let Some(path_os) = env::var_os("PATH") {
        for dir in env::split_paths(&path_os) {
            let cand = dir.join("git");
            if cand.is_file() {
                return cand;
            }
        }
    }
    PathBuf::from("git")
}

pub(crate) fn utf8_locale() -> &'static str {
    #[cfg(target_os = "macos")]
    {
        "en_US.UTF-8"
    }
    #[cfg(not(target_os = "macos"))]
    {
        "C.UTF-8"
    }
}

pub(crate) fn scratch_dir(name: &str) -> PathBuf {
    let base = env::var_os("TMPDIR")
        .map(PathBuf::from)
        .filter(|p| !p.starts_with("/tmp"))
        .unwrap_or_else(|| {
            if let Some(xdg) = env::var_os("XDG_CACHE_HOME").filter(|v| !v.is_empty()) {
                PathBuf::from(xdg).join("zgit-test-tmp")
            } else if let Some(home) = env::var_os("HOME").filter(|v| !v.is_empty()) {
                PathBuf::from(home).join(".cache").join("zgit-test-tmp")
            } else {
                env::temp_dir()
            }
        });
    let label = if name.is_empty() { "case" } else { name };
    let seq = NEXT_SCRATCH_ID.fetch_add(1, Ordering::Relaxed);
    let dir = base.join(format!("zgit-test-{label}-{}-{seq}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create scratch dir");
    dir
}

pub(crate) fn find_ext(dir: &Path, ext: &str) -> Option<PathBuf> {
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
}

pub(crate) fn count_ext(dir: &Path, ext: &str) -> usize {
    let mut count = 0usize;
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        if let Ok(rd) = fs::read_dir(d) {
            for ent in rd.flatten() {
                let p = ent.path();
                if p.is_dir() {
                    stack.push(p);
                } else if p.extension().is_some_and(|x| x == ext) {
                    count += 1;
                }
            }
        }
    }
    count
}

pub(crate) fn git_in(cwd: &Path, args: &[&str], extra_env: &[(&str, &str)]) -> Output {
    let mut c = Command::new(stock_git());
    c.args(args)
        .current_dir(cwd)
        .env("GIT_PAGER", "cat")
        .env("LC_ALL", utf8_locale())
        .stdin(Stdio::null());
    for &(k, v) in extra_env {
        c.env(k, v);
    }
    c.output().expect("spawn stock git")
}

pub(crate) fn git_in_ok(cwd: &Path, args: &[&str]) {
    let out = git_in(cwd, args, &[]);
    assert!(
        out.status.success(),
        "git {args:?} in {} failed: {}",
        cwd.display(),
        String::from_utf8_lossy(&out.stderr)
    );
}

pub(crate) fn zgit_in(
    cwd: &Path,
    cache: &Path,
    args: &[&str],
    extra_env: &[(&str, &str)],
) -> Output {
    let git_bin = stock_git();
    let mut c = Command::new(zgit_bin());
    c.args(args)
        .current_dir(cwd)
        .env("ZGIT_GIT_BIN", &git_bin)
        .env("ZGIT_CACHE_DIR", cache)
        .env_remove("ZGIT_DEPTH")
        .env("GIT_PAGER", "cat")
        .env("LC_ALL", utf8_locale())
        .stdin(Stdio::null());
    for &(k, v) in extra_env {
        c.env(k, v);
    }
    c.output().expect("spawn zgit")
}

pub(crate) fn init_git_repo(dir: &Path, seed_file: Option<(&str, &[u8])>) {
    fs::create_dir_all(dir).unwrap();
    git_in_ok(dir, &["init", "-q"]);
    git_in_ok(dir, &["config", "user.name", "ZenGit Test"]);
    git_in_ok(dir, &["config", "user.email", "test@zengit.dev"]);
    git_in_ok(dir, &["config", "commit.gpgsign", "false"]);
    if let Some((rel, content)) = seed_file {
        let p = dir.join(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(p, content).unwrap();
        git_in_ok(dir, &["add", "."]);
        git_in_ok(dir, &["commit", "-qm", "init"]);
    }
}

pub(crate) fn assert_dir_parity(
    cwd: &Path,
    cache: &Path,
    args: &[&str],
    extra_env: &[(&str, &str)],
) {
    let g = git_in(cwd, args, extra_env);
    let z = zgit_in(cwd, cache, args, extra_env);
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        assert_eq!(
            g.status.signal(),
            z.status.signal(),
            "signal mismatch in {} for {args:?}",
            cwd.display()
        );
    }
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
        "stdout mismatch in {} for {args:?} (env={extra_env:?})\ngit ({} B):\n{}\nzgit ({} B):\n{}",
        cwd.display(),
        g.stdout.len(),
        String::from_utf8_lossy(&g.stdout),
        z.stdout.len(),
        String::from_utf8_lossy(&z.stdout),
    );
    assert_eq!(
        g.stderr,
        z.stderr,
        "stderr mismatch in {} for {args:?} (env={extra_env:?})\ngit stderr: {}\nzgit stderr: {}",
        cwd.display(),
        String::from_utf8_lossy(&g.stderr),
        String::from_utf8_lossy(&z.stderr),
    );
}

pub(crate) struct TempRepo {
    pub(crate) root: PathBuf,
    pub(crate) cache: PathBuf,
}

impl TempRepo {
    pub(crate) fn new(name: &str) -> Self {
        let root = scratch_dir(name);
        let cache = root.join("_zgit_cache");
        let repo = root.join("repo");
        fs::create_dir_all(&repo).unwrap();
        fs::create_dir_all(&cache).unwrap();

        let s = Self { root: repo, cache };
        s.git(&["init", "-q", "-b", "main"]);
        s.git(&["config", "user.name", "ZenGit Test"]);
        s.git(&["config", "user.email", "test@zengit.dev"]);
        s.git(&["config", "commit.gpgsign", "false"]);
        s.git(&["config", "maintenance.auto", "false"]);
        s
    }

    pub(crate) fn git(&self, args: &[&str]) -> Output {
        git_in(&self.root, args, &[])
    }

    pub(crate) fn git_ok(&self, args: &[&str]) {
        git_in_ok(&self.root, args);
    }

    pub(crate) fn git_stdout(&self, args: &[&str]) -> String {
        String::from_utf8(self.git(args).stdout).unwrap().trim().to_string()
    }

    pub(crate) fn zgit(&self, args: &[&str]) -> Output {
        zgit_in(&self.root, &self.cache, args, &[])
    }

    pub(crate) fn zgit_ok(&self, args: &[&str]) -> Output {
        let out = self.zgit(args);
        assert!(
            out.status.success(),
            "zgit {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        out
    }

    pub(crate) fn zgit_stdout(&self, args: &[&str]) -> String {
        String::from_utf8_lossy(&self.zgit(args).stdout).into_owned()
    }

    pub(crate) fn rebuild(&self) {
        self.zgit_ok(&["--rebuild-index"]);
    }

    pub(crate) fn assert_parity(&self, args: &[&str]) {
        assert_dir_parity(&self.root, &self.cache, args, &[]);
    }

    pub(crate) fn par(&self, args: &[&str]) {
        self.assert_parity(args);
    }

    pub(crate) fn par_all(&self, queries: &[&[&str]]) {
        for q in queries {
            self.assert_parity(q);
        }
    }

    pub(crate) fn assert_env_parity(&self, args: &[&str], extra_env: &[(&str, &str)]) {
        assert_dir_parity(&self.root, &self.cache, args, extra_env);
    }

    pub(crate) fn assert_route(&self, args: &[&str], expected: &str) {
        let mut full = Vec::with_capacity(args.len() + 1);
        if args.first() != Some(&"--verify") {
            full.push("--verify");
        }
        full.extend_from_slice(args);
        let out = self.zgit(&full);
        let s = String::from_utf8_lossy(&out.stdout);
        assert!(
            s.contains(expected),
            "expected route {expected:?} for {full:?}, status={:?}, stdout:\n{s}\nstderr: {}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        );
    }

    pub(crate) fn assert_route_file(&self, args: &[&str], expected: &str) {
        let rf = self.root.parent().unwrap().join("_last_route.txt");
        let _ = fs::remove_file(&rf);
        let out = zgit_in(
            &self.root,
            &self.cache,
            args,
            &[("ZGIT_REPORT_ROUTE_FILE", rf.to_str().unwrap())],
        );
        assert!(
            out.status.success(),
            "route query {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let route = fs::read_to_string(&rf).unwrap_or_default();
        assert!(
            route.contains(expected),
            "expected reported route {expected:?} for {args:?}, got {route:?}"
        );
    }

    pub(crate) fn write_file(&self, rel: &str, content: &[u8]) {
        let p = self.root.join(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(p, content).unwrap();
    }

    pub(crate) fn commit_all(&self, msg: &str) {
        self.git_ok(&["add", "-A"]);
        self.git_ok(&["commit", "-q", "-m", msg]);
    }

    pub(crate) fn commit_dated(
        &self,
        msg: &str,
        date: &str,
        extra_args: &[&str],
        extra_env: &[(&str, &str)],
    ) {
        let mut args = vec!["commit", "-q", "-m", msg];
        args.extend_from_slice(extra_args);
        let mut env = vec![("GIT_AUTHOR_DATE", date), ("GIT_COMMITTER_DATE", date)];
        env.extend_from_slice(extra_env);
        let out = git_in(&self.root, &args, &env);
        assert!(
            out.status.success(),
            "commit_dated({msg}) failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    pub(crate) fn fast_import(&self, stream: &[u8]) {
        let mut ch = Command::new(stock_git())
            .args(["fast-import", "--force", "--quiet"])
            .current_dir(&self.root)
            .stdin(Stdio::piped())
            .spawn()
            .expect("spawn fast-import");
        ch.stdin.take().unwrap().write_all(stream).unwrap();
        assert!(ch.wait().unwrap().success(), "fast-import failed");
    }

    pub(crate) fn hash_object(&self, obj_type: &str, data: &[u8], literally: bool) -> String {
        let mut c = Command::new(stock_git());
        c.args(["hash-object", "-t", obj_type, "-w", "--stdin"]);
        if literally {
            c.arg("--literally");
        }
        let mut ch =
            c.current_dir(&self.root).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap();
        ch.stdin.take().unwrap().write_all(data).unwrap();
        String::from_utf8(ch.wait_with_output().unwrap().stdout).unwrap().trim().to_string()
    }
}

impl Drop for TempRepo {
    fn drop(&mut self) {
        if let Some(parent) = self.root.parent() {
            let _ = fs::remove_dir_all(parent);
        }
    }
}

pub(crate) fn exec_status(cmd: &mut Command) -> std::process::ExitStatus {
    for _ in 0..50 {
        match cmd.status() {
            Ok(s) => return s,
            Err(e) if e.kind() == std::io::ErrorKind::ExecutableFileBusy => {
                std::thread::sleep(std::time::Duration::from_millis(2));
            }
            Err(e) => panic!("spawn failed: {e:?}"),
        }
    }
    cmd.status().unwrap()
}

pub(crate) fn exec_output(cmd: &mut Command) -> std::process::Output {
    for _ in 0..50 {
        match cmd.output() {
            Ok(o) => return o,
            Err(e) if e.kind() == std::io::ErrorKind::ExecutableFileBusy => {
                std::thread::sleep(std::time::Duration::from_millis(2));
            }
            Err(e) => panic!("spawn failed: {e:?}"),
        }
    }
    cmd.output().unwrap()
}
