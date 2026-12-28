//! Shared test harness for differential parity suites against stock `git`.

use std::{
    env, fs,
    path::PathBuf,
    process::{Command, Stdio},
    sync::atomic::{AtomicUsize, Ordering},
};

static NEXT_SCRATCH_ID: AtomicUsize = AtomicUsize::new(1);

pub(crate) fn zgit_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_zgit"))
}

pub(crate) fn stock_git() -> PathBuf {
    #[cfg(target_os = "macos")]
    let cands = [
        "/opt/homebrew/bin/git",
        "/usr/local/bin/git",
        "/usr/bin/git",
    ];
    #[cfg(not(target_os = "macos"))]
    let cands = [
        "/usr/bin/git",
        "/opt/homebrew/bin/git",
        "/usr/local/bin/git",
    ];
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

    pub(crate) fn git(&self, args: &[&str]) -> std::process::Output {
        let git_bin = stock_git();
        Command::new(&git_bin)
            .args(args)
            .current_dir(&self.root)
            .env("GIT_PAGER", "cat")
            .env("LC_ALL", utf8_locale())
            .stdin(Stdio::null())
            .output()
            .expect("spawn stock git")
    }

    pub(crate) fn zgit(&self, args: &[&str]) -> std::process::Output {
        let git_bin = stock_git();
        Command::new(zgit_bin())
            .args(args)
            .current_dir(&self.root)
            .env("ZGIT_GIT_BIN", &git_bin)
            .env("ZGIT_CACHE_DIR", &self.cache)
            .env_remove("ZGIT_DEPTH")
            .env("GIT_PAGER", "cat")
            .env("LC_ALL", utf8_locale())
            .stdin(Stdio::null())
            .output()
            .expect("spawn zgit")
    }

    pub(crate) fn assert_parity(&self, args: &[&str]) {
        let g = self.git(args);
        let z = self.zgit(args);
        #[cfg(unix)]
        {
            use std::os::unix::process::ExitStatusExt;
            assert_eq!(
                g.status.signal(),
                z.status.signal(),
                "signal mismatch for args {args:?}"
            );
        }
        assert_eq!(
            g.status.code(),
            z.status.code(),
            "exit code mismatch for args {args:?}\ngit stderr: {}\nzgit stderr: {}",
            String::from_utf8_lossy(&g.stderr),
            String::from_utf8_lossy(&z.stderr),
        );
        assert_eq!(
            g.stdout,
            z.stdout,
            "stdout mismatch for args {args:?}\ngit ({} B):\n{}\nzgit ({} B):\n{}",
            g.stdout.len(),
            String::from_utf8_lossy(&g.stdout),
            z.stdout.len(),
            String::from_utf8_lossy(&z.stdout),
        );
        assert_eq!(
            g.stderr,
            z.stderr,
            "stderr mismatch for args {args:?}\ngit stderr: {}\nzgit stderr: {}",
            String::from_utf8_lossy(&g.stderr),
            String::from_utf8_lossy(&z.stderr),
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
        assert!(self.git(&["add", "-A"]).status.success());
        assert!(self.git(&["commit", "-q", "-m", msg]).status.success());
    }
}

impl Drop for TempRepo {
    fn drop(&mut self) {
        if let Some(parent) = self.root.parent() {
            let _ = fs::remove_dir_all(parent);
        }
    }
}
