//! Pure-Rust Git repository & worktree discovery, zero-spawn INI config scanner, `.git/index`
//! `DIRC` v2/v3/v4 attribute guard, and same-owner trust verification.

use std::{
    borrow::Cow,
    collections::{HashSet, VecDeque},
    env,
    ffi::OsString,
    fs,
    io::Read,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{Arc, OnceLock},
};

use crate::{
    auth::fnv1a_128,
    cli::{ConfigFacts, has_invalid_git_bool_env, is_truthy, mix_config_bytes},
    odb::{
        GitOdb, Oid20, PathFileChange, TreeDiffOutcome, ZERO_OID,
        compute_odb_and_shallow_fingerprints, compute_shallow_fingerprint,
        has_commit_graph_changed_paths, has_missing_alternates,
    },
    sys::{
        be_u16, be_u32, cache_root_dir, le_u32, open_private_ro, path_from_os_bytes,
        read_bounded_regular_file, strip_win_verbatim, user_home_dir,
    },
};

use super::{
    FORMAT_VERSION, HEADER_LEN, MAGIC, MappedIndex, REPO_FLAG_COMPLETE_DAG,
    REPO_FLAG_TOUCHES_HEAVY_DIR,
    build::pending_head_tips_for_index,
    cache::{
        has_verified_fp_sidecar, is_autowarm_eligible, maybe_spawn_background_autowarm,
        write_verified_fp_sidecar,
    },
    extract::{
        gitattributes_has_custom_astextplain_or_macro, gitattributes_has_warn_syntax,
        gitattributes_mentions_astextplain_or_macro, is_gitattributes_path, path_touches_heavy_dir,
    },
    refs::{
        AMBIG_HEAD_REFS, PackedRefsCache, for_each_other_worktree_head, resolve_worktree_head_raw,
    },
};

#[inline]
fn has_any_env(keys: &[&str]) -> bool {
    keys.iter().any(|k| env::var_os(k).is_some())
}

#[inline]
fn check_attr_path(p: &Path, max_len: usize, pred: impl FnOnce(&[u8]) -> bool) -> bool {
    match read_bounded_regular_file(p, max_len) {
        Ok(b) => pred(&b),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(_) => true,
    }
}

#[inline]
fn check_in_tree_attr_path(p: &Path, max_len: usize, pred: impl FnOnce(&[u8]) -> bool) -> bool {
    match p.symlink_metadata() {
        Ok(m) if m.file_type().is_symlink() => return true,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return false,
        Err(_) => return true,
        Ok(_) => {}
    }
    check_attr_path(p, max_len, pred)
}

#[inline]
fn check_dircache_tracked_attr_path(
    p: &Path,
    max_len: usize,
    pred: impl FnOnce(&[u8]) -> bool,
) -> bool {
    match p.symlink_metadata() {
        Ok(m) if !m.file_type().is_symlink() => {}
        _ => return true,
    }
    read_bounded_regular_file(p, max_len).map_or(true, |b| pred(&b))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResolveScope {
    WorktreeOnly,
    RefsOnly,
    Full,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum CoreAbbrev {
    #[default]
    Auto,
    Off,
    Fixed(usize),
    Unknown,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum LogDecorate {
    #[default]
    Auto,
    Off,
    On,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct ExtraConfigFacts {
    core_abbrev: CoreAbbrev,
    log_decorate: LogDecorate,
    log_abbrev_commit: Option<bool>,
    has_diff_external: bool,
    has_attr_tree: bool,
}

impl ExtraConfigFacts {
    fn apply_entry_opt(
        &mut self,
        sec: &[u8],
        subsec: Option<&[u8]>,
        key: &[u8],
        val_opt: Option<&[u8]>,
    ) {
        let has_sub = subsec.is_some();
        match (sec, has_sub, key) {
            (b"core", false, b"abbrev") => {
                self.core_abbrev = match val_opt {
                    None => CoreAbbrev::Unknown,
                    Some(v) => {
                        let lc: Vec<u8> = v.iter().map(u8::to_ascii_lowercase).collect();
                        match lc.as_slice() {
                            b"auto" => CoreAbbrev::Auto,
                            b"false" | b"no" | b"off" | b"" => CoreAbbrev::Off,
                            _ => match crate::cli::parse_git_int_config(v) {
                                Ok(n) if (4..=40).contains(&n) => CoreAbbrev::Fixed(n as usize),
                                _ => CoreAbbrev::Unknown,
                            },
                        }
                    }
                };
            }
            (b"log", false, b"decorate") => {
                self.log_decorate = match val_opt {
                    None => LogDecorate::On,
                    Some(v) => {
                        let lc: Vec<u8> = v.iter().map(u8::to_ascii_lowercase).collect();
                        match lc.as_slice() {
                            b"no" | b"false" | b"0" | b"off" | b"" => LogDecorate::Off,
                            b"auto" => LogDecorate::Auto,
                            _ => LogDecorate::On,
                        }
                    }
                };
            }
            (b"log", false, b"abbrevcommit") => {
                self.log_abbrev_commit = Some(match val_opt {
                    None => true,
                    Some(v) => is_truthy(&v.iter().map(u8::to_ascii_lowercase).collect::<Vec<_>>()),
                });
            }
            (b"diff", false, b"external") => {
                self.has_diff_external = val_opt.is_some_and(|v| !v.is_empty());
            }
            (b"diff", true, b"command") if val_opt.is_some_and(|v| !v.is_empty()) => {
                self.has_diff_external = true;
            }
            (b"attr", false, b"tree") => self.has_attr_tree = true,
            _ => {}
        }
    }

    fn apply_dotted_opt(&mut self, full_key_raw: &[u8], val_opt: Option<&[u8]>) {
        let Some(first_dot) = full_key_raw.iter().position(|&b| b == b'.') else { return };
        let last_dot = full_key_raw.iter().rposition(|&b| b == b'.').unwrap();
        let sec: Vec<u8> = full_key_raw[..first_dot].iter().map(u8::to_ascii_lowercase).collect();
        let key: Vec<u8> =
            full_key_raw[last_dot + 1..].iter().map(u8::to_ascii_lowercase).collect();
        let subsec = (last_dot > first_dot).then(|| &full_key_raw[first_dot + 1..last_dot]);
        self.apply_entry_opt(&sec, subsec, &key, val_opt);
    }
}

#[derive(Clone, Debug)]
pub struct RepoContext {
    pub work_base: PathBuf,
    pub worktree_root: Option<PathBuf>,
    pub git_dir: PathBuf,
    pub common_git_dir: PathBuf,
    pub head_oid: Option<Oid20>,
    pub cfg: ConfigFacts,
    extra_cfg: ExtraConfigFacts,
    pub packed_refs: Arc<PackedRefsCache>,
    git_bin: PathBuf,
    system_gitattributes_cache: OnceLock<Vec<PathBuf>>,
    ambiguous_head_loose: bool,
    fp_cache: OnceLock<Option<(u32, u32)>>,
    warn_wt_gitattr_cache: OnceLock<bool>,
    live_astextplain_cache: OnceLock<bool>,
    heavy_dir_history_cache: OnceLock<bool>,
}

impl RepoContext {
    pub fn resolve(
        g: &Path,
        a: &[OsString],
        c: &[OsString],
        d: Option<&OsString>,
        f: &ConfigFacts,
    ) -> Option<Self> {
        Self::resolve_scope(g, a, c, d, f, ResolveScope::Full)
    }

    pub fn resolve_worktree_only(
        g: &Path,
        a: &[OsString],
        c: &[OsString],
        d: Option<&OsString>,
        f: &ConfigFacts,
    ) -> Option<Self> {
        Self::resolve_scope(g, a, c, d, f, ResolveScope::WorktreeOnly)
    }

    pub fn resolve_refs_only(
        g: &Path,
        a: &[OsString],
        c: &[OsString],
        d: Option<&OsString>,
        f: &ConfigFacts,
    ) -> Option<Self> {
        Self::resolve_scope(g, a, c, d, f, ResolveScope::RefsOnly)
    }

    pub fn resolve_scope(
        git_bin: &Path,
        global_args: &[OsString],
        cwd_overrides: &[OsString],
        git_dir_override: Option<&OsString>,
        cli_cfg: &ConfigFacts,
        scope: ResolveScope,
    ) -> Option<Self> {
        let (hydrate_odb, hydrate_refs) =
            (scope == ResolveScope::Full, scope != ResolveScope::WorktreeOnly);
        if has_any_env(&[
            "GIT_DISCOVERY_ACROSS_FILESYSTEM",
            "GIT_COMMON_DIR",
            "GIT_REFERENCE_BACKEND",
        ]) {
            return None;
        }
        let mut cfg = ConfigFacts::default();
        cfg.passthrough_only |= has_any_env(&[
            "GIT_GRAFT_FILE",
            "GIT_REPLACE_REF_BASE",
            "GIT_SHALLOW_FILE",
            "GIT_EXTERNAL_DIFF",
        ]) || has_invalid_git_bool_env()
            || ["XDG_CONFIG_HOME", "GIT_CONFIG_GLOBAL", "GIT_CONFIG_SYSTEM", "HOME"]
                .into_iter()
                .chain(cfg!(windows).then_some("USERPROFILE"))
                .any(|k| {
                    env::var_os(k).is_some_and(|v| !v.is_empty() && !Path::new(&v).is_absolute())
                })
            || (cfg!(unix)
                && env::var_os("HOME").is_some_and(|v| v.is_empty())
                && (Path::new("/.gitconfig").exists()
                    || Path::new("/.config/git/config").exists()));
        if has_any_env(&["GIT_OBJECT_DIRECTORY", "GIT_ALTERNATE_OBJECT_DIRECTORIES"]) {
            (cfg.index_off, cfg.passthrough_only) = (true, true);
        }
        cfg.has_custom_worktree |= env::var_os("GIT_WORK_TREE").is_some()
            || global_args.iter().any(|a| {
                let b = a.as_encoded_bytes();
                b == b"--work-tree" || b.starts_with(b"--work-tree=")
            });

        let mut base = env::current_dir().ok()?;
        let initial_base = base.clone();
        for step in cwd_overrides.iter().filter(|s| !s.is_empty()) {
            let p = Path::new(step);
            base = if p.is_absolute() { p.to_path_buf() } else { base.join(p) };
            if !is_searchable_dir(&base) {
                return None;
            }
        }
        let canon_base = strip_win_verbatim(fs::canonicalize(&base).ok()?);

        let (mut dash_bare, mut dash_c_after_bare, mut gi_b) = (false, false, 0usize);
        while gi_b < global_args.len() {
            let ab = global_args[gi_b].as_encoded_bytes();
            if ab == b"--bare" {
                dash_bare = true;
                gi_b += 1;
            } else if ab == b"-C" {
                dash_c_after_bare |= dash_bare;
                gi_b += 2;
            } else if matches!(ab, b"-c" | b"--git-dir" | b"--work-tree" | b"--namespace") {
                gi_b += 2;
            } else {
                dash_c_after_bare |= dash_bare && ab.starts_with(b"-C") && ab.len() > 2;
                gi_b += 1;
            }
        }
        if dash_c_after_bare {
            return None;
        }
        let eff_gd_ov = git_dir_override
            .cloned()
            .or_else(|| env::var_os("GIT_DIR"))
            .or_else(|| dash_bare.then(|| OsString::from(".")));
        let (git_dir, worktree_root) = match eff_gd_ov {
            Some(gd) if !gd.is_empty() => {
                let p = Path::new(&gd);
                let cand = if p.is_absolute() { p.to_path_buf() } else { canon_base.join(p) };
                (resolve_valid_gitdir(&cand)?, None)
            }
            Some(_) => return None,
            None => discover_git_dir(&canon_base).filter(|(gd, wt)| {
                ceilings_allow_discovery(&canon_base, wt.as_deref().unwrap_or(gd))
            })?,
        };
        let worktree_root = worktree_root.map(strip_win_verbatim);

        let common_raw = resolve_common_dir(&git_dir);
        let same_common = common_raw == git_dir;
        let has_symlink_pwd = pwd_is_symlink_alias(&initial_base)
            || pwd_is_symlink_alias(&canon_base)
            || worktree_root.as_deref().is_some_and(pwd_is_symlink_alias);
        let git_canon =
            strip_win_verbatim(fs::canonicalize(&git_dir).unwrap_or_else(|_| git_dir.clone()));
        let has_symlink_gitdir = has_symlink_pwd || !crate::sys::path_eq(&git_dir, &git_canon);
        let common_canon = if same_common || crate::sys::path_eq(&common_raw, &git_canon) {
            git_canon.clone()
        } else {
            strip_win_verbatim(fs::canonicalize(&common_raw).unwrap_or(common_raw))
        };

        cfg.index_off |= hydrate_odb && history_overridden_loose(&common_canon);

        if dash_bare {
            cfg.set_bare(true);
        }
        let (cfg_paths, missing_win_sys_etc) =
            candidate_config_paths(git_bin, &git_canon, has_symlink_gitdir, &common_canon);
        let mut extra_cfg = ExtraConfigFacts::default();
        let has_cfg_params = env::var_os("GIT_CONFIG_PARAMETERS").is_some();
        let mut need_git_cfg = cli_cfg.saw_include || has_cfg_params || missing_win_sys_etc;
        let repo_cfg_path = common_canon.join("config");
        for p in cfg_paths {
            // Git reads `extensions.worktreeConfig` from the repository's own config file only.
            cfg.worktree_config &= p != repo_cfg_path;
            need_git_cfg |= scan_git_config_file(
                &p,
                &git_canon,
                has_symlink_gitdir,
                &mut cfg,
                &mut extra_cfg,
                0,
            );
        }
        let repo_wt_cfg = cfg.worktree_config;
        if git_canon != common_canon && !repo_wt_cfg {
            cfg.is_bare = dash_bare;
            if !dash_bare {
                cfg.set_mask &= !crate::cli::CFG_SET_BARE;
            }
        }
        if repo_wt_cfg {
            need_git_cfg |= scan_git_config_file(
                &git_canon.join("config.worktree"),
                &git_canon,
                has_symlink_gitdir,
                &mut cfg,
                &mut extra_cfg,
                0,
            );
        }
        let (file_is_bare, file_bare_mask) = (cfg.is_bare, cfg.set_mask & crate::cli::CFG_SET_BARE);
        let mut env_bare = false;
        if let Some(cnt_os) = env::var_os("GIT_CONFIG_COUNT") {
            let parsed_cnt = cnt_os
                .to_str()
                .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
                .and_then(|s| s.parse::<usize>().ok())
                .filter(|&n| n <= 65_536);
            if let Some(cnt) = parsed_cnt {
                for i in 0..cnt {
                    let (Some(k), Some(v)) = (
                        env::var_os(format!("GIT_CONFIG_KEY_{i}")),
                        env::var_os(format!("GIT_CONFIG_VALUE_{i}")),
                    ) else {
                        cfg.passthrough_only = true;
                        break;
                    };
                    env_bare |= k.as_encoded_bytes().eq_ignore_ascii_case(b"core.bare");
                    cfg.apply_dotted_opt(k.as_encoded_bytes(), Some(v.as_encoded_bytes()));
                    extra_cfg.apply_dotted_opt(k.as_encoded_bytes(), Some(v.as_encoded_bytes()));
                }
                need_git_cfg |= cfg.saw_include;
            } else {
                cfg.passthrough_only = true;
            }
        }
        cfg.passthrough_only |= env_bare || has_missing_alternates(&common_canon);
        if hydrate_odb {
            let broken = |p: PathBuf| p.symlink_metadata().is_ok() && p.metadata().is_err();
            cfg.passthrough_only |= worktree_root
                .as_ref()
                .is_some_and(|wt| broken(wt.join(".gitattributes")) || broken(wt.join(".mailmap")))
                || broken(canon_base.join(".gitattributes"))
                || broken(canon_base.join(".mailmap"))
                || broken(common_canon.join("info/attributes"))
                || fs::read_dir(common_canon.join("objects/pack")).is_ok_and(|rd| {
                    rd.flatten().any(|e| e.file_name().as_encoded_bytes().ends_with(b".promisor"))
                });
        }
        if !need_git_cfg && !cfg.repo_fmt_ver.is_some_and(|v| v <= 1) {
            need_git_cfg = true;
        }
        let sys_may_explain_bare = missing_win_sys_etc
            && file_bare_mask == 0
            && (cli_cfg.set_mask & crate::cli::CFG_SET_BARE) == 0
            && !has_cfg_params
            && (git_canon == common_canon || repo_wt_cfg);
        if need_git_cfg {
            if !hydrate_odb {
                return None;
            }
            let mut sub_cfg = ConfigFacts::default();
            let mut sub_extra = ExtraConfigFacts::default();
            if !query_git_config_list(
                git_bin,
                global_args,
                (!cwd_overrides.is_empty()).then_some(canon_base.as_path()),
                &mut sub_cfg,
                &mut sub_extra,
            ) || (cfg!(windows) && sub_cfg.repo_fmt_ver.is_none())
            {
                return None;
            }
            let sub_bare_differs = sub_cfg.is_bare != file_is_bare
                || (sub_cfg.set_mask & crate::cli::CFG_SET_BARE) != file_bare_mask;
            if sub_bare_differs && !sys_may_explain_bare {
                cfg.passthrough_only = true;
            }
            cfg.merge_from(&sub_cfg);
            extra_cfg = sub_extra;
        }
        cfg.merge_from(cli_cfg);
        cfg.worktree_config = repo_wt_cfg;
        if !sys_may_explain_bare {
            cfg.is_bare = file_is_bare;
            cfg.set_mask = (cfg.set_mask & !crate::cli::CFG_SET_BARE) | file_bare_mask;
        }
        let mut gi = 0usize;
        while gi < global_args.len() {
            let gb = global_args[gi].as_encoded_bytes();
            if gb == b"-c" && gi + 1 < global_args.len() {
                let kvb = global_args[gi + 1].as_encoded_bytes();
                match kvb.iter().position(|&c| c == b'=') {
                    Some(eq) => extra_cfg.apply_dotted_opt(&kvb[..eq], Some(&kvb[eq + 1..])),
                    None => extra_cfg.apply_dotted_opt(kvb, None),
                }
                gi += 2;
            } else if matches!(gb, b"-C" | b"--git-dir") {
                gi += 2;
            } else {
                gi += 1;
            }
        }

        let is_reftable = cfg.is_reftable || common_canon.join("reftable").is_dir();
        if is_reftable {
            cfg.is_reftable = true;
            if !hydrate_odb {
                return None;
            }
        }
        let (packed_refs, head_oid, ambiguous_head_loose) = if !hydrate_refs {
            (Arc::new(PackedRefsCache::empty_valid()), None, false)
        } else if is_reftable {
            let (pr, rt_head, rt_replace) =
                PackedRefsCache::load_from_reftable(git_bin, global_args, &canon_base);
            cfg.index_off |= rt_replace;
            (Arc::new(pr), rt_head, false)
        } else {
            let pr = Arc::new(PackedRefsCache::load(&common_canon));
            cfg.index_off |= pr.has_prefix(b"refs/replace/");
            let hd = resolve_worktree_head_raw(&git_canon, &common_canon, &pr);
            let same_gd = git_canon == common_canon;
            let ambig = AMBIG_HEAD_REFS.iter().any(|n| {
                git_canon.join(n).is_file() || (!same_gd && common_canon.join(n).is_file())
            });
            (pr, hd, ambig)
        };

        Some(Self {
            work_base: canon_base,
            worktree_root,
            git_dir: git_canon,
            common_git_dir: common_canon,
            head_oid,
            cfg,
            extra_cfg,
            packed_refs,
            git_bin: git_bin.to_path_buf(),
            system_gitattributes_cache: OnceLock::new(),
            ambiguous_head_loose,
            fp_cache: OnceLock::new(),
            warn_wt_gitattr_cache: OnceLock::new(),
            live_astextplain_cache: OnceLock::new(),
            heavy_dir_history_cache: OnceLock::new(),
        })
    }

    #[inline]
    pub fn effective_abbrev_min_len(&self) -> Result<Option<usize>, ()> {
        match self.extra_cfg.core_abbrev {
            CoreAbbrev::Auto => Ok(None),
            CoreAbbrev::Off => Ok(Some(40)),
            CoreAbbrev::Fixed(n) => Ok(Some(n)),
            CoreAbbrev::Unknown => Err(()),
        }
    }

    #[inline]
    pub fn log_decorate_always(&self) -> bool {
        self.extra_cfg.log_decorate == LogDecorate::On
    }

    #[inline]
    pub fn log_abbrev_commit(&self) -> Option<bool> {
        self.extra_cfg.log_abbrev_commit
    }

    #[inline]
    pub fn has_custom_diff_drivers_or_external(&self) -> bool {
        self.cfg.passthrough_only
            || self.cfg.has_textconv_driver
            || self.has_live_astextplain_attr()
            || self.extra_cfg.has_diff_external
            || env::var_os("GIT_EXTERNAL_DIFF").is_some()
    }

    #[inline]
    pub fn dircache_matches_clean_tree(git_dir: &Path, expected_tree: &Oid20) -> bool {
        dircache_matches_clean_tree(git_dir, expected_tree)
    }

    #[inline]
    pub fn dircache_bytes_match_clean_tree(bytes: &[u8], expected_tree: &Oid20) -> bool {
        dircache_entries_match_tree(bytes, expected_tree) && dircache_checksum_ok(bytes)
    }

    #[inline]
    pub(crate) fn dircache_entries_match_clean_tree(bytes: &[u8], expected_tree: &Oid20) -> bool {
        dircache_entries_match_tree(bytes, expected_tree)
    }

    #[inline]
    fn non_zero_head(&self) -> Option<Oid20> {
        self.head_oid.filter(|&h| h != ZERO_OID)
    }

    #[inline]
    pub fn object_exists_in_odb(&self, oid: &Oid20) -> bool {
        *oid != ZERO_OID
            && GitOdb::open_fast(&self.common_git_dir)
                .is_some_and(|odb| odb.object_exists_fast(oid))
    }

    #[inline]
    fn cached_fps(&self) -> Option<(u32, u32)> {
        *self.fp_cache.get_or_init(|| compute_odb_and_shallow_fingerprints(&self.common_git_dir))
    }

    #[inline]
    pub fn cached_odb_meta_fp(&self) -> Option<u32> {
        self.cached_fps().map(|(cg, _)| cg)
    }

    #[inline]
    pub fn cached_shallow_fp(&self) -> Option<u32> {
        self.cached_fps()
            .map(|(_, sh)| sh)
            .or_else(|| compute_shallow_fingerprint(&self.common_git_dir))
    }

    pub fn cache_path(&self) -> Option<PathBuf> {
        let hash = fnv1a_128(self.common_git_dir.as_os_str().as_encoded_bytes());
        Some(cache_root_dir()?.join(format!("{hash:032x}.zgidx")))
    }

    pub fn worktree_walk_path(&self) -> Option<PathBuf> {
        self.walk_sidecar_path(&self.non_zero_head()?)
    }

    pub fn walk_sidecar_path(&self, head: &Oid20) -> Option<PathBuf> {
        let key = [self.common_git_dir.as_os_str().as_encoded_bytes(), &[0], head].concat();
        cache_root_dir().map(|d| d.join(format!("{:032x}.zgwalk", fnv1a_128(&key))))
    }

    pub fn open_warm_index(&self) -> Option<MappedIndex> {
        let (head, cp) = (self.non_zero_head()?, self.cache_path()?);
        let m = MappedIndex::open(&cp)?;
        if !m.has_current_walk(self, &head)
            || m.cg_fp != self.cached_odb_meta_fp()?
            || m.shallow_fp != self.cached_shallow_fp()?
            || m.has_corrupt_block()
        {
            return None;
        }
        m.run_warm_housekeeping(self, &cp);
        Some(m)
    }

    /// Opens `.zgidx` for commit-addressed queries (`merge-base`, `tag`/`branch`/`for-each-ref`,
    /// `blame`, `last-modified`, `grep <rev>`, `diff -S <A> <B>`, `rev-list --count <rev>`) even
    /// when `HEAD` has advanced by new commits; spawns background autowarm if `HEAD` or `cg_fp` moved.
    pub fn open_any_valid_index(&self, git_bin: &Path) -> Option<MappedIndex> {
        if self.cfg.index_off || self.cfg.passthrough_only {
            return None;
        }
        let cp = self.cache_path()?;
        let m = MappedIndex::open(&cp)?;
        let (cur_sh, cur_fp) = (self.cached_shallow_fp()?, self.cached_odb_meta_fp()?);
        if m.shallow_fp != cur_sh || !m.ensure_ctags_verified() {
            maybe_spawn_background_autowarm(git_bin, self);
            return None;
        }
        m.run_warm_housekeeping(self, &cp);
        let head_stale = self.non_zero_head().is_some_and(|h| !m.has_current_walk(self, &h));
        if m.has_corrupt_block() {
            maybe_spawn_background_autowarm(git_bin, self);
            return None;
        }
        let fp_stale = m.cg_fp != cur_fp;
        if fp_stale && !has_verified_fp_sidecar(&cp, m.header_tag, cur_fp, cur_sh) {
            if !GitOdb::open(&self.common_git_dir)
                .is_some_and(|odb| super::build::prev_timestamps_and_parents_unchanged(&m, &odb))
            {
                maybe_spawn_background_autowarm(git_bin, self);
                return None;
            }
            write_verified_fp_sidecar(&cp, m.header_tag, cur_fp, cur_sh);
        }
        if (fp_stale || head_stale)
            && is_autowarm_eligible(self, &cp)
            && (fp_stale
                || pending_head_tips_for_index(self, &m, &self.head_oid.unwrap_or(ZERO_OID))
                    .is_none_or(|(t, _)| t.len() >= 24))
        {
            maybe_spawn_background_autowarm(git_bin, self);
        }
        Some(m)
    }

    pub fn has_current_format_index(&self) -> bool {
        let mut hdr = [0u8; HEADER_LEN];
        self.cache_path()
            .and_then(|cp| open_private_ro(&cp)?.read_exact(&mut hdr).ok())
            .is_some_and(|()| {
                &hdr[0..8] == MAGIC
                    && le_u32(&hdr, 8) == FORMAT_VERSION
                    && self.cached_shallow_fp() == Some(le_u32(&hdr, 76))
            })
    }

    pub fn odb_since_window_bounded(&self, head: &Oid20, min_ts: u64, max_commits: usize) -> bool {
        let Some(odb) = GitOdb::open_fast(&self.common_git_dir) else { return false };
        let (mut seen, mut q, mut in_win) = (vec![*head], VecDeque::from([*head]), 0usize);
        while let Some(oid) = q.pop_front() {
            let Some((meta, _)) = odb.read_commit_full(&oid).filter(|(m, _)| !m.extra_parents)
            else {
                return false;
            };
            if meta.commit_time >= min_ts {
                in_win += 1;
                if in_win > max_commits {
                    return false;
                }
                for p in [meta.p0, meta.p1].into_iter().flatten() {
                    if !seen.contains(&p) {
                        if seen.len() >= max_commits * 2 + 8 {
                            return false;
                        }
                        seen.push(p);
                        q.push_back(p);
                    }
                }
            }
        }
        true
    }

    /// Detects a `.gitattributes` entry recorded in `.git/index` while absent as a regular file in
    /// the working tree (`repo_read_index()` lazily populates `the_index` upon hitting a gitlink).
    pub fn has_missing_dircache_gitattributes(&self) -> bool {
        self.any_dircache_gitattributes(|wt_file| {
            !wt_file.symlink_metadata().is_ok_and(|m| m.is_file())
        })
    }

    pub fn for_each_nested_gitattributes_bounded(&self, mut visit: impl FnMut(&Path)) {
        let Some(wt_root) = self.effective_worktree_dir() else { return };
        let (_, _, skipped_heavy) = scan_nested_gitattributes_root(wt_root, true, &mut |cand| {
            visit(cand);
            false
        });
        if !skipped_heavy.is_empty() && self.history_may_touch_heavy_dir() {
            for heavy_dir in skipped_heavy {
                let _ = scan_nested_gitattributes_root(&heavy_dir, false, &mut |cand| {
                    visit(cand);
                    false
                });
            }
        }
    }

    #[inline]
    fn effective_worktree_dir(&self) -> Option<&Path> {
        if self.cfg.is_bare || self.cfg.has_custom_worktree {
            None
        } else {
            Some(self.worktree_root.as_deref().unwrap_or(&self.work_base))
        }
    }

    fn history_may_touch_heavy_dir(&self) -> bool {
        *self.heavy_dir_history_cache.get_or_init(|| self.compute_history_may_touch_heavy_dir())
    }

    fn compute_history_may_touch_heavy_dir(&self) -> bool {
        if self.common_git_dir.join("shallow").exists() {
            return true;
        }
        let Some(sh_fp) = self.cached_shallow_fp() else { return true };
        let Some(cp) = self.cache_path() else { return true };
        let Some(idx) = MappedIndex::open(&cp) else { return true };
        if idx.shallow_fp != sh_fp
            || (idx.repo_flags & REPO_FLAG_COMPLETE_DAG) == 0
            || idx.has_corrupt_block()
        {
            return true;
        }
        if (idx.repo_flags & REPO_FLAG_TOUCHES_HEAVY_DIR) != 0 {
            return true;
        }
        let Some(refs) = self.list_refs_under_prefix("refs/").filter(|r| r.len() <= 512) else {
            return true;
        };
        let mut unindexed_tips: Vec<Oid20> = Vec::new();
        let mut push_tip = |oid: Oid20| {
            if oid != ZERO_OID && idx.lookup_oid(&oid).is_none() && !unindexed_tips.contains(&oid) {
                unindexed_tips.push(oid);
            }
        };
        if let Some(h) = self.non_zero_head() {
            push_tip(h);
        }
        if for_each_other_worktree_head(self, false, |hd| {
            push_tip(hd);
            Some(())
        })
        .is_none()
        {
            return true;
        }
        for pseudo in ["ORIG_HEAD", "MERGE_HEAD", "CHERRY_PICK_HEAD", "REVERT_HEAD", "BISECT_HEAD"]
        {
            match self.resolve_exact_ref_unpeeled(pseudo) {
                Ok(Some(oid)) => push_tip(oid),
                Ok(None) => {}
                Err(()) => return true,
            }
        }
        for (_, oid) in refs {
            push_tip(oid);
        }
        if unindexed_tips.is_empty() {
            return false;
        }
        let Some(odb) = GitOdb::open_fast(&self.common_git_dir) else { return true };
        let mut stack: Vec<Oid20> = Vec::with_capacity(unindexed_tips.len());
        for tip in unindexed_tips {
            let Some(peeled) = odb.peel_any_tag(&tip) else { return true };
            if idx.lookup_oid(&peeled).is_none() && odb.read_commit(&peeled).is_some() {
                stack.push(peeled);
            }
        }
        let mut seen: HashSet<Oid20> = HashSet::new();
        let mut changes: Vec<PathFileChange> = Vec::new();
        while let Some(c) = stack.pop() {
            if !seen.insert(c) || idx.lookup_oid(&c).is_some() {
                continue;
            }
            if seen.len() > 64 {
                return true;
            }
            let Some((tree_oid, parents)) = odb.read_all_parents_and_tree(&c) else {
                return true;
            };
            let p0_tree = match parents.first() {
                Some(p0) => match odb.read_tree_oid_fast(p0) {
                    Some(pt) => Some(pt),
                    None => return true,
                },
                None => None,
            };
            changes.clear();
            if odb.diff_trees_with_paths_checked(
                p0_tree.as_ref(),
                Some(&tree_oid),
                4096,
                &mut changes,
            ) != TreeDiffOutcome::Ok
                || changes.iter().any(|pc| path_touches_heavy_dir(&pc.path))
            {
                return true;
            }
            stack.extend(parents);
        }
        false
    }

    fn any_nested_worktree_gitattributes(&self, mut check: impl FnMut(&Path) -> bool) -> bool {
        let Some(wt) = self.effective_worktree_dir() else { return false };
        let mut seen_dirs: HashSet<Vec<u8>> = HashSet::new();
        let dircache_hit = self.scan_dircache(|p, _, _, _, _| {
            for (i, &b) in p.iter().enumerate() {
                if b == b'/'
                    && seen_dirs.insert(p[..i].to_vec())
                    && (seen_dirs.len() > 4096
                        || path_from_os_bytes(&p[..i])
                            .is_none_or(|rel| check(&wt.join(rel).join(".gitattributes"))))
                {
                    return true;
                }
            }
            false
        });
        if dircache_hit != Some(false) {
            return true;
        }
        let (matched, truncated, skipped_heavy) =
            scan_nested_gitattributes_root(wt, true, &mut check);
        if matched || truncated {
            return true;
        }
        if !skipped_heavy.is_empty() && self.history_may_touch_heavy_dir() {
            for heavy_dir in skipped_heavy {
                let (h_match, h_trunc, _) =
                    scan_nested_gitattributes_root(&heavy_dir, false, &mut check);
                if h_match || h_trunc {
                    return true;
                }
            }
        }
        false
    }

    pub fn has_warn_worktree_gitattributes(&self) -> bool {
        *self.warn_wt_gitattr_cache.get_or_init(|| {
            if self.extra_cfg.has_attr_tree || env::var_os("GIT_ATTR_SOURCE").is_some() {
                return true;
            }
            let check = |p: &Path, nested: bool| {
                check_attr_path(p, 2 * 1024 * 1024, |b| gitattributes_has_warn_syntax(b, nested))
            };
            let check_in_tree = |p: &Path, nested: bool| {
                check_in_tree_attr_path(p, 2 * 1024 * 1024, |b| {
                    gitattributes_has_warn_syntax(b, nested)
                })
            };
            let wt_root = self.effective_worktree_dir();
            check(&self.common_git_dir.join("info/attributes"), false)
                || check(&self.git_dir.join("info/attributes"), false)
                || self.global_attributes_path().is_some_and(|p| check(&p, false))
                || self.system_attributes_paths().iter().any(|p| check(p, false))
                || wt_root.is_some_and(|wt| check_in_tree(&wt.join(".gitattributes"), false))
                || self.any_dircache_gitattributes(|wt_file| {
                    check_dircache_tracked_attr_path(wt_file, 2 * 1024 * 1024, |b| {
                        gitattributes_has_warn_syntax(
                            b,
                            wt_root.is_none_or(|r| wt_file.parent() != Some(r)),
                        )
                    })
                })
                || self.any_nested_worktree_gitattributes(|c| check_in_tree(c, true))
        })
    }

    fn scan_dircache(
        &self,
        on_entry: impl FnMut(&[u8], u32, u16, u16, Oid20) -> bool,
    ) -> Option<bool> {
        if self.cfg.has_custom_worktree {
            return None;
        }
        let idx_path = match env::var_os("GIT_INDEX_FILE") {
            Some(os) if os.is_empty() => return None,
            Some(os) => {
                let pb = PathBuf::from(os);
                if pb.is_absolute() {
                    pb
                } else {
                    let base = if self.cfg.is_bare {
                        &self.work_base
                    } else {
                        self.worktree_root.as_deref().unwrap_or(&self.work_base)
                    };
                    base.join(pb)
                }
            }
            None => self.git_dir.join("index"),
        };
        let bytes_buf = match read_bounded_regular_file(&idx_path, 64 * 1024 * 1024) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Some(false),
            Err(_) => return None,
        };
        scan_dircache_bytes(&bytes_buf, usize::MAX, on_entry)
    }

    pub fn dircache_stage0_oid_for_path(&self, target_path: &[u8]) -> Option<Oid20> {
        let mut found: Option<Oid20> = None;
        let scan = self.scan_dircache(|p, mode, stage, ext_flags, oid| {
            p == target_path
                && (stage != 0
                    || (ext_flags & 0x6000) != 0
                    || (mode & 0o170000) != 0o100000
                    || found.replace(oid).is_some())
        });
        (scan == Some(false)).then_some(found).flatten()
    }

    pub fn has_live_astextplain_attr(&self) -> bool {
        if !self.cfg.has_astextplain_textconv {
            return false;
        }
        *self.live_astextplain_cache.get_or_init(|| {
            if self.cfg.has_custom_worktree
                || self.extra_cfg.has_attr_tree
                || env::var_os("GIT_ATTR_SOURCE").is_some()
            {
                return true;
            }
            let check = |p: &Path| {
                check_attr_path(p, 8 * 1024 * 1024, gitattributes_mentions_astextplain_or_macro)
            };
            let check_in_tree = |p: &Path| {
                check_in_tree_attr_path(
                    p,
                    8 * 1024 * 1024,
                    gitattributes_mentions_astextplain_or_macro,
                )
            };
            let check_sys = |p: &Path| {
                check_attr_path(p, 8 * 1024 * 1024, gitattributes_has_custom_astextplain_or_macro)
            };
            check(&self.common_git_dir.join("info/attributes"))
                || check(&self.git_dir.join("info/attributes"))
                || self.global_attributes_path().is_some_and(|p| check(&p))
                || self.system_attributes_paths().iter().any(|p| check_sys(p))
                || self
                    .effective_worktree_dir()
                    .is_some_and(|wt| check_in_tree(&wt.join(".gitattributes")))
                || self.any_dircache_gitattributes(|wt_file| {
                    check_dircache_tracked_attr_path(
                        wt_file,
                        8 * 1024 * 1024,
                        gitattributes_mentions_astextplain_or_macro,
                    )
                })
                || self.any_nested_worktree_gitattributes(check_in_tree)
        })
    }

    pub(crate) fn system_attributes_paths(&self) -> &[PathBuf] {
        self.system_gitattributes_cache.get_or_init(|| {
            let mut sys_cfg_paths = Vec::new();
            super::push_system_config_paths(&self.git_bin, &mut sys_cfg_paths);
            let mut out = Vec::with_capacity(sys_cfg_paths.len());
            for p in sys_cfg_paths {
                let ga = p.with_file_name("gitattributes");
                if !out.contains(&ga) {
                    out.push(ga);
                }
            }
            out
        })
    }

    pub(crate) fn global_attributes_path(&self) -> Option<PathBuf> {
        match self.cfg.attributes_file {
            Some(ref af) => Some(if af.is_absolute() {
                af.clone()
            } else {
                let base = if self.cfg.is_bare {
                    &self.work_base
                } else {
                    self.worktree_root.as_deref().unwrap_or(&self.work_base)
                };
                base.join(af)
            }),
            None => env::var_os("XDG_CONFIG_HOME")
                .filter(|s| !s.is_empty())
                .map(PathBuf::from)
                .filter(|p| p.is_absolute())
                .or_else(|| user_home_dir().map(|d| d.join(".config")))
                .map(|uc| uc.join("git/attributes")),
        }
    }

    /// Proves the working tree has no unstaged changes using only `.git/index` and `lstat`: every
    /// entry must be an ordinary stage-0 file or symlink whose full cached stat data matches disk.
    /// Any doubt (racy or fresh timestamps, index flags, unknown extensions, symlinked leading
    /// directories, more than `max_entries` files or 4 ms of work) returns `false` so stock Git
    /// decides.
    #[cfg(unix)]
    pub fn dircache_worktree_matches_index(&self, git_bin: &Path, max_entries: usize) -> bool {
        self.worktree_matches_index_and_tree(git_bin, None, max_entries)
    }

    /// `dircache_worktree_matches_index` plus `dircache_matches_clean_tree` from one index read.
    #[cfg(unix)]
    pub fn dircache_and_worktree_match_clean_tree(
        &self,
        git_bin: &Path,
        tree: &Oid20,
        max_entries: usize,
    ) -> bool {
        self.worktree_matches_index_and_tree(git_bin, Some(tree), max_entries)
    }

    #[cfg(unix)]
    fn worktree_matches_index_and_tree(
        &self,
        git_bin: &Path,
        expected_tree: Option<&Oid20>,
        max_entries: usize,
    ) -> bool {
        use std::{
            os::unix::{ffi::OsStrExt, fs::MetadataExt},
            time::{Duration, Instant, SystemTime, UNIX_EPOCH},
        };
        const BUDGET: Duration = Duration::from_millis(4);
        let started = Instant::now();
        if self.cfg.is_bare
            || self.cfg.has_custom_worktree
            || env::var_os("GIT_INDEX_FILE").is_some()
        {
            return false;
        }
        let Some(wt_root) = self.worktree_root.as_deref() else { return false };
        let idx_path = self.git_dir.join("index");
        let Some((idx_meta, bytes)) = read_small_dircache(&idx_path, max_entries) else {
            return false;
        };
        if expected_tree.is_some_and(|t| !dircache_entries_match_tree(&bytes, t)) {
            return false;
        }
        let Ok(now) = SystemTime::now().duration_since(UNIX_EPOCH) else { return false };
        let now_sec = now.as_secs() as i64;
        let (idx_sec, idx_nsec) = (idx_meta.mtime(), idx_meta.mtime_nsec());
        let precompose = self.cfg.effective_precompose_unicode();

        let mut full = wt_root.as_os_str().as_bytes().to_vec();
        if !full.ends_with(b"/") {
            full.push(b'/');
        }
        let root_len = full.len();
        let mut lstat = |rel: &[u8]| {
            full.truncate(root_len);
            full.extend_from_slice(rel);
            fs::symlink_metadata(std::ffi::OsStr::from_bytes(&full))
        };
        let (mut seen, mut last_dir) = (0usize, Vec::<u8>::new());
        let mut attr_dirs = std::collections::HashSet::<Vec<u8>>::new();

        let differs = |path: &[u8], hdr: &[u8], ext_flags: u16| -> bool {
            seen += 1;
            if seen.is_multiple_of(64) && started.elapsed() > BUDGET {
                return true;
            }
            let (mode, flags, size) = (be_u32(hdr, 24), be_u16(hdr, 60), be_u32(hdr, 36));
            let (c_sec, c_nsec) = (be_u32(hdr, 0), be_u32(hdr, 4));
            let (m_sec, m_nsec) = (be_u32(hdr, 8), be_u32(hdr, 12));
            // `0xb000`: assume-unchanged bit plus the two merge-stage bits. `size == 0` on a
            // non-empty blob is Git's smudged marker (`diff.autoRefreshIndex=false` / CRLF warns).
            if (flags & 0xb000) != 0
                || ext_flags != 0
                || !matches!(mode, 0o100644 | 0o100755 | 0o120000)
                || (precompose && !path.is_ascii())
                || (size == 0 && hdr[40..60] != EMPTY_BLOB_OID)
            {
                return true;
            }
            let (m_sec64, m_nsec64) = (i64::from(m_sec), i64::from(m_nsec));
            let not_newer_than_index = if m_nsec == 0 || idx_nsec == 0 {
                m_sec64 <= idx_sec
            } else {
                (m_sec64, m_nsec64) <= (idx_sec, idx_nsec)
            };
            if !not_newer_than_index {
                return true;
            }

            // A directory swapped for a symlink to its old contents keeps every file's stat data,
            // yet Git reports those files as deleted.
            let dir = path.iter().rposition(|&b| b == b'/').map_or(&b""[..], |p| &path[..p]);
            if dir != last_dir.as_slice() {
                let ends = dir.iter().enumerate().filter(|&(_, &b)| b == b'/').map(|(i, _)| i);
                for end in ends.chain((!dir.is_empty()).then_some(dir.len())) {
                    let verified = last_dir.starts_with(&dir[..end])
                        && last_dir.get(end).is_none_or(|&b| b == b'/');
                    if !verified && !lstat(&dir[..end]).is_ok_and(|m| m.is_dir()) {
                        return true;
                    }
                }
                last_dir.clear();
                last_dir.extend_from_slice(dir);
            }

            let Ok(disk) = lstat(path) else { return true };
            let is_link = mode == 0o120000;
            let same_type = if is_link {
                disk.file_type().is_symlink()
            } else {
                disk.is_file() && (disk.mode() & 0o100) == (mode & 0o100)
            };
            // The index keeps only the low 32 bits of each time; wider ones must not alias.
            let fits_u32 = |secs: i64| (0..(1i64 << 32)).contains(&secs);
            let same_stat = disk.len() < (1u64 << 32)
                && disk.len() as u32 == size
                && fits_u32(disk.ctime())
                && fits_u32(disk.mtime())
                && disk.ctime() as u32 == c_sec
                && disk.mtime() as u32 == m_sec
                && (c_nsec == 0 || disk.ctime_nsec() as u32 == c_nsec)
                && (m_nsec == 0 || disk.mtime_nsec() as u32 == m_nsec)
                && disk.dev() as u32 == be_u32(hdr, 16)
                && disk.ino() as u32 == be_u32(hdr, 20)
                && disk.uid() == be_u32(hdr, 28)
                && disk.gid() == be_u32(hdr, 32);
            if !same_type || !same_stat {
                return true;
            }
            // Re-hash content whenever sharing/aliasing the index's second or touched <2s ago.
            let may_be_racy = m_sec64 >= idx_sec
                || m_nsec == 0
                || idx_nsec == 0
                || disk.ctime().saturating_add(2) > now_sec;
            may_be_racy
                && !self.racy_entry_content_matches(
                    git_bin,
                    wt_root,
                    path,
                    is_link,
                    &hdr[40..60],
                    &mut attr_dirs,
                )
        };
        if scan_dircache_entries(&bytes, max_entries, differs) != Some(false)
            || started.elapsed() > BUDGET
        {
            return false;
        }
        let stamp = |m: &fs::Metadata| (m.dev(), m.ino(), m.len(), m.mtime(), m.mtime_nsec());
        dircache_checksum_ok(&bytes)
            && fs::metadata(&idx_path).is_ok_and(|m| stamp(&m) == stamp(&idx_meta))
    }

    #[cfg(not(unix))]
    pub fn dircache_worktree_matches_index(&self, _git_bin: &Path, _max_entries: usize) -> bool {
        false
    }

    #[cfg(not(unix))]
    pub fn dircache_and_worktree_match_clean_tree(
        &self,
        _git_bin: &Path,
        _tree: &Oid20,
        _max_entries: usize,
    ) -> bool {
        false
    }

    /// Re-hashes one entry and requires that no attribute could make Git transform its content
    /// first: line-ending rules are inert without `\r`, and `filter`/`ident`/`working-tree-encoding`
    /// must not be mentioned by any attributes file that applies to `path`.
    #[cfg(unix)]
    fn racy_entry_content_matches(
        &self,
        _git_bin: &Path,
        wt_root: &Path,
        path: &[u8],
        is_link: bool,
        oid: &[u8],
        checked_dirs: &mut std::collections::HashSet<Vec<u8>>,
    ) -> bool {
        use std::os::unix::ffi::{OsStrExt, OsStringExt};
        const MAX_BYTES: usize = 1024 * 1024;
        let in_wt = |rel: &[u8]| wt_root.join(std::ffi::OsStr::from_bytes(rel));
        let content = if is_link {
            fs::read_link(in_wt(path)).ok().map(|t| t.into_os_string().into_vec())
        } else {
            read_bounded_regular_file(&in_wt(path), MAX_BYTES).ok().filter(|b| !b.contains(&b'\r'))
        };
        let Some(content) = content else { return false };
        let mut blob = format!("blob {}\0", content.len()).into_bytes();
        blob.extend_from_slice(&content);
        if crate::odb::sha1_bytes(&blob) != oid {
            return false;
        }
        if is_link {
            return true;
        }

        let risky = |p: &Path, nested: bool| {
            check_attr_path(p, MAX_BYTES, |b| {
                gitattributes_has_warn_syntax(b, nested)
                    || [&b"filter"[..], b"ident", b"encoding"]
                        .iter()
                        .any(|t| b.windows(t.len()).any(|w| w == *t))
            })
        };
        let risky_in_tree = |p: &Path, nested: bool| {
            p.symlink_metadata().is_ok_and(|m| m.file_type().is_symlink()) || risky(p, nested)
        };
        let system_risky = || self.system_attributes_paths().iter().any(|p| risky(p, false));
        if checked_dirs.insert(Vec::new())
            && (self.extra_cfg.has_attr_tree
                || env::var_os("GIT_ATTR_SOURCE").is_some()
                || system_risky()
                || self.global_attributes_path().is_some_and(|p| risky(&p, false))
                || risky(&self.common_git_dir.join("info/attributes"), false)
                || risky_in_tree(&wt_root.join(".gitattributes"), false))
        {
            return false;
        }
        path.iter().enumerate().filter(|&(_, &b)| b == b'/').all(|(i, _)| {
            !checked_dirs.insert(path[..i].to_vec())
                || !risky_in_tree(&in_wt(&path[..i]).join(".gitattributes"), true)
        })
    }

    fn any_dircache_gitattributes(&self, mut pred: impl FnMut(&Path) -> bool) -> bool {
        let wt_dir = self.effective_worktree_dir();
        self.scan_dircache(|p, _, _, _, _| {
            is_gitattributes_path(p)
                && match (wt_dir, path_from_os_bytes(p)) {
                    (Some(wt), Some(rel)) => pred(&wt.join(rel)),
                    _ => true,
                }
        }) != Some(false)
    }

    pub fn has_ambiguous_head_ref(&self) -> bool {
        self.ambiguous_head_loose
            || self.packed_refs.ambiguous_head
            || (self.cfg.is_reftable
                && self.head_oid.is_some_and(|h| h != ZERO_OID)
                && self.packed_refs.resolve_reftable_dwim("HEAD", false).is_none())
    }

    /// Verifies that `safe.directory`, `safe.bareRepository`, and `trace2` cannot cause Git to
    /// reject or audit this repository differently from an in-process shortcut.
    pub fn is_trusted_same_owner_worktree(&self) -> bool {
        if self.cfg.passthrough_only
            || self.cfg.is_bare
            || self.cfg.has_custom_worktree
            || self.cfg.has_trace2
            || env::var_os("GIT_TEST_ASSUME_DIFFERENT_OWNER").is_some()
            || !self.packed_refs.valid
        {
            return false;
        }
        let is_dot_git = self.git_dir.file_name().is_some_and(|n| n == ".git")
            || self.common_git_dir.file_name().is_some_and(|n| n == ".git")
            || self.worktree_root.as_ref().is_some_and(|wt| wt.join(".git").exists());
        if !is_dot_git {
            return false;
        }
        let wt_opt = self.worktree_root.as_deref();
        let c_parent =
            self.common_git_dir.parent().filter(|&p| p != self.work_base && wt_opt != Some(p));
        let dirs = [
            Some(self.git_dir.as_path()),
            (self.common_git_dir != self.git_dir).then_some(self.common_git_dir.as_path()),
            Some(self.work_base.as_path()),
            wt_opt.filter(|&wt| wt != self.work_base),
            c_parent,
        ];
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let uid = crate::sys::euid();
            !(uid == 0 && env::var_os("SUDO_UID").is_some())
                && dirs.into_iter().flatten().all(|p| fs::metadata(p).is_ok_and(|m| m.uid() == uid))
        }
        #[cfg(windows)]
        {
            super::win_all_dirs_owned_by_user(&dirs)
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = dirs;
            false
        }
    }

    #[inline]
    pub fn has_commit_graph_changed_paths(&self) -> bool {
        has_commit_graph_changed_paths(&self.common_git_dir)
    }

    pub fn has_any_notes_ref(&self) -> bool {
        has_any_env(&["GIT_NOTES_REF", "GIT_NOTES_DISPLAY_REF"])
            || fs::read_dir(self.common_git_dir.join("refs/notes"))
                .is_ok_and(|mut r| r.next().is_some())
            || self.packed_refs.has_prefix(b"refs/notes/")
    }

    pub fn has_mailmap_file(&self) -> bool {
        let absent = |p: &Path| matches!(p.symlink_metadata(), Err(e) if e.kind() == std::io::ErrorKind::NotFound);
        if !absent(&self.work_base.join(".mailmap"))
            || self.worktree_root.as_ref().is_some_and(|wt| !absent(&wt.join(".mailmap")))
        {
            return true;
        }
        if self.cfg.is_bare || self.worktree_root.is_none() {
            let Some(hd) = self.non_zero_head() else { return false };
            let Some(odb) = GitOdb::open_fast(&self.common_git_dir) else { return true };
            let Some(rt) = odb.read_tree_oid_fast(&hd) else { return true };
            return !matches!(odb.lookup_tree_path_entry(&rt, &[b".mailmap"], false), Some(None));
        }
        false
    }
}

pub(crate) fn scan_dircache_bytes(
    bytes: &[u8],
    max_entries: usize,
    mut on_entry: impl FnMut(&[u8], u32, u16, u16, Oid20) -> bool,
) -> Option<bool> {
    scan_dircache_entries(bytes, max_entries, |path, hdr, ext_flags| {
        let stage = (be_u16(hdr, 60) >> 12) & 3;
        on_entry(path, be_u32(hdr, 24), stage, ext_flags, hdr[40..60].try_into().unwrap())
    })
}

/// Walks every `DIRC` entry, passing `(path, 62-byte fixed header, extended flags)`. Returns
/// `Some(true)` once `on_entry` does, `Some(false)` after a clean full scan, `None` if malformed.
fn scan_dircache_entries(
    bytes: &[u8],
    max_entries: usize,
    mut on_entry: impl FnMut(&[u8], &[u8], u16) -> bool,
) -> Option<bool> {
    (bytes.len() >= 32 && &bytes[0..4] == b"DIRC").then_some(())?;
    let (ver, count, end) = (be_u32(bytes, 4), be_u32(bytes, 8) as usize, bytes.len() - 20);
    (matches!(ver, 2..=4) && count <= max_entries && count <= (end - 12) / 62).then_some(())?;
    let (mut pos, mut prev_path) = (12usize, Vec::<u8>::new());
    for _ in 0..count {
        (pos + 62 <= end).then_some(())?;
        let (hdr, flags) = (&bytes[pos..pos + 62], be_u16(bytes, pos + 60));
        let extended = ver >= 3 && (flags & 0x4000) != 0;
        let hdr_len = if extended { 64usize } else { 62usize };
        (pos + hdr_len <= end).then_some(())?;
        let ext_flags = if extended { be_u16(bytes, pos + 62) } else { 0 };
        if ver <= 3 {
            let (ps, hint) = (pos + hdr_len, (flags & 0x0fff) as usize);
            let rel_nul = if hint < 0x0fff {
                (ps + hint < end && bytes[ps + hint] == 0).then_some(hint)?
            } else {
                bytes[ps..end].iter().position(|&b| b == 0)?
            };
            if on_entry(&bytes[ps..ps + rel_nul], hdr, ext_flags) {
                return Some(true);
            }
            pos = pos.checked_add((hdr_len + rel_nul + 8) & !7).filter(|&p| p <= end)?;
        } else {
            let mut cur = pos + hdr_len;
            let mut b = *bytes.get(cur).filter(|_| cur < end)?;
            cur += 1;
            let mut strip = (b & 0x7f) as usize;
            while (b & 0x80) != 0 {
                b = *bytes.get(cur).filter(|_| cur < end)?;
                cur += 1;
                strip = strip.checked_add(1)?.checked_mul(128)? | ((b & 0x7f) as usize);
            }
            let keep = prev_path.len().checked_sub(strip)?;
            let rel_nul = bytes[cur..end].iter().position(|&b| b == 0)?;
            prev_path.truncate(keep);
            prev_path.extend_from_slice(&bytes[cur..cur + rel_nul]);
            if on_entry(&prev_path, hdr, ext_flags) {
                return Some(true);
            }
            pos = cur + rel_nul + 1;
        }
    }
    while pos + 8 <= end {
        if !bytes[pos].is_ascii_uppercase() {
            return None;
        }
        let ext_len = be_u32(bytes, pos + 4) as usize;
        pos = pos.checked_add(8).and_then(|p| p.checked_add(ext_len)).filter(|&p| p <= end)?;
    }
    (pos == end).then_some(false)
}

const MAX_DIRCACHE_CLEAN_CHECK_BYTES: usize = 8 * 1024 * 1024;

/// Reads a `DIRC` v2/v3/v4 index of at most `max_entries` entries, judging the 12-byte header
/// before reading the rest. The metadata belongs to the very file the bytes came from.
#[cfg(unix)]
fn read_small_dircache(path: &Path, max_entries: usize) -> Option<(fs::Metadata, Vec<u8>)> {
    let mut f = crate::sys::open_nonblocking_ro(path).ok()?;
    let meta = f.metadata().ok()?;
    let len = usize::try_from(meta.len()).ok()?;
    (meta.is_file() && (32..=MAX_DIRCACHE_CLEAN_CHECK_BYTES).contains(&len)).then_some(())?;
    let mut hdr = [0u8; 12];
    f.read_exact(&mut hdr).ok()?;
    (&hdr[..4] == b"DIRC"
        && matches!(be_u32(&hdr, 4), 2..=4)
        && be_u32(&hdr, 8) as usize <= max_entries)
        .then_some(())?;
    let mut bytes = Vec::with_capacity(len + 1);
    bytes.extend_from_slice(&hdr);
    f.take((len - hdr.len() + 1) as u64).read_to_end(&mut bytes).ok()?;
    (bytes.len() == len).then_some((meta, bytes))
}

#[cfg(unix)]
const EMPTY_BLOB_OID: Oid20 = [
    0xe6, 0x9d, 0xe2, 0x9b, 0xb2, 0xd1, 0xd6, 0x43, 0x4b, 0x8b, 0x29, 0xae, 0x77, 0x5a, 0xd8, 0xc2,
    0xe4, 0x8c, 0x53, 0x91,
];

fn eoie_extensions_offset(bytes: &[u8], end: usize) -> Option<usize> {
    // Git's SHA-1 `EOIE` extension sits immediately before the 20-byte index trailer:
    // 4-byte `"EOIE"` + 4-byte length (`24` = 4-byte offset + 20-byte SHA-1 of extension headers).
    let eoie = end.checked_sub(32)?;
    if eoie < 12 || &bytes[eoie..eoie + 4] != b"EOIE" || be_u32(bytes, eoie + 4) != 24 {
        return None;
    }
    let ext_off = be_u32(bytes, eoie + 8) as usize;
    if ext_off < 12 || ext_off > eoie {
        return None;
    }
    let mut hdrs = Vec::with_capacity(64);
    let mut pos = ext_off;
    while pos < eoie {
        if pos + 8 > eoie {
            return None;
        }
        hdrs.extend_from_slice(&bytes[pos..pos + 8]);
        let ext_len = be_u32(bytes, pos + 4) as usize;
        pos = pos.checked_add(8)?.checked_add(ext_len)?;
        if pos > eoie {
            return None;
        }
    }
    (pos == eoie && crate::odb::sha1_bytes(&hdrs) == bytes[eoie + 12..eoie + 32]).then_some(ext_off)
}

fn scan_dircache_extensions(
    bytes: &[u8],
    mut pos: usize,
    end: usize,
    num_entries: usize,
) -> Option<Oid20> {
    let mut root_tree: Option<Oid20> = None;
    while pos + 8 <= end {
        let sig = &bytes[pos..pos + 4];
        if !sig[0].is_ascii_uppercase() {
            return None;
        }
        let ext_len = be_u32(bytes, pos + 4) as usize;
        let ext_start = pos + 8;
        let ext_end = ext_start.checked_add(ext_len).filter(|&p| p <= end)?;
        if sig == b"TREE" {
            if root_tree.is_some() {
                return None;
            }
            let tdata = &bytes[ext_start..ext_end];
            if tdata.first() != Some(&0) {
                return None;
            }
            let rest = &tdata[1..];
            let nl = rest.iter().position(|&b| b == b'\n')?;
            let counts = &rest[..nl];
            let sp = counts.iter().position(|&b| b == b' ')?;
            let (ec_b, sc_b) = (&counts[..sp], &counts[sp + 1..]);
            if ec_b.is_empty()
                || sc_b.is_empty()
                || !ec_b.iter().all(u8::is_ascii_digit)
                || !sc_b.iter().all(u8::is_ascii_digit)
            {
                return None;
            }
            let ec: usize = std::str::from_utf8(ec_b).ok()?.parse().ok()?;
            if ec != num_entries {
                return None;
            }
            let oid_start = 1 + nl + 1;
            let oid: Oid20 = tdata.get(oid_start..oid_start + 20)?.try_into().ok()?;
            root_tree = Some(oid);
        }
        pos = ext_end;
    }
    (pos == end).then_some(root_tree).flatten()
}

/// Checks whether `<git_dir>/index` (`<= 8 MiB`, `DIRC` v2/v3/v4) cleanly matches `expected_tree`:
/// runs an `O(1)` `EOIE` extension pre-check before entry-scanning or SHA-1 hashing so dirty
/// indexes bail immediately, then verifies all entries (rejecting `stage != 0`, `CE_INTENT_TO_ADD`,
/// `0o160000` gitlinks), rejects any mandatory extension (`!sig[0].is_ascii_uppercase()`), confirms
/// the root `TREE` OID & entry count, and verifies the trailing 20-byte SHA-1 (or all-zero
/// `index.skipHash=true` trailer).
pub fn dircache_matches_clean_tree(git_dir: &Path, expected_tree: &Oid20) -> bool {
    let idx_path = git_dir.join("index");
    let Ok(meta) = fs::metadata(&idx_path) else {
        return false;
    };
    if !meta.is_file() || meta.len() < 32 || meta.len() > MAX_DIRCACHE_CLEAN_CHECK_BYTES as u64 {
        return false;
    }
    let Ok(bytes) = read_bounded_regular_file(&idx_path, MAX_DIRCACHE_CLEAN_CHECK_BYTES) else {
        return false;
    };
    dircache_entries_match_tree(&bytes, expected_tree) && dircache_checksum_ok(&bytes)
}

/// Trailing SHA-1, or the all-zero trailer `index.skipHash=true` writes.
fn dircache_checksum_ok(bytes: &[u8]) -> bool {
    let (body, trailer) = bytes.split_at(bytes.len() - 20);
    trailer == ZERO_OID || crate::odb::sha1_bytes(body) == trailer
}

/// `dircache_matches_clean_tree` on bytes already in memory, without the checksum.
fn dircache_entries_match_tree(bytes: &[u8], expected_tree: &Oid20) -> bool {
    if bytes.len() < 32 || &bytes[0..4] != b"DIRC" {
        return false;
    }
    let (ver, num_entries, end) = (be_u32(bytes, 4), be_u32(bytes, 8) as usize, bytes.len() - 20);
    if !matches!(ver, 2..=4) || num_entries > (end - 12) / 62 {
        return false;
    }

    if let Some(ext_off) = eoie_extensions_offset(bytes, end)
        && scan_dircache_extensions(bytes, ext_off, end, num_entries) != Some(*expected_tree)
    {
        return false;
    }

    let (mut pos, mut prev_path_len) = (12usize, 0usize);
    for _ in 0..num_entries {
        if pos + 62 > end {
            return false;
        }
        let (mode, flags) = (be_u32(bytes, pos + 24), be_u16(bytes, pos + 60));
        let (stage, extended) = ((flags >> 12) & 3, ver >= 3 && (flags & 0x4000) != 0);
        if stage != 0 || (mode & 0o170000) == 0o160000 {
            return false;
        }
        let hdr_len = if extended { 64usize } else { 62usize };
        if pos + hdr_len > end {
            return false;
        }
        if extended && (be_u16(bytes, pos + 62) & 0x2000) != 0 {
            return false;
        }
        if ver <= 3 {
            let (ps, hint) = (pos + hdr_len, (flags & 0x0fff) as usize);
            let Some(rel_nul) = (if hint < 0x0fff {
                (ps + hint < end && bytes[ps + hint] == 0).then_some(hint)
            } else {
                bytes[ps..end].iter().position(|&b| b == 0)
            }) else {
                return false;
            };
            let Some(next_pos) =
                pos.checked_add((hdr_len + rel_nul + 8) & !7).filter(|&p| p <= end)
            else {
                return false;
            };
            pos = next_pos;
        } else {
            let mut cur = pos + hdr_len;
            let Some(&first_b) = bytes.get(cur).filter(|_| cur < end) else {
                return false;
            };
            let mut b = first_b;
            cur += 1;
            let mut strip = (b & 0x7f) as usize;
            while (b & 0x80) != 0 {
                let Some(&nb) = bytes.get(cur).filter(|_| cur < end) else {
                    return false;
                };
                b = nb;
                cur += 1;
                let Some(next_strip) = strip
                    .checked_add(1)
                    .and_then(|v| v.checked_mul(128))
                    .map(|v| v | ((b & 0x7f) as usize))
                else {
                    return false;
                };
                strip = next_strip;
            }
            let Some(keep) = prev_path_len.checked_sub(strip) else {
                return false;
            };
            let Some(rel_nul) = bytes[cur..end].iter().position(|&b| b == 0) else {
                return false;
            };
            let Some(new_len) = keep.checked_add(rel_nul) else {
                return false;
            };
            prev_path_len = new_len;
            pos = cur + rel_nul + 1;
        }
    }

    scan_dircache_extensions(bytes, pos, end, num_entries) == Some(*expected_tree)
}

#[cfg(unix)]
fn same_filesystem(a: &Path, b: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    matches!((fs::metadata(a), fs::metadata(b)), (Ok(ma), Ok(mb)) if ma.dev() == mb.dev())
}
#[cfg(not(unix))]
fn same_filesystem(_: &Path, _: &Path) -> bool {
    true
}

#[cfg(unix)]
fn is_searchable_dir(p: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt;
    fs::metadata(p).is_ok_and(|m| m.is_dir())
        && std::ffi::CString::new(p.as_os_str().as_bytes())
            .is_ok_and(|c| unsafe { libc::access(c.as_ptr(), libc::X_OK) == 0 })
}
#[cfg(not(unix))]
fn is_searchable_dir(p: &Path) -> bool {
    fs::metadata(p).is_ok_and(|m| m.is_dir()) && fs::read_dir(p).is_ok()
}

fn has_symlink_head(gd: &Path) -> bool {
    fs::symlink_metadata(gd.join("HEAD")).is_ok_and(|m| m.file_type().is_symlink())
}

fn is_valid_git_dir(gd: &Path) -> bool {
    if has_symlink_head(gd) {
        return false;
    }
    let Ok(head_raw) = fs::read(gd.join("HEAD")) else { return false };
    let head = head_raw.trim_ascii_end();
    let head_ok = match head.strip_prefix(b"ref:") {
        Some(rest) => rest.trim_ascii_start().starts_with(b"refs/"),
        None => head.len() >= 40 && head[..40].iter().all(u8::is_ascii_hexdigit),
    };
    if !head_ok {
        return false;
    }
    let common = resolve_common_dir(gd);
    let has_objects = env::var_os("GIT_OBJECT_DIRECTORY").map_or_else(
        || common.join("objects").is_dir(),
        |d| !d.is_empty() && Path::new(&d).is_dir(),
    );
    has_objects && (common.join("refs").is_dir() || common.join("reftable").is_dir())
}

#[inline]
fn resolve_valid_gitdir(path: &Path) -> Option<PathBuf> {
    let meta = fs::metadata(path).ok()?;
    let resolved = if meta.is_dir() {
        path.to_path_buf()
    } else if meta.is_file() {
        let raw = fs::read(path).ok()?;
        let p = path_from_os_bytes(trim_crlf(&raw).strip_prefix(b"gitdir: ")?)
            .filter(|p| !p.as_os_str().is_empty())?;
        if p.is_absolute() { p } else { path.parent().unwrap_or(Path::new("")).join(p) }
    } else {
        return None;
    };
    is_valid_git_dir(&resolved).then_some(resolved)
}

fn discover_git_dir(start: &Path) -> Option<(PathBuf, Option<PathBuf>)> {
    let mut cur = start.to_path_buf();
    loop {
        let dot_git = cur.join(".git");
        match fs::metadata(&dot_git) {
            Ok(m) if m.is_file() => return Some((resolve_valid_gitdir(&dot_git)?, Some(cur))),
            Ok(m) if m.is_dir() && has_symlink_head(&dot_git) => return None,
            Ok(m) if m.is_dir() && is_valid_git_dir(&dot_git) => return Some((dot_git, Some(cur))),
            _ if has_symlink_head(&cur)
                && cur.join("objects").is_dir()
                && (cur.join("refs").is_dir() || cur.join("reftable").is_dir()) =>
            {
                return None;
            }
            _ if is_valid_git_dir(&cur) => return Some((cur, None)),
            _ => {}
        }
        let prev = cur.clone();
        if !cur.pop() || !same_filesystem(&prev, &cur) {
            return None;
        }
    }
}

/// Mirrors Git's `GIT_CEILING_DIRECTORIES` rule for a repository found at `found` from `cwd` (both
/// canonical): the start directory is never excluded, and a ceiling strictly above `cwd` limits the
/// ascent to directories strictly below it. Relative and missing entries are skipped as in Git. An
/// empty entry (which disables canonicalization of later entries) defers, and so does a missing one
/// spelled with `..` (or quoted, on Windows), which Git may still resolve to a real ceiling.
fn ceilings_allow_discovery(cwd: &Path, found: &Path) -> bool {
    let Some(raw) = env::var_os("GIT_CEILING_DIRECTORIES").filter(|v| !v.is_empty()) else {
        return true;
    };
    crate::sys::path_eq(cwd, found)
        || env::split_paths(&raw).all(|entry| {
            if entry.as_os_str().is_empty() {
                return false;
            }
            if !entry.is_absolute() {
                return true;
            }
            match fs::canonicalize(&entry).map(strip_win_verbatim) {
                Ok(ceil) => {
                    crate::sys::path_eq(&ceil, cwd)
                        || !crate::sys::path_starts_with(cwd, &ceil)
                        || (crate::sys::path_starts_with(found, &ceil)
                            && !crate::sys::path_eq(found, &ceil))
                }
                Err(e) => {
                    !entry.components().any(|c| c == std::path::Component::ParentDir)
                        && !(cfg!(windows) && raw.as_encoded_bytes().contains(&b'"'))
                        && matches!(
                            e.kind(),
                            std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                        )
                }
            }
        })
}

#[inline]
fn trim_crlf(raw: &[u8]) -> &[u8] {
    let s = raw.strip_suffix(b"\n").unwrap_or(raw);
    s.strip_suffix(b"\r").unwrap_or(s)
}

fn resolve_common_dir(git_dir: &Path) -> PathBuf {
    fs::read(git_dir.join("commondir"))
        .ok()
        .and_then(|raw| path_from_os_bytes(trim_crlf(&raw)).filter(|p| !p.as_os_str().is_empty()))
        .map_or_else(
            || git_dir.to_path_buf(),
            |p| if p.is_absolute() { p } else { git_dir.join(p) },
        )
}

pub(crate) fn history_overridden_loose(common: &Path) -> bool {
    common.join("info/grafts").exists()
        || fs::read_dir(common.join("refs/replace")).is_ok_and(|mut r| r.next().is_some())
}

#[cfg(any(not(windows), test))]
fn is_nonbenign_system_gitconfig(
    path: &Path,
    git_dir_canon: &Path,
    has_symlink_gitdir: bool,
) -> bool {
    let mut tc = ConfigFacts::default();
    let mut te = ExtraConfigFacts::default();
    let need = scan_git_config_file(path, git_dir_canon, has_symlink_gitdir, &mut tc, &mut te, 0);
    tc.config_hash = 0;
    need || tc != ConfigFacts::default() || te != ExtraConfigFacts::default()
}

fn candidate_config_paths(
    git_bin: &Path,
    git_dir_canon: &Path,
    has_symlink_gitdir: bool,
    common: &Path,
) -> (Vec<PathBuf>, bool) {
    let mut out = Vec::with_capacity(8);
    let mut missing_win_sys_etc = false;
    if !env::var_os("GIT_CONFIG_NOSYSTEM")
        .is_some_and(|v| is_truthy(&v.as_encoded_bytes().to_ascii_lowercase()))
    {
        if let Some(sys) = env::var_os("GIT_CONFIG_SYSTEM") {
            out.push(PathBuf::from(sys));
        } else if !super::push_unambiguous_system_config_paths(git_bin, &mut out) {
            #[cfg(windows)]
            {
                let _ = (git_dir_canon, has_symlink_gitdir);
                missing_win_sys_etc = true;
            }
            #[cfg(not(windows))]
            {
                let mut cands = Vec::with_capacity(8);
                super::push_system_config_paths(git_bin, &mut cands);
                if cands
                    .iter()
                    .any(|p| is_nonbenign_system_gitconfig(p, git_dir_canon, has_symlink_gitdir))
                {
                    missing_win_sys_etc = true;
                } else {
                    out.extend(cands);
                }
            }
        }
    }
    if let Some(gl) = env::var_os("GIT_CONFIG_GLOBAL") {
        out.push(PathBuf::from(gl));
    } else {
        let home = user_home_dir();
        let xdg = env::var_os("XDG_CONFIG_HOME").filter(|s| !s.is_empty()).map(PathBuf::from);
        if let Some(p) = xdg
            .map(|x| x.join("git/config"))
            .or_else(|| home.as_ref().map(|h| h.join(".config/git/config")))
        {
            out.push(p);
        }
        if let Some(h) = home {
            out.push(h.join(".gitconfig"));
        }
    }
    out.push(common.join("config"));
    (out, missing_win_sys_etc)
}

fn find_section_close(line: &[u8]) -> Option<usize> {
    let (mut in_quotes, mut esc) = (false, false);
    for (idx, &b) in line.iter().enumerate().skip(1) {
        if esc {
            esc = false;
        } else if in_quotes && b == b'\\' {
            esc = true;
        } else if b == b'"' {
            in_quotes = !in_quotes;
        } else if !in_quotes && b == b']' {
            return Some(idx);
        }
    }
    None
}

fn is_valid_ini_section_header(inner: &[u8]) -> Option<(&[u8], Option<Vec<u8>>)> {
    let is_sec_char = |b: &u8| b.is_ascii_alphanumeric() || *b == b'-';
    if inner.is_empty() {
        return None;
    }
    let Some(p) = inner.iter().position(|&c| matches!(c, b' ' | b'\t' | b'"' | b'.')) else {
        return inner.iter().all(is_sec_char).then_some((inner, None));
    };
    let sec = &inner[..p];
    if sec.is_empty() || inner[p] == b'"' || !sec.iter().all(is_sec_char) {
        return None;
    }
    if inner[p] == b'.' {
        let sub = &inner[p + 1..];
        let sub_lc = (!sub.is_empty() && sub.iter().all(|b| is_sec_char(b) || *b == b'.'))
            .then(|| sub.iter().map(u8::to_ascii_lowercase).collect())?;
        return Some((sec, Some(sub_lc)));
    }
    let sub = inner[p..].trim_ascii_start().strip_prefix(b"\"")?.strip_suffix(b"\"")?;
    let (mut out, mut esc) = (Vec::with_capacity(sub.len()), false);
    for &b in sub {
        if esc {
            out.push(b);
            esc = false;
        } else if b == b'\\' {
            esc = true;
        } else if b == b'"' {
            return None;
        } else {
            out.push(b);
        }
    }
    (!esc).then_some((sec, Some(out)))
}

fn unquote_and_validate_ini_value(v_raw: &[u8]) -> Option<Cow<'_, [u8]>> {
    if !v_raw.contains(&b'\\') && !v_raw.contains(&b'"') {
        return Some(Cow::Borrowed(v_raw));
    }
    let mut out = Vec::with_capacity(v_raw.len());
    let (mut in_quotes, mut esc) = (false, false);
    for &b in v_raw {
        if esc {
            out.push(match b {
                b'\\' | b'"' => b,
                b'n' => b'\n',
                b't' => b'\t',
                b'b' => 0x08,
                _ => return None,
            });
            esc = false;
        } else if b == b'\\' {
            esc = true;
        } else if b == b'"' {
            in_quotes = !in_quotes;
        } else {
            out.push(b);
        }
    }
    (!in_quotes && !esc).then_some(Cow::Owned(out))
}

fn read_bounded_config_file(path: &Path) -> std::io::Result<Vec<u8>> {
    if path == Path::new("/dev/null") {
        return Ok(Vec::new());
    }
    #[cfg(windows)]
    if path.as_os_str().to_str().is_some_and(|s| s.eq_ignore_ascii_case("NUL")) {
        return Ok(Vec::new());
    }
    read_bounded_regular_file(path, 8 * 1024 * 1024)
}

fn resolve_included_config_path(base_file: &Path, val_clean: &[u8]) -> Option<PathBuf> {
    if val_clean.is_empty()
        || val_clean.contains(&0)
        || val_clean.starts_with(b"%(")
        || val_clean.starts_with(b":(")
    {
        return None;
    }
    let home_slash =
        val_clean.starts_with(b"~/") || (cfg!(windows) && val_clean.starts_with(b"~\\"));
    if val_clean == b"~" || home_slash {
        let home = user_home_dir()?;
        if val_clean == b"~" {
            return Some(home);
        }
        let mut rest = &val_clean[2..];
        while let Some((&b, tail)) = rest.split_first() {
            if b == b'/' || (cfg!(windows) && b == b'\\') {
                rest = tail;
            } else {
                break;
            }
        }
        if rest.is_empty() {
            return Some(home);
        }
        let rel = path_from_os_bytes(rest)?;
        if !crate::sys::is_clean_tilde_rel_path(&rel) {
            return None;
        }
        return Some(home.join(rel));
    }
    (!val_clean.starts_with(b"~"))
        .then(|| path_from_os_bytes(val_clean))
        .flatten()
        .and_then(|p| if p.is_absolute() { Some(p) } else { Some(base_file.parent()?.join(p)) })
}

#[cfg(unix)]
fn pwd_is_symlink_alias(canon_base: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    let Some(pwd_os) = env::var_os("PWD").filter(|p| !p.is_empty()) else { return false };
    let pwd = Path::new(&pwd_os);
    if !pwd.is_absolute() || pwd == canon_base {
        return false;
    }
    let (Ok(mp), Ok(mc)) = (fs::metadata(pwd), fs::metadata(canon_base)) else { return false };
    mp.dev() == mc.dev() && mp.ino() == mc.ino()
}

#[cfg(not(unix))]
fn pwd_is_symlink_alias(_canon_base: &Path) -> bool {
    false
}

fn eval_simple_include_if_gitdir(
    base_file: &Path,
    git_dir_canon: &Path,
    has_symlink_gitdir: bool,
    cond: &[u8],
) -> Option<bool> {
    if cfg!(windows) || has_symlink_gitdir {
        return None;
    }
    let (icase, raw_pat) = match cond.strip_prefix(b"gitdir:") {
        Some(p) => (false, p),
        None => (true, cond.strip_prefix(b"gitdir/i:")?),
    };
    if raw_pat.is_empty()
        || raw_pat.windows(2).any(|w| w == b"//")
        || raw_pat.iter().any(|&b| matches!(b, b'*' | b'?' | b'[' | b'\\' | 0))
    {
        return None;
    }
    let pat_str = std::str::from_utf8(raw_pat).ok()?.strip_suffix('/')?;
    if pat_str.split('/').any(|s| s == "." || s == "..") {
        // Note: leading `./` is handled below; reject interior `.` or `..` segments.
        if !pat_str.starts_with("./") || pat_str[2..].split('/').any(|s| s == "." || s == "..") {
            return None;
        }
    }
    let exp_dir = if let Some(rest) = pat_str.strip_prefix("~/") {
        (!rest.is_empty() && !rest.starts_with('/')).then_some(())?;
        fs::canonicalize(user_home_dir()?).ok()?.join(rest)
    } else if let Some(rest) = pat_str.strip_prefix("./") {
        (!rest.is_empty() && !rest.starts_with('/')).then_some(())?;
        fs::canonicalize(base_file).ok()?.parent()?.join(rest)
    } else {
        (pat_str.starts_with('/') && pat_str.len() > 1).then(|| PathBuf::from(pat_str))?
    };
    let with_slash = |p: &Path| {
        p.to_str().map(|s| if s.ends_with('/') { s.to_string() } else { format!("{s}/") })
    };
    let exp_s = with_slash(&exp_dir)?;
    let mut probe = exp_dir.as_path();
    while !probe.exists() {
        probe = probe.parent()?;
    }
    if fs::canonicalize(probe).ok()?.as_path() != probe {
        return None;
    }
    let gd_s = git_dir_canon.to_str()?;
    if icase {
        (exp_s.is_ascii() && gd_s.is_ascii()).then(|| {
            gd_s.len() >= exp_s.len()
                && gd_s.as_bytes()[..exp_s.len()].eq_ignore_ascii_case(exp_s.as_bytes())
        })
    } else {
        Some(gd_s.starts_with(&exp_s))
    }
}

fn scan_git_config_file(
    path: &Path,
    git_dir_canon: &Path,
    has_symlink_gitdir: bool,
    cfg: &mut ConfigFacts,
    extra: &mut ExtraConfigFacts,
    depth: u8,
) -> bool {
    if depth > 8 {
        return true;
    }
    let raw_bytes = match read_bounded_config_file(path) {
        Ok(b) if !b.contains(&0) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return false,
        _ => {
            cfg.passthrough_only = true;
            return false;
        }
    };
    let bytes = raw_bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(&raw_bytes);
    let (mut section, mut subsec, mut need_git_cfg) =
        (Vec::<u8>::with_capacity(16), None::<Vec<u8>>, false);
    let mut include_if_active: Option<bool> = None;
    let (mut key_buf, mut logical) = (Vec::<u8>::with_capacity(24), Vec::<u8>::new());
    let (mut in_quotes, mut in_bracket, mut in_value, mut continued) = (false, false, false, false);
    for raw_line in bytes.split(|&b| b == b'\n') {
        let trimmed_cr = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        let (mut esc, mut cut) = (false, trimmed_cr.len());
        let log_ws = logical.iter().all(u8::is_ascii_whitespace);
        for (i, &b) in trimmed_cr.iter().enumerate() {
            if esc {
                esc = false;
            } else if b == b'\\' {
                esc = true;
            } else if b == b'"' {
                in_quotes = !in_quotes;
            } else if !in_quotes {
                let lead_ws = log_ws && trimmed_cr[..i].iter().all(u8::is_ascii_whitespace);
                if !in_value && !in_bracket && b == b'[' && lead_ws {
                    in_bracket = true;
                } else if in_bracket && b == b']' {
                    in_bracket = false;
                } else if !in_bracket && !in_value && b == b'=' {
                    in_value = true;
                } else if !in_bracket && (b == b'#' || b == b';') {
                    let after_sec_ws = log_ws
                        && trimmed_cr[..i].iter().rposition(|&c| c == b']').is_some_and(|pos| {
                            trimmed_cr[..pos].trim_ascii_start().starts_with(b"[")
                                && trimmed_cr[pos + 1..i].iter().all(u8::is_ascii_whitespace)
                        });
                    if in_value || lead_ws || after_sec_ws {
                        cut = i;
                        break;
                    }
                }
            }
        }
        if esc && cut == trimmed_cr.len() {
            cfg.passthrough_only |= !in_value;
            logical.extend_from_slice(&trimmed_cr[..trimmed_cr.len() - 1]);
            continued = true;
            continue;
        }
        let joined: &[u8] = if !continued && logical.is_empty() {
            &trimmed_cr[..cut]
        } else {
            logical.extend_from_slice(&trimmed_cr[..cut]);
            &logical
        };
        let mut line = joined.trim_ascii();
        if line.starts_with(b"[") {
            if let Some(close) = find_section_close(line)
                && let Some((sec_raw, sub)) = is_valid_ini_section_header(&line[1..close])
            {
                mix_config_bytes(&mut cfg.config_hash, b"sec", &line[1..close]);
                section.clear();
                section.extend(sec_raw.iter().map(u8::to_ascii_lowercase));
                subsec = sub;
                if section == b"includeif" {
                    include_if_active = subsec.as_deref().and_then(|cond| {
                        eval_simple_include_if_gitdir(path, git_dir_canon, has_symlink_gitdir, cond)
                    });
                    need_git_cfg |= include_if_active.is_none();
                } else {
                    include_if_active = None;
                    need_git_cfg |= section == b"include" && subsec.is_some();
                }
                line = line[close + 1..].trim_ascii();
            } else {
                cfg.passthrough_only = true;
                line = b"";
            }
        }
        if !line.is_empty() {
            let (k_raw, v_raw, had_eq) = match line.iter().position(|&c| c == b'=') {
                Some(eq) => (line[..eq].trim_ascii(), line[eq + 1..].trim_ascii(), true),
                None => (line, &b""[..], false),
            };
            let valid_key = !section.is_empty()
                && !k_raw.is_empty()
                && k_raw[0].is_ascii_alphabetic()
                && k_raw.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'-')
                && (had_eq || !continued);
            let parsed_val = valid_key.then(|| {
                if had_eq { unquote_and_validate_ini_value(v_raw).map(Some) } else { Some(None) }
            });
            if let Some(Some(val_opt)) = parsed_val {
                key_buf.clear();
                key_buf.extend(k_raw.iter().map(u8::to_ascii_lowercase));
                let (sec_s, key_s, val_s) =
                    (section.as_slice(), key_buf.as_slice(), val_opt.as_deref());
                if (sec_s == b"include" && subsec.is_none()) || sec_s == b"includeif" {
                    match (sec_s, include_if_active, key_s, val_s) {
                        (_, _, b"path", None) => cfg.passthrough_only = true,
                        (b"include", _, b"path", Some(v))
                        | (b"includeif", Some(true), b"path", Some(v)) => {
                            need_git_cfg |= resolve_included_config_path(path, v).is_none_or(|p| {
                                scan_git_config_file(
                                    &p,
                                    git_dir_canon,
                                    has_symlink_gitdir,
                                    cfg,
                                    extra,
                                    depth + 1,
                                )
                            });
                        }
                        (b"includeif", None, _, _) => need_git_cfg = true,
                        _ => {}
                    }
                } else if sec_s == b"safe" {
                    match (subsec.is_none(), key_s, val_s) {
                        (true, b"directory", Some(_)) => {}
                        (true, b"barerepository", Some(v)) if v.eq_ignore_ascii_case(b"all") => {}
                        (true, b"barerepository", Some(v))
                            if v.eq_ignore_ascii_case(b"explicit") =>
                        {
                            need_git_cfg = true;
                        }
                        _ => cfg.passthrough_only = true,
                    }
                } else {
                    // Git's repository-format reader does not follow includes.
                    if depth > 0
                        && (sec_s == b"extensions"
                            || (sec_s == b"core"
                                && subsec.is_none()
                                && matches!(
                                    key_s,
                                    b"bare" | b"repositoryformatversion" | b"worktree"
                                )))
                    {
                        cfg.passthrough_only = true;
                    } else {
                        cfg.apply_entry_opt(&section, subsec.as_deref(), &key_buf, val_s);
                        extra.apply_entry_opt(&section, subsec.as_deref(), &key_buf, val_s);
                    }
                }
            } else {
                cfg.passthrough_only = true;
            }
        }
        logical.clear();
        (in_quotes, in_bracket, in_value, continued) = (false, false, false, false);
    }
    cfg.passthrough_only |= continued || !logical.is_empty();
    need_git_cfg
}

pub(super) fn apply_git_context(cmd: &mut Command, global_args: &[OsString], work_base: &Path) {
    crate::guard::scrub_internal_zgit_env(cmd);
    if !global_args.iter().any(|a| {
        let b = a.as_encoded_bytes();
        b.starts_with(b"-C") || b == b"--git-dir" || b.starts_with(b"--git-dir=")
    }) {
        cmd.arg("-C").arg(strip_win_verbatim(work_base.to_path_buf()));
    }
    cmd.args(global_args);
}

fn query_git_config_list(
    git_bin: &Path,
    global_args: &[OsString],
    work_base: Option<&Path>,
    cfg: &mut ConfigFacts,
    extra: &mut ExtraConfigFacts,
) -> bool {
    let mut cmd = Command::new(git_bin);
    match work_base {
        Some(wb) => apply_git_context(&mut cmd, global_args, wb),
        None => {
            crate::guard::scrub_internal_zgit_env(&mut cmd);
            cmd.args(global_args);
        }
    }
    crate::guard::configure_child_pre_exec(&mut cmd, false, false);
    // `git config` alone treats legacy `GIT_CONFIG` as `--file`; other subcommands ignore it.
    let Some(out) = cmd
        .env_remove("GIT_CONFIG")
        .args(["config", "--includes", "-z", "--list"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .ok()
        .filter(|o| o.status.success())
    else {
        return false;
    };
    for entry in out.stdout.split(|&b| b == 0).filter(|e| !e.is_empty()) {
        match entry.iter().position(|&b| b == b'\n') {
            Some(nl) => {
                cfg.apply_dotted_opt(&entry[..nl], Some(&entry[nl + 1..]));
                extra.apply_dotted_opt(&entry[..nl], Some(&entry[nl + 1..]));
            }
            None => {
                cfg.apply_dotted_opt(entry, None);
                extra.apply_dotted_opt(entry, None);
            }
        }
    }
    true
}

#[inline]
fn has_cand_or_err(p: &Path) -> bool {
    match p.symlink_metadata() {
        Ok(m) => m.is_file() || m.file_type().is_symlink(),
        Err(e) => e.kind() != std::io::ErrorKind::NotFound,
    }
}

fn scan_nested_gitattributes_root(
    root: &Path,
    skip_heavy: bool,
    visit: &mut impl FnMut(&Path) -> bool,
) -> (bool, bool, Vec<PathBuf>) {
    const HEAVY_DIRS: [&[u8]; 3] = [b"node_modules", b"target", b".venv"];
    let mut q: VecDeque<(PathBuf, u8)> = VecDeque::from([(root.to_path_buf(), 0)]);
    let (mut dirs_scanned, mut entries_scanned, mut truncated) = (0usize, 0usize, false);
    let mut skipped_heavy: Vec<PathBuf> = Vec::new();
    while let Some((dir, depth)) = q.pop_front() {
        if depth > 0 {
            let cand = dir.join(".gitattributes");
            if has_cand_or_err(&cand) && visit(&cand) {
                return (true, truncated, skipped_heavy);
            }
        }
        if dirs_scanned >= 1024 || entries_scanned >= 8192 {
            truncated = true;
            break;
        }
        dirs_scanned += 1;
        let rd = match fs::read_dir(&dir) {
            Ok(rd) => rd,
            Err(e) => {
                truncated |= e.kind() != std::io::ErrorKind::NotFound;
                continue;
            }
        };
        for ent_res in rd {
            let Ok(ent) = ent_res else {
                truncated = true;
                continue;
            };
            entries_scanned += 1;
            if entries_scanned > 8192 {
                truncated = true;
                break;
            }
            let fname = ent.file_name();
            let fb = fname.as_encoded_bytes();
            if fb == b".git"
                || (cfg!(any(target_os = "macos", windows)) && fb.eq_ignore_ascii_case(b".git"))
            {
                continue;
            }
            let Ok(ft) = ent.file_type() else {
                truncated = true;
                continue;
            };
            if !ft.is_dir() {
                if !ft.is_file() && ent.path().is_dir() {
                    truncated = true;
                }
                continue;
            }
            let child = ent.path();
            if skip_heavy && HEAVY_DIRS.iter().any(|h| fb.eq_ignore_ascii_case(h)) {
                let cand = child.join(".gitattributes");
                if has_cand_or_err(&cand) && visit(&cand) {
                    return (true, truncated, skipped_heavy);
                }
                skipped_heavy.push(child);
            } else if depth >= 32 || q.len() >= 1024 {
                truncated = true;
            } else {
                q.push_back((child, depth + 1));
            }
        }
    }
    (false, truncated, skipped_heavy)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_minimal_dircache(
        ext_sig: &[u8; 4],
        ext_body: &[u8],
        tree_oid: Option<Oid20>,
    ) -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(b"DIRC");
        buf.extend_from_slice(&2u32.to_be_bytes());
        buf.extend_from_slice(&0u32.to_be_bytes());
        if let Some(oid) = tree_oid {
            let mut tb = Vec::new();
            tb.extend_from_slice(b"\x000 0\n");
            tb.extend_from_slice(&oid);
            buf.extend_from_slice(b"TREE");
            buf.extend_from_slice(&(tb.len() as u32).to_be_bytes());
            buf.extend_from_slice(&tb);
        }
        buf.extend_from_slice(ext_sig);
        buf.extend_from_slice(&(ext_body.len() as u32).to_be_bytes());
        buf.extend_from_slice(ext_body);
        let sha = crate::odb::sha1_bytes(&buf);
        buf.extend_from_slice(&sha);
        buf
    }

    #[test]
    fn dircache_rejects_unknown_mandatory_extensions_and_accepts_optional_uppercase() {
        let tree_oid = crate::odb::EMPTY_TREE_OID;
        let suffix = format!("zgit_dircache_unit_{}", std::process::id());
        let candidates = [
            env::var_os("TMPDIR").map(PathBuf::from).filter(|p| !p.starts_with("/tmp")),
            user_home_dir().map(|h| h.join(".cache").join("scratch")),
            Some(env::temp_dir()),
        ];
        let base = candidates
            .into_iter()
            .flatten()
            .map(|root| root.join(&suffix))
            .find(|cand| {
                let _ = fs::remove_dir_all(cand);
                fs::create_dir_all(cand).is_ok()
            })
            .expect("create unit test scratch directory");

        // Unknown lowercase mandatory extension `abcd` must be rejected by both scanners.
        let mandatory = build_minimal_dircache(b"abcd", b"xyz", Some(tree_oid));
        assert_eq!(scan_dircache_bytes(&mandatory, usize::MAX, |_, _, _, _, _| false), None);
        fs::write(base.join("index"), &mandatory).unwrap();
        assert!(!dircache_matches_clean_tree(&base, &tree_oid));

        // Optional uppercase extension `REUC` must be accepted by both scanners.
        let optional = build_minimal_dircache(b"REUC", b"", Some(tree_oid));
        assert_eq!(scan_dircache_bytes(&optional, usize::MAX, |_, _, _, _, _| false), Some(false));
        fs::write(base.join("index"), &optional).unwrap();
        assert!(dircache_matches_clean_tree(&base, &tree_oid));
        assert!(!dircache_matches_clean_tree(&base, &[0x11; 20]));

        let benign_sys = base.join("benign_gitconfig");
        fs::write(
            &benign_sys,
            b"[credential]\n\thelper = osxkeychain\n[init]\n\tdefaultBranch = main\n",
        )
        .unwrap();
        assert!(!is_nonbenign_system_gitconfig(&benign_sys, &base, false));

        let active_sys = base.join("active_gitconfig");
        fs::write(&active_sys, b"[core]\n\tabbrev = 15\n").unwrap();
        assert!(is_nonbenign_system_gitconfig(&active_sys, &base, false));
        #[cfg(not(windows))]
        assert_eq!(
            super::super::brew_cellar_etc_gitconfig(Path::new(
                "/home/linuxbrew/.linuxbrew/Cellar/git/2.56.1/bin/git"
            )),
            Some(PathBuf::from("/home/linuxbrew/.linuxbrew/etc/gitconfig"))
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn windows_default_system_gitattributes_and_heavy_dir_segments() {
        let win_default = b"# Git for Windows default\n\
            *.doc\tdiff=astextplain\n*.DOC\tdiff=astextplain\n\
            *.docx\tdiff=astextplain\n*.DOCX\tdiff=astextplain\n\
            *.dot\tdiff=astextplain\n*.DOT\tdiff=astextplain\n\
            *.pdf\tdiff=astextplain\n*.PDF\tdiff=astextplain\n\
            *.rtf\tdiff=astextplain\n*.RTF\tdiff=astextplain\n\
            *.docm\tdiff=astextplain\n*.DOCM\tdiff=astextplain\n\
            *.dotx\tdiff=astextplain\n*.DOTX\tdiff=astextplain\n\
            *.dotm\tdiff=astextplain\n*.DOTM\tdiff=astextplain\n\
            *.ods\tdiff=astextplain\n*.ODS\tdiff=astextplain\n\
            *.odf\tdiff=astextplain\n*.ODF\tdiff=astextplain\n\
            *.odt\tdiff=astextplain\n*.ODT\tdiff=astextplain\n";
        assert!(!gitattributes_has_custom_astextplain_or_macro(win_default));
        assert!(gitattributes_has_custom_astextplain_or_macro(b"*.txt diff=astextplain\n"));
        assert!(gitattributes_has_custom_astextplain_or_macro(b"sub/*.doc diff=astextplain\n"));
        assert!(gitattributes_has_custom_astextplain_or_macro(b"[attr]foo diff=astextplain\n"));
        assert!(path_touches_heavy_dir(b"node_modules/pkg/a.js"));
        assert!(path_touches_heavy_dir(b"Target/debug/out"));
        assert!(path_touches_heavy_dir(b"apps/web/.VENV/bin/py"));
        assert!(!path_touches_heavy_dir(b"src/target.rs"));
        assert!(!path_touches_heavy_dir(b"node_modules"));
        assert!(gitattributes_has_warn_syntax(b"\"a\\q b\" text\n", false));
        assert!(gitattributes_has_warn_syntax(b"\"\\041neg\" text\n", false));
        assert!(gitattributes_has_warn_syntax(b"\"foo\"bar text\n", false));
        assert!(gitattributes_has_warn_syntax(b"*.c te\x0cxt\n", false));
        assert!(gitattributes_has_warn_syntax(b"\"[attr]foo\" text\n", true));
        assert!(!gitattributes_has_warn_syntax(b"\"[attr]foo\" text\n", false));
        assert!(gitattributes_has_warn_syntax(b"\"\\133attr]-bad\" text\n", false));
        assert!(gitattributes_mentions_astextplain_or_macro(b"\"\\133attr]foo\" diff=bar\n"));
        assert!(!gitattributes_has_warn_syntax(b"\"a\\t b\" text\n", false));
    }
}
