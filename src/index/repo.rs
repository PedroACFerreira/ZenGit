//! Pure-Rust Git repository & worktree discovery, zero-spawn INI config scanner, `.git/index`
//! `DIRC` v2/v3/v4 attribute guard, and same-owner trust verification.

use std::{
    borrow::Cow,
    collections::VecDeque,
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
        GitOdb, Oid20, ZERO_OID, compute_odb_and_shallow_fingerprints, compute_shallow_fingerprint,
        has_commit_graph_changed_paths, has_missing_alternates,
    },
    sys::{
        be_u16, be_u32, cache_root_dir, le_u32, open_private_ro, path_from_os_bytes,
        read_bounded_regular_file, user_home_dir,
    },
};

use super::{
    FORMAT_VERSION, HEADER_LEN, MAGIC, MappedIndex,
    build::pending_head_tips_for_index,
    cache::{is_autowarm_eligible, maybe_spawn_background_autowarm},
    extract::{gitattributes_has_warn_syntax, gitattributes_mentions_astextplain_or_macro},
    refs::{PackedRefsCache, is_ambig_head_ref_bytes, resolve_worktree_head_raw},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResolveScope {
    WorktreeOnly,
    RefsOnly,
    Full,
}

#[derive(Clone, Debug)]
pub struct RepoContext {
    pub work_base: PathBuf,
    pub worktree_root: Option<PathBuf>,
    pub git_dir: PathBuf,
    pub common_git_dir: PathBuf,
    pub head_oid: Option<Oid20>,
    pub cfg: ConfigFacts,
    pub packed_refs: Arc<PackedRefsCache>,
    ambiguous_head_loose: bool,
    fp_cache: OnceLock<Option<(u32, u32)>>,
    warn_wt_gitattr_cache: OnceLock<bool>,
}

impl RepoContext {
    pub fn resolve(
        git_bin: &Path,
        global_args: &[OsString],
        cwd_overrides: &[OsString],
        git_dir_override: Option<&OsString>,
        cli_cfg: &ConfigFacts,
    ) -> Option<Self> {
        Self::resolve_scope(
            git_bin,
            global_args,
            cwd_overrides,
            git_dir_override,
            cli_cfg,
            ResolveScope::Full,
        )
    }

    pub fn resolve_worktree_only(
        git_bin: &Path,
        global_args: &[OsString],
        cwd_overrides: &[OsString],
        git_dir_override: Option<&OsString>,
        cli_cfg: &ConfigFacts,
    ) -> Option<Self> {
        Self::resolve_scope(
            git_bin,
            global_args,
            cwd_overrides,
            git_dir_override,
            cli_cfg,
            ResolveScope::WorktreeOnly,
        )
    }

    pub fn resolve_refs_only(
        git_bin: &Path,
        global_args: &[OsString],
        cwd_overrides: &[OsString],
        git_dir_override: Option<&OsString>,
        cli_cfg: &ConfigFacts,
    ) -> Option<Self> {
        Self::resolve_scope(
            git_bin,
            global_args,
            cwd_overrides,
            git_dir_override,
            cli_cfg,
            ResolveScope::RefsOnly,
        )
    }

    pub fn resolve_scope(
        git_bin: &Path,
        global_args: &[OsString],
        cwd_overrides: &[OsString],
        git_dir_override: Option<&OsString>,
        cli_cfg: &ConfigFacts,
        scope: ResolveScope,
    ) -> Option<Self> {
        let hydrate_odb = scope == ResolveScope::Full;
        let hydrate_refs = scope != ResolveScope::WorktreeOnly;
        if env::var_os("GIT_CEILING_DIRECTORIES").is_some()
            || env::var_os("GIT_DISCOVERY_ACROSS_FILESYSTEM").is_some()
            || env::var_os("GIT_COMMON_DIR").is_some()
            || env::var_os("GIT_REFERENCE_BACKEND").is_some()
        {
            return None;
        }
        let mut cfg = ConfigFacts::default();
        if env::var_os("GIT_GRAFT_FILE").is_some()
            || env::var_os("GIT_REPLACE_REF_BASE").is_some()
            || env::var_os("GIT_SHALLOW_FILE").is_some()
            || env::var_os("GIT_EXTERNAL_DIFF").is_some()
        {
            cfg.passthrough_only = true;
        }
        if env::var_os("GIT_OBJECT_DIRECTORY").is_some()
            || env::var_os("GIT_ALTERNATE_OBJECT_DIRECTORIES").is_some()
        {
            cfg.index_off = true;
            cfg.passthrough_only = true;
        }
        if env::var_os("GIT_WORK_TREE").is_some()
            || global_args.iter().any(|a| {
                let b = a.as_encoded_bytes();
                b == b"--work-tree" || b.starts_with(b"--work-tree=")
            })
        {
            cfg.has_custom_worktree = true;
        }

        let mut base = env::current_dir().ok()?;
        for step in cwd_overrides {
            if step.is_empty() {
                // Stock `git` treats `-C ""` as a no-op without changing or checking directory.
                continue;
            }
            let p = Path::new(step);
            base = if p.is_absolute() {
                p.to_path_buf()
            } else {
                base.join(p)
            };
            if !is_searchable_dir(&base) {
                return None;
            }
        }
        let canon_base = fs::canonicalize(&base).ok()?;

        let explicit_gd = git_dir_override.cloned().or_else(|| env::var_os("GIT_DIR"));
        let (git_dir, worktree_root) = match explicit_gd {
            Some(gd) => {
                if gd.is_empty() {
                    return None;
                }
                let p = Path::new(&gd);
                let resolved = resolve_gitdir_entry(&if p.is_absolute() {
                    p.to_path_buf()
                } else {
                    canon_base.join(p)
                })
                .filter(|d| is_valid_git_dir(d))?;
                (resolved, None)
            }
            None => discover_git_dir(&canon_base)?,
        };

        let common_raw = resolve_common_dir(&git_dir);
        let same_common = common_raw == git_dir;
        let git_canon = fs::canonicalize(&git_dir).unwrap_or(git_dir);
        let common_canon = if same_common || common_raw == git_canon {
            git_canon.clone()
        } else {
            fs::canonicalize(&common_raw).unwrap_or(common_raw)
        };

        if hydrate_odb {
            cfg.index_off |= history_overridden_loose(&common_canon);
        }
        if has_invalid_git_bool_env() {
            cfg.passthrough_only = true;
        }

        let mut need_git_cfg =
            cfg!(windows) || cli_cfg.saw_include || env::var_os("GIT_CONFIG_PARAMETERS").is_some();
        for p in candidate_config_paths(git_bin, &common_canon) {
            need_git_cfg |= scan_git_config_file(&p, &git_canon, &mut cfg, 0);
        }
        if cfg.worktree_config {
            need_git_cfg |=
                scan_git_config_file(&git_canon.join("config.worktree"), &git_canon, &mut cfg, 0);
        }
        if let Some(cnt_os) = env::var_os("GIT_CONFIG_COUNT") {
            match cnt_os
                .to_str()
                .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
                .and_then(|s| s.parse::<usize>().ok())
                .filter(|&n| n <= 65_536)
            {
                Some(cnt) => {
                    for i in 0..cnt {
                        let Some(k_os) = env::var_os(format!("GIT_CONFIG_KEY_{i}")) else {
                            cfg.passthrough_only = true;
                            break;
                        };
                        let Some(v_os) = env::var_os(format!("GIT_CONFIG_VALUE_{i}")) else {
                            cfg.passthrough_only = true;
                            break;
                        };
                        cfg.apply_dotted_opt(
                            k_os.as_encoded_bytes(),
                            Some(v_os.as_encoded_bytes()),
                        );
                    }
                    need_git_cfg |= cfg.saw_include;
                }
                None => cfg.passthrough_only = true,
            }
        }
        if has_missing_alternates(&common_canon) {
            cfg.passthrough_only = true;
        }
        if hydrate_odb {
            if let Some(ref wt) = worktree_root {
                for rel in [".gitattributes", ".mailmap"] {
                    let p = wt.join(rel);
                    if p.symlink_metadata().is_ok() && p.metadata().is_err() {
                        cfg.passthrough_only = true;
                    }
                }
            }
            let info_attr = common_canon.join("info/attributes");
            if info_attr.symlink_metadata().is_ok() && info_attr.metadata().is_err() {
                cfg.passthrough_only = true;
            }
            if fs::read_dir(common_canon.join("objects/pack")).is_ok_and(|rd| {
                rd.filter_map(Result::ok)
                    .any(|e| e.file_name().as_encoded_bytes().ends_with(b".promisor"))
            }) {
                cfg.passthrough_only = true;
            }
        }
        if need_git_cfg {
            if !hydrate_odb {
                return None;
            }
            let mut sub_cfg = ConfigFacts::default();
            if !query_git_config_list(git_bin, global_args, &canon_base, &mut sub_cfg) {
                return None;
            }
            if cfg!(windows) && sub_cfg.repo_fmt_ver.is_none() {
                return None;
            }
            cfg.merge_from(&sub_cfg);
        }
        cfg.merge_from(cli_cfg);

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
            let ambig = [
                "refs/HEAD",
                "refs/heads/HEAD",
                "refs/tags/HEAD",
                "refs/remotes/HEAD",
                "refs/remotes/HEAD/HEAD",
            ]
            .iter()
            .any(|n| {
                debug_assert!(is_ambig_head_ref_bytes(n.as_bytes()));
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
            packed_refs,
            ambiguous_head_loose,
            fp_cache: OnceLock::new(),
            warn_wt_gitattr_cache: OnceLock::new(),
        })
    }

    #[inline]
    fn cached_fps(&self) -> Option<(u32, u32)> {
        *self
            .fp_cache
            .get_or_init(|| compute_odb_and_shallow_fingerprints(&self.common_git_dir))
    }

    #[inline]
    pub fn cached_odb_meta_fp(&self) -> Option<u32> {
        self.cached_fps().map(|(cg, _)| cg)
    }

    #[inline]
    pub fn cached_shallow_fp(&self) -> Option<u32> {
        if let Some((_, sh)) = self.cached_fps() {
            Some(sh)
        } else {
            compute_shallow_fingerprint(&self.common_git_dir)
        }
    }

    pub fn cache_path(&self) -> Option<PathBuf> {
        let hash = fnv1a_128(self.common_git_dir.as_os_str().as_encoded_bytes());
        Some(cache_root_dir()?.join(format!("{hash:032x}.zgidx")))
    }

    pub fn worktree_walk_path(&self) -> Option<PathBuf> {
        let head = self.head_oid.filter(|&h| h != ZERO_OID)?;
        self.walk_sidecar_path(&head)
    }

    pub fn walk_sidecar_path(&self, head: &Oid20) -> Option<PathBuf> {
        let mut key_bytes = Vec::with_capacity(self.common_git_dir.as_os_str().len() + 21);
        key_bytes.extend_from_slice(self.common_git_dir.as_os_str().as_encoded_bytes());
        key_bytes.push(0);
        key_bytes.extend_from_slice(head);
        let hash = fnv1a_128(&key_bytes);
        cache_root_dir().map(|d| d.join(format!("{hash:032x}.zgwalk")))
    }

    pub fn open_warm_index(&self) -> Option<MappedIndex> {
        let head = self.head_oid.filter(|&h| h != ZERO_OID)?;
        let cp = self.cache_path()?;
        let m = MappedIndex::open(&cp)?;
        if !m.has_current_walk(self, &head) {
            return None;
        }
        let cur_fp = self.cached_odb_meta_fp()?;
        let cur_sh = self.cached_shallow_fp()?;
        if m.cg_fp != cur_fp || m.shallow_fp != cur_sh {
            return None;
        }
        m.run_warm_housekeeping(self, &cp);
        Some(m)
    }

    /// Opens `.zgidx` for commit-addressed queries (`merge-base`, `tag`/`branch`/`for-each-ref`,
    /// `blame`, `last-modified`, `grep <rev>`, `diff -S <A> <B>`, `rev-list --count <rev>`) even
    /// when `HEAD` has advanced by new commits, because every OID already in `m` has immutable
    /// parent edges and Bloom bits; spawns background autowarm if `HEAD` or `cg_fp` moved.
    pub fn open_any_valid_index(&self, git_bin: &Path) -> Option<MappedIndex> {
        if self.cfg.index_off || self.cfg.passthrough_only {
            return None;
        }
        let cp = self.cache_path()?;
        let m = MappedIndex::open(&cp)?;
        let cur_sh = self.cached_shallow_fp()?;
        let cur_fp = self.cached_odb_meta_fp()?;
        if m.shallow_fp != cur_sh || !m.ensure_core_verified() {
            maybe_spawn_background_autowarm(git_bin, self);
            return None;
        }
        m.run_warm_housekeeping(self, &cp);
        let head_stale = self
            .head_oid
            .filter(|&h| h != ZERO_OID)
            .is_some_and(|h| !m.has_current_walk(self, &h));
        let fp_stale = m.cg_fp != cur_fp;
        if fp_stale {
            let ok = GitOdb::open(&self.common_git_dir)
                .is_some_and(|odb| super::build::prev_timestamps_and_parents_unchanged(&m, &odb));
            if !ok {
                if is_autowarm_eligible(self, &cp) {
                    maybe_spawn_background_autowarm(git_bin, self);
                }
                return None;
            }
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
        let Some(cp) = self.cache_path() else {
            return false;
        };
        let Some(mut f) = open_private_ro(&cp) else {
            return false;
        };
        let mut hdr = [0u8; HEADER_LEN];
        if f.read_exact(&mut hdr).is_err() || &hdr[0..8] != MAGIC {
            return false;
        }
        if le_u32(&hdr, 8) != FORMAT_VERSION {
            return false;
        }
        self.cached_shallow_fp() == Some(le_u32(&hdr, 76))
    }

    pub fn odb_since_window_bounded(
        &self,
        head_oid: &Oid20,
        min_ts: u64,
        max_commits: usize,
    ) -> bool {
        let Some(odb) = GitOdb::open_fast(&self.common_git_dir) else {
            return false;
        };
        let mut seen: Vec<Oid20> = Vec::with_capacity(max_commits + 4);
        let mut q = VecDeque::with_capacity(16);
        seen.push(*head_oid);
        q.push_back(*head_oid);
        let mut in_window = 0usize;
        while let Some(oid) = q.pop_front() {
            let Some((meta, _)) = odb.read_commit_full(&oid) else {
                return false;
            };
            if meta.extra_parents {
                return false;
            }
            if meta.commit_time < min_ts {
                continue;
            }
            in_window += 1;
            if in_window > max_commits {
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
        true
    }

    /// Detects the exact condition where stock `git log` changes attribute resolution mid-walk
    /// upon encountering a historical gitlink (`repo_read_index()` lazily populates `the_index`):
    /// a `.gitattributes` entry (at any depth) is recorded in `.git/index` while absent as a
    /// regular file in the working tree.
    pub fn has_missing_dircache_gitattributes(&self) -> bool {
        self.any_dircache_gitattributes(|wt_file| {
            !wt_file.symlink_metadata().is_ok_and(|m| m.is_file())
        })
    }

    pub fn for_each_nested_gitattributes_bounded(&self, mut visit: impl FnMut(&Path)) {
        let Some(ref wt_root) = self.worktree_root else {
            return;
        };
        let mut q: VecDeque<(PathBuf, u8)> = VecDeque::new();
        q.push_back((wt_root.clone(), 0));
        let mut dirs_scanned = 0usize;
        let mut entries_scanned = 0usize;
        while let Some((dir, depth)) = q.pop_front() {
            if dirs_scanned >= 64 {
                break;
            }
            if depth > 0 {
                let cand = dir.join(".gitattributes");
                if cand.symlink_metadata().is_ok_and(|m| m.is_file()) {
                    visit(&cand);
                }
            }
            if depth >= 4 || entries_scanned >= 512 {
                continue;
            }
            dirs_scanned += 1;
            let Ok(rd) = fs::read_dir(&dir) else {
                continue;
            };
            for ent in rd.flatten() {
                entries_scanned += 1;
                if entries_scanned > 512 {
                    break;
                }
                let name = ent.file_name();
                let nb = name.as_encoded_bytes();
                if matches!(
                    nb,
                    b".git"
                        | b"node_modules"
                        | b"target"
                        | b".venv"
                        | b"vendor"
                        | b"dist"
                        | b"build"
                ) {
                    continue;
                }
                if ent.file_type().is_ok_and(|ft| ft.is_dir()) && q.len() < 128 {
                    q.push_back((ent.path(), depth + 1));
                }
            }
        }
    }

    pub fn has_warn_worktree_gitattributes(&self) -> bool {
        *self.warn_wt_gitattr_cache.get_or_init(|| {
            let check_file = |p: &Path, nested: bool| -> bool {
                match read_bounded_regular_file(p, 2 * 1024 * 1024) {
                    Ok(b) => gitattributes_has_warn_syntax(&b, nested),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
                    Err(_) => true,
                }
            };
            if check_file(&self.common_git_dir.join("info/attributes"), false)
                || check_file(&self.git_dir.join("info/attributes"), false)
            {
                return true;
            }
            if let Some(ref wt) = self.worktree_root
                && check_file(&wt.join(".gitattributes"), false)
            {
                return true;
            }
            let wt_root = self.worktree_root.as_deref();
            if self.any_dircache_gitattributes(|wt_file| {
                let nested = wt_root.is_none_or(|r| wt_file != r.join(".gitattributes"));
                check_file(wt_file, nested)
            }) {
                return true;
            }
            let mut warn = false;
            self.for_each_nested_gitattributes_bounded(|cand| {
                if !warn && check_file(cand, true) {
                    warn = true;
                }
            });
            warn
        })
    }

    pub fn dircache_stage0_oid_for_path(&self, target_path: &[u8]) -> Option<Oid20> {
        let idx_path = match env::var_os("GIT_INDEX_FILE").filter(|v| !v.is_empty()) {
            Some(p) => {
                let pb = PathBuf::from(p);
                if pb.is_absolute() {
                    pb
                } else {
                    self.work_base.join(pb)
                }
            }
            None => self.git_dir.join("index"),
        };
        let bytes = read_bounded_regular_file(&idx_path, 64 * 1024 * 1024).ok()?;
        let bytes = &bytes[..];
        if bytes.len() < 32 || &bytes[0..4] != b"DIRC" {
            return None;
        }
        let ver = be_u32(bytes, 4);
        let count = be_u32(bytes, 8) as usize;
        let end = bytes.len() - 20;
        if !matches!(ver, 2..=4) || count > (end - 12) / 62 {
            return None;
        }
        let mut pos = 12usize;
        let mut prev_path: Vec<u8> = Vec::new();
        let mut found: Option<Oid20> = None;
        for _ in 0..count {
            if pos + 62 > end {
                return None;
            }
            let mode = be_u32(bytes, pos + 24);
            let flags = be_u16(bytes, pos + 60);
            let stage = (flags >> 12) & 3;
            let extended = ver >= 3 && (flags & 0x4000) != 0;
            let ext_flags = if extended {
                if pos + 64 > end {
                    return None;
                }
                be_u16(bytes, pos + 62)
            } else {
                0
            };
            let hdr_len = if extended { 64usize } else { 62usize };
            if pos + hdr_len > end {
                return None;
            }
            let oid: Oid20 = bytes[pos + 40..pos + 60].try_into().ok()?;
            let entry_matches = if ver <= 3 {
                let path_start = pos + hdr_len;
                let name_len_hint = (flags & 0x0fff) as usize;
                let rel_nul = if name_len_hint < 0x0fff {
                    if path_start + name_len_hint >= end || bytes[path_start + name_len_hint] != 0 {
                        return None;
                    }
                    name_len_hint
                } else {
                    bytes[path_start..end].iter().position(|&b| b == 0)?
                };
                let p = &bytes[path_start..path_start + rel_nul];
                let m = p == target_path;
                let entry_len = (hdr_len + rel_nul + 8) & !7;
                pos = pos.checked_add(entry_len).filter(|&np| np <= end)?;
                m
            } else {
                let mut cur = pos + hdr_len;
                if cur >= end {
                    return None;
                }
                let mut b = bytes[cur];
                cur += 1;
                let mut strip = (b & 0x7f) as usize;
                while (b & 0x80) != 0 {
                    if cur >= end {
                        return None;
                    }
                    b = bytes[cur];
                    cur += 1;
                    strip = strip.checked_add(1)?.checked_mul(128)? | ((b & 0x7f) as usize);
                }
                if strip > prev_path.len() {
                    return None;
                }
                let rel_nul = bytes[cur..end].iter().position(|&b| b == 0)?;
                let new_prefix_len = prev_path.len() - strip;
                prev_path.truncate(new_prefix_len);
                prev_path.extend_from_slice(&bytes[cur..cur + rel_nul]);
                pos = cur + rel_nul + 1;
                prev_path.as_slice() == target_path
            };
            if entry_matches {
                if stage != 0 || (ext_flags & 0x6000) != 0 || (mode & 0o170000) != 0o100000 {
                    return None;
                }
                if found.replace(oid).is_some() {
                    return None;
                }
            }
        }
        while pos + 8 <= end {
            let sig = &bytes[pos..pos + 4];
            if sig == b"link" || sig == b"sdir" {
                return None;
            }
            let ext_len = be_u32(bytes, pos + 4) as usize;
            let Some(np) = pos.checked_add(8).and_then(|p| p.checked_add(ext_len)) else {
                break;
            };
            if np > end {
                break;
            }
            pos = np;
        }
        found
    }

    pub fn has_live_astextplain_attr(&self) -> bool {
        if !self.cfg.has_astextplain_textconv {
            return false;
        }
        let check_attr_file = |p: &Path| -> bool {
            match read_bounded_regular_file(p, 8 * 1024 * 1024) {
                Ok(b) => gitattributes_mentions_astextplain_or_macro(&b),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
                Err(_) => true,
            }
        };
        if check_attr_file(&self.common_git_dir.join("info/attributes")) {
            return true;
        }
        if let Some(ref wt) = self.worktree_root
            && check_attr_file(&wt.join(".gitattributes"))
        {
            return true;
        }
        if let Some(ref af) = self.cfg.attributes_file {
            let resolved = if af.is_absolute() {
                af.clone()
            } else {
                self.work_base.join(af)
            };
            if check_attr_file(&resolved) {
                return true;
            }
        } else {
            let user_cfg = env::var_os("XDG_CONFIG_HOME")
                .filter(|s| !s.is_empty())
                .map(PathBuf::from)
                .filter(|p| p.is_absolute())
                .or_else(|| user_home_dir().map(|d| d.join(".config")));
            if let Some(uc) = user_cfg
                && check_attr_file(&uc.join("git/attributes"))
            {
                return true;
            }
        }
        self.any_dircache_gitattributes(|wt_file| {
            match read_bounded_regular_file(wt_file, 8 * 1024 * 1024) {
                Ok(b) => gitattributes_mentions_astextplain_or_macro(&b),
                Err(_) => true,
            }
        })
    }

    fn any_dircache_gitattributes(&self, mut pred: impl FnMut(&Path) -> bool) -> bool {
        let idx_path = match env::var_os("GIT_INDEX_FILE").filter(|v| !v.is_empty()) {
            Some(p) => {
                let pb = PathBuf::from(p);
                if pb.is_absolute() {
                    pb
                } else {
                    self.work_base.join(pb)
                }
            }
            None => self.git_dir.join("index"),
        };
        let bytes_buf = match read_bounded_regular_file(&idx_path, 64 * 1024 * 1024) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return false,
            Err(_) => return true,
        };
        let bytes = &bytes_buf[..];
        if bytes.len() < 32 || &bytes[0..4] != b"DIRC" {
            return false;
        }
        let ver = be_u32(bytes, 4);
        let count = be_u32(bytes, 8) as usize;
        let end = bytes.len() - 20;
        if !matches!(ver, 2..=4) || count > (end - 12) / 62 {
            return true;
        }
        let mut pos = 12usize;
        let mut prev_path: Vec<u8> = Vec::new();
        let mut check_path = |p: &[u8]| -> bool {
            if !(p == b".gitattributes" || p.ends_with(b"/.gitattributes")) {
                return false;
            }
            let Some(wt) = &self.worktree_root else {
                return true;
            };
            let Some(rel) = path_from_os_bytes(p) else {
                return true;
            };
            pred(&wt.join(rel))
        };
        for _ in 0..count {
            if pos + 62 > end {
                return true;
            }
            let flags = be_u16(bytes, pos + 60);
            let extended = ver >= 3 && (flags & 0x4000) != 0;
            let hdr_len = if extended { 64usize } else { 62usize };
            if pos + hdr_len > end {
                return true;
            }
            if ver <= 3 {
                let path_start = pos + hdr_len;
                let name_len_hint = (flags & 0x0fff) as usize;
                let rel_nul = if name_len_hint < 0x0fff {
                    if path_start + name_len_hint >= end || bytes[path_start + name_len_hint] != 0 {
                        return true;
                    }
                    name_len_hint
                } else {
                    let Some(n) = bytes[path_start..end].iter().position(|&b| b == 0) else {
                        return true;
                    };
                    n
                };
                let p = &bytes[path_start..path_start + rel_nul];
                if check_path(p) {
                    return true;
                }
                let entry_len = (hdr_len + rel_nul + 8) & !7;
                pos = match pos.checked_add(entry_len) {
                    Some(np) if np <= end => np,
                    _ => return true,
                };
            } else {
                let mut cur = pos + hdr_len;
                if cur >= end {
                    return true;
                }
                let mut b = bytes[cur];
                cur += 1;
                let mut strip = (b & 0x7f) as usize;
                while (b & 0x80) != 0 {
                    if cur >= end {
                        return true;
                    }
                    b = bytes[cur];
                    cur += 1;
                    strip = match strip.checked_add(1).and_then(|s| s.checked_mul(128)) {
                        Some(s) => s | ((b & 0x7f) as usize),
                        None => return true,
                    };
                }
                if strip > prev_path.len() {
                    return true;
                }
                let Some(rel_nul) = bytes[cur..end].iter().position(|&b| b == 0) else {
                    return true;
                };
                let new_prefix_len = prev_path.len() - strip;
                prev_path.truncate(new_prefix_len);
                prev_path.extend_from_slice(&bytes[cur..cur + rel_nul]);
                if check_path(&prev_path) {
                    return true;
                }
                pos = cur + rel_nul + 1;
            }
        }
        while pos + 8 <= end {
            let sig = &bytes[pos..pos + 4];
            if sig == b"link" || sig == b"sdir" {
                return true;
            }
            let ext_len = be_u32(bytes, pos + 4) as usize;
            pos = match pos.checked_add(8).and_then(|p| p.checked_add(ext_len)) {
                Some(np) if np <= end => np,
                _ => break,
            };
        }
        false
    }

    pub fn has_ambiguous_head_ref(&self) -> bool {
        self.ambiguous_head_loose || self.packed_refs.ambiguous_head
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
            || self
                .worktree_root
                .as_ref()
                .is_some_and(|wt| wt.join(".git").exists());
        #[cfg(unix)]
        if is_dot_git {
            use std::os::unix::fs::MetadataExt;
            let cur_uid = crate::sys::euid();
            if cur_uid == 0 && env::var_os("SUDO_UID").is_some() {
                return false;
            }
            let check_uid = |p: &Path| fs::metadata(p).is_ok_and(|m| m.uid() == cur_uid);
            if !check_uid(&self.git_dir) {
                return false;
            }
            if self.common_git_dir != self.git_dir && !check_uid(&self.common_git_dir) {
                return false;
            }
            if !check_uid(&self.work_base) {
                return false;
            }
            if let Some(ref wt_root) = self.worktree_root
                && wt_root != &self.work_base
                && !check_uid(wt_root)
            {
                return false;
            }
            if let Some(wt) = self.common_git_dir.parent()
                && wt != self.work_base
                && self.worktree_root.as_deref() != Some(wt)
                && !check_uid(wt)
            {
                return false;
            }
        }
        is_dot_git
    }

    #[inline]
    pub fn has_commit_graph_changed_paths(&self) -> bool {
        has_commit_graph_changed_paths(&self.common_git_dir)
    }

    pub fn has_any_notes_ref(&self) -> bool {
        if env::var_os("GIT_NOTES_REF").is_some() || env::var_os("GIT_NOTES_DISPLAY_REF").is_some()
        {
            return true;
        }
        if fs::read_dir(self.common_git_dir.join("refs/notes"))
            .is_ok_and(|mut rd| rd.next().is_some())
        {
            return true;
        }
        self.packed_refs.has_prefix(b"refs/notes/")
    }

    pub fn has_mailmap_file(&self) -> bool {
        if self.cfg.is_bare || self.worktree_root.is_none() {
            // In bare repos, stock Git defaults `mailmap.blob` to `HEAD:.mailmap`.
            let Some(hd) = self.head_oid.filter(|&o| o != crate::odb::ZERO_OID) else {
                return false;
            };
            let Some(odb) = crate::odb::GitOdb::open_fast(&self.common_git_dir) else {
                return true;
            };
            let Some(root_tree) = odb.read_tree_oid_fast(&hd) else {
                return true;
            };
            return !matches!(
                odb.lookup_tree_path_entry(&root_tree, &[b".mailmap"], false),
                Some(None)
            );
        }
        let check_absent = |p: &Path| {
            matches!(
                p.symlink_metadata(),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound
            )
        };
        let wt = self.worktree_root.as_deref().unwrap_or(&self.work_base);
        !check_absent(&wt.join(".mailmap")) || !check_absent(&self.work_base.join(".mailmap"))
    }
}

fn same_filesystem(a: &Path, b: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        matches!((fs::metadata(a), fs::metadata(b)), (Ok(ma), Ok(mb)) if ma.dev() == mb.dev())
    }
    #[cfg(not(unix))]
    {
        let _ = (a, b);
        true
    }
}

#[cfg(unix)]
fn is_searchable_dir(p: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt;
    if !fs::metadata(p).is_ok_and(|m| m.is_dir()) {
        return false;
    }
    let Ok(c_path) = std::ffi::CString::new(p.as_os_str().as_bytes()) else {
        return false;
    };
    unsafe { libc::access(c_path.as_ptr(), libc::X_OK) == 0 }
}

#[cfg(not(unix))]
fn is_searchable_dir(p: &Path) -> bool {
    fs::metadata(p).is_ok_and(|m| m.is_dir()) && fs::read_dir(p).is_ok()
}

fn is_valid_git_dir(gd: &Path) -> bool {
    let Ok(head_raw) = fs::read(gd.join("HEAD")) else {
        return false;
    };
    let head = head_raw.trim_ascii_end();
    let head_ok = if let Some(rest) = head.strip_prefix(b"ref:") {
        rest.trim_ascii_start().starts_with(b"refs/")
    } else {
        head.len() >= 40 && head[..40].iter().all(u8::is_ascii_hexdigit)
    };
    if !head_ok {
        return false;
    }
    let common = resolve_common_dir(gd);
    let has_objects = match env::var_os("GIT_OBJECT_DIRECTORY") {
        Some(d) => !d.is_empty() && Path::new(&d).is_dir(),
        None => common.join("objects").is_dir(),
    };
    has_objects && (common.join("refs").is_dir() || common.join("reftable").is_dir())
}

fn discover_git_dir(start: &Path) -> Option<(PathBuf, Option<PathBuf>)> {
    let mut cur = start.to_path_buf();
    loop {
        let dot_git = cur.join(".git");
        if let Ok(meta) = fs::metadata(&dot_git) {
            if meta.is_file() {
                let gd = resolve_gitdir_entry(&dot_git).filter(|d| is_valid_git_dir(d))?;
                return Some((gd, Some(cur)));
            }
            if meta.is_dir() && is_valid_git_dir(&dot_git) {
                return Some((dot_git, Some(cur)));
            }
        }
        if is_valid_git_dir(&cur) {
            return Some((cur, None));
        }
        let prev = cur.clone();
        if !cur.pop() || !same_filesystem(&prev, &cur) {
            return None;
        }
    }
}

fn resolve_gitdir_entry(path: &Path) -> Option<PathBuf> {
    let meta = fs::metadata(path).ok()?;
    if meta.is_dir() {
        return Some(path.to_path_buf());
    }
    if meta.is_file() {
        let raw = fs::read(path).ok()?;
        let trimmed = raw.strip_suffix(b"\n").unwrap_or(&raw);
        let trimmed = trimmed.strip_suffix(b"\r").unwrap_or(trimmed);
        let p = path_from_os_bytes(trimmed.strip_prefix(b"gitdir: ")?)?;
        if p.as_os_str().is_empty() {
            return None;
        }
        return Some(if p.is_absolute() {
            p
        } else {
            path.parent()?.join(p)
        });
    }
    None
}

fn resolve_common_dir(git_dir: &Path) -> PathBuf {
    if let Ok(raw) = fs::read(git_dir.join("commondir")) {
        let trimmed = raw.strip_suffix(b"\n").unwrap_or(&raw);
        let trimmed = trimmed.strip_suffix(b"\r").unwrap_or(trimmed);
        if let Some(p) = path_from_os_bytes(trimmed).filter(|p| !p.as_os_str().is_empty()) {
            return if p.is_absolute() { p } else { git_dir.join(p) };
        }
    }
    git_dir.to_path_buf()
}

pub(crate) fn history_overridden_loose(common: &Path) -> bool {
    common.join("info/grafts").exists()
        || fs::read_dir(common.join("refs/replace")).is_ok_and(|mut r| r.next().is_some())
}

fn candidate_config_paths(git_bin: &Path, common: &Path) -> Vec<PathBuf> {
    let mut out = Vec::with_capacity(8);
    let no_sys = env::var_os("GIT_CONFIG_NOSYSTEM")
        .is_some_and(|v| is_truthy(&v.as_encoded_bytes().to_ascii_lowercase()));
    if !no_sys {
        if let Some(sys) = env::var_os("GIT_CONFIG_SYSTEM") {
            out.push(PathBuf::from(sys));
        } else {
            out.push(PathBuf::from("/etc/gitconfig"));
            if let Some(bin_dir) = git_bin.parent()
                && bin_dir.file_name().is_some_and(|n| n == "bin")
                && let Some(prefix) = bin_dir.parent()
                && !matches!(prefix.to_str(), Some("" | "/" | "/usr"))
            {
                out.push(prefix.join("etc/gitconfig"));
            }
            #[cfg(target_os = "macos")]
            {
                out.push(PathBuf::from("/opt/homebrew/etc/gitconfig"));
                out.push(PathBuf::from("/usr/local/etc/gitconfig"));
            }
        }
    }
    if let Some(gl) = env::var_os("GIT_CONFIG_GLOBAL") {
        out.push(PathBuf::from(gl));
    } else {
        let home = user_home_dir();
        if let Some(xdg) = env::var_os("XDG_CONFIG_HOME").filter(|s| !s.is_empty()) {
            out.push(PathBuf::from(xdg).join("git/config"));
        } else if let Some(ref h) = home {
            out.push(h.join(".config/git/config"));
        }
        if let Some(h) = home {
            out.push(h.join(".gitconfig"));
        }
    }
    out.push(common.join("config"));
    out
}

fn find_section_close(line: &[u8]) -> Option<usize> {
    let (mut in_quotes, mut esc) = (false, false);
    for (idx, &b) in line.iter().enumerate().skip(1) {
        if esc {
            esc = false;
            continue;
        }
        if in_quotes && b == b'\\' {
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
    if inner.is_empty() {
        return None;
    }
    if let Some(p) = inner
        .iter()
        .position(|&c| matches!(c, b' ' | b'\t' | b'"' | b'.'))
    {
        let sec = &inner[..p];
        if sec.is_empty()
            || inner[p] == b'"'
            || !sec.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'-')
        {
            return None;
        }
        let sub_bytes = if inner[p] == b'.' {
            let sub = &inner[p + 1..];
            if sub.is_empty()
                || !sub
                    .iter()
                    .all(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'.')
            {
                return None;
            }
            sub.iter().map(u8::to_ascii_lowercase).collect()
        } else {
            let sub = inner[p..].trim_ascii_start();
            if sub.len() < 2 || sub[0] != b'"' || *sub.last().unwrap() != b'"' {
                return None;
            }
            let mut out = Vec::with_capacity(sub.len() - 2);
            let mut esc = false;
            for &b in &sub[1..sub.len() - 1] {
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
            if esc {
                return None;
            }
            out
        };
        Some((sec, Some(sub_bytes)))
    } else if inner
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
    {
        Some((inner, None))
    } else {
        None
    }
}

fn unquote_and_validate_ini_value(v_raw: &[u8]) -> Option<Cow<'_, [u8]>> {
    if !v_raw.contains(&b'\\') && !v_raw.contains(&b'"') {
        return Some(Cow::Borrowed(v_raw));
    }
    let mut out = Vec::with_capacity(v_raw.len());
    let (mut in_quotes, mut esc) = (false, false);
    for &b in v_raw {
        if esc {
            let mapped = match b {
                b'\\' => b'\\',
                b'"' => b'"',
                b'n' => b'\n',
                b't' => b'\t',
                b'b' => 0x08,
                _ => return None,
            };
            out.push(mapped);
            esc = false;
        } else if b == b'\\' {
            esc = true;
        } else if b == b'"' {
            in_quotes = !in_quotes;
        } else {
            out.push(b);
        }
    }
    if in_quotes || esc {
        return None;
    }
    Some(Cow::Owned(out))
}

fn read_bounded_config_file(path: &Path) -> std::io::Result<Vec<u8>> {
    if path == Path::new("/dev/null") {
        return Ok(Vec::new());
    }
    #[cfg(windows)]
    if path
        .as_os_str()
        .to_str()
        .is_some_and(|s| s.eq_ignore_ascii_case("NUL"))
    {
        return Ok(Vec::new());
    }
    read_bounded_regular_file(path, 8 * 1024 * 1024)
}

fn resolve_included_config_path(base_file: &Path, val_clean: &[u8]) -> Option<PathBuf> {
    if val_clean.is_empty() || val_clean.contains(&0) {
        return None;
    }
    if val_clean == b"~" || val_clean.starts_with(b"~/") {
        let home = user_home_dir()?;
        if val_clean == b"~" {
            return Some(home);
        }
        return Some(home.join(path_from_os_bytes(&val_clean[2..])?));
    }
    if val_clean.starts_with(b"~") {
        return None;
    }
    let p = path_from_os_bytes(val_clean)?;
    Some(if p.is_absolute() {
        p
    } else {
        base_file.parent()?.join(p)
    })
}

fn eval_simple_include_if_gitdir(
    base_file: &Path,
    git_dir_canon: &Path,
    cond: &[u8],
) -> Option<bool> {
    if cfg!(windows) {
        return None;
    }
    let (icase, raw_pat) = if let Some(p) = cond.strip_prefix(b"gitdir:") {
        (false, p)
    } else {
        let p = cond.strip_prefix(b"gitdir/i:")?;
        (true, p)
    };
    if raw_pat.is_empty()
        || raw_pat
            .iter()
            .any(|&b| matches!(b, b'*' | b'?' | b'[' | b'\\' | 0))
    {
        return None;
    }
    let pat_str = std::str::from_utf8(raw_pat).ok()?;
    if !pat_str.ends_with('/') {
        return None;
    }
    let expanded_dir = if let Some(rest) = pat_str.strip_prefix("~/") {
        user_home_dir()?.join(rest)
    } else if let Some(rest) = pat_str.strip_prefix("./") {
        base_file.parent()?.join(rest)
    } else if pat_str.starts_with('/') {
        PathBuf::from(pat_str)
    } else {
        return None;
    };
    let mut exp_s = expanded_dir.to_str()?.to_string();
    if !exp_s.ends_with('/') {
        exp_s.push('/');
    }
    if expanded_dir.exists() {
        let canon = fs::canonicalize(&expanded_dir).ok()?;
        let mut cs = canon.to_str()?.to_string();
        if !cs.ends_with('/') {
            cs.push('/');
        }
        if cs != exp_s {
            return None;
        }
    }
    let gd_s = git_dir_canon.to_str()?;
    if icase {
        if !exp_s.is_ascii() || !gd_s.is_ascii() {
            return None;
        }
        Some(
            gd_s.len() >= exp_s.len()
                && gd_s.as_bytes()[..exp_s.len()].eq_ignore_ascii_case(exp_s.as_bytes()),
        )
    } else {
        Some(gd_s.starts_with(&exp_s))
    }
}

fn scan_git_config_file(
    path: &Path,
    git_dir_canon: &Path,
    cfg: &mut ConfigFacts,
    depth: u8,
) -> bool {
    if depth > 8 {
        return true;
    }
    let raw_bytes = match read_bounded_config_file(path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return false,
        Err(_) => {
            cfg.passthrough_only = true;
            return false;
        }
    };
    let bytes = raw_bytes
        .strip_prefix(b"\xef\xbb\xbf")
        .unwrap_or(&raw_bytes);
    if bytes.contains(&0) {
        cfg.passthrough_only = true;
        return false;
    }
    let (mut section, mut subsec, mut need_git_cfg) =
        (Vec::<u8>::with_capacity(16), None::<Vec<u8>>, false);
    let mut include_if_active: Option<bool> = None;
    let mut key_buf = Vec::<u8>::with_capacity(24);
    let mut logical = Vec::<u8>::new();
    let mut in_quotes = false;
    let mut in_bracket = false;
    let mut in_value = false;
    let mut continued = false;
    for raw_line in bytes.split(|&b| b == b'\n') {
        let trimmed_cr = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        let mut esc = false;
        let mut cut = trimmed_cr.len();
        for (i, &b) in trimmed_cr.iter().enumerate() {
            if esc {
                esc = false;
            } else if b == b'\\' {
                esc = true;
            } else if b == b'"' {
                in_quotes = !in_quotes;
            } else if !in_quotes {
                if !in_value
                    && !in_bracket
                    && b == b'['
                    && logical.iter().all(u8::is_ascii_whitespace)
                    && trimmed_cr[..i].iter().all(u8::is_ascii_whitespace)
                {
                    in_bracket = true;
                } else if in_bracket && b == b']' {
                    in_bracket = false;
                } else if !in_bracket && !in_value && b == b'=' {
                    in_value = true;
                } else if !in_bracket && (b == b'#' || b == b';') {
                    let after_sec_ws = trimmed_cr[..i]
                        .iter()
                        .rposition(|&c| c == b']')
                        .is_some_and(|pos| {
                            trimmed_cr[..pos].trim_ascii_start().starts_with(b"[")
                                && trimmed_cr[pos + 1..i].iter().all(u8::is_ascii_whitespace)
                        });
                    if in_value
                        || (logical.iter().all(u8::is_ascii_whitespace)
                            && (trimmed_cr[..i].iter().all(u8::is_ascii_whitespace)
                                || after_sec_ws))
                    {
                        cut = i;
                        break;
                    }
                }
            }
        }
        if esc && cut == trimmed_cr.len() {
            if !in_value {
                cfg.passthrough_only = true;
            }
            logical.extend_from_slice(&trimmed_cr[..trimmed_cr.len() - 1]);
            continued = true;
            continue;
        }
        let slice = &trimmed_cr[..cut];
        let joined: &[u8] = if !continued && logical.is_empty() {
            slice
        } else {
            logical.extend_from_slice(slice);
            &logical
        };
        let mut line = joined.trim_ascii();
        if !line.is_empty() {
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
                            eval_simple_include_if_gitdir(path, git_dir_canon, cond)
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
                if section.is_empty() {
                    cfg.passthrough_only = true;
                } else {
                    let (k_raw, v_raw, had_eq) = match line.iter().position(|&c| c == b'=') {
                        Some(eq) => (line[..eq].trim_ascii(), line[eq + 1..].trim_ascii(), true),
                        None => (line, &b"true"[..], false),
                    };
                    let valid_key = !k_raw.is_empty()
                        && k_raw[0].is_ascii_alphabetic()
                        && k_raw
                            .iter()
                            .all(|b| b.is_ascii_alphanumeric() || *b == b'-');
                    if !valid_key {
                        cfg.passthrough_only = true;
                    } else if had_eq {
                        match unquote_and_validate_ini_value(v_raw) {
                            Some(val_clean) => {
                                key_buf.clear();
                                key_buf.extend(k_raw.iter().map(u8::to_ascii_lowercase));
                                if section == b"include" && subsec.is_none() {
                                    if key_buf == b"path" {
                                        match resolve_included_config_path(path, &val_clean) {
                                            Some(inc_p) => {
                                                need_git_cfg |= scan_git_config_file(
                                                    &inc_p,
                                                    git_dir_canon,
                                                    cfg,
                                                    depth + 1,
                                                );
                                            }
                                            None => need_git_cfg = true,
                                        }
                                    }
                                } else if section == b"includeif" {
                                    match include_if_active {
                                        Some(true) if key_buf == b"path" => {
                                            match resolve_included_config_path(path, &val_clean) {
                                                Some(inc_p) => {
                                                    need_git_cfg |= scan_git_config_file(
                                                        &inc_p,
                                                        git_dir_canon,
                                                        cfg,
                                                        depth + 1,
                                                    );
                                                }
                                                None => need_git_cfg = true,
                                            }
                                        }
                                        Some(true | false) => {}
                                        None => need_git_cfg = true,
                                    }
                                } else {
                                    cfg.apply_entry(
                                        &section,
                                        subsec.as_deref(),
                                        &key_buf,
                                        &val_clean,
                                    );
                                }
                            }
                            None => cfg.passthrough_only = true,
                        }
                    } else if continued {
                        cfg.passthrough_only = true;
                    } else {
                        key_buf.clear();
                        key_buf.extend(k_raw.iter().map(u8::to_ascii_lowercase));
                        if section == b"include" && subsec.is_none() {
                            if key_buf == b"path" {
                                cfg.passthrough_only = true;
                            }
                        } else if section == b"includeif" {
                            if key_buf == b"path" {
                                cfg.passthrough_only = true;
                            } else if include_if_active.is_none() {
                                need_git_cfg = true;
                            }
                        } else {
                            cfg.apply_entry_opt(&section, subsec.as_deref(), &key_buf, None);
                        }
                    }
                }
            }
        }
        logical.clear();
        in_quotes = false;
        in_bracket = false;
        in_value = false;
        continued = false;
    }
    if continued || !logical.is_empty() {
        cfg.passthrough_only = true;
    }
    need_git_cfg
}

pub(super) fn apply_git_context(cmd: &mut Command, global_args: &[OsString], work_base: &Path) {
    crate::guard::scrub_internal_zgit_env(cmd);
    let has_dir = global_args.iter().any(|a| {
        let b = a.as_encoded_bytes();
        b == b"-C" || b == b"--git-dir" || b.starts_with(b"--git-dir=")
    });
    if !has_dir {
        cmd.arg("-C").arg(work_base);
    }
    cmd.args(global_args);
}

fn query_git_config_list(
    git_bin: &Path,
    global_args: &[OsString],
    work_base: &Path,
    cfg: &mut ConfigFacts,
) -> bool {
    let mut cmd = Command::new(git_bin);
    apply_git_context(&mut cmd, global_args, work_base);
    let Ok(out) = cmd
        .args(["config", "--includes", "-z", "--list"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
    else {
        return false;
    };
    if !out.status.success() {
        return false;
    }
    for entry in out.stdout.split(|&b| b == 0).filter(|e| !e.is_empty()) {
        match entry.iter().position(|&b| b == b'\n') {
            Some(nl) => cfg.apply_dotted_opt(&entry[..nl], Some(&entry[nl + 1..])),
            None => cfg.apply_dotted_opt(entry, None),
        }
    }
    true
}
