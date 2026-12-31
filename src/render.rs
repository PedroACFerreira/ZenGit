//! Single-pass bounded-backpressure parallel streaming renderer, multi-core candidate
//! verifier, Stage-1 fallback revision walker, and render argv builders.

use std::{
    collections::HashSet,
    env,
    ffi::OsString,
    io::{BufWriter, IsTerminal, Read, Write},
    path::Path,
    process::{Child, Command, Stdio},
    sync::{
        Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
        mpsc,
    },
};

use crate::{
    cli::LogPlan,
    guard::{self, configure_child_pre_exec, reset_sigpipe_default, scrub_internal_zgit_env},
    index::RepoContext,
    odb::{Oid20, hex_oid, parse_oid_lines_strict, serialize_oids_hex_lines},
    plumbing::{any_git_trace_enabled, flag_in, has_any_prefix},
};

/// 64 OIDs (2,624 bytes) fit any pipe buffer, including one the kernel shrank to a single 4 KiB page
/// under `pipe-user-pages-soft`, so writing them before reading the child's output cannot deadlock.
const SYNC_STDIN_OID_CHUNK: usize = 64;
const STREAM_CHUNK_BYTES: usize = 64 * 1024;
const LEAD_CHUNK_BYTES: usize = 4 * 1024;
const STREAM_QUEUE_CHUNKS: usize = 16;
/// Commits rendered alone ahead of the parallel tail, so `| head` sees output almost at once.
const FIFO_LEAD_COMMITS: usize = 16;

pub(crate) fn spawn_piped_git(
    bin: &Path,
    no_pager: bool,
    argv: &[OsString],
) -> std::io::Result<Child> {
    let mut cmd = Command::new(bin);
    scrub_internal_zgit_env(&mut cmd);
    if no_pager {
        cmd.arg("--no-pager");
    }
    cmd.args(argv).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
    configure_child_pre_exec(&mut cmd, false, false);
    cmd.spawn()
}

pub(crate) fn emit_stderr_warn(bytes: &[u8]) {
    if bytes.is_empty() {
        return;
    }
    #[cfg(unix)]
    {
        let mut err = std::io::stderr().lock();
        let _ = guard::write_all_patient(&mut err, bytes, libc::STDERR_FILENO);
        let _ = guard::flush_patient(&mut err, libc::STDERR_FILENO);
    }
    #[cfg(not(unix))]
    let _ = std::io::stderr().write_all(bytes);
}

pub(crate) fn stdout_is_fifo() -> bool {
    #[cfg(unix)]
    unsafe {
        let mut st: libc::stat = std::mem::zeroed();
        libc::fstat(libc::STDOUT_FILENO, &mut st) == 0
            && ((st.st_mode as libc::mode_t) & libc::S_IFMT) == libc::S_IFIFO
    }
    #[cfg(not(unix))]
    false
}

fn stdout_fifo_broken() -> bool {
    #[cfg(unix)]
    unsafe {
        let mut pfd = libc::pollfd { fd: libc::STDOUT_FILENO, events: libc::POLLOUT, revents: 0 };
        libc::poll(&mut pfd, 1, 0) > 0
            && (pfd.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL)) != 0
    }
    #[cfg(not(unix))]
    false
}

pub(crate) fn parallel_render_separator(
    plan: &LogPlan,
    repo: &RepoContext,
    n_cands: usize,
    verified_max: bool,
    fifo_prog: bool,
) -> Result<(Option<u8>, bool), ()> {
    if n_cands < if fifo_prog { 33 } else { 64 }
        || (plan.max_count.is_some() && !verified_max)
        || repo.cfg.has_format_pretty
        || plan.uses_custom_pretty_alias
        || plan.has_merge_diff
        || repo.cfg.config_merge_diff
        || std::io::stdout().is_terminal()
        || env::var_os("ZGIT_PIPE_STALL_SECS").is_some()
        || any_git_trace_enabled()
    {
        return Err(());
    }
    let (mut sep, mut has_z, mut has_patch) = (Some(b'\n'), false, false);
    for a in &plan.render_args {
        let b = a.as_encoded_bytes();
        if flag_in(b, "--notes --show-signature --word-diff --color-moved --submodule=diff")
            || has_any_prefix(b, "--notes= --word-diff= --word-diff-regex= --color-moved=")
        {
            return Err(());
        }
        has_patch |= matches!(b, b"-p" | b"-u" | b"--patch") || has_any_prefix(b, "-U --unified");
        has_z |= b == b"-z";
        if b == b"--oneline" {
            sep = None;
        } else if b == b"--pretty" {
            sep = Some(b'\n');
        } else if let Some(fmt) =
            b.strip_prefix(b"--format=").or_else(|| b.strip_prefix(b"--pretty="))
        {
            if fmt.starts_with(b"format:") {
                return Err(());
            }
            sep = (!(matches!(fmt, b"" | b"oneline" | b"reference")
                || fmt.starts_with(b"tformat:")
                || fmt.contains(&b'%')))
            .then_some(b'\n');
        }
    }
    if has_patch && (has_z || sep.is_none()) {
        return Err(());
    }
    if sep == Some(b'\n') && has_z {
        sep = Some(b'\0');
    }
    Ok((sep, has_patch))
}

fn line_warn_prefix(line: &[u8]) -> Option<&[u8]> {
    let head = &line[..line.len().min(48)];
    for i in 0..head.len() {
        if head[i] == b'/' {
            return None;
        }
        if head[i] == b':' {
            return (i > 0 && head[..i].iter().any(|b| !b.is_ascii_whitespace()))
                .then_some(&line[..=i]);
        }
        if head[i..].starts_with("\u{ff1a}".as_bytes()) {
            return (i > 0).then_some(&line[..i + 3]);
        }
    }
    None
}

/// Locale-independent extractor for Git's trailing 2-warning `diff_warn_rename_limit` block.
fn split_worker_rename_warning(eb: &[u8]) -> Option<(Vec<u8>, u64, Vec<u8>)> {
    let find_kw = |kw: &[u8]| eb.windows(kw.len()).position(|w| w == kw);
    let rl_pos = find_kw(b"diff.renameLimit").or_else(|| find_kw(b"merge.renameLimit"))?;

    let (mut lines, mut pos) = (Vec::new(), 0usize);
    while pos < eb.len() {
        let (end_excl, end_incl) = match eb[pos..].iter().position(|&b| b == b'\n') {
            Some(o) => (pos + o, pos + o + 1),
            None => (eb.len(), eb.len()),
        };
        let raw = &eb[pos..end_excl];
        lines.push((pos, end_incl, raw.strip_suffix(b"\r").unwrap_or(raw)));
        pos = end_incl;
    }

    let rl_line = lines.iter().position(|&(s, e, _)| rl_pos >= s && rl_pos < e)?;
    let (c1_idx, c2_idx, pfx) = (1..=rl_line).rev().find_map(|c2| {
        let pfx = line_warn_prefix(lines[c2].2)?;
        let c1 = (0..c2).rev().find(|&c1| line_warn_prefix(lines[c1].2).is_some())?;
        (line_warn_prefix(lines[c1].2) == Some(pfx)).then_some((c1, c2, pfx))
    })?;
    let end_line = (rl_line + 1..lines.len())
        .find(|&l| lines[l].2.starts_with(pfx) || line_warn_prefix(lines[l].2).is_some())
        .unwrap_or(lines.len());

    let (c1_start, c2_start, c2_end) =
        (lines[c1_idx].0, lines[c2_idx].0, lines.get(end_line).map_or(eb.len(), |l| l.0));
    let needed = eb[c2_start..c2_end]
        .split(|b| !b.is_ascii_digit())
        .filter_map(|s| std::str::from_utf8(s).ok()?.parse::<u64>().ok())
        .max()?;

    let mut other = Vec::with_capacity(c1_start + (eb.len() - c2_end));
    other.extend_from_slice(&eb[..c1_start]);
    other.extend_from_slice(&eb[c2_end..]);
    Some((other, needed, eb[c1_start..c2_end].to_vec()))
}

fn emit_deduped_worker_warnings(collected_stderr: &[Vec<u8>]) {
    let (mut best_rename_warn, mut seen_startup_blocks) = (None::<(u64, Vec<u8>)>, HashSet::new());
    for eb in collected_stderr.iter().filter(|eb| !eb.is_empty()) {
        let other = match split_worker_rename_warning(eb) {
            Some((other, n, warn_pair)) => {
                if best_rename_warn.as_ref().is_none_or(|(cur, _)| n > *cur) {
                    best_rename_warn = Some((n, warn_pair));
                }
                other
            }
            None => eb.clone(),
        };
        if !other.is_empty() {
            let mut seen = HashSet::new();
            if other.split(|&b| b == b'\n').filter(|l| !l.is_empty()).any(|l| !seen.insert(l))
                || seen_startup_blocks.insert(other.clone())
            {
                emit_stderr_warn(&other);
            }
        }
    }
    if let Some((_, warn_pair)) = best_rename_warn {
        emit_stderr_warn(&warn_pair);
    }
}

fn drain_stderr_bounded(mut se: impl Read) -> Vec<u8> {
    let (mut eb, mut tail, mut buf) = (Vec::new(), Vec::new(), [0u8; 8192]);
    loop {
        match se.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => keep_child_stderr(&mut eb, &mut tail, &buf[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => break,
        }
    }
    eb.extend_from_slice(&tail);
    eb
}

fn write_sep<W: Write>(
    bw: &mut W,
    buf: &[u8],
    sep: Option<u8>,
    prev: bool,
    wrote: &mut bool,
) -> std::io::Result<()> {
    if !*wrote
        && prev
        && let Some(s) = sep
    {
        bw.write_all(&[s])?;
    }
    bw.write_all(buf)?;
    *wrote = true;
    Ok(())
}

struct ActiveSlot<'scope> {
    child: Child,
    rx: mpsc::Receiver<std::io::Result<Vec<u8>>>,
    /// Returns drained buffers to the reader thread for reuse.
    free_tx: mpsc::SyncSender<Vec<u8>>,
    err_h: Option<std::thread::ScopedJoinHandle<'scope, Vec<u8>>>,
}

fn kill_reap(ch: &mut Child) {
    let _ = ch.kill();
    let _ = ch.wait();
}

fn spawn_worker<'s>(
    s: &'s std::thread::Scope<'s, '_>,
    bin: &Path,
    argv: &[OsString],
    ch: (&[Oid20], usize),
) -> Option<ActiveSlot<'s>> {
    let mut child = spawn_piped_git(bin, true, argv).ok()?;
    let (payload, read_sz) = (serialize_oids_hex_lines(ch.0), ch.1);
    if let Some(mut sin) = child.stdin.take()
        && std::thread::Builder::new()
            .spawn_scoped(s, move || drop(sin.write_all(&payload)))
            .is_err()
    {
        kill_reap(&mut child);
        return None;
    }
    let (tx, rx) = mpsc::sync_channel::<std::io::Result<Vec<u8>>>(STREAM_QUEUE_CHUNKS);
    // Holds a full queue plus the buffers in the reader's and writer's hands.
    let (free_tx, free_rx) = mpsc::sync_channel::<Vec<u8>>(STREAM_QUEUE_CHUNKS + 2);
    if let Some(mut so) = child.stdout.take()
        && std::thread::Builder::new()
            .spawn_scoped(s, move || {
                loop {
                    let mut buf = free_rx.try_recv().unwrap_or_default();
                    buf.resize(read_sz, 0);
                    match so.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => {
                            buf.truncate(n);
                            if tx.send(Ok(buf)).is_err() {
                                break;
                            }
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                        Err(e) => {
                            let _ = tx.send(Err(e));
                            break;
                        }
                    }
                }
            })
            .is_err()
    {
        kill_reap(&mut child);
        return None;
    }
    let mut err_h = None;
    if let Some(se) = child.stderr.take() {
        let Ok(h) = std::thread::Builder::new().spawn_scoped(s, move || drain_stderr_bounded(se))
        else {
            kill_reap(&mut child);
            return None;
        };
        err_h = Some(h);
    }
    Some(ActiveSlot { child, rx, free_tx, err_h })
}

/// Copies one worker's stdout to `bw`. `on_surviving_flush` fires once, after the second non-empty
/// chunk is written (and flushed, when `eager`) while the downstream pipe is still open: a reader
/// such as `| head -1` has usually hung up by then, so the parallel tail is never started for it.
fn drain_rx<W: Write>(
    slot: &ActiveSlot<'_>,
    bw: &mut W,
    (sep, prev, eager): (Option<u8>, bool, bool),
    mut on_surviving_flush: Option<&mut dyn FnMut()>,
) -> (bool, Option<std::io::Error>, bool) {
    let (mut wrote, mut w_err, mut r_err, mut flushes) = (false, None, false, 0usize);
    loop {
        let next_msg = match slot.rx.try_recv() {
            Ok(m) => Ok(m),
            Err(mpsc::TryRecvError::Empty) => match bw.flush() {
                Ok(()) => slot.rx.recv(),
                Err(e) => return (wrote, Some(e), false),
            },
            Err(mpsc::TryRecvError::Disconnected) => break,
        };
        match next_msg {
            Ok(Ok(buf)) => {
                if !buf.is_empty() {
                    if let Err(e) = write_sep(bw, &buf, sep, prev, &mut wrote)
                        .and_then(|()| if eager { bw.flush() } else { Ok(()) })
                    {
                        w_err = Some(e);
                        break;
                    }
                    flushes += 1;
                    if flushes >= 2
                        && let Some(f) = on_surviving_flush.take_if(|_| !stdout_fifo_broken())
                    {
                        f();
                    }
                }
                let _ = slot.free_tx.try_send(buf);
            }
            Ok(Err(_)) => {
                r_err = true;
                break;
            }
            Err(_) => break,
        }
    }
    if w_err.is_none()
        && eager
        && wrote
        && let Err(e) = bw.flush()
    {
        w_err = Some(e);
    }
    (wrote, w_err, r_err)
}

/// Work queue of `stream_render`. With a FIFO stdout it starts as the small lead chunk `c0`, and
/// `rem_fifo_tail` is split across parallel workers as soon as `c0` proves the reader is there.
struct RenderQueue<'c, 's> {
    chunks: Vec<(&'c [Oid20], usize)>,
    slots: Vec<Option<ActiveSlot<'s>>>,
    rem_fifo_tail: &'c [Oid20],
    swarm_lease: Vec<std::fs::File>,
}

impl<'s> RenderQueue<'_, 's> {
    /// Appends and starts the tail workers; a no-op once the tail has been queued.
    fn fan_out_fifo_tail(
        &mut self,
        s: &'s std::thread::Scope<'s, '_>,
        (git_bin, argv): (&Path, &[OsString]),
        (max_workers, per_worker_min): (usize, usize),
    ) {
        let tail = std::mem::take(&mut self.rem_fifo_tail);
        if tail.is_empty() {
            return;
        }
        let tail_want = tail.len().div_ceil(per_worker_min).clamp(1, max_workers);
        let broken = stdout_fifo_broken();
        let (eff_w, lease) = if broken {
            (1, Vec::new())
        } else {
            crate::sys::acquire_swarm_worker_budget(tail_want)
        };
        self.swarm_lease = lease;
        let start_j = self.chunks.len();
        self.chunks
            .extend(tail.chunks(tail.len().div_ceil(eff_w)).map(|sl| (sl, STREAM_CHUNK_BYTES)));
        self.slots.resize_with(self.chunks.len(), || None);
        if !broken {
            for j in start_j..self.chunks.len() {
                let Some(a) = spawn_worker(s, git_bin, argv, self.chunks[j]) else { break };
                self.slots[j] = Some(a);
            }
        }
    }
}

/// Single-pass bounded-backpressure parallel streaming renderer (`<= 1 MiB` buffered per worker).
pub(crate) fn stream_render(
    git_bin: &Path,
    plan: &LogPlan,
    candidates: &[Oid20],
    (sep, has_patch): (Option<u8>, bool),
    (desired_workers, [omit_max_count, progressive_fifo]): (usize, [bool; 2]),
    extra_warn: Option<&[u8]>,
) -> Option<i32> {
    let per_worker_min = match (progressive_fifo, has_patch) {
        (true, true) => 32,
        (true, false) | (false, true) => 48,
        (false, false) => 96,
    };
    let max_workers = desired_workers.max(1);
    let raw_want = candidates.len().div_ceil(per_worker_min).clamp(1, max_workers);
    if !progressive_fifo && raw_want <= 1 {
        return None;
    }
    let mut swarm_lease: Vec<std::fs::File> = Vec::new();
    let mut chunks: Vec<(&[Oid20], usize)> = Vec::new();
    let mut rem_fifo_tail: &[Oid20] = &[];
    if progressive_fifo {
        let (c0, tail) = candidates.split_at_checked(FIFO_LEAD_COMMITS)?;
        if tail.is_empty() {
            return None;
        }
        chunks.push((c0, LEAD_CHUNK_BYTES));
        rem_fifo_tail = tail;
    } else {
        let (eff_workers, lease) = crate::sys::acquire_swarm_worker_budget(raw_want);
        swarm_lease = lease;
        let n_workers = candidates.len().div_ceil(per_worker_min).clamp(1, eff_workers);
        if n_workers <= 1 {
            return None;
        }
        chunks.extend(
            candidates
                .chunks(candidates.len().div_ceil(n_workers))
                .map(|s| (s, STREAM_CHUNK_BYTES)),
        );
        if chunks.len() <= 1 {
            return None;
        }
    }

    let argv = build_render_argv(plan, omit_max_count, 0);
    let argv_ref = &argv;
    std::thread::scope(|s| {
        let cleanup_slots = |slots: &mut [Option<ActiveSlot<'_>>]| {
            for mut a in slots.iter_mut().filter_map(Option::take) {
                drop(a.rx);
                kill_reap(&mut a.child);
            }
        };

        let slots = (0..chunks.len()).map(|_| None).collect();
        let mut q = RenderQueue { chunks, slots, rem_fifo_tail, swarm_lease };
        let tail_budget = (max_workers, per_worker_min);
        for i in 0..q.chunks.len() {
            let Some(a) = spawn_worker(s, git_bin, argv_ref, q.chunks[i]) else {
                cleanup_slots(&mut q.slots);
                return None;
            };
            q.slots[i] = Some(a);
        }

        let stdout = std::io::stdout();
        let mut bw = BufWriter::with_capacity(65_536, PatientStdout(stdout.lock()));
        let (mut wrote_prev, mut collected_stderr, mut done_oids, mut idx) =
            (false, Vec::with_capacity(q.chunks.len() + 8), 0usize, 0usize);

        while idx < q.chunks.len() {
            if q.slots[idx].is_none() {
                q.slots[idx] = spawn_worker(s, git_bin, argv_ref, q.chunks[idx]);
            }

            let Some(mut active) = q.slots[idx].take() else {
                cleanup_slots(&mut q.slots);
                if !wrote_prev && collected_stderr.iter().all(Vec::is_empty) {
                    return None;
                }
                let rem = &candidates[done_oids..];
                if let Some(wb) = extra_warn {
                    collected_stderr.push(wb.to_vec());
                }
                return Some(finish_nothread(
                    (git_bin, argv_ref, rem),
                    &mut bw,
                    (&mut wrote_prev, sep),
                    &mut collected_stderr,
                ));
            };

            let mut fan_out = || q.fan_out_fifo_tail(s, (git_bin, argv_ref), tail_budget);
            let (worker_wrote, write_err, read_err) = drain_rx(
                &active,
                &mut bw,
                (sep, wrote_prev, progressive_fifo && idx < 2),
                (idx == 0).then_some(&mut fan_out as &mut dyn FnMut()),
            );
            if let Some(e) = write_err {
                drop(active.rx);
                kill_reap(&mut active.child);
                cleanup_slots(&mut q.slots);
                return Some(handle_stdout_write_error(e));
            }

            let err_b = active.err_h.take().and_then(|j| j.join().ok()).unwrap_or_default();
            let status_opt = active.child.wait().ok();
            if read_err || !status_opt.is_some_and(|st| st.success()) {
                let _ = bw.flush();
                for prev_eb in &collected_stderr {
                    emit_stderr_warn(prev_eb);
                }
                emit_stderr_warn(&err_b);
                cleanup_slots(&mut q.slots);
                if read_err && !wrote_prev && !worker_wrote {
                    return None;
                }
                return Some(
                    status_opt.and_then(|st| st.code()).filter(|&c| c != 0).unwrap_or(128),
                );
            }
            wrote_prev |= worker_wrote;
            done_oids += q.chunks[idx].0.len();
            collected_stderr.push(err_b);
            idx += 1;
            // Covers a `c0` that succeeded without printing anything.
            q.fan_out_fifo_tail(s, (git_bin, argv_ref), tail_budget);
        }
        drop(q.swarm_lease);

        if let Err(e) = bw.flush() {
            return Some(handle_stdout_write_error(e));
        }
        if let Some(wb) = extra_warn {
            collected_stderr.push(wb.to_vec());
        }
        emit_deduped_worker_warnings(&collected_stderr);
        Some(0)
    })
}

pub(crate) fn render_with_merged_warn(
    git_bin: &Path,
    argv: &[OsString],
    cands: &[Oid20],
    warn: &[u8],
    fallback_raw: &[OsString],
) -> i32 {
    let Ok(mut child) = spawn_piped_git(git_bin, true, argv) else {
        return guard::run_git_supervised(git_bin, fallback_raw, None);
    };
    let stdin_bytes = serialize_oids_hex_lines(cands);
    std::thread::scope(|s| {
        if let Some(mut sin) = child.stdin.take()
            && std::thread::Builder::new()
                .spawn_scoped(s, move || {
                    let _ = sin.write_all(&stdin_bytes);
                })
                .is_err()
        {
            kill_reap(&mut child);
            return guard::run_git_supervised(git_bin, fallback_raw, None);
        }
        let mut err_h = None;
        if let Some(se) = child.stderr.take() {
            let Ok(h) =
                std::thread::Builder::new().spawn_scoped(s, move || drain_stderr_bounded(se))
            else {
                kill_reap(&mut child);
                return guard::run_git_supervised(git_bin, fallback_raw, None);
            };
            err_h = Some(h);
        }
        let stdout = std::io::stdout();
        let mut bw = BufWriter::with_capacity(65_536, PatientStdout(stdout.lock()));
        if let Some(mut so) = child.stdout.take() {
            let mut buf = [0u8; 32_768];
            loop {
                match so.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        if let Err(e) = bw.write_all(&buf[..n]) {
                            kill_reap(&mut child);
                            return handle_stdout_write_error(e);
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                    Err(_) => {
                        let _ = bw.flush();
                        kill_reap(&mut child);
                        return 128;
                    }
                }
            }
        }
        let err_b = err_h.and_then(|j| j.join().ok()).unwrap_or_default();
        let st_opt = child.wait().ok();
        if !st_opt.is_some_and(|st| st.success()) {
            let _ = bw.flush();
            emit_stderr_warn(&err_b);
            return st_opt.and_then(|st| st.code()).filter(|&c| c != 0).unwrap_or(128);
        }
        if let Err(e) = bw.flush() {
            return handle_stdout_write_error(e);
        }
        emit_deduped_worker_warnings(&[err_b, warn.to_vec()]);
        0
    })
}

struct PatientStdout<'a>(std::io::StdoutLock<'a>);

impl Write for PatientStdout<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        loop {
            match self.0.write(buf) {
                Ok(n) => {
                    guard::note_stdout_bytes_written(n);
                    return Ok(n);
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                #[cfg(unix)]
                Err(e)
                    if e.kind() == std::io::ErrorKind::WouldBlock
                        && guard::wait_fd_writable(libc::STDOUT_FILENO) => {}
                Err(e) => return Err(e),
            }
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        #[cfg(unix)]
        return guard::flush_patient(&mut self.0, libc::STDOUT_FILENO);
        #[cfg(not(unix))]
        loop {
            match self.0.flush() {
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                other => return other,
            }
        }
    }
}

fn keep_child_stderr(head: &mut Vec<u8>, tail: &mut Vec<u8>, chunk: &[u8]) {
    const HEAD_CAP: usize = 4 * 1024 * 1024;
    const TAIL_CAP: usize = 65_536;
    let to_head = chunk.len().min(HEAD_CAP.saturating_sub(head.len()));
    head.extend_from_slice(&chunk[..to_head]);
    let rest = &chunk[to_head..];
    if rest.is_empty() {
        return;
    }
    if rest.len() >= TAIL_CAP {
        tail.clear();
        tail.extend_from_slice(&rest[rest.len() - TAIL_CAP..]);
    } else {
        let drop_n = (tail.len() + rest.len()).saturating_sub(TAIL_CAP);
        if drop_n > 0 {
            tail.drain(..drop_n);
        }
        tail.extend_from_slice(rest);
    }
}

#[cfg(windows)]
fn win_pipe_ready<R: std::os::windows::io::AsRawHandle>(r: &R) -> bool {
    type P = *mut std::ffi::c_void;
    unsafe extern "system" {
        fn PeekNamedPipe(h: P, b: P, sz: u32, rd: *mut u32, av: *mut u32, l: *mut u32) -> i32;
    }
    let (mut avail, np, nu) = (0u32, std::ptr::null_mut(), std::ptr::null_mut());
    unsafe { PeekNamedPipe(r.as_raw_handle(), np, 0, nu, &mut avail, nu) == 0 || avail > 0 }
}

fn finish_nothread<W: Write>(
    (bin, argv, rem): (&Path, &[OsString], &[Oid20]),
    bw: &mut W,
    (prev, sep): (&mut bool, Option<u8>),
    errs: &mut Vec<Vec<u8>>,
) -> i32 {
    for sub in rem.chunks(SYNC_STDIN_OID_CHUNK) {
        let mut child = match spawn_piped_git(bin, true, argv) {
            Ok(c) => c,
            Err(e) => {
                let _ = bw.flush();
                let _ = writeln!(std::io::stderr(), "zgit: failed to spawn {}: {e}", bin.display());
                return 128;
            }
        };
        if let Some(mut sin) = child.stdin.take() {
            let _ = sin.write_all(&serialize_oids_hex_lines(sub));
        }
        let (mut so_opt, mut se_opt) = (child.stdout.take(), child.stderr.take());
        #[cfg(unix)]
        {
            use std::os::fd::AsRawFd;
            if let Some(ref so) = so_opt {
                guard::set_raw_fd_nonblock(so.as_raw_fd(), true);
            }
            if let Some(ref se) = se_opt {
                guard::set_raw_fd_nonblock(se.as_raw_fd(), true);
            }
        }
        let (mut err_b, mut err_tail, mut sub_wrote) = (Vec::new(), Vec::new(), false);
        let (mut buf, mut ebuf) = ([0u8; 32_768], [0u8; 8192]);
        while so_opt.is_some() || se_opt.is_some() {
            let mut prog = false;
            while let Some(ref mut se) = se_opt {
                #[cfg(windows)]
                if !win_pipe_ready(se) {
                    break;
                }
                match se.read(&mut ebuf) {
                    Ok(n @ 1..) => {
                        keep_child_stderr(&mut err_b, &mut err_tail, &ebuf[..n]);
                        prog = true;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => prog = true,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                    _ => {
                        se_opt = None;
                        prog = true;
                    }
                }
            }
            if let Some(ref mut so) = so_opt {
                #[cfg(windows)]
                let ready = win_pipe_ready(so);
                #[cfg(not(windows))]
                let ready = true;
                if ready {
                    match so.read(&mut buf) {
                        Ok(n @ 1..) => match write_sep(bw, &buf[..n], sep, *prev, &mut sub_wrote) {
                            Ok(()) => prog = true,
                            Err(e) => {
                                kill_reap(&mut child);
                                return handle_stdout_write_error(e);
                            }
                        },
                        Err(e) if e.kind() == std::io::ErrorKind::Interrupted => prog = true,
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                        _ => {
                            so_opt = None;
                            prog = true;
                        }
                    }
                }
            }
            if !prog && (so_opt.is_some() || se_opt.is_some()) {
                #[cfg(unix)]
                {
                    use std::os::fd::AsRawFd;
                    let pfd = |fd| libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
                    let mut pfds = [
                        pfd(so_opt.as_ref().map_or(-1, AsRawFd::as_raw_fd)),
                        pfd(se_opt.as_ref().map_or(-1, AsRawFd::as_raw_fd)),
                    ];
                    unsafe { libc::poll(pfds.as_mut_ptr(), 2, -1) };
                }
                #[cfg(not(unix))]
                std::thread::sleep(std::time::Duration::from_micros(200));
            }
        }
        err_b.extend_from_slice(&err_tail);
        let st_opt = child.wait().ok();
        if !st_opt.is_some_and(|st| st.success()) {
            let _ = bw.flush();
            for prev_eb in errs.iter().filter(|eb| !eb.is_empty()) {
                let _ = std::io::stderr().write_all(prev_eb);
            }
            if !err_b.is_empty() {
                let _ = std::io::stderr().write_all(&err_b);
            }
            return st_opt.and_then(|st| st.code()).unwrap_or(128);
        }
        *prev |= sub_wrote;
        errs.push(err_b);
    }
    bw.flush().map_or_else(handle_stdout_write_error, |()| {
        emit_deduped_worker_warnings(errs);
        0
    })
}

fn handle_stdout_write_error(e: std::io::Error) -> i32 {
    if e.kind() == std::io::ErrorKind::BrokenPipe {
        reset_sigpipe_default();
        #[cfg(unix)]
        unsafe {
            libc::raise(libc::SIGPIPE);
        }
        return 141;
    }
    #[cfg(unix)]
    if e.raw_os_error() == Some(libc::EFBIG) {
        guard::restore_file_size_signal();
        unsafe {
            libc::raise(libc::SIGXFSZ);
        }
    }
    let msg = e.to_string();
    let short = msg.split(" (os error ").next().unwrap_or(&msg);
    let _ = writeln!(std::io::stderr(), "fatal: write failure on 'stdout': {short}");
    128
}

pub(crate) fn run_stage1_walk(git_bin: &Path, plan: &LogPlan) -> Option<Vec<Oid20>> {
    let mut cmd = Command::new(git_bin);
    scrub_internal_zgit_env(&mut cmd);
    cmd.args(&plan.global_args).arg("--no-pager");
    if plan.is_log() {
        let explicit_fmt = plan.render_args.iter().any(|a| {
            let b = a.as_encoded_bytes();
            matches!(b, b"--oneline" | b"--pretty") || has_any_prefix(b, "--format= --pretty=")
        });
        cmd.args(["-c", "log.showSignature=false", "log"]);
        if !plan.has_grep && !plan.format_requests_notes {
            cmd.arg("--no-notes");
        } else if plan.format_requests_notes || !explicit_fmt {
            cmd.arg("--notes");
        }
        cmd.args(["--no-color", "--no-decorate", "--format=%H"]);
    } else {
        cmd.arg("rev-list");
    }
    cmd.args(&plan.walk_args).arg("--").args(&plan.pathspecs);
    cmd.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    configure_child_pre_exec(&mut cmd, false, false);
    let out = cmd.output().ok().filter(|o| o.status.success() && o.stderr.is_empty())?;
    parse_oid_lines_strict(&out.stdout)
}

fn verify_slice(
    bin: &Path,
    plan: &LogPlan,
    slice: &[Oid20],
    max_w: usize,
    fail: &AtomicBool,
    out: &mut Vec<Oid20>,
) {
    let n_ch = (slice.len() / 128).clamp(1, max_w);
    if n_ch <= 1 {
        out.extend(verify_chunk_with_git(bin, plan, slice, fail));
        return;
    }
    let chs: Vec<&[Oid20]> = slice.chunks(slice.len().div_ceil(n_ch)).collect();
    let slots: Vec<Mutex<Option<Vec<Oid20>>>> = (0..chs.len()).map(|_| Mutex::new(None)).collect();
    let cursor = AtomicUsize::new(0);
    let work = || loop {
        let i = cursor.fetch_add(1, Ordering::Relaxed);
        if i >= chs.len() {
            break;
        }
        let v = verify_chunk_with_git(bin, plan, chs[i], fail);
        if let Ok(mut g) = slots[i].lock() {
            *g = Some(v);
        }
    };
    std::thread::scope(|s| {
        for _ in 0..chs.len().clamp(1, 8) - 1 {
            if std::thread::Builder::new().spawn_scoped(s, work).is_err() {
                break;
            }
        }
        work();
    });
    for (i, m) in slots.into_iter().enumerate() {
        let verified = m.into_inner().ok().flatten();
        out.extend(verified.unwrap_or_else(|| verify_chunk_with_git(bin, plan, chs[i], fail)));
    }
}

pub(crate) fn parallel_verify_candidates(
    bin: &Path,
    plan: &LogPlan,
    cands: &[Oid20],
    limit: Option<usize>,
    fail: &AtomicBool,
) -> Vec<Oid20> {
    let raw_max = crate::sys::cached_parallelism().unwrap_or(8).clamp(2, 8);
    let want_w = (cands.len() / 128).clamp(1, raw_max);
    let (max_w, _swarm_lease) = crate::sys::acquire_swarm_worker_budget(want_w);
    let Some(target) = limit else {
        let mut exact = Vec::new();
        verify_slice(bin, plan, cands, max_w, fail, &mut exact);
        return exact;
    };
    let (mut exact, mut pos, mut batch) = (
        Vec::with_capacity(target.min(cands.len())),
        0usize,
        target.saturating_mul(16).clamp(128, 1024),
    );
    while pos < cands.len() && exact.len() < target {
        let end = (pos + batch).min(cands.len());
        verify_slice(bin, plan, &cands[pos..end], max_w, fail, &mut exact);
        pos = end;
        batch = (batch * 2).min(8192);
    }
    exact.truncate(target);
    exact
}

pub(crate) fn verify_chunk_with_git(
    bin: &Path,
    plan: &LogPlan,
    chunk: &[Oid20],
    fail: &AtomicBool,
) -> Vec<Oid20> {
    if chunk.len() > SYNC_STDIN_OID_CHUNK {
        return chunk
            .chunks(SYNC_STDIN_OID_CHUNK)
            .flat_map(|s| verify_chunk_with_git(bin, plan, s, fail))
            .collect();
    }
    let mut argv = Vec::with_capacity(
        plan.global_args.len() + plan.verify_diff_args.len() + plan.pathspecs.len() + 16,
    );
    argv.extend(plan.global_args.iter().cloned());
    argv.extend(["--no-pager", "-c", "log.showSignature=false"].map(OsString::from));
    if !plan.is_log() {
        argv.extend(["-c", "log.mailmap=false", "log", "--no-notes"].map(OsString::from));
    } else if !plan.has_grep {
        argv.extend(["log", "--no-notes"].map(OsString::from));
    } else {
        argv.push(OsString::from("log"));
    }
    argv.extend(["--no-color", "--no-decorate", "--format=%H"].map(OsString::from));
    argv.extend(plan.verify_diff_args.iter().cloned());
    if plan.render_full_history {
        argv.push(OsString::from("--full-history"));
    }
    argv.extend(["-s", "--no-walk=unsorted", "--stdin", "--"].map(OsString::from));
    argv.extend(plan.pathspecs.iter().cloned());

    let Ok(mut child) = spawn_piped_git(bin, false, &argv) else {
        fail.store(true, Ordering::Relaxed);
        return chunk.to_vec();
    };
    if let Some(mut sin) = child.stdin.take() {
        let _ = sin.write_all(&serialize_oids_hex_lines(chunk));
    }
    let exact = child.wait_with_output().ok().filter(|o| {
        o.status.success()
            && (o.stderr.is_empty()
                || split_worker_rename_warning(&o.stderr)
                    .is_some_and(|(other, _, _)| other.iter().all(u8::is_ascii_whitespace)))
    });
    match exact.and_then(|o| parse_oid_lines_strict(&o.stdout)) {
        Some(mut v) => {
            v.dedup();
            v
        }
        None => {
            fail.store(true, Ordering::Relaxed);
            chunk.to_vec()
        }
    }
}

fn argv_tail(
    p: &LogPlan,
    sub: Option<&str>,
    (fh, omit, skip): (bool, bool, usize),
    tail: &[&str],
    oids: &[Oid20],
) -> Vec<OsString> {
    let cap =
        p.global_args.len() + p.render_args.len() + p.pathspecs.len() + tail.len() + oids.len() + 6;
    let mut argv = Vec::with_capacity(cap);
    argv.extend(p.global_args.iter().cloned());
    argv.push(OsString::from(sub.unwrap_or_else(|| p.subcmd_name())));
    if fh && p.render_full_history {
        argv.push(OsString::from("--full-history"));
    }
    argv.extend(p.render_args.iter().cloned());
    if skip > 0 {
        argv.push(OsString::from(format!("--skip={skip}")));
    }
    if !omit
        && !p.reverse
        && let Some(n) = p.max_count
    {
        argv.push(OsString::from(format!("--max-count={n}")));
    }
    argv.extend(tail.iter().map(OsString::from));
    argv.extend(oids.iter().map(|o| OsString::from(hex_oid(o).as_str())));
    if p.had_dashdash || !p.pathspecs.is_empty() {
        argv.push(OsString::from("--"));
        argv.extend(p.pathspecs.iter().cloned());
    }
    argv
}

pub(crate) fn build_render_argv(p: &LogPlan, omit_max: bool, skip: usize) -> Vec<OsString> {
    argv_tail(p, None, (true, omit_max, skip), &["--no-walk=unsorted", "--stdin"], &[])
}

pub(crate) fn build_single_oid_render_argv(p: &LogPlan, oid: &Oid20, skip: usize) -> Vec<OsString> {
    argv_tail(p, None, (true, false, skip), &["--no-walk=unsorted"], std::slice::from_ref(oid))
}

pub(crate) fn build_shortlog_render_argv(
    p: &LogPlan,
    oids: &[Oid20],
    skip: usize,
) -> Vec<OsString> {
    argv_tail(p, Some("shortlog"), (true, false, skip), &["--no-walk=unsorted"], oids)
}

pub(crate) fn build_zero_walk_validation_argv(p: &LogPlan, head: &Oid20) -> Vec<OsString> {
    argv_tail(p, None, (false, true, 0), &["--max-count=0"], std::slice::from_ref(head))
}
