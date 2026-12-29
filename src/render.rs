//! Single-pass bounded-backpressure parallel streaming renderer, multi-core candidate
//! verifier, Stage-1 fallback revision walker, and render argv builders.

use std::{
    env,
    ffi::OsString,
    io::{BufWriter, IsTerminal, Read, Write},
    path::Path,
    process::{Child, Command, Stdio},
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        mpsc,
    },
};

use crate::{
    cli::LogPlan,
    guard::{self, configure_child_pre_exec, reset_sigpipe_default, scrub_internal_zgit_env},
    index::RepoContext,
    odb::{Oid20, hex_oid, parse_oid_lines_strict, serialize_oids_hex_lines},
    plumbing::any_git_trace_enabled,
};

pub(crate) fn spawn_piped_git(
    git_bin: &Path,
    no_pager: bool,
    argv: &[OsString],
) -> std::io::Result<Child> {
    let mut cmd = Command::new(git_bin);
    scrub_internal_zgit_env(&mut cmd);
    if no_pager {
        cmd.arg("--no-pager");
    }
    cmd.args(argv)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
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
    {
        let _ = std::io::stderr().write_all(bytes);
    }
}

fn has_explicit_format_flag(render_args: &[OsString]) -> bool {
    render_args.iter().any(|a| {
        let b = a.as_encoded_bytes();
        b == b"--oneline"
            || b == b"--pretty"
            || b.starts_with(b"--format=")
            || b.starts_with(b"--pretty=")
    })
}

pub(crate) fn stdout_is_fifo() -> bool {
    #[cfg(unix)]
    unsafe {
        let mut st: libc::stat = std::mem::zeroed();
        libc::fstat(libc::STDOUT_FILENO, &mut st) == 0
            && (st.st_mode & libc::S_IFMT) == libc::S_IFIFO
    }
    #[cfg(not(unix))]
    {
        false
    }
}

fn stdout_fifo_broken() -> bool {
    #[cfg(unix)]
    unsafe {
        let mut pfd = libc::pollfd {
            fd: libc::STDOUT_FILENO,
            events: libc::POLLERR,
            revents: 0,
        };
        libc::poll(&mut pfd, 1, 0) > 0 && (pfd.revents & libc::POLLERR) != 0
    }
    #[cfg(not(unix))]
    {
        false
    }
}

pub(crate) fn parallel_render_separator(
    plan: &LogPlan,
    repo: &RepoContext,
    n_cands: usize,
    verified_exact_max_count: bool,
    allow_fifo_progressive: bool,
) -> Result<(Option<u8>, bool), ()> {
    let min_cands = if allow_fifo_progressive { 33 } else { 64 };
    if n_cands < min_cands
        || (plan.max_count.is_some() && !verified_exact_max_count)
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
        if matches!(
            b,
            b"--notes" | b"--show-signature" | b"--word-diff" | b"--color-moved"
        ) || b.starts_with(b"--notes=")
            || b.starts_with(b"--word-diff=")
            || b.starts_with(b"--word-diff-regex=")
            || b.starts_with(b"--color-moved=")
            || b == b"--submodule=diff"
        {
            return Err(());
        }
        has_patch |= matches!(b, b"-p" | b"-u" | b"--patch")
            || b.starts_with(b"-U")
            || b.starts_with(b"--unified");
        has_z |= b == b"-z";
        if b == b"--oneline" {
            sep = None;
        } else if b == b"--pretty" {
            sep = Some(b'\n');
        } else if b.starts_with(b"--format=") || b.starts_with(b"--pretty=") {
            let fmt = &b[b.iter().position(|&c| c == b'=').unwrap() + 1..];
            if fmt.starts_with(b"format:") {
                return Err(());
            }
            sep = if fmt == b"oneline"
                || fmt == b"reference"
                || fmt.starts_with(b"tformat:")
                || fmt.contains(&b'%')
                || fmt.is_empty()
            {
                None
            } else {
                Some(b'\n')
            };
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
    let limit = line.len().min(48);
    let head = &line[..limit];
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

/// Locale-independent extractor for Git's trailing 2-warning `diff_warn_rename_limit` block
/// (`diff.renameLimit` / `merge.renameLimit` across single-line and wrapped translations).
fn split_worker_rename_warning(eb: &[u8]) -> Option<(Vec<u8>, u64, Vec<u8>)> {
    let rl_pos = eb
        .windows(b"diff.renameLimit".len())
        .position(|w| w == b"diff.renameLimit")
        .or_else(|| {
            eb.windows(b"merge.renameLimit".len())
                .position(|w| w == b"merge.renameLimit")
        })?;

    let mut lines: Vec<(usize, usize, &[u8])> = Vec::new();
    let mut pos = 0usize;
    while pos < eb.len() {
        let nl = eb[pos..].iter().position(|&b| b == b'\n');
        let (end_excl, end_incl) = match nl {
            Some(off) => (pos + off, pos + off + 1),
            None => (eb.len(), eb.len()),
        };
        let raw = eb[pos..end_excl]
            .strip_suffix(b"\r")
            .unwrap_or(&eb[pos..end_excl]);
        lines.push((pos, end_incl, raw));
        pos = end_incl;
    }

    let rl_line = lines
        .iter()
        .position(|&(s, e, _)| rl_pos >= s && rl_pos < e)?;
    let mut pair_indices: Option<(usize, usize, &[u8])> = None;
    for c2 in (1..=rl_line).rev() {
        let Some(pfx) = line_warn_prefix(lines[c2].2) else {
            continue;
        };
        for c1 in (0..c2).rev() {
            if let Some(p1) = line_warn_prefix(lines[c1].2) {
                if p1 == pfx {
                    pair_indices = Some((c1, c2, pfx));
                }
                break;
            }
        }
        if pair_indices.is_some() {
            break;
        }
    }
    let (c1_idx, c2_idx, pfx) = pair_indices?;
    let mut end_line = rl_line + 1;
    while end_line < lines.len() {
        if lines[end_line].2.starts_with(pfx) || line_warn_prefix(lines[end_line].2).is_some() {
            break;
        }
        end_line += 1;
    }

    let c1_start = lines[c1_idx].0;
    let c2_start = lines[c2_idx].0;
    let c2_end = if end_line < lines.len() {
        lines[end_line].0
    } else {
        eb.len()
    };
    let call2 = &eb[c2_start..c2_end];

    let mut needed: Option<u64> = None;
    let mut i = 0usize;
    while i < call2.len() {
        if call2[i].is_ascii_digit() {
            let s = i;
            while i < call2.len() && call2[i].is_ascii_digit() {
                i += 1;
            }
            if let Ok(st) = std::str::from_utf8(&call2[s..i])
                && let Ok(n) = st.parse::<u64>()
                && needed.is_none_or(|cur| n > cur)
            {
                needed = Some(n);
            }
        } else {
            i += 1;
        }
    }
    let needed = needed?;

    let mut other = Vec::with_capacity(c1_start + (eb.len() - c2_end));
    other.extend_from_slice(&eb[..c1_start]);
    other.extend_from_slice(&eb[c2_end..]);
    Some((other, needed, eb[c1_start..c2_end].to_vec()))
}

/// Single-pass bounded-backpressure parallel streaming renderer (`<= 1 MiB` buffered per worker).
/// Eliminates the two-pass diff penalty on `-p` while preserving exact commit order, inter-worker
/// separators, `SIGPIPE`/`SIGXFSZ` semantics, and end-of-walk `diff.renameLimit` warning deduplication.
pub(crate) fn stream_render(
    git_bin: &Path,
    plan: &LogPlan,
    candidates: &[Oid20],
    (sep, has_patch): (Option<u8>, bool),
    desired_workers: usize,
    omit_max_count: bool,
    progressive_fifo: bool,
) -> Option<i32> {
    const STREAM_CHUNK_BYTES: usize = 64 * 1024;
    const LEAD_CHUNK_BYTES: usize = 4 * 1024;
    const CHANNEL_SLOTS: usize = 16;

    let per_worker_min = if has_patch { 48 } else { 96 };
    let n_workers = candidates
        .len()
        .div_ceil(per_worker_min)
        .clamp(1, desired_workers.max(1));
    if !progressive_fifo && n_workers <= 1 {
        return None;
    }

    let mut chunks: Vec<(&[Oid20], usize)> = Vec::new();
    if progressive_fifo {
        let c0_end = 20.min(candidates.len());
        chunks.push((&candidates[..c0_end], LEAD_CHUNK_BYTES));
        if c0_end < candidates.len() {
            let c1_end = 128.min(candidates.len());
            chunks.push((&candidates[c0_end..c1_end], LEAD_CHUNK_BYTES));
            let rem = &candidates[c1_end..];
            if !rem.is_empty() {
                let tail_w = rem
                    .len()
                    .div_ceil(per_worker_min)
                    .clamp(1, desired_workers.max(1));
                for sub in rem.chunks(rem.len().div_ceil(tail_w)) {
                    chunks.push((sub, STREAM_CHUNK_BYTES));
                }
            }
        }
    } else {
        for sub in candidates.chunks(candidates.len().div_ceil(n_workers)) {
            chunks.push((sub, STREAM_CHUNK_BYTES));
        }
    }
    if chunks.len() <= 1 {
        return None;
    }

    let argv = build_render_argv(plan, omit_max_count, 0);

    struct ActiveSlot<'scope> {
        child: Child,
        rx: mpsc::Receiver<std::io::Result<Vec<u8>>>,
        err_h: Option<std::thread::ScopedJoinHandle<'scope, Vec<u8>>>,
    }

    let argv_ref = &argv;
    std::thread::scope(|s| {
        let spawn_one = |chunk: &[Oid20], read_sz: usize| -> Option<ActiveSlot<'_>> {
            let mut child = spawn_piped_git(git_bin, true, argv_ref).ok()?;
            let payload = serialize_oids_hex_lines(chunk);
            if let Some(mut sin) = child.stdin.take()
                && std::thread::Builder::new()
                    .spawn_scoped(s, move || {
                        let _ = sin.write_all(&payload);
                    })
                    .is_err()
            {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
            let (tx, rx) = mpsc::sync_channel::<std::io::Result<Vec<u8>>>(CHANNEL_SLOTS);
            if let Some(mut so) = child.stdout.take()
                && std::thread::Builder::new()
                    .spawn_scoped(s, move || {
                        loop {
                            let mut buf = vec![0u8; read_sz];
                            match so.read(&mut buf) {
                                Ok(0) => break,
                                Ok(n) => {
                                    buf.truncate(n);
                                    if tx.send(Ok(buf)).is_err() {
                                        break;
                                    }
                                }
                                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                                Err(e) => {
                                    let _ = tx.send(Err(e));
                                    break;
                                }
                            }
                        }
                    })
                    .is_err()
            {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
            let mut err_h = None;
            if let Some(mut se) = child.stderr.take() {
                match std::thread::Builder::new().spawn_scoped(s, move || {
                    let mut eb = Vec::new();
                    let mut tail = Vec::new();
                    let mut buf = [0u8; 8192];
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
                }) {
                    Ok(h) => err_h = Some(h),
                    Err(_) => {
                        let _ = child.kill();
                        let _ = child.wait();
                        return None;
                    }
                }
            }
            Some(ActiveSlot { child, rx, err_h })
        };

        let cleanup_slots = |slots: &mut [Option<ActiveSlot<'_>>]| {
            for sl in slots.iter_mut() {
                if let Some(mut a) = sl.take() {
                    drop(a.rx);
                    let _ = a.child.kill();
                    let _ = a.child.wait();
                }
            }
        };

        let mut slots: Vec<Option<ActiveSlot<'_>>> = (0..chunks.len()).map(|_| None).collect();
        let initial_launch = if progressive_fifo { 1 } else { chunks.len() };
        for i in 0..initial_launch {
            match spawn_one(chunks[i].0, chunks[i].1) {
                Some(a) => slots[i] = Some(a),
                None => {
                    cleanup_slots(&mut slots);
                    return None;
                }
            }
        }

        let stdout = std::io::stdout();
        let mut bw = BufWriter::with_capacity(65_536, PatientStdout(stdout.lock()));
        let mut wrote_prev_worker = false;
        let mut collected_stderr: Vec<Vec<u8>> = Vec::with_capacity(chunks.len());
        let mut done_oids = 0usize;

        for idx in 0..chunks.len() {
            if slots[idx].is_none() {
                if progressive_fifo && idx == 2 && !stdout_fifo_broken() {
                    for j in 2..chunks.len() {
                        match spawn_one(chunks[j].0, chunks[j].1) {
                            Some(a) => slots[j] = Some(a),
                            None => break,
                        }
                    }
                }
                if slots[idx].is_none() {
                    slots[idx] = spawn_one(chunks[idx].0, chunks[idx].1);
                }
            }

            let Some(mut active) = slots[idx].take() else {
                cleanup_slots(&mut slots);
                if !wrote_prev_worker && collected_stderr.iter().all(Vec::is_empty) {
                    return None;
                }
                match finish_remaining_nothread(
                    git_bin,
                    argv_ref,
                    &candidates[done_oids..],
                    &mut bw,
                    &mut wrote_prev_worker,
                    sep,
                    &mut collected_stderr,
                ) {
                    Ok(0) => break,
                    Ok(rc) => return Some(rc),
                    Err(e) => return Some(handle_stdout_write_error(e)),
                }
            };
            let mut worker_wrote_any = false;
            let mut write_err: Option<std::io::Error> = None;
            let mut read_err = false;

            loop {
                let next_msg = match active.rx.try_recv() {
                    Ok(m) => Ok(m),
                    Err(mpsc::TryRecvError::Empty) => {
                        if let Err(e) = bw.flush() {
                            write_err = Some(e);
                            break;
                        }
                        active.rx.recv()
                    }
                    Err(mpsc::TryRecvError::Disconnected) => break,
                };
                let Ok(msg) = next_msg else { break };
                match msg {
                    Ok(buf) if !buf.is_empty() => {
                        if !worker_wrote_any
                            && wrote_prev_worker
                            && let Some(sep_b) = sep
                            && let Err(e) = bw.write_all(&[sep_b])
                        {
                            write_err = Some(e);
                            break;
                        }
                        if let Err(e) = bw.write_all(&buf) {
                            write_err = Some(e);
                            break;
                        }
                        worker_wrote_any = true;
                        if progressive_fifo
                            && idx < 2
                            && let Err(e) = bw.flush()
                        {
                            write_err = Some(e);
                            break;
                        }
                    }
                    Ok(_) => {}
                    Err(_) => {
                        read_err = true;
                        break;
                    }
                }
            }

            if write_err.is_none()
                && progressive_fifo
                && idx < 2
                && worker_wrote_any
                && let Err(e) = bw.flush()
            {
                write_err = Some(e);
            }

            if let Some(e) = write_err {
                drop(active.rx);
                let _ = active.child.kill();
                let _ = active.child.wait();
                cleanup_slots(&mut slots);
                return Some(handle_stdout_write_error(e));
            }

            let err_b = active
                .err_h
                .take()
                .and_then(|j| j.join().ok())
                .unwrap_or_default();
            let status_opt = active.child.wait().ok();
            let ok = !read_err && status_opt.is_some_and(|st| st.success());
            if !ok {
                let _ = bw.flush();
                for prev_eb in &collected_stderr {
                    if !prev_eb.is_empty() {
                        emit_stderr_warn(prev_eb);
                    }
                }
                if !err_b.is_empty() {
                    emit_stderr_warn(&err_b);
                }
                cleanup_slots(&mut slots);
                if read_err && !wrote_prev_worker && !worker_wrote_any {
                    return None;
                }
                return Some(
                    status_opt
                        .and_then(|st| st.code())
                        .filter(|&c| c != 0)
                        .unwrap_or(128),
                );
            }
            if worker_wrote_any {
                wrote_prev_worker = true;
            }
            done_oids += chunks[idx].0.len();
            collected_stderr.push(err_b);
        }

        if let Err(e) = bw.flush() {
            return Some(handle_stdout_write_error(e));
        }

        let mut best_rename_warn: Option<(u64, Vec<u8>)> = None;
        let mut seen_startup_blocks: std::collections::HashSet<Vec<u8>> =
            std::collections::HashSet::new();
        for eb in &collected_stderr {
            if eb.is_empty() {
                continue;
            }
            let other_block = if let Some((other, n, warn_pair)) = split_worker_rename_warning(eb) {
                if best_rename_warn.as_ref().is_none_or(|(cur, _)| n > *cur) {
                    best_rename_warn = Some((n, warn_pair));
                }
                other
            } else {
                eb.clone()
            };
            if !other_block.is_empty() {
                let per_commit = has_repeated_warning_line(&other_block);
                if per_commit || seen_startup_blocks.insert(other_block.clone()) {
                    emit_stderr_warn(&other_block);
                }
            }
        }
        if let Some((_, warn_pair)) = best_rename_warn {
            emit_stderr_warn(&warn_pair);
        }
        Some(0)
    })
}

fn has_repeated_warning_line(block: &[u8]) -> bool {
    let mut seen = std::collections::HashSet::new();
    for line in block.split(|&b| b == b'\n').filter(|l| !l.is_empty()) {
        if !seen.insert(line) {
            return true;
        }
    }
    false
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
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => unsafe {
                    let mut pfd = libc::pollfd {
                        fd: libc::STDOUT_FILENO,
                        events: libc::POLLOUT,
                        revents: 0,
                    };
                    if libc::poll(&mut pfd, 1, -1) < 0
                        && std::io::Error::last_os_error().raw_os_error() != Some(libc::EINTR)
                    {
                        return Err(e);
                    }
                },
                Err(e) => return Err(e),
            }
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        loop {
            match self.0.flush() {
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                #[cfg(unix)]
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => unsafe {
                    let mut pfd = libc::pollfd {
                        fd: libc::STDOUT_FILENO,
                        events: libc::POLLOUT,
                        revents: 0,
                    };
                    if libc::poll(&mut pfd, 1, -1) < 0
                        && std::io::Error::last_os_error().raw_os_error() != Some(libc::EINTR)
                    {
                        return Err(e);
                    }
                },
                other => return other,
            }
        }
    }
}

fn keep_child_stderr(head: &mut Vec<u8>, tail: &mut Vec<u8>, chunk: &[u8]) {
    const HEAD_CAP: usize = 4 * 1024 * 1024;
    const TAIL_CAP: usize = 65_536;
    let head_room = HEAD_CAP.saturating_sub(head.len());
    let to_head = chunk.len().min(head_room);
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

#[cfg(unix)]
fn set_fd_nonblock<T: std::os::fd::AsRawFd>(f: &T, on: bool) {
    unsafe {
        let fd = f.as_raw_fd();
        let fl = libc::fcntl(fd, libc::F_GETFL);
        if fl >= 0 {
            let next = if on {
                fl | libc::O_NONBLOCK
            } else {
                fl & !libc::O_NONBLOCK
            };
            let _ = libc::fcntl(fd, libc::F_SETFL, next);
        }
    }
}

#[cfg(unix)]
fn wait_readable_fds<A: std::os::fd::AsRawFd, B: std::os::fd::AsRawFd>(
    a: Option<&A>,
    b: Option<&B>,
) {
    let mut pfds = [libc::pollfd {
        fd: -1,
        events: libc::POLLIN,
        revents: 0,
    }; 2];
    let mut n = 0usize;
    if let Some(x) = a {
        pfds[n].fd = x.as_raw_fd();
        n += 1;
    }
    if let Some(x) = b {
        pfds[n].fd = x.as_raw_fd();
        n += 1;
    }
    if n > 0 {
        unsafe {
            let _ = libc::poll(pfds.as_mut_ptr(), n as libc::nfds_t, -1);
        }
    }
}

#[cfg(windows)]
fn win_pipe_ready<R: std::os::windows::io::AsRawHandle>(r: &R) -> bool {
    unsafe extern "system" {
        fn PeekNamedPipe(
            h_named_pipe: *mut std::ffi::c_void,
            lp_buffer: *mut std::ffi::c_void,
            n_buffer_size: u32,
            lp_bytes_read: *mut u32,
            lp_total_bytes_avail: *mut u32,
            lp_bytes_left_this_message: *mut u32,
        ) -> i32;
    }
    let mut avail: u32 = 0;
    let ok = unsafe {
        PeekNamedPipe(
            r.as_raw_handle(),
            std::ptr::null_mut(),
            0,
            std::ptr::null_mut(),
            &mut avail,
            std::ptr::null_mut(),
        )
    };
    // `ok == 0` (`ERROR_BROKEN_PIPE` when child closes handle) lets `read()` observe `Ok(0)` EOF immediately.
    ok == 0 || avail > 0
}

fn finish_remaining_nothread<W: Write>(
    git_bin: &Path,
    argv_ref: &[OsString],
    rem_oids: &[Oid20],
    bw: &mut W,
    wrote_prev_worker: &mut bool,
    sep: Option<u8>,
    collected_stderr: &mut Vec<Vec<u8>>,
) -> std::io::Result<i32> {
    if rem_oids.is_empty() {
        return Ok(0);
    }
    const SYNC_STDIN_OID_CHUNK: usize = if cfg!(windows) { 64 } else { 256 };
    for sub in rem_oids.chunks(SYNC_STDIN_OID_CHUNK) {
        let mut child = match spawn_piped_git(git_bin, true, argv_ref) {
            Ok(c) => c,
            Err(e) => {
                let _ = bw.flush();
                let _ = writeln!(
                    std::io::stderr(),
                    "zgit: failed to spawn {}: {e}",
                    git_bin.display()
                );
                return Ok(128);
            }
        };
        if let Some(mut sin) = child.stdin.take() {
            let _ = sin.write_all(&serialize_oids_hex_lines(sub));
        }
        #[cfg(unix)]
        {
            if let Some(ref so) = child.stdout {
                set_fd_nonblock(so, true);
            }
            if let Some(ref se) = child.stderr {
                set_fd_nonblock(se, true);
            }
        }
        let mut so_opt = child.stdout.take();
        let mut se_opt = child.stderr.take();
        let mut err_b = Vec::new();
        let mut err_tail = Vec::new();
        let mut sub_wrote = false;
        let mut buf = [0u8; 32_768];
        let mut ebuf = [0u8; 8192];
        while so_opt.is_some() || se_opt.is_some() {
            let mut progressed = false;
            if let Some(ref mut se) = se_opt {
                loop {
                    #[cfg(windows)]
                    if !win_pipe_ready(se) {
                        break;
                    }
                    match se.read(&mut ebuf) {
                        Ok(0) => {
                            se_opt = None;
                            progressed = true;
                            break;
                        }
                        Ok(n) => {
                            keep_child_stderr(&mut err_b, &mut err_tail, &ebuf[..n]);
                            progressed = true;
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {
                            progressed = true;
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                        Err(_) => {
                            se_opt = None;
                            progressed = true;
                            break;
                        }
                    }
                }
            }
            if let Some(ref mut so) = so_opt {
                #[cfg(windows)]
                let so_ready = win_pipe_ready(so);
                #[cfg(not(windows))]
                let so_ready = true;
                if so_ready {
                    match so.read(&mut buf) {
                        Ok(0) => {
                            so_opt = None;
                            progressed = true;
                        }
                        Ok(n) => {
                            if !sub_wrote
                                && *wrote_prev_worker
                                && let Some(sep_b) = sep
                            {
                                bw.write_all(&[sep_b])?;
                            }
                            bw.write_all(&buf[..n])?;
                            sub_wrote = true;
                            progressed = true;
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::Interrupted => progressed = true,
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                        Err(_) => {
                            so_opt = None;
                            progressed = true;
                        }
                    }
                }
            }
            if !progressed && (so_opt.is_some() || se_opt.is_some()) {
                #[cfg(unix)]
                wait_readable_fds(so_opt.as_ref(), se_opt.as_ref());
                #[cfg(not(unix))]
                std::thread::sleep(std::time::Duration::from_micros(200));
            }
        }
        err_b.extend_from_slice(&err_tail);
        let st_opt = child.wait().ok();
        if !st_opt.is_some_and(|st| st.success()) {
            let _ = bw.flush();
            for prev_eb in collected_stderr.iter() {
                if !prev_eb.is_empty() {
                    let _ = std::io::stderr().write_all(prev_eb);
                }
            }
            if !err_b.is_empty() {
                let _ = std::io::stderr().write_all(&err_b);
            }
            return Ok(st_opt.and_then(|st| st.code()).unwrap_or(128));
        }
        if sub_wrote {
            *wrote_prev_worker = true;
        }
        collected_stderr.push(err_b);
    }
    Ok(0)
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
    let clean = msg.split(" (os error ").next().unwrap_or(&msg);
    let _ = writeln!(
        std::io::stderr(),
        "fatal: write failure on 'stdout': {clean}"
    );
    128
}

pub(crate) fn run_stage1_walk(git_bin: &Path, plan: &LogPlan) -> Option<Vec<Oid20>> {
    let mut cmd = Command::new(git_bin);
    scrub_internal_zgit_env(&mut cmd);
    cmd.args(&plan.global_args).arg("--no-pager");
    if plan.is_log() {
        let default_notes =
            plan.format_requests_notes || !has_explicit_format_flag(&plan.render_args);
        cmd.args(["log", "--no-show-signature"]);
        if !plan.has_grep && !plan.format_requests_notes {
            cmd.arg("--no-notes");
        } else if default_notes {
            cmd.arg("--notes");
        }
        cmd.args(["--no-color", "--no-decorate", "--format=%H"]);
    } else {
        cmd.arg("rev-list");
    }
    cmd.args(&plan.walk_args)
        .arg("--")
        .args(&plan.pathspecs)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    configure_child_pre_exec(&mut cmd, false, false);
    let out = cmd.output().ok()?;
    if !out.status.success() || !out.stderr.is_empty() {
        return None;
    }
    parse_oid_lines_strict(&out.stdout)
}

fn run_bounded_verify_chunks(
    git_bin: &Path,
    plan: &LogPlan,
    chs: &[&[Oid20]],
    verify_failed: &AtomicBool,
) -> Vec<Vec<Oid20>> {
    let want = chs.len().clamp(1, 8);
    if want <= 1 {
        return chs
            .iter()
            .map(|c| verify_chunk_with_git(git_bin, plan, c, verify_failed))
            .collect();
    }
    let slots: Vec<std::sync::Mutex<Option<Vec<Oid20>>>> = (0..chs.len())
        .map(|_| std::sync::Mutex::new(None))
        .collect();
    let cursor = AtomicUsize::new(0);
    std::thread::scope(|s| {
        for _ in 0..want.saturating_sub(1) {
            if std::thread::Builder::new()
                .spawn_scoped(s, || {
                    loop {
                        let i = cursor.fetch_add(1, Ordering::Relaxed);
                        if i >= chs.len() {
                            break;
                        }
                        let v = verify_chunk_with_git(git_bin, plan, chs[i], verify_failed);
                        if let Ok(mut g) = slots[i].lock() {
                            *g = Some(v);
                        }
                    }
                })
                .is_err()
            {
                break;
            }
        }
        loop {
            let i = cursor.fetch_add(1, Ordering::Relaxed);
            if i >= chs.len() {
                break;
            }
            let v = verify_chunk_with_git(git_bin, plan, chs[i], verify_failed);
            if let Ok(mut g) = slots[i].lock() {
                *g = Some(v);
            }
        }
    });
    slots
        .into_iter()
        .enumerate()
        .map(|(i, m)| {
            m.into_inner()
                .ok()
                .flatten()
                .unwrap_or_else(|| verify_chunk_with_git(git_bin, plan, chs[i], verify_failed))
        })
        .collect()
}

pub(crate) fn parallel_verify_candidates(
    git_bin: &Path,
    plan: &LogPlan,
    candidates: &[Oid20],
    early_limit: Option<usize>,
    verify_failed: &AtomicBool,
) -> Vec<Oid20> {
    let max_workers = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(8)
        .clamp(2, 8);
    if let Some(target) = early_limit {
        let mut exact = Vec::with_capacity(target.min(candidates.len()));
        let mut pos = 0usize;
        let mut batch = (target * 16).clamp(128, 1024);
        while pos < candidates.len() && exact.len() < target {
            let end = (pos + batch).min(candidates.len());
            let slice = &candidates[pos..end];
            let n_ch = (slice.len() / 128).clamp(1, max_workers);
            if n_ch <= 1 {
                exact.extend(verify_chunk_with_git(git_bin, plan, slice, verify_failed));
            } else {
                let chs: Vec<&[Oid20]> = slice.chunks(slice.len().div_ceil(n_ch)).collect();
                for p in run_bounded_verify_chunks(git_bin, plan, &chs, verify_failed) {
                    exact.extend(p);
                }
            }
            pos = end;
            batch = (batch * 2).min(8192);
        }
        exact.truncate(target);
        return exact;
    }

    let num_chunks = (candidates.len() / 128).clamp(1, max_workers);
    if num_chunks <= 1 {
        return verify_chunk_with_git(git_bin, plan, candidates, verify_failed);
    }
    let chunks: Vec<&[Oid20]> = candidates
        .chunks(candidates.len().div_ceil(num_chunks))
        .collect();
    let mut exact = Vec::new();
    for part in run_bounded_verify_chunks(git_bin, plan, &chunks, verify_failed) {
        exact.extend(part);
    }
    exact
}

pub(crate) fn verify_chunk_with_git(
    git_bin: &Path,
    plan: &LogPlan,
    chunk: &[Oid20],
    verify_failed: &AtomicBool,
) -> Vec<Oid20> {
    const SYNC_STDIN_OID_CHUNK: usize = if cfg!(windows) { 64 } else { 256 };
    if chunk.len() > SYNC_STDIN_OID_CHUNK {
        let mut all = Vec::new();
        for sub in chunk.chunks(SYNC_STDIN_OID_CHUNK) {
            all.extend(verify_chunk_with_git(git_bin, plan, sub, verify_failed));
        }
        return all;
    }
    let mut cmd = Command::new(git_bin);
    scrub_internal_zgit_env(&mut cmd);
    cmd.args(&plan.global_args)
        .args(["--no-pager", "log", "--no-show-signature"]);
    if !plan.is_log() {
        cmd.args(["--no-use-mailmap", "--no-notes"]);
    } else if !plan.has_grep {
        cmd.arg("--no-notes");
    }
    cmd.args(["--no-color", "--no-decorate", "--format=%H"])
        .args(&plan.verify_diff_args);
    if plan.render_full_history {
        cmd.arg("--full-history");
    }
    cmd.args(["-s", "--no-walk=unsorted", "--stdin", "--"])
        .args(&plan.pathspecs)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    configure_child_pre_exec(&mut cmd, false, false);
    let Ok(mut child) = cmd.spawn() else {
        verify_failed.store(true, Ordering::Relaxed);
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
            verify_failed.store(true, Ordering::Relaxed);
            chunk.to_vec()
        }
    }
}

pub(crate) fn build_render_argv(
    plan: &LogPlan,
    omit_max_count: bool,
    skip_override: usize,
) -> Vec<OsString> {
    let mut argv = Vec::with_capacity(
        plan.global_args.len() + plan.render_args.len() + plan.pathspecs.len() + 8,
    );
    argv.extend(plan.global_args.iter().cloned());
    argv.push(OsString::from(plan.subcmd_name()));
    if plan.render_full_history {
        argv.push(OsString::from("--full-history"));
    }
    argv.extend(plan.render_args.iter().cloned());
    if skip_override > 0 {
        argv.push(OsString::from(format!("--skip={skip_override}")));
    }
    if !omit_max_count
        && !plan.reverse
        && let Some(n) = plan.max_count
    {
        argv.push(OsString::from(format!("--max-count={n}")));
    }
    argv.push(OsString::from("--no-walk=unsorted"));
    argv.push(OsString::from("--stdin"));
    if plan.had_dashdash || !plan.pathspecs.is_empty() {
        argv.push(OsString::from("--"));
        argv.extend(plan.pathspecs.iter().cloned());
    }
    argv
}

pub(crate) fn build_single_oid_render_argv(
    plan: &LogPlan,
    oid: &Oid20,
    skip_override: usize,
) -> Vec<OsString> {
    let mut argv = Vec::with_capacity(
        plan.global_args.len() + plan.render_args.len() + plan.pathspecs.len() + 8,
    );
    argv.extend(plan.global_args.iter().cloned());
    argv.push(OsString::from(plan.subcmd_name()));
    if plan.render_full_history {
        argv.push(OsString::from("--full-history"));
    }
    argv.extend(plan.render_args.iter().cloned());
    if skip_override > 0 {
        argv.push(OsString::from(format!("--skip={skip_override}")));
    }
    if !plan.reverse
        && let Some(n) = plan.max_count
    {
        argv.push(OsString::from(format!("--max-count={n}")));
    }
    argv.push(OsString::from("--no-walk=unsorted"));
    argv.push(OsString::from(hex_oid(oid).as_str()));
    if plan.had_dashdash || !plan.pathspecs.is_empty() {
        argv.push(OsString::from("--"));
        argv.extend(plan.pathspecs.iter().cloned());
    }
    argv
}

pub(crate) fn build_shortlog_render_argv(
    plan: &LogPlan,
    oids: &[Oid20],
    skip_override: usize,
) -> Vec<OsString> {
    let mut argv = Vec::with_capacity(
        plan.global_args.len() + plan.render_args.len() + oids.len() + plan.pathspecs.len() + 7,
    );
    argv.extend(plan.global_args.iter().cloned());
    argv.push(OsString::from("shortlog"));
    if plan.render_full_history {
        argv.push(OsString::from("--full-history"));
    }
    argv.extend(plan.render_args.iter().cloned());
    if skip_override > 0 {
        argv.push(OsString::from(format!("--skip={skip_override}")));
    }
    if !plan.reverse
        && let Some(n) = plan.max_count
    {
        argv.push(OsString::from(format!("--max-count={n}")));
    }
    argv.push(OsString::from("--no-walk=unsorted"));
    for oid in oids {
        argv.push(OsString::from(hex_oid(oid).as_str()));
    }
    if plan.had_dashdash || !plan.pathspecs.is_empty() {
        argv.push(OsString::from("--"));
        argv.extend(plan.pathspecs.iter().cloned());
    }
    argv
}

pub(crate) fn build_zero_walk_validation_argv(plan: &LogPlan, head_oid: &Oid20) -> Vec<OsString> {
    let mut argv = Vec::with_capacity(
        plan.global_args.len() + plan.render_args.len() + plan.pathspecs.len() + 6,
    );
    argv.extend(plan.global_args.iter().cloned());
    argv.push(OsString::from(plan.subcmd_name()));
    argv.extend(plan.render_args.iter().cloned());
    argv.push(OsString::from("--max-count=0"));
    argv.push(OsString::from(hex_oid(head_oid).as_str()));
    if plan.had_dashdash || !plan.pathspecs.is_empty() {
        argv.push(OsString::from("--"));
        argv.extend(plan.pathspecs.iter().cloned());
    }
    argv
}
