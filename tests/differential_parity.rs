//! End-to-end differential parity and edge-case suite against stock `git`.
//! Scratch repositories live under `$TMPDIR` or `~/.cache/scratch/` and never touch `/tmp`.

#![cfg(unix)]

mod parity;
