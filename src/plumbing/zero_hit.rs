//! `rev-list --count` without a `.zgidx`, from `commit-graph` rows plus recent commit headers.

use crate::{cli::LogPlan, index::RepoContext, odb, stats, tools};

use super::{emit_accel_raw_or_fallback, split_valid_dot_range};

/// Commits past which a warm `.zgidx`, which stores the count of `HEAD`, beats walking the graph.
const QUICK_WALK_COMMITS: usize = 4_096;

/// Counts one `<rev>`, `<A>..<B>`, or `<A>...<B>`, optionally `--left-right` and `--first-parent`.
/// The caller has already ruled out untrusted repos, pathspecs, filters, and ambiguous arguments.
/// `quick` gives up on long walks that a `.zgidx` might answer sooner.
pub(crate) fn try_accel_rev_list_count(
    repo: &RepoContext,
    plan: &LogPlan,
    first_parent: bool,
    quick: bool,
) -> Option<i32> {
    let [rev] = plan.positional_revs.as_slice() else { return None };
    if repo.cfg.index_off
        || plan.no_merges
        || plan.only_merges
        || plan.skip_count.is_some()
        || plan.max_count.is_some()
        || plan.walk_args.iter().any(|a| a != rev && a != "--first-parent")
    {
        return None;
    }
    let spec = rev.to_str()?;
    let odb = odb::GitOdb::open_fast(&repo.common_git_dir)?;
    let mut painter = odb::CommitGraphPainter::new(&odb)?;
    if quick && !first_parent {
        painter.limit_walk(QUICK_WALK_COMMITS);
    }
    let commit = |rev: &str| odb.peel_to_commit_oid(&repo.resolve_rev_to_oid(&odb, rev)?);
    let (left, right) = if spec.contains("..") {
        let (lhs, rhs, symmetric) = split_valid_dot_range(spec)?;
        painter.count_range(&commit(rhs)?, Some(&commit(lhs)?), symmetric, first_parent)?
    } else {
        painter.count_range(&commit(spec)?, None, false, first_parent)?
    };
    let line = if plan.is_rev_list_left_right() {
        format!("{left}\t{right}\n")
    } else {
        format!("{}\n", left + right)
    };
    let code = emit_accel_raw_or_fallback(line.as_bytes())?;
    tools::set_recorded_route_kind(stats::ROUTE_INPROC_PLUMBING);
    Some(code)
}
