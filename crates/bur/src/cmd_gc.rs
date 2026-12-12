//! `bur gc`: removes what the vault no longer needs (FORMAT §7, §11.5).
//! It always says what it found and asks before removing anything.

use std::ffi::OsString;

use burrowkey_core::sealer::DeviceSealer;
use burrowkey_core::vault::{GcPolicy, GcReport, RETAINED_MANIFESTS};

use crate::args::{self, flag, opt, Flag};
use crate::cmd_items::Sealer;
use crate::errors::{vault_sentence, CliError, Result};
use crate::session::{self, Ctx};
use crate::term::{self, Prompter};
use crate::time;

pub const HELP: &str = "\
Usage: bur gc [--keep N] [--yes]

Removes files the vault no longer needs. It says what it found and asks
before removing anything.

Without options every revision of every item is kept, and only files that
no saved state refers to are removed: what an interrupted command left,
and the files of revisions an earlier `bur gc --keep` dropped.

The vault keeps its 16 newest saved states. Changes remove the older ones
by themselves, 16 at a time; `bur gc` removes the ones still there.

Options:
      --keep N  Also drop history: each item keeps its current version and
                its newest N older revisions (0: none). `bur history` no
                longer lists or restores a dropped revision. Its file is
                deleted by a later `bur gc`, once no saved state that is
                kept refers to it: after 16 more changes. Deleted items
                stay listed, and an item with concurrent versions keeps
                its whole history.
  -y, --yes     Do not ask for confirmation

Files that `bur restore --accept-older` set aside in quarantine/ are
offered for deletion with a question of their own, which --yes does not
answer. Backups keep everything: `bur backup` never removes from them.
";

const FLAGS: &[Flag] = &[opt("keep", None), flag("yes", Some('y'))];

pub fn run<D: DeviceSealer>(argv: &[OsString], sealer: Sealer<D>) -> Result<u8> {
    let a = args::parse(argv, FLAGS, "gc", false)?;
    if a.help {
        print!("{HELP}");
        return Ok(0);
    }
    if !a.pos.is_empty() {
        return Err(CliError::usage("`bur gc` takes no arguments."));
    }
    let keep: Option<usize> = match a.value("keep") {
        Some(n) => Some(n.parse().map_err(|_| {
            CliError::usage("--keep takes a number of revisions, for example --keep 10.")
        })?),
        None => None,
    };
    let yes = a.has("yes");
    let ctx: Ctx<D> = session::load(sealer)?;
    let mut p = Prompter::new();
    let mut v = session::open(&ctx, &mut p)?;
    session::require_writable(&v)?;

    let mut policy = GcPolicy {
        keep_history: keep,
        empty_quarantine: false,
    };
    let plan = v.gc_plan(&policy)?;
    print_plan(&plan, keep);
    let removals = removal_parts(&plan);
    if removals.is_empty() && plan.quarantine_files == 0 {
        eprintln!("Nothing to remove.");
        return Ok(0);
    }
    if !yes && !term::interactive_available() {
        return Err(CliError::usage(if removals.is_empty() {
            "Files set aside by a restore are deleted only after a question on a terminal."
        } else {
            "Add --yes to remove without a terminal to confirm on."
        }));
    }
    if !removals.is_empty() && !yes {
        let question = format!("{}? This cannot be undone.", capitalized(&removals));
        if !p.confirm(&question)? {
            return Err(CliError::cancelled());
        }
    }
    if plan.quarantine_files > 0 {
        if yes {
            eprintln!(
                "The {} file(s) in quarantine/ were left; run `bur gc` without --yes to be asked about them.",
                plan.quarantine_files
            );
        } else {
            policy.empty_quarantine = p.confirm(&format!(
                "quarantine/ holds the state a restore went back from. Run `bur backup DIR` on every backup first: one made before the restore and not updated since still offers that state. Delete the {} file(s) set aside?",
                plan.quarantine_files
            ))?;
        }
    }
    if removals.is_empty() && !policy.empty_quarantine {
        return if yes {
            Ok(0)
        } else {
            Err(CliError::cancelled())
        };
    }

    let done = v.gc(&policy, time::now())?;
    let mut parts = Vec::new();
    if done.revisions_dropped > 0 {
        parts.push(format!(
            "dropped {} older revision(s)",
            done.revisions_dropped
        ));
    }
    if done.manifests_removed > 0 {
        parts.push(format!("removed {} saved state(s)", done.manifests_removed));
    }
    if done.objects_removed > 0 {
        parts.push(format!(
            "removed {} unused file(s) ({})",
            done.objects_removed,
            size(done.object_bytes)
        ));
    }
    if done.quarantine_files > 0 {
        parts.push(format!(
            "deleted {} set-aside file(s)",
            done.quarantine_files
        ));
    }
    if !parts.is_empty() {
        eprintln!("{}.", capitalized(&parts));
    }
    match done.stopped_by {
        None => Ok(0),
        Some(e) => Err(CliError::fail(format!(
            "{} `bur gc` stopped before it finished; nothing the vault needs was removed. Run it again.",
            vault_sentence(&e)
        ))),
    }
}

fn print_plan(plan: &GcReport, keep: Option<usize>) {
    match keep {
        None => println!("History:      every revision is kept (--keep N drops older ones)"),
        Some(n) => println!(
            "History:      {} older revision(s) to drop; each item keeps its newest {n}",
            plan.revisions_dropped
        ),
    }
    if plan.manifests_removed > 0 {
        println!(
            "Saved states: {} to remove; the newest {RETAINED_MANIFESTS} are kept",
            plan.manifests_removed
        );
    }
    if plan.objects_removed == 0 {
        println!("Unused:       no file to remove");
    } else {
        println!(
            "Unused:       {} file(s) nothing refers to, to remove ({})",
            plan.objects_removed,
            size(plan.object_bytes)
        );
    }
    if plan.objects_left > 0 {
        println!(
            "Left alone:   {} file(s) nothing refers to that this vault's key does not read",
            plan.objects_left
        );
    }
    if plan.quarantine_files > 0 {
        println!(
            "Set aside:    {} file(s) in quarantine/ by a restore",
            plan.quarantine_files
        );
    }
    if plan.revisions_dropped > 0 {
        println!(
            "The files of dropped revisions stay until no kept saved state refers to them; a later `bur gc` deletes them."
        );
    }
}

/// What the first question asks about; empty when there is nothing.
fn removal_parts(plan: &GcReport) -> Vec<String> {
    let mut parts = Vec::new();
    if plan.revisions_dropped > 0 {
        parts.push(format!("drop {} older revision(s)", plan.revisions_dropped));
    }
    if plan.manifests_removed > 0 {
        parts.push(format!("remove {} saved state(s)", plan.manifests_removed));
    }
    if plan.objects_removed > 0 {
        parts.push(format!("remove {} unused file(s)", plan.objects_removed));
    }
    parts
}

fn capitalized(parts: &[String]) -> String {
    crate::errors::capitalize(&parts.join(", "))
}

fn size(bytes: u64) -> String {
    if bytes < 1024 {
        format!("{bytes} bytes")
    } else if bytes < 1024 * 1024 {
        format!("{:.1} KiB", bytes as f64 / 1024.0)
    } else {
        format!("{:.1} MiB", bytes as f64 / (1024.0 * 1024.0))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes() {
        assert_eq!(size(0), "0 bytes");
        assert_eq!(size(1023), "1023 bytes");
        assert_eq!(size(1536), "1.5 KiB");
        assert_eq!(size(3 * 1024 * 1024), "3.0 MiB");
    }

    #[test]
    fn the_question_names_only_what_will_happen() {
        let mut plan = GcReport::default();
        assert!(removal_parts(&plan).is_empty());
        plan.objects_removed = 2;
        assert_eq!(
            capitalized(&removal_parts(&plan)),
            "Remove 2 unused file(s)"
        );
        plan.revisions_dropped = 5;
        plan.manifests_removed = 1;
        assert_eq!(
            capitalized(&removal_parts(&plan)),
            "Drop 5 older revision(s), remove 1 saved state(s), remove 2 unused file(s)"
        );
    }
}
