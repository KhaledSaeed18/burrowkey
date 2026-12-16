//! `bur ssh`: the SSH agent's keys and its launchd job (see `ssh_agent.rs`).

use std::ffi::OsString;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use burrowkey_core::fs::DiskStorage;
use burrowkey_core::sealer::DeviceSealer;

use crate::args::{self, opt, Flag};
use crate::cmd_items::{self, Sealer};
use crate::device;
use crate::errors::{CliError, Result};
use crate::model::{self, Addr, Scope};
use crate::paths::{self, Paths};
use crate::session::{self, Ctx};
use crate::ssh_agent::{self, LABEL};
use crate::ssh_keys::{self, Offered};
use crate::term::Prompter;

pub const HELP: &str = "\
Usage: bur ssh COMMAND

The SSH agent signs SSH logins and git commits with keys kept in the vault.
It asks for Touch ID every time, and names the key and the program asking.
It never holds a key between signatures, never gives a private key out, and
refuses requests that come through a forwarded agent (ssh -A).

  enable NAME     Let the agent offer the key in the ssh item NAME. Checks the
                  key first: Ed25519 or ECDSA (P-256, P-384); a key with a
                  passphrase needs it stored in the item's `passphrase` field
  disable NAME    Stop offering it (no unlock needed)
  ls              List the keys the agent offers (no unlock needed)
  install         Have launchd start the agent when ssh asks for a key, and
                  print the line to add to ~/.ssh/config
  uninstall       Remove the agent from launchd
  status          Whether the agent is installed, and what ssh is told
  log [-n N]      The agent's last N decisions (default 20): what it signed,
                  what it refused and why

ssh finds the agent through ~/.ssh/config (`install` prints the line). Git
signs commits with ssh-keygen, which reads only SSH_AUTH_SOCK: to sign
commits with the agent, set that too (`install` prints the line).

Changing or deleting an enabled item keeps the agent's list up to date.
";

/// The default number of log lines shown.
const LOG_LINES: usize = 20;

const LOG_FLAGS: &[Flag] = &[opt("lines", Some('n'))];

pub fn run<D: DeviceSealer>(argv: &[OsString], sealer: Sealer<D>) -> Result<u8> {
    let sub = argv.first().and_then(|s| s.to_str());
    let rest = argv.get(1..).unwrap_or_default();
    match sub {
        None | Some("-h" | "--help" | "help") => {
            print!("{HELP}");
            Ok(0)
        }
        Some("enable") => enable(rest, sealer),
        Some("disable") => disable(rest),
        Some("ls") => ls(rest),
        Some("install") => install(rest),
        Some("uninstall") => uninstall(rest),
        Some("status") => status(rest),
        Some("log") => log(rest),
        Some(other) => Err(CliError::usage(format!(
            "Unknown command `bur ssh {other}`. See `bur ssh --help`."
        ))),
    }
}

/// Parses a subcommand that takes no flags but `--help`.
fn plain(argv: &[OsString], cmd: &str, max_pos: usize) -> Result<Option<Vec<String>>> {
    let a = args::parse(argv, &[], cmd, false)?;
    if a.help {
        print!("{HELP}");
        return Ok(None);
    }
    if a.pos.len() > max_pos {
        return Err(CliError::usage(format!(
            "Too many arguments for `bur {cmd}`. See `bur ssh --help`."
        )));
    }
    Ok(Some(a.pos))
}

fn name_arg(pos: &[String], cmd: &str) -> Result<String> {
    pos.first().cloned().ok_or_else(|| {
        CliError::usage(format!(
            "Name the ssh item: `bur {cmd} NAME`. See `bur ssh --help`."
        ))
    })
}

/// The local tree of the vault on this Mac, without unlocking it.
fn local_store() -> Result<Option<(Paths, DiskStorage)>> {
    let paths = Paths::locate()?;
    let Some(id) = paths.discover()? else {
        return Ok(None);
    };
    let dir = paths.local_tree(&id);
    match DiskStorage::open(&dir) {
        Ok(store) => Ok(Some((paths, store))),
        Err(burrowkey_core::fs::FsError::NotFound) => Ok(None),
        Err(e) => Err(CliError::from_fs(e)),
    }
}

fn enable<D: DeviceSealer>(argv: &[OsString], sealer: Sealer<D>) -> Result<u8> {
    let Some(pos) = plain(argv, "ssh enable", 1)? else {
        return Ok(0);
    };
    let addr = model::parse_addr(&name_arg(&pos, "ssh enable")?)?;
    let ctx: Ctx<D> = session::load(sealer)?;
    let mut p = Prompter::new();
    let v = session::open(&ctx, &mut p)?;
    let entry = model::find(v.entries(), &addr, Scope::Live)?.clone();
    let shown = model::address_of(&entry.overview);
    let cur = cmd_items::current(&v, &entry)?;
    let key = ssh_keys::key_of(cur.item(), &shown)?;
    drop(cur);
    drop(v);
    let offered = Offered {
        item_id: entry.item_id,
        public: key.public_key().to_vec(),
        address: shown.clone(),
    };
    let summary = format!("{} {}", key.algorithm(), key.fingerprint());
    drop(key);
    let other = ssh_keys::update(&ctx.parts.local_tree, |list| {
        if let Some(o) = list
            .iter()
            .find(|o| o.public == offered.public && o.item_id != offered.item_id)
        {
            return Some(o.address.clone());
        }
        list.retain(|o| o.item_id != offered.item_id);
        list.push(offered);
        None
    })?;
    if let Some(other) = other {
        return Err(CliError::fail(format!(
            "The same key is already offered as {other}. Disable that one first (`bur ssh disable {other}`)."
        )));
    }
    eprintln!("The SSH agent now offers {shown} ({summary}). Every use asks for Touch ID.");
    if !plist_path()?.exists() {
        eprintln!("Run `bur ssh install` to have launchd start the agent.");
    }
    Ok(0)
}

fn disable(argv: &[OsString]) -> Result<u8> {
    let Some(pos) = plain(argv, "ssh disable", 1)? else {
        return Ok(0);
    };
    let name = name_arg(&pos, "ssh disable")?;
    let addr = model::parse_addr(&name)?;
    let Some((_, store)) = local_store()? else {
        return Err(CliError::fail(format!(
            "The SSH agent does not offer {name}."
        )));
    };
    let removed = ssh_keys::update(&store, |list| {
        let before = list.len();
        list.retain(|o| match &addr {
            Addr::Id(id) => o.item_id != *id,
            Addr::Name { .. } => o.address != addr.to_string(),
        });
        before != list.len()
    })?;
    if !removed {
        return Err(CliError::fail(format!(
            "The SSH agent does not offer {name}. See `bur ssh ls`."
        )));
    }
    eprintln!("The SSH agent no longer offers {name}.");
    Ok(0)
}

fn ls(argv: &[OsString]) -> Result<u8> {
    let Some(_) = plain(argv, "ssh ls", 0)? else {
        return Ok(0);
    };
    let list = match local_store()? {
        Some((_, store)) => ssh_keys::read(&store)?,
        None => Vec::new(),
    };
    if list.is_empty() {
        eprintln!("The SSH agent offers no keys. Turn one on with `bur ssh enable NAME`.");
        return Ok(0);
    }
    let width = list
        .iter()
        .map(|o| o.address.chars().count())
        .max()
        .unwrap_or(0);
    let mut out = String::new();
    for o in &list {
        out.push_str(&format!(
            "{:width$}  {}  {}\n",
            o.address,
            o.algorithm(),
            o.fingerprint(),
            width = width
        ));
    }
    print!("{out}");
    Ok(0)
}

fn launch_agents_dir() -> Result<PathBuf> {
    Ok(paths::home_dir()?.join("Library/LaunchAgents"))
}

fn plist_path() -> Result<PathBuf> {
    Ok(launch_agents_dir()?.join(format!("{LABEL}.plist")))
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// The launchd job: start `program __ssh-agent` on the first connection to
/// `socket`, which launchd creates `0600`.
fn plist(program: &Path, socket: &Path) -> String {
    let program = xml_escape(&program.to_string_lossy());
    let socket = xml_escape(&socket.to_string_lossy());
    let agent = ssh_agent::AGENT_COMMAND;
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>{LABEL}</string>
	<key>ProgramArguments</key>
	<array>
		<string>{program}</string>
		<string>{agent}</string>
	</array>
	<key>Sockets</key>
	<dict>
		<key>{socket_name}</key>
		<dict>
			<key>SockPathName</key>
			<string>{socket}</string>
			<key>SockPathMode</key>
			<integer>384</integer>
		</dict>
	</dict>
	<key>ProcessType</key>
	<string>Interactive</string>
</dict>
</plist>
"#,
        socket_name = "Listener",
    )
}

/// The program launchd should start: this one, by the stable Homebrew link
/// when this is a versioned Homebrew copy (`.../Cellar/bur/<version>/...`),
/// which an upgrade removes.
fn program_path() -> Result<PathBuf> {
    let exe = std::env::current_exe()
        .map_err(|e| CliError::fail(format!("Could not find this program's path: {e}.")))?;
    if let Some((prefix, _)) = exe.to_str().and_then(|s| s.split_once("/Cellar/")) {
        let link = Path::new(prefix).join("bin/bur");
        let same = std::fs::canonicalize(&link)
            .ok()
            .zip(std::fs::canonicalize(&exe).ok())
            .is_some_and(|(a, b)| a == b);
        if same {
            return Ok(link);
        }
    }
    Ok(exe)
}

/// `~/...` for a path in the home folder, for showing and for ssh_config.
fn tilde(p: &Path) -> String {
    if let Ok(home) = paths::home_dir() {
        if let Ok(rest) = p.strip_prefix(&home) {
            return format!("~/{}", rest.display());
        }
    }
    p.display().to_string()
}

/// The shell line that points `SSH_AUTH_SOCK` at the agent, for git.
fn auth_sock_line(socket: &Path) -> String {
    let shown = tilde(socket);
    let path = match shown.strip_prefix("~/") {
        Some(rest) => format!("$HOME/{rest}"),
        None => shown,
    };
    format!("export SSH_AUTH_SOCK=\"{path}\"")
}

fn identity_agent_line(socket: &Path) -> String {
    format!("IdentityAgent \"{}\"", tilde(socket))
}

/// Whether `~/.ssh/config` mentions the agent's socket.
fn ssh_config_points_here(socket: &Path) -> bool {
    let Ok(home) = paths::home_dir() else {
        return false;
    };
    let Ok(text) = std::fs::read_to_string(home.join(".ssh/config")) else {
        return false;
    };
    let full = socket.display().to_string();
    text.contains(&full) || text.contains(&tilde(socket))
}

fn launchctl(args: &[&str]) -> std::io::Result<std::process::Output> {
    Command::new("/bin/launchctl")
        .args(args)
        .stdin(Stdio::null())
        .output()
}

fn domain() -> String {
    // SAFETY: getuid has no preconditions.
    format!("gui/{}", unsafe { libc::getuid() })
}

fn install(argv: &[OsString]) -> Result<u8> {
    let Some(_) = plain(argv, "ssh install", 0)? else {
        return Ok(0);
    };
    if device::INSECURE_BUILD {
        return Err(CliError::fail(
            "This is an insecure test build; it cannot be installed as your SSH agent.",
        ));
    }
    let paths = Paths::locate()?;
    let socket = ssh_agent::socket_path(&paths.base)?;
    let dir = socket.parent().expect("the socket is in a folder");
    // Private, like every folder bur makes, also before `bur init`.
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&paths.base)
        .map_err(|e| CliError::fail(format!("Could not create {}: {e}.", paths.base.display())))?;
    crate::agent::private_dir(dir)?;
    let program = program_path()?;
    let agents = launch_agents_dir()?;
    std::fs::create_dir_all(&agents)
        .map_err(|e| CliError::fail(format!("Could not create {}: {e}.", agents.display())))?;
    let plist_file = plist_path()?;
    let tmp = agents.join(format!(".{LABEL}.plist.tmp"));
    std::fs::write(&tmp, plist(&program, &socket))
        .and_then(|()| std::fs::rename(&tmp, &plist_file))
        .map_err(|e| {
            let _ = std::fs::remove_file(&tmp);
            CliError::fail(format!("Could not write {}: {e}.", plist_file.display()))
        })?;
    let target = format!("{}/{LABEL}", domain());
    let _ = launchctl(&["bootout", &target]);
    let plist_arg = plist_file.to_string_lossy().into_owned();
    let loaded = launchctl(&["bootstrap", &domain(), &plist_arg])
        .map_err(|e| CliError::fail(format!("Could not run launchctl: {e}.")))?;
    if !loaded.status.success() {
        return Err(CliError::fail(format!(
            "launchctl could not load the agent ({}). The job is in {}; `bur ssh uninstall` removes it.",
            String::from_utf8_lossy(&loaded.stderr).trim(),
            plist_file.display()
        )));
    }
    eprintln!(
        "The SSH agent is installed: launchd starts {} when ssh first asks for a key.",
        program.display()
    );
    if ssh_config_points_here(&socket) {
        eprintln!("~/.ssh/config already points ssh at it.");
    } else {
        eprintln!(
            "\nAdd these lines at the top of ~/.ssh/config:\n\n    Host *\n      {}\n",
            identity_agent_line(&socket)
        );
    }
    eprintln!(
        "To sign git commits with it as well (git uses ssh-keygen, which does not read\n~/.ssh/config), add this to your shell's startup file, such as ~/.zshrc:\n\n    {}\n\nThat also makes ssh-add and other tools use this agent instead of the system's.\n",
        auth_sock_line(&socket)
    );
    let offered = match local_store()? {
        Some((_, store)) => ssh_keys::read(&store)?.len(),
        None => 0,
    };
    if offered == 0 {
        eprintln!("Then turn a key on for it with `bur ssh enable NAME`. Every signature asks for Touch ID.");
    }
    if program.to_string_lossy().contains("/target/") {
        eprintln!(
            "Note: launchd runs this build from {}; rebuilding it changes the agent too.",
            program.display()
        );
    }
    Ok(0)
}

fn uninstall(argv: &[OsString]) -> Result<u8> {
    let Some(_) = plain(argv, "ssh uninstall", 0)? else {
        return Ok(0);
    };
    if device::INSECURE_BUILD {
        // launchd's domain is the user's real one, whatever HOME says.
        return Err(CliError::fail(
            "This is an insecure test build; it does not touch launchd.",
        ));
    }
    let target = format!("{}/{LABEL}", domain());
    let _ = launchctl(&["bootout", &target]);
    let plist_file = plist_path()?;
    let had = plist_file.exists();
    match std::fs::remove_file(&plist_file) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(CliError::fail(format!(
                "Could not remove {}: {e}.",
                plist_file.display()
            )))
        }
    }
    let paths = Paths::locate()?;
    let socket = ssh_agent::socket_path(&paths.base)?;
    let _ = std::fs::remove_file(&socket);
    if let Some(dir) = socket.parent() {
        let _ = std::fs::remove_dir(dir);
    }
    if had {
        eprintln!("The SSH agent is removed from launchd. The keys stay in the vault; `bur ssh ls` still lists the ones that were enabled.");
    } else {
        eprintln!("The SSH agent was not installed.");
    }
    if ssh_config_points_here(&socket) {
        eprintln!(
            "Remove the line `{}` from ~/.ssh/config, or ssh will keep looking for the agent there.",
            identity_agent_line(&socket)
        );
    }
    Ok(0)
}

fn status(argv: &[OsString]) -> Result<u8> {
    let Some(_) = plain(argv, "ssh status", 0)? else {
        return Ok(0);
    };
    let paths = Paths::locate()?;
    let socket = ssh_agent::socket_path(&paths.base)?;
    let plist_file = plist_path()?;
    let mut out = String::new();
    if plist_file.exists() {
        let text = std::fs::read_to_string(&plist_file).unwrap_or_default();
        let program = text
            .split("<string>")
            .nth(2)
            .and_then(|s| s.split("</string>").next())
            .unwrap_or("?")
            .replace("&amp;", "&")
            .replace("&lt;", "<")
            .replace("&gt;", ">")
            .replace("&quot;", "\"");
        let present = Path::new(&program).exists();
        out.push_str(&format!(
            "installed   yes: launchd starts {program}{}\n",
            if present {
                ""
            } else {
                " (MISSING: run `bur ssh install` again)"
            }
        ));
        let target = format!("{}/{LABEL}", domain());
        let loaded = launchctl(&["print", &target]).is_ok_and(|o| o.status.success());
        out.push_str(&format!(
            "loaded      {}\n",
            if loaded {
                "yes"
            } else {
                "no: run `bur ssh install` again"
            }
        ));
    } else {
        out.push_str("installed   no: run `bur ssh install`\n");
    }
    let folder_there = socket.parent().is_some_and(Path::is_dir);
    out.push_str(&format!(
        "socket      {}{}\n",
        tilde(&socket),
        if folder_there || !plist_file.exists() {
            ""
        } else {
            " (its folder is missing: run `bur ssh install` again)"
        }
    ));
    out.push_str(&format!(
        "ssh config  {}\n",
        if ssh_config_points_here(&socket) {
            "~/.ssh/config points ssh at the agent".to_owned()
        } else {
            format!(
                "~/.ssh/config does not mention it; add `{}`",
                identity_agent_line(&socket)
            )
        }
    ));
    let git_here = std::env::var_os("SSH_AUTH_SOCK").is_some_and(|v| Path::new(&v) == socket);
    out.push_str(&format!(
        "git         {}\n",
        if git_here {
            "SSH_AUTH_SOCK points at the agent, so git can sign commits with it".to_owned()
        } else {
            format!(
                "SSH_AUTH_SOCK points elsewhere; to sign commits, `{}`",
                auth_sock_line(&socket)
            )
        }
    ));
    let offered = match local_store()? {
        Some((_, store)) => ssh_keys::read(&store)?.len(),
        None => 0,
    };
    out.push_str(&format!(
        "keys        {offered} offered{}\n",
        if offered == 0 {
            " (`bur ssh enable NAME`)"
        } else {
            " (`bur ssh ls`)"
        }
    ));
    print!("{out}");
    Ok(0)
}

fn log(argv: &[OsString]) -> Result<u8> {
    let a = args::parse(argv, LOG_FLAGS, "ssh log", false)?;
    if a.help {
        print!("{HELP}");
        return Ok(0);
    }
    if !a.pos.is_empty() {
        return Err(CliError::usage(
            "`bur ssh log` takes no arguments but -n N.",
        ));
    }
    let n = match a.value("lines") {
        Some(v) => v
            .parse::<usize>()
            .ok()
            .filter(|n| *n > 0)
            .ok_or_else(|| CliError::usage("-n takes a number of lines, 1 or more."))?,
        None => LOG_LINES,
    };
    let lines = match local_store()? {
        Some((paths, _)) => match paths.discover()? {
            Some(id) => ssh_keys::log_tail(&paths.local_tree(&id), n),
            None => Vec::new(),
        },
        None => Vec::new(),
    };
    if lines.is_empty() {
        eprintln!("The SSH agent has not signed or refused anything yet.");
        return Ok(0);
    }
    let mut out = lines.join("\n");
    out.push('\n');
    print!("{out}");
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_job_names_the_program_and_the_socket() {
        let p = plist(
            Path::new("/opt/homebrew/bin/bur"),
            Path::new("/Users/a&b/Library/Application Support/burrowkey/ssh-agent/agent.sock"),
        );
        assert!(p.contains(&format!("<string>{LABEL}</string>")));
        assert!(
            p.contains("<string>/opt/homebrew/bin/bur</string>\n\t\t<string>__ssh-agent</string>")
        );
        assert!(p.contains("/Users/a&amp;b/Library/Application Support/"));
        assert!(p.contains("<integer>384</integer>"));
        // The program is the second <string>, which `status` reads back.
        assert_eq!(
            p.split("<string>")
                .nth(2)
                .and_then(|s| s.split("</string>").next()),
            Some("/opt/homebrew/bin/bur")
        );
        // A property list launchd can read, whatever the path holds.
        let file = std::env::temp_dir().join(format!("bur-plist-{}.plist", std::process::id()));
        std::fs::write(&file, &p).unwrap();
        let lint = std::process::Command::new("/usr/bin/plutil")
            .arg("-lint")
            .arg(&file)
            .output()
            .unwrap();
        let _ = std::fs::remove_file(&file);
        assert!(
            lint.status.success(),
            "{}",
            String::from_utf8_lossy(&lint.stdout)
        );
    }
}
