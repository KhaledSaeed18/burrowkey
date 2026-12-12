//! `bur run`: run a command with a project's secrets (PRODUCT §4, §5).
//!
//! Delivery:
//! - `--via env` (default): environment variables of the child only.
//! - `--via fd`: the variables are written once to an inherited pipe; the
//!   child gets `/dev/fd/N` in `BURROWKEY_ENV_FILE` and in place of
//!   `{{BURROWKEY_FILE}}` in its arguments. Nothing in the process table,
//!   no path another process can open; works for tools that read once.
//! - `--via file`, and every `[files]` entry: a 0600 file in a 0700
//!   directory under `$TMPDIR`, removed when the child exits. Stale
//!   directories of earlier runs (killed with SIGKILL) are swept first.
//!
//! Process handling: when nothing must be cleaned up afterwards (env, fd),
//! `bur` replaces itself with the command (`exec`), so signals, the exit
//! code and job control are the command's own and no copy of the secrets
//! is left in a `bur` process. With temporary files it starts the command,
//! forwards signals, removes the files when it exits, and then exits the
//! same way (same code, or the same signal).

use std::ffi::{OsStr, OsString};
use std::io::Write;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicI32, Ordering};

use burrowkey_core::fs::{RelPath, Storage};
use burrowkey_core::keys::{fill_random, sha256};
use burrowkey_core::record::{Entry, FieldValue};
use burrowkey_core::sealer::DeviceSealer;
use zeroize::Zeroizing;

use crate::args::{self, flag, opt, Flag};
use crate::cmd_items::{self, Sealer};
use crate::errors::{CliError, Result, EXIT_CANNOT_EXEC, EXIT_NOT_FOUND, EXIT_RUN_FAILED};
use crate::model::{self, Scope};
use crate::project_file::{self, Reference};
use crate::session::{self, Ctx};
use crate::term::{self, Prompter};
use crate::{harden, time, totp};

pub const HELP: &str = "\
Usage: bur run [options] [--] COMMAND [ARGS...]

Runs COMMAND with a project's secrets. The project comes from burrowkey.toml
(in this directory or a parent) or from -p; the environment from -e or the
file's default_env. Every field of the env item project/<environment> is
given to the command, plus the single fields named in the file's [env] and
[files] sections.

The first run in a directory, and the first after burrowkey.toml changes,
lists the items it will read and asks you to allow it.

Options:
  -p, --project NAME        Use this project (burrowkey.toml is then ignored)
  -e, --env NAME            Use this environment instead of default_env
      --via env|fd|file     How the variables reach the command:
                              env   environment variables (default)
                              fd    a one-time pipe at /dev/fd/N, for tools that
                                    read an env file once (node --env-file,
                                    `source` in bash and zsh); nothing appears
                                    in the process table
                              file  a private temporary file, removed when the
                                    command exits, for tools that read twice
                            With fd and file the path is in BURROWKEY_ENV_FILE
                            and replaces {{BURROWKEY_FILE}} in ARGS.
      --allow-dangerous-env Allow names such as PATH, NODE_OPTIONS, LD_* and
                            DYLD_*, which turn a value into code execution
      --non-interactive     Allow running without a terminal (an approval of
                            burrowkey.toml must already exist)

Exit status: the command's own. 125 if bur failed before starting it, 126 if
it could not be executed, 127 if it was not found.

What it protects: secrets stay out of files, shell history, git and your
project directory. What it does not: the command and everything it starts can
read them; with --via env so can other programs running as you (`ps eww`),
and so can anyone allowed to run `bur run -- env`.

Examples:
  bur run -- pnpm dev
  bur run -e staging -- pnpm migrate
  bur run -p myapp -e dev -- ./server
  bur run --via fd -- node --env-file={{BURROWKEY_FILE}} app.js
";

const FLAGS: &[Flag] = &[
    opt("project", Some('p')),
    opt("env", Some('e')),
    opt("via", None),
    flag("allow-dangerous-env", None),
    flag("non-interactive", None),
];

pub const FILE_TOKEN: &str = "{{BURROWKEY_FILE}}";
const ENV_FILE_VAR: &str = "BURROWKEY_ENV_FILE";
pub const TEMP_PREFIX: &str = "burrowkey-run-";
const APPROVALS: &str = "run-approvals";

/// Names that turn a value into code execution (PRODUCT §5, plus others of
/// the same kind).
const DENY_EXACT: &[&str] = &[
    "PATH",
    "BASH_ENV",
    "ENV",
    "NODE_OPTIONS",
    "NODE_PATH",
    "PYTHONPATH",
    "PYTHONSTARTUP",
    "PYTHONHOME",
    "PERL5OPT",
    "PERL5LIB",
    "RUBYOPT",
    "RUBYLIB",
    "GIT_SSH_COMMAND",
    "ZDOTDIR",
    "PROMPT_COMMAND",
    "SHELLOPTS",
    "BASHOPTS",
    "IFS",
    "JAVA_TOOL_OPTIONS",
    "_JAVA_OPTIONS",
];
const DENY_PREFIX: &[&str] = &["LD_", "DYLD_"];

pub fn is_dangerous(name: &str) -> bool {
    DENY_EXACT.contains(&name) || DENY_PREFIX.iter().any(|p| name.starts_with(p))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Via {
    Env,
    Fd,
    File,
}

struct Var {
    name: String,
    value: Zeroizing<Vec<u8>>,
}

struct FileVar {
    name: String,
    content: Zeroizing<Vec<u8>>,
}

pub fn run<D: DeviceSealer>(argv: &[OsString], sealer: Sealer<D>) -> Result<u8> {
    run_inner(argv, sealer).map_err(|e| {
        if e.code == crate::errors::EXIT_FAIL {
            e.with_code(EXIT_RUN_FAILED)
        } else {
            e
        }
    })
}

fn run_inner<D: DeviceSealer>(argv: &[OsString], sealer: Sealer<D>) -> Result<u8> {
    let a = args::parse(argv, FLAGS, "run", true)?;
    if a.help {
        print!("{HELP}");
        return Ok(0);
    }
    if !a.pos.is_empty() || a.rest.is_empty() {
        return Err(CliError::usage(
            "Name the command to run: `bur run -- COMMAND [ARGS...]`.",
        ));
    }
    let via = match a.value("via") {
        None | Some("env") => Via::Env,
        Some("fd") => Via::Fd,
        Some("file") => Via::File,
        Some(other) => {
            return Err(CliError::usage(format!(
                "--via is env, fd or file (got {other:?})."
            )))
        }
    };
    let wants_token = a
        .rest
        .iter()
        .any(|x| contains(x.as_bytes(), FILE_TOKEN.as_bytes()));
    if wants_token && via == Via::Env {
        return Err(CliError::usage(format!(
            "{FILE_TOKEN} needs --via fd or --via file."
        )));
    }
    let non_interactive = a.has("non-interactive");
    if !non_interactive && !term::interactive_available() {
        return Err(CliError::usage(
            "`bur run` needs a terminal. To run it from a script, add --non-interactive.",
        ));
    }

    let cwd = std::env::current_dir()
        .map_err(|e| CliError::fail(format!("Could not read the current directory: {e}.")))?;
    let found = project_file::find_upwards(&cwd);
    let (file, file_path, file_bytes) = match &found {
        Some(path) => {
            let bytes = std::fs::read(path)
                .map_err(|e| CliError::fail(format!("Could not read {}: {e}.", path.display())))?;
            let text = std::str::from_utf8(&bytes)
                .map_err(|_| CliError::fail(format!("{} is not UTF-8 text.", path.display())))?;
            (Some(project_file::parse(text)?), Some(path.clone()), bytes)
        }
        None => (None, None, Vec::new()),
    };
    let (project, env, file) = match a.value("project") {
        Some(p) => {
            model::check_project("The project name", p)?;
            let same = file
                .as_ref()
                .is_some_and(|f| f.project.as_deref() == Some(p));
            let env = a
                .value("env")
                .map(str::to_owned)
                .or_else(|| file.as_ref().filter(|_| same).and_then(|f| f.default_env.clone()))
                .ok_or_else(|| CliError::usage("Name the environment with -e, for example `bur run -p myapp -e dev -- ...`."))?;
            (Some(p.to_owned()), env, None)
        }
        None => {
            let Some(f) = file else {
                return Err(CliError::usage(format!(
                    "No {} here or in a parent directory. Create one with `bur import .env`, or name the project with -p.",
                    project_file::FILE_NAME
                )));
            };
            let env = a
                .value("env")
                .map(str::to_owned)
                .or_else(|| f.default_env.clone());
            let env = match (&f.project, env) {
                (Some(_), None) => {
                    return Err(CliError::usage(format!(
                        "{} sets no default_env; name the environment with -e.",
                        project_file::FILE_NAME
                    )))
                }
                (_, e) => e.unwrap_or_default(),
            };
            (f.project.clone(), env, Some(f))
        }
    };
    if project.is_some() {
        model::check_project("The environment name", &env)?;
    }

    let ctx: Ctx<D> = session::load(sealer)?;
    let mut p = Prompter::new();
    let v = session::open(&ctx, &mut p)?;
    let entries = v.entries();

    // Gather everything before anything starts: a missing item stops here.
    let mut vars: Vec<Var> = Vec::new();
    let mut files: Vec<FileVar> = Vec::new();
    let mut reads: Vec<String> = Vec::new();
    let env_entry = project.as_ref().and_then(|pr| find_env(entries, pr, &env));
    match (&project, env_entry) {
        (Some(pr), Some(e)) => {
            let cur = cmd_items::current(&v, e)?;
            for f in &cur.item().fields {
                vars.push(Var {
                    name: f.name.clone(),
                    value: field_bytes(&f.value, &format!("{pr}/{env}"), &f.name)?,
                });
            }
            reads.push(format!(
                "{pr}/{env}  (all {} variables)",
                cur.item().fields.len()
            ));
        }
        (Some(pr), None) => {
            let refs = file
                .as_ref()
                .is_some_and(|f| !f.env.is_empty() || !f.files.is_empty());
            if !refs {
                return Err(CliError::fail(format!(
                    "There is no environment {pr}/{env}. Create it with `bur import .env -e {env}` or `bur add env {pr}/{env}`."
                )));
            }
        }
        (None, _) => {}
    }
    if let Some(f) = &file {
        for (name, r) in &f.env {
            let (value, label) = resolve(&v, entries, r, project.as_deref())?;
            if std::str::from_utf8(&value).is_err() {
                return Err(CliError::fail(format!(
                    "{name}: the field {label} is a binary file; list it under [files] instead."
                )));
            }
            vars.retain(|x| x.name != *name);
            vars.push(Var {
                name: name.clone(),
                value,
            });
            reads.push(label);
        }
        for (name, r) in &f.files {
            let (content, label) = resolve(&v, entries, r, project.as_deref())?;
            vars.retain(|x| x.name != *name);
            files.push(FileVar {
                name: name.clone(),
                content,
            });
            reads.push(format!("{label}  (as a file)"));
        }
    }

    for name in vars
        .iter()
        .map(|v| &v.name)
        .chain(files.iter().map(|f| &f.name))
    {
        if !model::is_env_name(name) {
            return Err(CliError::fail(format!(
                "{name:?} is not a valid environment variable name; rename the field."
            )));
        }
        if name.starts_with("BURROWKEY_") {
            return Err(CliError::fail(format!(
                "{name} is reserved for burrowkey; rename the field."
            )));
        }
        if is_dangerous(name) && !a.has("allow-dangerous-env") {
            return Err(CliError::fail(format!(
                "Refusing to set {name}: a value for it can make programs run other code. If you mean it, add --allow-dangerous-env."
            )));
        }
    }
    for var in &vars {
        if var.value.contains(&0) {
            return Err(CliError::fail(format!(
                "The value of {} contains a NUL byte and cannot be an environment variable.",
                var.name
            )));
        }
    }

    // Trust check: a burrowkey.toml decides what is read.
    if let (Some(f), Some(path)) = (&file, &file_path) {
        let dir = path.parent().unwrap_or(Path::new("/"));
        let key = approval_key(dir, &file_bytes);
        if !is_approved(&ctx, &key)? {
            if non_interactive && !term::scripted() {
                return Err(CliError::fail(format!(
                    "{} in {} is not approved yet. Run `bur run` once in a terminal to review and allow it.",
                    project_file::FILE_NAME,
                    dir.display()
                )));
            }
            let mut text = format!(
                "{} in {} asks to read:\n",
                project_file::FILE_NAME,
                dir.display()
            );
            for r in &reads {
                text.push_str(&format!("  {r}\n"));
            }
            if f.project.is_none() {
                text.push_str("  (the file names no project)\n");
            }
            p.show(&text)?;
            if !p.confirm("Allow this, until burrowkey.toml changes?")? {
                return Err(CliError::cancelled());
            }
            approve(&ctx, &key)?;
        }
    }
    drop(v);

    sweep_stale();
    let mut cmd = Command::new(&a.rest[0]);
    let mut temp: Option<TempDir> = None;
    let mut token_path: Option<String> = None;
    let mut keep_fd: Option<i32> = None;
    match via {
        Via::Env => {
            for var in &vars {
                cmd.env(&var.name, OsStr::from_bytes(&var.value));
            }
        }
        Via::Fd | Via::File => {
            let mut payload = Zeroizing::new(String::new());
            for var in &vars {
                let value = std::str::from_utf8(&var.value).expect("checked: env values are text");
                let line = dotenv_line(&var.name, value)?;
                payload.push_str(&line);
            }
            let path = if via == Via::Fd {
                let fd = pipe_with(payload.as_bytes())?;
                keep_fd = Some(fd);
                format!("/dev/fd/{fd}")
            } else {
                let dir = temp.get_or_insert(TempDir::create()?);
                dir.write("env", payload.as_bytes())?
                    .to_string_lossy()
                    .into_owned()
            };
            cmd.env(ENV_FILE_VAR, &path);
            token_path = Some(path);
        }
    }
    for f in &files {
        let dir = match &mut temp {
            Some(d) => d,
            None => temp.insert(TempDir::create()?),
        };
        let path = dir.write(&f.name, &f.content)?;
        cmd.env(&f.name, path);
    }
    let args: Vec<OsString> = a.rest[1..]
        .iter()
        .map(|x| match &token_path {
            Some(path) => replace_token(x, path),
            None => x.clone(),
        })
        .collect();
    cmd.args(&args);
    drop(vars);
    drop(files);

    if let Some(limit) = harden::original_core_limit() {
        // SAFETY: setrlimit with a valid struct; restores the user's limit
        // for the command (bur itself runs with core dumps off).
        unsafe {
            libc::setrlimit(libc::RLIMIT_CORE, &limit);
        }
    }

    let Some(temp) = temp else {
        // Nothing to clean up afterwards: become the command.
        let e = cmd.exec();
        if let Some(fd) = keep_fd {
            // SAFETY: closing the pipe we created.
            unsafe { libc::close(fd) };
        }
        return Err(exec_error(&a.rest[0], &e));
    };
    let code = spawn_and_wait(cmd, &a.rest[0], keep_fd);
    temp.remove();
    match code {
        Ok(Exit::Code(c)) => Ok(c),
        Ok(Exit::Signal(sig)) => {
            reraise(sig);
            Ok(128u8.saturating_add(sig as u8))
        }
        Err(e) => Err(e),
    }
}

fn find_env<'v>(entries: &'v [Entry], project: &str, env: &str) -> Option<&'v Entry> {
    let live = |e: &&Entry| !e.is_deleted() && e.overview.item_type == "env";
    entries
        .iter()
        .filter(live)
        .find(|e| {
            e.overview.project.as_deref() == Some(project)
                && e.overview.environment.as_deref() == Some(env)
        })
        .or_else(|| {
            entries
                .iter()
                .filter(live)
                .find(|e| model::matches_name(&e.overview, Some(project), env))
        })
}

fn field_bytes(v: &FieldValue, item: &str, field: &str) -> Result<Zeroizing<Vec<u8>>> {
    Ok(match v {
        FieldValue::Otp(seed) => {
            Zeroizing::new(totp::code_now(seed, time::now())?.0.as_bytes().to_vec())
        }
        FieldValue::File(b) => Zeroizing::new(b.clone()),
        other => match other.as_text() {
            Some(s) => Zeroizing::new(s.as_bytes().to_vec()),
            None => {
                return Err(CliError::fail(format!(
                    "{item}: field {field} was written by a newer burrowkey and cannot be used."
                )))
            }
        },
    })
}

fn resolve<D: DeviceSealer>(
    v: &session::OpenVault<'_, D>,
    entries: &[Entry],
    r: &Reference,
    project: Option<&str>,
) -> Result<(Zeroizing<Vec<u8>>, String)> {
    let entry = model::find(entries, &r.item, Scope::Live).map_err(|e| {
        CliError::fail(format!(
            "{} (from burrowkey://{}/{}) Nothing was started.",
            e.msg, r.item, r.field
        ))
    })?;
    let addr = model::address_of(&entry.overview);
    let cur = cmd_items::current(v, entry)?;
    let field = cur.item().field(&r.field).ok_or_else(|| {
        CliError::fail(format!(
            "{addr} has no field {:?} (named in {}). Nothing was started.",
            r.field,
            project_file::FILE_NAME
        ))
    })?;
    let external = entry.overview.project.as_deref() != project;
    let label = format!(
        "{addr}/{}{}",
        r.field,
        if external {
            "  (outside this project)"
        } else {
            ""
        }
    );
    Ok((field_bytes(&field.value, &addr, &r.field)?, label))
}

fn dotenv_line(name: &str, value: &str) -> Result<String> {
    crate::dotenv::payload_line(name, value).ok_or_else(|| {
        CliError::fail(format!(
            "The value of {name} has both quote kinds and $ or \\, so it cannot be written to an env file safely. Use --via env."
        ))
    })
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

fn replace_token(arg: &OsString, path: &str) -> OsString {
    let bytes = arg.as_bytes();
    let token = FILE_TOKEN.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i..].starts_with(token) {
            out.extend_from_slice(path.as_bytes());
            i += token.len();
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    OsString::from_vec(out)
}

/// A pipe holding `payload`, write end closed; the read end stays open
/// across exec. Refuses a payload larger than the pipe can hold.
fn pipe_with(payload: &[u8]) -> Result<i32> {
    let mut fds = [0i32; 2];
    // SAFETY: pipe fills two descriptors.
    if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
        return Err(CliError::fail("Could not create a pipe for --via fd."));
    }
    let (r, w) = (fds[0], fds[1]);
    // SAFETY: fcntl on descriptors we own; the write end is non-blocking so
    // a payload larger than the pipe fails instead of hanging.
    unsafe {
        libc::fcntl(w, libc::F_SETFL, libc::O_NONBLOCK);
        libc::fcntl(w, libc::F_SETFD, libc::FD_CLOEXEC);
    }
    let mut rest = payload;
    let mut failed = false;
    while !rest.is_empty() {
        // SAFETY: writing from a valid buffer.
        let n = unsafe { libc::write(w, rest.as_ptr().cast(), rest.len()) };
        if n <= 0 {
            failed = true;
            break;
        }
        rest = &rest[n as usize..];
    }
    // SAFETY: closing our write end.
    unsafe { libc::close(w) };
    if failed {
        // SAFETY: closing our read end.
        unsafe { libc::close(r) };
        return Err(CliError::fail(
            "The variables do not fit in a pipe (more than about 64 KiB). Use --via file.",
        ));
    }
    Ok(r)
}

fn exec_error(cmd: &OsStr, e: &std::io::Error) -> CliError {
    let name = cmd.to_string_lossy();
    if e.kind() == std::io::ErrorKind::NotFound {
        CliError::fail(format!("Command not found: {name}.")).with_code(EXIT_NOT_FOUND)
    } else {
        CliError::fail(format!("Could not run {name}: {e}.")).with_code(EXIT_CANNOT_EXEC)
    }
}

fn approval_key(dir: &Path, content: &[u8]) -> String {
    let mut input = b"burrowkey-run-approval\0".to_vec();
    input.extend_from_slice(dir.as_os_str().as_bytes());
    input.push(0);
    input.extend_from_slice(content);
    sha256(&input).iter().map(|b| format!("{b:02x}")).collect()
}

fn rel(s: &str) -> Result<RelPath> {
    RelPath::new(s).map_err(CliError::from_fs)
}

fn read_approvals<S: Storage>(local: &S) -> Result<Vec<String>> {
    match local.read(&rel(APPROVALS)?, 1024 * 1024) {
        Ok(bytes) => Ok(String::from_utf8_lossy(&bytes)
            .lines()
            .filter(|l| l.len() == 64)
            .map(str::to_owned)
            .collect()),
        Err(burrowkey_core::fs::FsError::NotFound) => Ok(Vec::new()),
        Err(e) => Err(CliError::from_fs(e)),
    }
}

fn is_approved<D: DeviceSealer>(ctx: &Ctx<D>, key: &str) -> Result<bool> {
    let local = &ctx.parts.local_tree;
    let _lock = local
        .lock_exclusive(&rel("lock")?)
        .map_err(CliError::from_fs)?;
    Ok(read_approvals(local)?.iter().any(|k| k == key))
}

fn approve<D: DeviceSealer>(ctx: &Ctx<D>, key: &str) -> Result<()> {
    let local = &ctx.parts.local_tree;
    let _lock = local
        .lock_exclusive(&rel("lock")?)
        .map_err(CliError::from_fs)?;
    let mut keys = read_approvals(local)?;
    keys.retain(|k| k != key);
    keys.push(key.to_owned());
    let keep = keys.len().saturating_sub(1000);
    let text: String = keys[keep..].iter().map(|k| format!("{k}\n")).collect();
    local
        .replace(&rel("tmp")?, &rel(APPROVALS)?, text.as_bytes())
        .map_err(CliError::from_fs)
}

struct TempDir {
    path: PathBuf,
    files: Vec<PathBuf>,
}

impl TempDir {
    fn create() -> Result<TempDir> {
        let mut r = [0u8; 8];
        fill_random(&mut r)
            .map_err(|_| CliError::fail("The system's random number source failed."))?;
        let hex: String = r.iter().map(|b| format!("{b:02x}")).collect();
        let path = std::env::temp_dir().join(format!("{TEMP_PREFIX}{}-{hex}", std::process::id()));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .map_err(|e| {
                CliError::fail(format!(
                    "Could not create a private temporary directory: {e}."
                ))
            })?;
        Ok(TempDir {
            path,
            files: Vec::new(),
        })
    }

    fn write(&mut self, name: &str, content: &[u8]) -> Result<PathBuf> {
        // Field names may hold characters that are awkward in paths.
        let safe: String = name
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || "._-".contains(c) {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        let path = self.path.join(safe);
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&path)
            .map_err(|e| CliError::fail(format!("Could not write a temporary file: {e}.")))?;
        self.files.push(path.clone());
        f.write_all(content)
            .map_err(|e| CliError::fail(format!("Could not write a temporary file: {e}.")))?;
        Ok(path)
    }

    fn remove(self) {
        for f in &self.files {
            let _ = std::fs::remove_file(f);
        }
        let _ = std::fs::remove_dir(&self.path);
    }
}

/// Removes temporary directories of earlier runs whose process is gone
/// (a run killed with SIGKILL cannot clean up).
pub fn sweep_stale() {
    let tmp = std::env::temp_dir();
    let Ok(entries) = std::fs::read_dir(&tmp) else {
        return;
    };
    // SAFETY: geteuid has no preconditions.
    let me = unsafe { libc::geteuid() };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(rest) = name.to_str().and_then(|n| n.strip_prefix(TEMP_PREFIX)) else {
            continue;
        };
        let Some(pid) = rest.split('-').next().and_then(|p| p.parse::<i32>().ok()) else {
            continue;
        };
        // SAFETY: kill with signal 0 only checks for existence.
        let alive = unsafe { libc::kill(pid, 0) } == 0
            || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM);
        if alive {
            continue;
        }
        let dir = entry.path();
        let Ok(md) = std::fs::symlink_metadata(&dir) else {
            continue;
        };
        if !md.is_dir() || md.uid() != me {
            continue;
        }
        if let Ok(files) = std::fs::read_dir(&dir) {
            for f in files.flatten() {
                if let Ok(fm) = std::fs::symlink_metadata(f.path()) {
                    if fm.is_file() || fm.file_type().is_symlink() {
                        let _ = std::fs::remove_file(f.path());
                    }
                }
            }
        }
        let _ = std::fs::remove_dir(&dir);
    }
}

static CHILD: AtomicI32 = AtomicI32::new(0);

extern "C" fn forward(sig: libc::c_int, info: *mut libc::siginfo_t, _: *mut libc::c_void) {
    let child = CHILD.load(Ordering::SeqCst);
    if child <= 0 {
        return;
    }
    // A Ctrl-C or Ctrl-\ typed at the terminal reaches the whole foreground
    // process group, the command included; forward only signals that were
    // sent to bur alone (by a process, which sets si_pid).
    // SAFETY: the kernel passes a valid siginfo with SA_SIGINFO.
    let from_process = !info.is_null() && unsafe { (*info).si_pid } != 0;
    if (sig == libc::SIGINT || sig == libc::SIGQUIT) && !from_process {
        return;
    }
    // SAFETY: kill is async-signal-safe.
    unsafe {
        libc::kill(child, sig);
    }
}

pub enum Exit {
    Code(u8),
    Signal(i32),
}

const FORWARDED: [libc::c_int; 6] = [
    libc::SIGINT,
    libc::SIGTERM,
    libc::SIGHUP,
    libc::SIGQUIT,
    libc::SIGUSR1,
    libc::SIGUSR2,
];

/// The signal dispositions from before a command ran; put back on drop.
struct Forwarding([libc::sigaction; FORWARDED.len()]);

impl Forwarding {
    fn install() -> Forwarding {
        // SAFETY: an all-zero sigaction is the default disposition.
        let mut old: [libc::sigaction; FORWARDED.len()] = unsafe { std::mem::zeroed() };
        for (sig, prev) in FORWARDED.into_iter().zip(old.iter_mut()) {
            // SAFETY: installs a handler that only reads an atomic and calls kill.
            unsafe {
                let mut act: libc::sigaction = std::mem::zeroed();
                act.sa_sigaction = forward as *const () as usize;
                act.sa_flags = libc::SA_SIGINFO | libc::SA_RESTART;
                libc::sigemptyset(&mut act.sa_mask);
                libc::sigaction(sig, &act, prev);
            }
        }
        Forwarding(old)
    }
}

impl Drop for Forwarding {
    fn drop(&mut self) {
        CHILD.store(0, Ordering::SeqCst);
        for (sig, prev) in FORWARDED.into_iter().zip(self.0.iter()) {
            // SAFETY: restoring the action saved by install().
            unsafe {
                libc::sigaction(sig, prev, std::ptr::null_mut());
            }
        }
    }
}

/// Runs `cmd` and waits for it. Meanwhile signals sent to bur go to the
/// command instead, so bur outlives it and can clean up.
pub fn spawn_and_wait(mut cmd: Command, name: &OsStr, keep_fd: Option<i32>) -> Result<Exit> {
    let _forwarding = Forwarding::install();
    let child = cmd.spawn();
    drop(cmd); // the parent's copy of the environment
    if let Some(fd) = keep_fd {
        // SAFETY: the child has its own copy; close ours.
        unsafe { libc::close(fd) };
    }
    let mut child = child.map_err(|e| exec_error(name, &e))?;
    CHILD.store(child.id() as i32, Ordering::SeqCst);
    let status = loop {
        match child.wait() {
            Ok(s) => break s,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(CliError::fail(format!("Lost track of the command: {e}."))),
        }
    };
    Ok(match (status.code(), status.signal()) {
        (Some(c), _) => Exit::Code(c as u8),
        (None, Some(sig)) => Exit::Signal(sig),
        _ => Exit::Code(EXIT_RUN_FAILED),
    })
}

/// Exits by the same signal that ended the command, so the shell sees it.
fn reraise(sig: i32) {
    let _ = std::io::stdout().flush();
    // SAFETY: resetting a disposition and signalling ourselves.
    unsafe {
        libc::signal(sig, libc::SIG_DFL);
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        libc::sigaddset(&mut set, sig);
        libc::sigprocmask(libc::SIG_UNBLOCK, &set, std::ptr::null_mut());
        libc::kill(libc::getpid(), sig);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn denylist() {
        for name in [
            "PATH",
            "BASH_ENV",
            "NODE_OPTIONS",
            "PYTHONPATH",
            "LD_PRELOAD",
            "LD_X",
            "DYLD_INSERT_LIBRARIES",
        ] {
            assert!(is_dangerous(name), "{name}");
        }
        for name in ["PATHS", "MY_PATH", "NODE_ENV", "DATABASE_URL", "OLD_FLAG"] {
            assert!(!is_dangerous(name), "{name}");
        }
    }

    #[test]
    fn token_replacement() {
        let a = OsString::from("--env-file={{BURROWKEY_FILE}}");
        assert_eq!(
            replace_token(&a, "/dev/fd/5"),
            OsString::from("--env-file=/dev/fd/5")
        );
        let b = OsString::from("function(){}");
        assert_eq!(replace_token(&b, "/x"), b);
    }

    #[test]
    fn approval_keys_bind_directory_and_content() {
        let a = approval_key(Path::new("/a"), b"project = \"x\"");
        assert_eq!(a.len(), 64);
        assert_ne!(a, approval_key(Path::new("/b"), b"project = \"x\""));
        assert_ne!(a, approval_key(Path::new("/a"), b"project = \"y\""));
    }
}
