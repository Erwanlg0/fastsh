//! Native temporary names have to survive a round trip through both Unix and Windows tools.
use std::collections::HashMap;
use std::ffi::OsString;
use std::fs;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::sync::atomic::Ordering;

use deno_task_shell::{ExecuteResult, ShellCommand, ShellCommandContext, ShellPipeReader};
use futures::future::LocalBoxFuture;
use windows_sys::Win32::Security::Cryptography::{
    BCryptGenRandom, BCRYPT_USE_SYSTEM_PREFERRED_RNG,
};
use windows_sys::Win32::Storage::FileSystem::GetShortPathNameW;

use super::{arg_strings, lookup_env_ci, validate_safe_write_path_components, ExecCtx, PathAccess};
use crate::args::{FlagSpec, ParseOptions, PosixArgParser};

pub(super) const FLAGS: &[FlagSpec] = &[
    FlagSpec::flag("dir", Some('d'), Some("directory")),
    FlagSpec::flag("dry", Some('u'), Some("dry-run")),
    FlagSpec::flag("quiet", Some('q'), Some("quiet")),
    FlagSpec::flag("legacy", Some('t'), None),
    FlagSpec::str("parent", Some('p'), None),
    FlagSpec::opt_str("parent", None, Some("tmpdir")),
    FlagSpec::str("suffix", None, Some("suffix")),
    FlagSpec::flag("help", None, Some("help")),
];

pub(super) struct Mktemp(pub ExecCtx);

impl ShellCommand for Mktemp {
    fn execute(&self, context: ShellCommandContext) -> LocalBoxFuture<'static, ExecuteResult> {
        let ctx = self.0.clone();
        ctx.stats.used_builtin.store(true, Ordering::Relaxed);
        let args = arg_strings(&context.args);
        let cwd = context.state.cwd().clone();
        let env = context.state.env_vars().clone();
        crate::builtins_text::exec_blocking_triple(context, move || {
            run("mktemp", &args, &cwd, &env, &ctx, None)
        })
    }
}

// Prefer the short spelling of the system temp directory for unquoted $dir.
// An explicitly supplied name (including TMPDIR) keeps its original spelling.
fn system_temp() -> String {
    let path = std::env::temp_dir();
    let long = path.to_string_lossy();
    if long.contains(char::is_whitespace) {
        let wide: Vec<_> = path.as_os_str().encode_wide().chain(Some(0)).collect();
        let mut buf = vec![0u16; wide.len()];
        // SAFETY: wide is NUL terminated and buf has the indicated capacity.
        let n = unsafe { GetShortPathNameW(wide.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) }
            as usize;
        if n > 0 && n < buf.len() {
            return String::from_utf16_lossy(&buf[..n]).replace('\\', "/");
        }
    }
    long.replace('\\', "/")
}

fn random_name(len: usize) -> Result<String, String> {
    const CHARS: &[u8; 62] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    let mut name = String::with_capacity(len);
    let mut bytes = [0u8; 64];
    while name.len() < len {
        // SAFETY: the system provider needs no handle and bytes is writable for the given size.
        if unsafe {
            BCryptGenRandom(
                std::ptr::null_mut(),
                bytes.as_mut_ptr(),
                bytes.len() as u32,
                BCRYPT_USE_SYSTEM_PREFERRED_RNG,
            )
        } < 0
        {
            return Err("random number generation failed".into());
        }
        // Reject the two unused indices to keep all letters and digits equally likely.
        name.extend(
            bytes
                .iter()
                .filter_map(|b| CHARS.get((b & 63) as usize))
                .map(|&b| b as char)
                .take(len - name.len()),
        );
    }
    Ok(name)
}

pub(super) fn run(
    _: &str,
    args: &[String],
    cwd: &Path,
    env: &HashMap<OsString, OsString>,
    ctx: &ExecCtx,
    _: Option<ShellPipeReader>,
) -> (i32, String, String) {
    let opts = match PosixArgParser::parse("mktemp", FLAGS, args, ParseOptions::default()) {
        Ok(p) => p,
        Err(e) => return (1, String::new(), format!("{e}\n")),
    };
    if opts.has("help") {
        return (
            0,
            PosixArgParser::format_usage(
                "mktemp",
                "[OPTIONS] [TEMPLATE]",
                "Create a temporary file or directory and print its name.",
                FLAGS,
            ),
            String::new(),
        );
    }
    let mut quiet = false;
    let mut create = || -> Result<String, String> {
        let template = match opts.positionals() {
            [] => "tmp.XXXXXXXXXX",
            [one] => one.as_str(),
            _ => return Err("extra operand".into()),
        };
        let suffix = opts.last_str("suffix").unwrap_or("");
        if suffix.contains(['/', '\\']) || (!suffix.is_empty() && !template.ends_with('X')) {
            return Err("invalid suffix or template".into());
        }
        let end = template.rfind('X').map_or(0, |i| i + 1);
        let prefix = template[..end].trim_end_matches('X');
        let count = end - prefix.len();
        let tail = &template[end..];
        if count < 3 || tail.contains(['/', '\\']) {
            return Err(format!("too few X's in template '{template}'"));
        }
        let legacy = opts.has("legacy");
        let parent = opts.last_str("parent");
        let mut base = String::new();
        if legacy || parent.is_some() || opts.positionals().is_empty() {
            if Path::new(template).has_root()
                || template.contains(':')
                || (legacy && template.contains(['/', '\\']))
            {
                return Err(format!("invalid relative template '{template}'"));
            }
            let tmp = lookup_env_ci(env, "TMPDIR")
                .and_then(|v| v.to_str())
                .filter(|s| !s.is_empty());
            let dir = parent.filter(|s| !s.is_empty());
            let dir = if legacy { tmp.or(dir) } else { dir.or(tmp) };
            base = dir.map(str::to_owned).unwrap_or_else(system_temp);
            if !base.ends_with(['/', '\\']) {
                base.push('/');
            }
        }
        for _ in 0..128 {
            let name = format!("{base}{prefix}{}{tail}{suffix}", random_name(count)?);
            let path = ctx.resolve_path(cwd, &name, PathAccess::Write)?;
            validate_safe_write_path_components(&path, false).map_err(|e| e.to_string())?;
            quiet = opts.has("quiet");
            let result = if opts.has("dry") {
                match fs::symlink_metadata(&path) {
                    Ok(_) => continue,
                    Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(name),
                    Err(e) => Err(e),
                }
            } else if opts.has("dir") {
                fs::create_dir(&path)
            } else {
                fs::File::create_new(&path).map(drop)
            };
            match result {
                Ok(()) => {
                    crate::workspace_cache::global().invalidate_file_mutation(&path, true);
                    return Ok(name);
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(format!("cannot create '{name}': {e}")),
            }
        }
        Err("could not find an unused name".into())
    };
    match create() {
        Ok(name) => (0, format!("{name}\n"), String::new()),
        Err(e) => (
            1,
            String::new(),
            if quiet {
                String::new()
            } else {
                format!("mktemp: {e}\n")
            },
        ),
    }
}

#[cfg(test)]
mod tests {
    use crate::shell::{run_command, run_command_with_root};

    #[test]
    fn random_part_uses_only_letters_and_digits() {
        let part = super::random_name(1024).unwrap();
        assert_eq!(part.len(), 1024);
        assert!(part.bytes().all(|b| b.is_ascii_alphanumeric()));
    }

    #[tokio::test]
    async fn temporary_names_work_in_substitutions_and_respect_root() {
        let out = run_command("d=$(mktemp -d) && cd $d && pwd", None, None)
            .await
            .unwrap();
        assert_eq!(out.exit_code, 0, "{}", out.stderr);
        let dir = std::path::Path::new(out.stdout.trim());
        assert!(
            dir.is_dir()
                && dir
                    .file_name()
                    .unwrap()
                    .to_string_lossy()
                    .starts_with("tmp.")
        );
        for cmd in [
            "mktemp -p . --suffix=.rs part.XXXX",
            "TMPDIR=. mktemp -t part.XXXX.rs",
        ] {
            let out = run_command_with_root(cmd, None, None, Some(dir))
                .await
                .unwrap();
            assert_eq!(out.exit_code, 0, "{}", out.stderr);
            let name = out.stdout.trim();
            assert!(name.ends_with(".rs") && dir.join(name).is_file(), "{name}");
            std::fs::remove_file(dir.join(name)).unwrap();
        }
        for cmd in ["mktemp -p ..", "mktemp xx.XX", "mktemp --suffix=/x"] {
            let out = run_command_with_root(cmd, None, None, Some(dir))
                .await
                .unwrap();
            assert_ne!(out.exit_code, 0, "{cmd}");
        }
        let out = run_command_with_root("mktemp -du -p .", None, None, Some(dir))
            .await
            .unwrap();
        assert_eq!(out.exit_code, 0, "{}", out.stderr);
        assert!(!dir.join(out.stdout.trim()).exists());
        std::fs::remove_dir(dir).unwrap();
    }
}
