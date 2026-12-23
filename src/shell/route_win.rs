//! Runs a script that is not Bash in the Windows shell it was written for.
//!
//! [`classify`] decides from the text alone whether a script is PowerShell or cmd.exe. The caller
//! asks only after finding that the native evaluator cannot run the script, and [`run`] then gives
//! the whole original text to that one shell, so a script never runs half here and half there.
//!
//! Bash wins every doubt: evidence counts only where a command name can stand, outside quotes,
//! comments and heredocs, and any construct that the Windows shell could not run cancels it.

use std::collections::HashMap;
use std::ffi::{OsStr, OsString};
use std::io::{Read, Write as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::runner_win;
use crate::workspace_cache;

use super::exec::{append_capture_truncation_notice, decode_top_level_stdout};
use super::{CancelHandle, RunOutput};

/// The Windows shell a script was written for, with the text that gave it away.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Dialect {
    PowerShell { evidence: String },
    Cmd { evidence: String },
}

impl Dialect {
    fn shell(&self) -> &'static str {
        match self {
            Self::PowerShell { .. } => "PowerShell",
            Self::Cmd { .. } => "cmd.exe",
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Classification
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
enum Sep {
    Start,
    Pipe,
}

#[derive(Clone, Copy)]
enum Tok<'a> {
    Word(&'a str),
    /// `( ... )` or `{ ... }`; the commands inside are listed separately.
    Group {
        open: u8,
        empty: bool,
    },
}

struct Command<'a> {
    before: Sep,
    /// Inside `@{ ... }` or an attribute such as `[Parameter(...)]`: names, not commands.
    data: bool,
    /// A word or redirection was seen, so a following `&` separates commands.
    touched: bool,
    /// The next word names the file of a redirection.
    redirect_target: bool,
    toks: Vec<Tok<'a>>,
}

impl<'a> Command<'a> {
    fn new(before: Sep, data: bool) -> Self {
        Self {
            before,
            data,
            touched: false,
            redirect_target: false,
            toks: Vec::new(),
        }
    }

    fn word(&self, idx: usize) -> Option<&'a str> {
        match self.toks.get(idx) {
            Some(Tok::Word(w)) => Some(w),
            _ => None,
        }
    }

    fn group(&self, idx: usize, wanted: u8) -> bool {
        matches!(self.toks.get(idx), Some(Tok::Group { open, .. }) if *open == wanted)
    }

    fn args(&self) -> impl Iterator<Item = &'a str> + '_ {
        self.toks.iter().skip(1).filter_map(|t| match t {
            Tok::Word(w) => Some(*w),
            Tok::Group { .. } => None,
        })
    }

    /// PowerShell lets the `{` of a block start on the line after its statement header.
    fn awaits_block(&self) -> bool {
        let Some(first) = self.word(0) else {
            return false;
        };
        match first.to_ascii_lowercase().as_str() {
            "if" | "elseif" | "while" | "for" | "foreach" | "switch" => {
                self.toks.len() == 2 && self.group(1, b'(')
            }
            "try" | "finally" | "catch" => self.toks.len() == 1,
            "function" => self.toks.len() == 2 || (self.toks.len() == 3 && self.group(2, b'(')),
            _ => false,
        }
    }
}

#[derive(Default)]
struct Marks {
    semicolon: bool,
    and_or: bool,
    background: bool,
    single_quotes: bool,
    dollar: bool,
    input_redirect: bool,
    null_variable_redirect: bool,
    here_string: bool,
    block_comment: bool,
    rem: bool,
    /// Where the `#` comments are.
    comments: Vec<std::ops::Range<usize>>,
    /// `echo # text`: a comment in Bash, but cmd.exe prints it.
    echoed_hash: bool,
}

enum Scan<'a> {
    /// Holds a construct that only Bash has, or that no shell accepts.
    Bash,
    Unterminated,
    Script(Vec<Command<'a>>, Marks),
}

/// Splits `script` into commands in one pass. `backslash_escapes` applies Bash's rule for `\"`;
/// without it `"C:\dir\"` ends at the last quote, as in PowerShell and cmd.exe.
fn scan(script: &str, backslash_escapes: bool) -> Scan<'_> {
    let s = script.as_bytes();
    let at = |i: usize| s.get(i).copied().unwrap_or(0);
    let mut out = Vec::new();
    let mut stack: Vec<(Command<'_>, u8)> = Vec::new();
    let mut cur = Command::new(Sep::Start, false);
    let mut marks = Marks::default();
    let mut word: Option<usize> = None;
    let mut i = 0;

    macro_rules! end_word {
        () => {
            if let Some(start) = word.take() {
                let text = &script[start..i];
                if std::mem::take(&mut cur.redirect_target) {
                    if text.starts_with("/dev/") {
                        return Scan::Bash;
                    }
                    marks.null_variable_redirect |= text.eq_ignore_ascii_case("$null");
                } else {
                    cur.toks.push(Tok::Word(text));
                }
                cur.touched = true;
            }
        };
    }
    macro_rules! end_command {
        ($next:expr) => {{
            end_word!();
            let data = cur.data;
            let done = std::mem::replace(&mut cur, Command::new($next, data));
            if !done.toks.is_empty() {
                out.push(done);
            }
        }};
    }

    while i < s.len() {
        let c = s[i];
        // Whole-line comments: `rem ...` and `:: ...`.
        if word.is_none() && !cur.touched && matches!(c, b'r' | b'R' | b'@' | b':') {
            let body = &s[i + usize::from(c == b'@')..];
            let is_rem = body.len() >= 3
                && body[..3].eq_ignore_ascii_case(b"rem")
                && body.get(3).is_none_or(|b| b.is_ascii_whitespace());
            if is_rem || body.starts_with(b"::") {
                marks.rem = true;
                i = line_end(s, i);
                continue;
            }
        }
        match c {
            b'\n' => {
                end_word!();
                if !cur.awaits_block() {
                    end_command!(Sep::Start);
                }
            }
            b' ' | b'\t' | b'\r' => end_word!(),
            b'\'' | b'"' => {
                if word.is_some_and(|w| &script[w..i] == "$") && c == b'\'' {
                    return Scan::Bash; // $'...'
                }
                let Some(end) = quote_end(s, i, backslash_escapes) else {
                    return Scan::Unterminated;
                };
                if c == b'\'' {
                    marks.single_quotes = true;
                } else {
                    marks.dollar |= has_expansion(&s[i + 1..end]);
                }
                word.get_or_insert(i);
                i = end;
            }
            b'@' if word.is_none()
                && matches!(at(i + 1), b'\'' | b'"')
                && line_end(s, i + 2) == i + 2 + usize::from(at(i + 2) == b'\r') =>
            {
                // PowerShell here-string: ends at a line that starts with the quote and `@`.
                let close = [b'\n', at(i + 1), b'@'];
                let Some(len) = memchr::memmem::find(&s[i + 2..], &close) else {
                    return Scan::Unterminated;
                };
                marks.here_string = true;
                word = Some(i);
                i += 2 + len + 2;
            }
            b'#' if word.is_none() => {
                marks.echoed_hash |= matches!(cur.toks.last(), Some(Tok::Word(w))
                    if w.trim_start_matches('@').eq_ignore_ascii_case("echo"));
                let end = line_end(s, i);
                marks.comments.push(i..end);
                i = end;
                continue;
            }
            b'<' if word.is_none() && at(i + 1) == b'#' => {
                let Some(len) = memchr::memmem::find(&s[i..], b"#>") else {
                    return Scan::Unterminated;
                };
                marks.block_comment = true;
                i += len + 1;
            }
            b'\\' if backslash_escapes => match at(i + 1) {
                b'\n' => return Scan::Bash,
                b'\r' if at(i + 2) == b'\n' => return Scan::Bash,
                b'"' | b'\'' | b';' | b'&' | b'|' | b'(' | b')' | b'$' | b'`' | b'\\' => {
                    word.get_or_insert(i);
                    i += 1;
                }
                _ => {
                    word.get_or_insert(i);
                }
            },
            // Line continuation: a backtick in PowerShell, a caret in cmd.exe.
            b'`' | b'^' if at(i + 1) == b'\n' || (at(i + 1) == b'\r' && at(i + 2) == b'\n') => {
                end_word!();
                i = line_end(s, i);
            }
            b';' => {
                if matches!(at(i + 1), b';' | b'&') {
                    return Scan::Bash; // case arms
                }
                marks.semicolon = true;
                end_command!(Sep::Start);
            }
            b'|' => {
                let next = at(i + 1);
                if next == b'&' {
                    return Scan::Bash;
                }
                if next == b'|' {
                    marks.and_or = true;
                    end_command!(Sep::Start);
                    i += 1;
                } else {
                    end_command!(Sep::Pipe);
                }
            }
            b'&' => {
                end_word!();
                match at(i + 1) {
                    b'>' => return Scan::Bash,
                    b'&' if !cur.touched && cur.toks.is_empty() => return Scan::Bash,
                    b'&' => {
                        marks.and_or = true;
                        end_command!(Sep::Start);
                        i += 1;
                    }
                    _ if !cur.touched && cur.toks.is_empty() => {
                        cur.toks.push(Tok::Word(&script[i..=i]));
                        cur.touched = true;
                    }
                    _ => {
                        marks.background = true;
                        end_command!(Sep::Start);
                    }
                }
            }
            b'>' | b'<' => {
                if at(i + 1) == b'(' {
                    return Scan::Bash; // process substitution
                }
                // `2>`: the digit belongs to the redirection.
                if word.is_some_and(|w| s[w..i].iter().all(|b| b.is_ascii_digit() || *b == b'*')) {
                    word = None;
                }
                end_word!();
                cur.touched = true;
                if c == b'<' {
                    if at(i + 1) == b'<' {
                        return Scan::Bash; // heredoc or herestring
                    }
                    marks.input_redirect = true;
                } else if at(i + 1) == b'>' {
                    i += 1;
                }
                if at(i + 1) == b'&' {
                    i += 1;
                    while at(i + 1).is_ascii_digit() || at(i + 1) == b'-' {
                        i += 1;
                    }
                } else {
                    cur.redirect_target = true;
                }
            }
            b'$' => {
                marks.dollar |= has_expansion(&s[i..s.len().min(i + 2)]);
                word.get_or_insert(i);
                if at(i + 1) == b'{' {
                    let Some(len) = memchr::memchr(b'}', &s[i..]) else {
                        return Scan::Unterminated;
                    };
                    i += len;
                }
            }
            b'(' | b'{' => {
                let glued = word.map(|w| &script[w..i]);
                let data = glued.is_some_and(|w| {
                    if c == b'{' {
                        w.ends_with('@')
                    } else {
                        w.starts_with('[')
                    }
                });
                end_word!();
                cur.redirect_target = false;
                cur.touched = true;
                stack.push((
                    std::mem::replace(&mut cur, Command::new(Sep::Start, data)),
                    c,
                ));
            }
            b')' | b'}' => {
                let before = out.len();
                let had_words = word.is_some() || !cur.toks.is_empty();
                end_command!(Sep::Start);
                let Some((parent, open)) = stack.pop() else {
                    return Scan::Bash; // a `case` pattern
                };
                if (open == b'(') != (c == b')') {
                    return Scan::Bash;
                }
                cur = parent;
                cur.toks.push(Tok::Group {
                    open,
                    empty: !had_words && before == out.len(),
                });
            }
            _ => {
                word.get_or_insert(i);
            }
        }
        i += 1;
    }
    i = s.len();
    end_command!(Sep::Start);
    if stack.is_empty() {
        Scan::Script(out, marks)
    } else {
        Scan::Unterminated
    }
}

fn line_end(s: &[u8], from: usize) -> usize {
    let from = from.min(s.len());
    memchr::memchr(b'\n', &s[from..]).map_or(s.len(), |n| from + n)
}

/// Index of the quote that closes the one at `start`.
fn quote_end(s: &[u8], start: usize, backslash_escapes: bool) -> Option<usize> {
    let quote = s[start];
    let mut i = start + 1;
    while i < s.len() {
        if s[i] == quote {
            return Some(i);
        }
        i += if quote == b'"' && s[i] == b'\\' && backslash_escapes {
            2
        } else {
            1
        };
    }
    None
}

/// `$name`, `$(` or `${`, which cmd.exe would pass on as plain text.
fn has_expansion(s: &[u8]) -> bool {
    s.windows(2)
        .any(|w| w[0] == b'$' && (w[1].is_ascii_alphabetic() || matches!(w[1], b'_' | b'(' | b'{')))
}

fn parse(script: &str) -> Option<(Vec<Command<'_>>, Marks)> {
    let scanned = match scan(script, true) {
        Scan::Unterminated => scan(script, false),
        done => done,
    };
    match scanned {
        Scan::Script(commands, marks) => Some((commands, marks)),
        Scan::Bash | Scan::Unterminated => None,
    }
}

/// Tells which Windows shell `script` was written for, or `None` when Bash gives it a meaning,
/// when nothing identifies it, or when it mixes shells so that no single one could run it all.
pub(crate) fn classify(script: &str) -> Option<Dialect> {
    let (commands, marks) = parse(script)?;

    let functions: Vec<&str> = commands
        .iter()
        .filter(|c| c.word(0) == Some("function"))
        .filter_map(|c| c.word(1))
        .collect();

    let mut powershell: Option<&str> = None;
    let mut cmd: Option<&str> = marks.rem.then_some("rem");
    // `copy`, `del`, `type file`: commands in cmd.exe and aliases in PowerShell.
    let mut either: Option<&str> = None;
    let mut posix = false;
    let mut posix_named_alias = false;
    let mut for_f = false;
    if marks.null_variable_redirect {
        powershell = Some("> $null");
    }
    if marks.here_string {
        powershell = Some("here-string");
    }
    if marks.block_comment {
        powershell = Some("<# #>");
    }

    for c in commands.iter().filter(|c| !c.data) {
        let skip = usize::from(c.word(0) == Some("!"));
        let Some(name) = c.word(skip) else {
            // `{ ...; }` as a command of its own is Bash grouping.
            posix |= c.group(skip, b'{');
            continue;
        };
        if functions.contains(&name) {
            continue;
        }
        let c = Command {
            before: c.before,
            data: false,
            touched: true,
            redirect_target: false,
            toks: c.toks[skip..].to_vec(),
        };
        match role(name, &c) {
            Role::Bash => return None,
            Role::PowerShell => powershell = powershell.or(Some(name)),
            Role::Cmd => {
                for_f |= name.eq_ignore_ascii_case("for");
                cmd = cmd.or(Some(name));
            }
            Role::Either => either = either.or(Some(name)),
            Role::PosixTool => posix = true,
            Role::PowerShellAlias => posix_named_alias = true,
            Role::Neutral => {}
        }
    }

    let powershell_can = !posix && !marks.input_redirect && !marks.background;
    let cmd_can = !posix
        && !posix_named_alias
        && !marks.semicolon
        && !marks.dollar
        && (for_f || !marks.single_quotes);
    let ps = |e: &str| Dialect::PowerShell {
        evidence: e.to_string(),
    };
    let bat = |e: &str| Dialect::Cmd {
        evidence: e.to_string(),
    };
    match (powershell, cmd, either) {
        (Some(e), None, _) if powershell_can => Some(ps(e)),
        (None, Some(e), _) if cmd_can => Some(bat(e)),
        (None, None, Some(e)) if cmd_can => Some(bat(e)),
        (None, None, Some(e)) if powershell_can => Some(ps(e)),
        _ => None,
    }
}

enum Role {
    /// Proves that the script is Bash.
    Bash,
    PowerShell,
    Cmd,
    Either,
    /// A Unix program or option that neither Windows shell provides.
    PosixTool,
    /// Runs in PowerShell, whose aliases include `ls`, `cat` and `rm`, but not in cmd.exe.
    PowerShellAlias,
    Neutral,
}

fn role(name: &str, c: &Command<'_>) -> Role {
    let lower = name.to_ascii_lowercase();
    let next = c.word(1).unwrap_or("");
    let has_args = c.toks.len() > 1;
    let paren = c.group(1, b'(');
    let block = c.group(1, b'{');

    match lower.as_str() {
        "&" => {
            return if has_args {
                Role::PowerShell
            } else {
                Role::Bash
            };
        }
        "[" | "[[" | "then" | "fi" | "done" | "esac" | "elif" | "case" | "until" | "export"
        | "source" | "unset" | "local" | "declare" | "typeset" | "readonly" | "eval" | "exec"
        | "shopt" | "trap" | "alias" | "ulimit" | "umask" | "wait" => return Role::Bash,
        "if" => {
            let test = if next.eq_ignore_ascii_case("not") || next.eq_ignore_ascii_case("/i") {
                c.word(2).unwrap_or("")
            } else {
                next
            };
            let is_cmd_test = ["exist", "defined", "errorlevel", "not"]
                .iter()
                .any(|k| test.eq_ignore_ascii_case(k))
                || test.trim_start_matches('"').starts_with('%');
            return match (paren, is_cmd_test) {
                (true, _) => Role::PowerShell,
                (_, true) => Role::Cmd,
                _ => Role::Bash,
            };
        }
        "for" => {
            let is_cmd_loop = next.starts_with('%')
                || ["/f", "/r", "/d", "/l"]
                    .iter()
                    .any(|k| next.eq_ignore_ascii_case(k));
            return match (paren, is_cmd_loop) {
                (true, _) => Role::PowerShell,
                (_, true) => Role::Cmd,
                _ => Role::Bash,
            };
        }
        "while" => return if paren { Role::PowerShell } else { Role::Bash },
        "do" => return if block { Role::Neutral } else { Role::Bash },
        "foreach" | "switch" | "param" | "elseif" if paren => return Role::PowerShell,
        "try" | "catch" | "finally" if block => return Role::PowerShell,
        "select" if c.word(2) == Some("in") => return Role::Bash,
        "%" | "?" if c.before == Sep::Pipe && block => return Role::PowerShell,
        "gci" | "iwr" | "irm" => return Role::PowerShell,
        "function" => return Role::Neutral,
        _ => {}
    }
    if is_assignment_word(name) {
        return Role::Bash;
    }
    let is_identifier = name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'));
    if is_identifier
        && matches!(
            c.toks.get(1),
            Some(Tok::Group {
                open: b'(',
                empty: true
            })
        )
    {
        return Role::Bash; // name() { ...; }
    }
    if is_powershell_expression(&lower, next) || is_cmdlet(name) || lower.ends_with(".ps1") {
        return Role::PowerShell;
    }
    cmd_role(&lower, next, c).unwrap_or_else(|| posix_role(&lower, next, c))
}

/// `NAME=value` or `NAME[0]+=value` where a command stands.
fn is_assignment_word(word: &str) -> bool {
    let Some((lhs, _)) = word.split_once('=') else {
        return false;
    };
    let lhs = lhs.strip_suffix('+').unwrap_or(lhs);
    let base = lhs.split('[').next().unwrap_or("");
    base.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
        && base.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        && (base.len() == lhs.len() || lhs.ends_with(']'))
}

fn is_powershell_expression(lower: &str, next: &str) -> bool {
    if let Some(rest) = lower.strip_prefix('[') {
        // [type]::Member, [int]$x, [pscustomobject]@{...}
        return rest.starts_with(|c: char| c.is_ascii_alphabetic())
            && rest
                .split_once(']')
                .is_some_and(|(_, tail)| tail.starts_with("::") || tail.starts_with(['$', '@']));
    }
    let Some(rest) = lower.strip_prefix('$') else {
        return false;
    };
    if rest
        .strip_prefix("env:")
        .is_some_and(|n| n.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_'))
        || rest.starts_with("psversiontable")
    {
        return true;
    }
    let target_len = rest
        .find(|c: char| !(c.is_ascii_alphanumeric() || "_:.[]{}'\"$".contains(c)))
        .unwrap_or(rest.len());
    if target_len == 0 {
        return false;
    }
    let is_assign = |op: &str| {
        let op = op.trim_start_matches(['+', '-', '*', '/', '%']);
        op.starts_with('=') && !op.starts_with("==")
    };
    match &rest[target_len..] {
        "" => is_assign(next),
        "++" | "--" => true,
        op => is_assign(op),
    }
}

/// Lower-case names are accepted for these only; `Verb-Noun` spelling is accepted for any noun.
const COMMON_CMDLETS: &[&str] = &[
    "add-content",
    "clear-content",
    "convertfrom-json",
    "convertto-json",
    "copy-item",
    "expand-archive",
    "compress-archive",
    "foreach-object",
    "format-list",
    "format-table",
    "get-acl",
    "get-alias",
    "get-childitem",
    "get-ciminstance",
    "get-command",
    "get-content",
    "get-date",
    "get-filehash",
    "get-help",
    "get-item",
    "get-itemproperty",
    "get-location",
    "get-member",
    "get-module",
    "get-nettcpconnection",
    "get-process",
    "get-service",
    "get-variable",
    "group-object",
    "import-csv",
    "import-module",
    "invoke-expression",
    "invoke-restmethod",
    "invoke-webrequest",
    "join-path",
    "measure-object",
    "move-item",
    "new-item",
    "new-object",
    "out-file",
    "out-host",
    "out-null",
    "out-string",
    "remove-item",
    "rename-item",
    "resolve-path",
    "select-object",
    "select-string",
    "set-content",
    "set-executionpolicy",
    "set-item",
    "set-itemproperty",
    "set-location",
    "set-strictmode",
    "set-variable",
    "sort-object",
    "split-path",
    "start-job",
    "start-process",
    "start-sleep",
    "stop-process",
    "tee-object",
    "test-netconnection",
    "test-path",
    "wait-process",
    "where-object",
    "write-error",
    "write-host",
    "write-output",
    "write-warning",
];

const VERBS: &[&str] = &[
    "Add",
    "Approve",
    "Backup",
    "Clear",
    "Close",
    "Compare",
    "Compress",
    "Confirm",
    "Connect",
    "Convert",
    "ConvertFrom",
    "ConvertTo",
    "Copy",
    "Debug",
    "Disable",
    "Disconnect",
    "Dismount",
    "Enable",
    "Enter",
    "Exit",
    "Expand",
    "Export",
    "Find",
    "ForEach",
    "Format",
    "Get",
    "Group",
    "Import",
    "Initialize",
    "Install",
    "Invoke",
    "Join",
    "Limit",
    "Measure",
    "Merge",
    "Mount",
    "Move",
    "New",
    "Open",
    "Optimize",
    "Out",
    "Ping",
    "Pop",
    "Push",
    "Read",
    "Receive",
    "Register",
    "Remove",
    "Rename",
    "Repair",
    "Reset",
    "Resolve",
    "Restart",
    "Restore",
    "Resume",
    "Save",
    "Search",
    "Select",
    "Send",
    "Set",
    "Show",
    "Sort",
    "Split",
    "Start",
    "Stop",
    "Submit",
    "Suspend",
    "Switch",
    "Sync",
    "Tee",
    "Test",
    "Trace",
    "Unblock",
    "Uninstall",
    "Unregister",
    "Update",
    "Use",
    "Wait",
    "Watch",
    "Where",
    "Write",
];

fn is_cmdlet(word: &str) -> bool {
    let Some((verb, noun)) = word.split_once('-') else {
        return false;
    };
    let pascal_noun = noun.len() > 1
        && noun.starts_with(|c: char| c.is_ascii_uppercase())
        && noun.bytes().all(|b| b.is_ascii_alphanumeric())
        && noun.bytes().any(|b| b.is_ascii_lowercase());
    (pascal_noun && VERBS.contains(&verb))
        || COMMON_CMDLETS.contains(&word.to_ascii_lowercase().as_str())
}

/// `/x`, `/a-d`, `/s/b` made only of the given letters, optionally with `:` or `-` attributes.
fn has_switch(c: &Command<'_>, letters: &str) -> bool {
    c.args().any(|a| {
        a.starts_with('/')
            && a.len() > 1
            && a[1..].split('/').all(|s| {
                let s = s.strip_prefix('-').unwrap_or(s).to_ascii_lowercase();
                let mut chars = s.chars();
                chars.next().is_some_and(|f| letters.contains(f))
                    && match s.as_bytes().first() {
                        Some(b'a' | b'o' | b't') => chars.all(|x| ":-dhsrailoneg".contains(x)),
                        _ => chars.next().is_none(),
                    }
            })
    })
}

fn cmd_role(lower: &str, next: &str, c: &Command<'_>) -> Option<Role> {
    let has_args = c.toks.len() > 1;
    let strong = match lower {
        "set" => {
            is_assignment_word(next.trim_start_matches('"'))
                || next.eq_ignore_ascii_case("/a")
                || next.eq_ignore_ascii_case("/p")
        }
        "dir" => has_switch(c, "abcdlnopqrstwx4"),
        // `cd /d` alone is a folder in Git Bash.
        "cd" | "chdir" => next.eq_ignore_ascii_case("/d") && c.toks.len() > 2,
        "del" | "erase" => has_switch(c, "fpsqa"),
        "copy" | "move" => has_switch(c, "ybvnzd"),
        "rd" | "rmdir" => has_switch(c, "sq"),
        "exit" => next.eq_ignore_ascii_case("/b"),
        "start" => {
            next == "\"\""
                || ["/b", "/wait", "/min", "/max", "/d"]
                    .iter()
                    .any(|k| next.eq_ignore_ascii_case(k))
        }
        "goto" | "call" | "mklink" => has_args,
        "setlocal" | "endlocal" | "echo." => true,
        _ => lower.len() > 1 && lower.starts_with('@') && lower.as_bytes()[1].is_ascii_alphabetic(),
    };
    if strong {
        return Some(Role::Cmd);
    }
    match lower {
        "copy" | "move" | "del" | "erase" | "rd" | "md" | "ren" if has_args => Some(Role::Either),
        "cls" => Some(Role::Either),
        "type" if c.args().any(names_a_text_file) => Some(Role::Either),
        _ => None,
    }
}

/// Bash's `type NAME` asks what a command is, so only a path or a document name means "print it".
fn names_a_text_file(arg: &str) -> bool {
    let arg = arg.trim_matches(['"', '\'']);
    if arg.starts_with(['-', '/', '$']) {
        return false;
    }
    let leaf = arg.rsplit(['\\', '/']).next().unwrap_or("");
    match leaf.rsplit_once('.') {
        Some((_, ext)) => {
            ext.starts_with(|c: char| c.is_ascii_alphabetic())
                && !["exe", "com", "cmd", "bat", "sh", "bash"]
                    .iter()
                    .any(|e| ext.eq_ignore_ascii_case(e))
        }
        None => arg.contains('\\'),
    }
}

fn posix_role(lower: &str, next: &str, c: &Command<'_>) -> Role {
    let short_option = c.args().any(|a| {
        a.strip_prefix('-').is_some_and(|o| {
            (1..=3).contains(&o.len())
                && o.bytes().all(|b| b.is_ascii_alphanumeric())
                && !matches!(o, "r" | "rec" | "fo" | "ea")
        })
    });
    match lower {
        "grep" | "egrep" | "fgrep" | "sed" | "awk" | "head" | "tail" | "wc" | "cut" | "tr"
        | "xargs" | "touch" | "uniq" | "basename" | "dirname" | "chmod" | "chown" | "ln"
        | "which" | "test" | "env" | "nohup" | "sudo" | "seq" | "printf" | "read" | "realpath"
        | "readlink" | "mktemp" | "od" | "paste" | "true" | "false" | ":" => Role::PosixTool,
        "find" if next.starts_with(['.', '-', '~']) || c.args().any(|a| a.starts_with('-')) => {
            Role::PosixTool
        }
        "ls" | "cat" | "rm" | "cp" | "mv" | "ps" | "kill" | "sleep" | "tee" | "diff" => {
            if short_option {
                Role::PosixTool
            } else {
                Role::PowerShellAlias
            }
        }
        "pwd" | "clear" | "man" => Role::PowerShellAlias,
        "mkdir" | "sort" | "echo" if short_option => Role::PosixTool,
        _ => Role::Neutral,
    }
}

// ---------------------------------------------------------------------------------------------
// Running
// ---------------------------------------------------------------------------------------------

/// Everything a routed script needs from the call it came from.
pub(crate) struct RouteCall<'a> {
    pub cwd: &'a Path,
    pub env: HashMap<OsString, OsString>,
    /// Any `--root` fence. These shells cannot be fenced, so nothing runs when it is set.
    pub root: Option<&'a Path>,
    pub stdin: Option<Box<dyn Read + Send>>,
    pub timeout_ms: Option<u64>,
    pub cancel: Option<&'a CancelHandle>,
    /// One-shot command-line use: keep binary output byte for byte.
    pub ephemeral: bool,
    pub start: Instant,
}

/// A program, its arguments and extra environment, ready for `runner_win`. Keep it alive until the
/// child has ended: dropping it deletes the temporary script file.
pub(crate) struct Launch {
    pub program: PathBuf,
    pub args: Vec<OsString>,
    pub extra_env: Option<(OsString, OsString)>,
    /// For the result footer, for example `via PowerShell`.
    pub label: &'static str,
    _script_file: Option<ScriptFile>,
}

struct ScriptFile(PathBuf);

impl ScriptFile {
    fn create(extension: &str, text: &[u8]) -> Result<Self, String> {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let path = std::env::temp_dir().join(format!(
            "fastsh-script-{}-{}-{stamp:x}.{extension}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed),
        ));
        // `create_new` never follows or overwrites something another process put there.
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .map_err(|e| {
                format!(
                    "could not write the temporary script {}: {e}",
                    path.display()
                )
            })?;
        let guard = Self(path);
        file.write_all(text).map_err(|e| {
            format!(
                "could not write the temporary script {}: {e}",
                guard.0.display()
            )
        })?;
        Ok(guard)
    }
}

impl Drop for ScriptFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// The Windows system folder from the system itself, so neither the environment nor the current
/// folder can substitute another `cmd.exe` or `powershell.exe`.
fn system_dir() -> PathBuf {
    use std::os::windows::ffi::OsStringExt as _;
    #[link(name = "kernel32")]
    extern "system" {
        fn GetSystemDirectoryW(buffer: *mut u16, size: u32) -> u32;
    }
    let mut buf = [0u16; 512];
    // SAFETY: the buffer is valid for the length passed; the call writes at most that many units.
    let len = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
    if len == 0 || len >= buf.len() {
        return PathBuf::from(r"C:\Windows\System32");
    }
    PathBuf::from(OsString::from_wide(&buf[..len]))
}

/// An installed PowerShell 7: its standard folder first, then absolute `PATH` entries other than
/// the current folder.
fn find_pwsh(cwd: &Path, env: &HashMap<OsString, OsString>) -> Option<PathBuf> {
    let var = |name: &str| {
        env.iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_os_str())
    };
    // A Store install is a zero-length link that `is_file` does not follow.
    let exists = |p: &PathBuf| p.symlink_metadata().is_ok_and(|m| !m.is_dir());
    let standard = ["ProgramW6432", "ProgramFiles"]
        .iter()
        .filter_map(|v| var(v))
        .map(|dir| Path::new(dir).join(r"PowerShell\7\pwsh.exe"));
    let on_path = std::env::split_paths(var("PATH").unwrap_or(OsStr::new("")))
        .filter(|dir| dir.is_absolute() && dir != cwd)
        .map(|dir| dir.join("pwsh.exe"))
        .collect::<Vec<_>>();
    standard
        .chain(on_path)
        .filter(|p| p.is_absolute())
        .find(exists)
}

/// Commands that fastsh has built in and that few Windows machines have as programs.
const FASTSH_COMMANDS: &[&str] = &["rg", "fd", "jq", "outline", "slice", "fetch", "websearch"];

/// Longest script passed on the PowerShell command line; Windows allows 32,767 characters in all.
const MAX_INLINE_POWERSHELL: usize = 20_000;
/// cmd.exe ignores what follows character 8,191 of a line.
const MAX_CMD_LINE: usize = 8_000;
const CMD_TEXT_VAR: &str = "FASTSH_CMD_TEXT";

/// Prepares `script` for `dialect`. An error means that nothing ran and says why.
pub(crate) fn launch(
    script: &str,
    dialect: &Dialect,
    cwd: &Path,
    env: &HashMap<OsString, OsString>,
) -> Result<Launch, String> {
    if let Some((commands, _)) = parse(script) {
        let missing = commands.iter().filter_map(|c| c.word(0)).find(|name| {
            FASTSH_COMMANDS.contains(name)
                && runner_win::resolve_executable(OsStr::new(name), cwd, env).is_err()
        });
        if let Some(name) = missing {
            let shell = dialect.shell();
            return Err(format!(
                "nothing ran: this is a {shell} script, and `{name}` exists only inside fastsh. Run `{name}` in a call of its own, or write the whole script in Bash"
            ));
        }
    }
    match dialect {
        Dialect::PowerShell { .. } => launch_powershell(script, find_pwsh(cwd, env)),
        Dialect::Cmd { .. } => launch_cmd(script),
    }
}

fn launch_powershell(script: &str, pwsh: Option<PathBuf>) -> Result<Launch, String> {
    let (program, label) = match pwsh {
        Some(path) => (path, "via PowerShell 7"),
        None => {
            if parse(script).is_some_and(|(_, marks)| marks.and_or) {
                return Err("nothing ran: this is a PowerShell script, and Windows PowerShell 5.1 has no `&&` or `||`. Write `a; if ($?) { b }` instead of `a && b`, or install PowerShell 7".to_string());
            }
            (
                system_dir().join(r"WindowsPowerShell\v1.0\powershell.exe"),
                "via PowerShell 5.1",
            )
        }
    };

    let (source, script_file) = if script.len() <= MAX_INLINE_POWERSHELL {
        let text = base64(script.as_bytes());
        (
            format!("[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{text}'))"),
            None,
        )
    } else {
        let file = ScriptFile::create("txt", script.as_bytes())?;
        let path = file.0.to_string_lossy().replace('\'', "''");
        (format!("[IO.File]::ReadAllText('{path}')"), Some(file))
    };
    // The script becomes a block of its own, so it is parsed whole before any of it runs and error
    // positions match the original text. `-EncodedCommand` would turn every error into XML.
    // `Out-Default` ends the pipeline before `exit`, which would drop a table still held back.
    // Only a script that asks for `$input` gets it; otherwise programs it starts read stdin.
    let feed = if script.to_ascii_lowercase().contains("$input") {
        "$input|"
    } else {
        ""
    };
    let bootstrap = format!(
        "$ProgressPreference='SilentlyContinue';\
         try{{[Console]::OutputEncoding=$OutputEncoding=[Text.UTF8Encoding]::new($false)}}catch{{}};\
         $fastsh_ok=$true;\
         try{{$fastsh_text={source};$null=[ScriptBlock]::Create($fastsh_text);\
         $fastsh_run=[ScriptBlock]::Create($fastsh_text+\"`n`$fastsh_ok=`$?\")}}\
         catch{{[Console]::Error.WriteLine($_.Exception.GetBaseException().Message);exit 1}};\
         {feed}. $fastsh_run|Out-Default;\
         if($LASTEXITCODE){{exit $LASTEXITCODE}};if(!$fastsh_ok){{exit 1}};exit 0"
    );
    Ok(Launch {
        program,
        args: ["-NoProfile", "-NonInteractive", "-Command"]
            .iter()
            .map(OsString::from)
            .chain([OsString::from(bootstrap)])
            .collect(),
        extra_env: None,
        label,
        _script_file: script_file,
    })
}

fn base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = u32::from_be_bytes([0, b[0], b[1], b[2]]);
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(char::from(ALPHABET[(n >> (18 - 6 * i)) as usize & 63]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// cmd.exe has no `#` comments: it would take their words as arguments and run what follows an `&`.
pub(crate) fn without_comments(script: &str) -> Result<String, String> {
    // cmd.exe does not know `\"`, so its reading of the quotes comes first.
    let marks = [false, true].into_iter().find_map(|escapes| match scan(script, escapes) {
        Scan::Script(_, marks) => Some(marks),
        Scan::Bash | Scan::Unterminated => None,
    });
    let Some(marks) = marks else {
        let unclear = script.split_whitespace().any(|word| word.starts_with('#'));
        return if unclear {
            Err("nothing ran: a quote without its partner makes it unclear whether `#` starts a comment. Close the quote, or remove the comment".to_string())
        } else {
            Ok(script.to_string())
        };
    };
    if marks.echoed_hash {
        return Err("nothing ran: after `echo`, `#` starts a comment in Bash but is text in cmd.exe. Write `^#` to print it, or remove the comment".to_string());
    }
    let mut text = String::with_capacity(script.len());
    let mut from = 0;
    for comment in marks.comments {
        text.push_str(script[from..comment.start].trim_end_matches([' ', '\t']));
        from = comment.end;
    }
    text.push_str(&script[from..]);
    Ok(text)
}

fn launch_cmd(script: &str) -> Result<Launch, String> {
    let script = without_comments(script)?;
    let text = script.trim();
    if text.contains('\0') {
        return Err("nothing ran: the script contains a NUL character".to_string());
    }
    let too_long = text.encode_utf16().count() > MAX_CMD_LINE;
    let (line, script_file) = if text.contains(['\n', '\r']) {
        let body = format!("@echo off\n{text}\n")
            .replace("\r\n", "\n")
            .replace('\n', "\r\n");
        let file = ScriptFile::create("cmd", body.as_bytes())?;
        (format!("\"{}\"", file.0.display()), Some(file))
    } else if too_long {
        return Err(format!(
            "nothing ran: cmd.exe reads at most {MAX_CMD_LINE} characters on one line; split the command"
        ));
    } else {
        (text.to_string(), None)
    };
    // cmd.exe fixes its output encoding when it starts, so an outer one switches the console to
    // UTF-8 and an inner one runs the text. Delayed expansion hands the text over unparsed, which
    // leaves quotes, `^` and `%X%` to the inner cmd.exe alone.
    let dir = system_dir();
    let (cmd, chcp) = (dir.join("cmd.exe"), dir.join("chcp.com"));
    let outer = format!(
        "{} 65001>nul <nul&{} /d /v:off /s /c !{CMD_TEXT_VAR}!",
        chcp.display(),
        cmd.display()
    );
    Ok(Launch {
        args: ["/d", "/v:on", "/s", "/c", &outer]
            .iter()
            .map(OsString::from)
            .collect(),
        program: cmd,
        extra_env: Some((CMD_TEXT_VAR.into(), format!("\"{line}\"").into())),
        label: "via cmd.exe",
        _script_file: script_file,
    })
}

/// How long a cancelled or timed-out child may take to end before the caller stops waiting.
const GIVE_UP_GRACE: Duration = Duration::from_millis(1000);

/// Runs the whole of `script` once in the shell named by `dialect`.
pub(crate) async fn run(script: &str, dialect: &Dialect, call: RouteCall<'_>) -> RunOutput {
    let start = call.start;
    if call.root.is_some() {
        let shell = dialect.shell();
        return refusal(
            start,
            &format!("[blocked by --root: this is a {shell} script, which the fence cannot limit; nothing ran]"),
        );
    }
    let mut env = call.env;
    let launch = match launch(script, dialect, call.cwd, &env) {
        Ok(launch) => launch,
        Err(message) => return refusal(start, &message),
    };
    let label = launch.label;
    if let Some((name, value)) = &launch.extra_env {
        env.insert(name.clone(), value.clone());
    }

    let abort_flag = Arc::new(std::sync::atomic::AtomicBool::new(
        call.cancel.is_some_and(CancelHandle::is_cancelled),
    ));
    let abort_event = runner_win::create_manual_reset_event().ok().map(Arc::new);
    let deadline = call.timeout_ms.map(|ms| start + Duration::from_millis(ms));
    let (cwd, stdin, ephemeral) = (call.cwd.to_path_buf(), call.stdin, call.ephemeral);
    let (flag, event) = (abort_flag.clone(), abort_event.clone());
    let mut task = tokio::task::spawn_blocking(move || {
        let pref = crate::encoding::fallback_preference_from_env_map(Some(&env));
        let result = runner_win::run_external(
            &launch.program,
            &launch.args,
            &cwd,
            &env,
            stdin,
            deadline,
            &flag,
            event.as_deref(),
        );
        drop(launch);
        workspace_cache::global().invalidate_tree(&cwd);
        result.map(|ext| {
            let (out, raw) = decode_top_level_stdout(ext.stdout, pref, ephemeral);
            let err = crate::encoding::decode_vec_smart(ext.stderr, pref, true);
            let mut stderr = err.text;
            append_capture_truncation_notice(
                &mut stderr,
                ext.truncated_stdout_bytes,
                ext.truncated_stderr_bytes,
            );
            crate::encoding::append_lossy_encoding_warning(
                &mut stderr,
                out.invalid_sequences + err.invalid_sequences,
            );
            let mut done = output(start, out.text, stderr, ext.exit_code);
            done.raw_stdout_bytes = raw;
            done.reaped_helpers = ext.reaped_helpers;
            done.timed_out = ext.timed_out;
            done
        })
    });

    let abort = || {
        abort_flag.store(true, Ordering::SeqCst);
        if let Some(event) = &abort_event {
            runner_win::signal_event(event);
        }
    };
    let cancelled = async {
        match call.cancel {
            Some(c) => c.cancelled().await,
            None => std::future::pending().await,
        }
    };
    let expired = async {
        match deadline {
            Some(at) => tokio::time::sleep_until((at + GIVE_UP_GRACE).into()).await,
            None => std::future::pending().await,
        }
    };
    let finished = tokio::select! {
        biased;
        res = &mut task => Some(res),
        _ = cancelled => {
            abort();
            tokio::time::timeout(GIVE_UP_GRACE, &mut task).await.ok()
        }
        _ = expired => {
            abort();
            None
        }
    };
    let mut result = match finished {
        Some(Ok(Ok(done))) => done,
        Some(Ok(Err(message))) => return refusal(start, &message),
        Some(Err(e)) => return refusal(start, &format!("the shell task failed: {e}")),
        None => {
            let mut out = output(start, String::new(), String::new(), 124);
            out.timed_out = !call.cancel.is_some_and(CancelHandle::is_cancelled);
            out
        }
    };
    result.hint = Some(label.to_string());
    result
}

fn refusal(start: Instant, message: &str) -> RunOutput {
    let mut out = output(start, String::new(), format!("{message}\n"), 1);
    out.used_builtin = true;
    out.used_external = false;
    out
}

fn output(start: Instant, stdout: String, stderr: String, exit_code: i32) -> RunOutput {
    let elapsed = start.elapsed();
    RunOutput {
        stdout,
        raw_stdout_bytes: None,
        stderr,
        exit_code,
        elapsed_ms: elapsed.as_millis(),
        elapsed_us: elapsed.as_micros(),
        used_builtin: false,
        used_external: true,
        reaped_helpers: 0,
        timed_out: false,
        web_tag: None,
        hint: None,
        source_ref: None,
        web_raw_bytes: 0,
        web_hits: 0,
        web_cached_hits: 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const POWERSHELL: &[&str] = &[
        r"$env:X='0'; tool.exe",
        r"$env:X = '0'; tool.exe --flag",
        r#"& "C:\a b\python.exe" -c "print(1)""#,
        r"& 'C:\a b\tool.exe' x",
        r"& $exe --version",
        r"& { Get-Date }",
        r"Get-ChildItem C:\x -ErrorAction SilentlyContinue",
        r"get-childitem -recurse | select-object -first 3",
        r"cd C:\x; Get-Content a.txt",
        "git status\nGet-Content a.txt",
        r"tool.exe | Select-Object -First 5",
        r"tool.exe 2>&1 | ForEach-Object { $_.Trim() }",
        r"Get-Process | ? { $_.CPU -gt 5 }",
        r"tool.exe | % { $_ }",
        r"$x = 5; echo $x",
        r"$x=Get-Date",
        r"$files += 'a'",
        r"[Environment]::GetEnvironmentVariable('Path')",
        r"[int]$n = 5",
        r"(Get-Item a.txt).Length",
        "if ($x -eq 1) { echo yes } else { echo no }",
        "if (Test-Path a)\n{\n  echo yes\n}",
        "foreach ($f in $list) { echo $f }",
        "for ($i=0; $i -lt 3; $i++) { echo $i }",
        "try { tool.exe } catch { echo bad }",
        "param($a)\necho $a",
        "$o = @{ a=1; b=2 }; $o.a",
        "$s = @'\nit's a \"test\"\n'@\necho $s",
        "tool.exe > $null",
        r"Remove-Item a,b -Force; ls",
        "Get-Content `\n  a.txt",
        "<# it's a note #> Get-Date",
        "# don't stop\nGet-Date",
        r".\build.ps1 -Clean",
        r"copy a b; del a",
        r"del 'a b.txt'",
        r"type a.txt; echo done",
        r#"Get-ChildItem "C:\dir\""#,
        "function Get-Name { 1 }\nWrite-Output 2",
        r"Get-Date && Get-Item a",
        r"New-Item -ItemType Directory x | Out-Null",
    ];

    const CMD: &[&str] = &[
        r"set X=0 && tool.exe",
        r"set X=0&& tool.exe && echo %X%",
        r#"set "X=a b" && tool.exe"#,
        r"set /a N=1+2",
        r"dir /b",
        r"dir /s /b *.py",
        r"dir /a-d /o:n",
        r"dir /s/b",
        r"copy a b",
        r"type file.txt",
        r"type src\main",
        r#"type "a b.txt""#,
        r"del file",
        r"del /q /f a.txt & echo done",
        r"rmdir /s /q build",
        r"cd /d C:\x && tool.exe",
        r"if exist a.txt (echo y) else echo n",
        r#"if "%X%"=="1" echo one"#,
        r"if not defined X echo none",
        r"for %i in (*.txt) do echo %i",
        r"for /f %i in ('dir /b') do echo %i",
        "@echo off\nset X=1\necho %X%",
        "rem don't stop\ndir /b",
        r"mklink /j a b",
        r"ren a b",
        r#"copy "C:\a b\" d"#,
        r"exit /b 3",
        r"del a && copy b a",
    ];

    /// Ordinary Bash, including text that looks like PowerShell or cmd.exe.
    const BASH: &[&str] = &[
        "ls -la",
        "git status && git diff | head -5",
        "type ls",
        "type file",
        "type -a python3.11",
        "type node.exe",
        "set -e",
        "set -euo pipefail; make",
        "set -- a b",
        "echo $env:X",
        "echo Get-Content",
        "echo \"Get-Content a; Get-Date\"",
        "echo 'x; Get-Content a'",
        "\"Get-Content\" a",
        "grep -rn 'x | Select-Object' .",
        "echo \"a\n$env:X='1'\nb\"",
        "echo \"say \\\"; Get-Date; \\\" x\"",
        "awk '{ del a }' f",
        "powershell -NoProfile -Command \"Get-ChildItem | Select-Object Name\"",
        "cmd /c \"dir /b\"",
        "sleep 5 & echo hi",
        "server & \"$TOOL\" x",
        "foo & & bar",
        "make &> log.txt",
        "make |& tee log",
        "[ -f a ] && del a",
        "[[ $x == y ]]",
        "if [ -f a ]; then copy a b; fi",
        "if (cd x); then Get-Date; fi",
        "for f in *; do copy \"$f\" b; done",
        "while read -r l; do echo $l; done < f",
        "while (true); do Get-Date; done",
        "case $x in a) del b;; esac",
        "cat <<'EOF'\nGet-Content a\ndir /b\nEOF",
        "python - <<EOF\n$env:X = 1\nEOF",
        "cat <<< 'dir /b'",
        "X=1 Get-Date",
        "x=$(Get-Date)",
        "arr=(Get-Date)",
        "copy() { cp a b; }; copy a b",
        "function del { rm \"$1\"; }; del a",
        "function Get-Foo { echo hi; }; Get-Foo",
        "# Get-Content a",
        "ls # ; dir /b",
        "dir",
        "dir /c/Users",
        "dir /tmp",
        "cd /d",
        "cd /d && ls",
        "date +%Y%m%d",
        "echo %PATH%",
        "$CMD --opt=1",
        "$HOME/bin/tool a=b",
        "${CMD} x",
        "npm run copy",
        "find . -name x -exec del {} \\;",
        "{ del a; }",
        "./Get-Item x",
        "update-alternatives --list java",
        "echo a \\\n  Get-Content",
        "echo $'a\\'; Get-Date'",
        "",
        "'",
        ")",
    ];

    /// Two shells at once: no single one could run all of it.
    const MIXED: &[&str] = &[
        "Get-Content a.txt | grep foo",
        "Get-ChildItem x 2>/dev/null",
        "Get-Date; rm -rf build",
        "Get-Date; ls -la",
        "$env:X='1'; export Y=2",
        "set X=1 && Get-Date",
        "set X=1 && echo $X",
        "set X=1; tool.exe",
        "set X=1 && ls",
        "set X=1 && python -c 'print(1)'",
        "dir /b | head -5",
        "Get-Date & echo hi",
        "Get-Content < a.txt",
        "del a && which b",
    ];

    fn name(d: &Option<Dialect>) -> &'static str {
        match d {
            Some(Dialect::PowerShell { .. }) => "PowerShell",
            Some(Dialect::Cmd { .. }) => "cmd",
            None => "none",
        }
    }

    #[test]
    fn classify_names_the_right_shell_and_leaves_bash_alone() {
        let mut wrong = Vec::new();
        for (texts, want) in [
            (POWERSHELL, "PowerShell"),
            (CMD, "cmd"),
            (BASH, "none"),
            (MIXED, "none"),
        ] {
            for text in texts {
                let got = classify(text);
                if name(&got) != want {
                    wrong.push(format!("want {want}, got {got:?}: {text}"));
                }
            }
        }
        assert!(
            wrong.is_empty(),
            "{} wrong:\n{}",
            wrong.len(),
            wrong.join("\n")
        );
    }

    #[test]
    fn classify_survives_any_cut_and_stays_linear() {
        for text in POWERSHELL.iter().chain(CMD).chain(BASH).chain(MIXED) {
            for (at, _) in text.char_indices() {
                let _ = classify(&text[..at]);
                let _ = classify(&text[at..]);
                let _ = classify(&format!("{}é{}", &text[..at], &text[at..]));
            }
        }
        for unit in [
            "(", "\"", "'", "\\", "`", "& ", "${", "{ a; ", "@'\n", "<# ", "$x=1;", "a\n",
        ] {
            let text = unit.repeat(1_000_000 / unit.len());
            let started = Instant::now();
            let _ = classify(&text);
            assert!(
                started.elapsed() < Duration::from_secs(4),
                "{unit:?} took {:?}",
                started.elapsed()
            );
        }
    }

    #[test]
    fn base64_matches_the_standard() {
        for (raw, want) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
        ] {
            assert_eq!(base64(raw.as_bytes()), want);
        }
    }

    struct Folder(PathBuf);

    impl Folder {
        fn new(tag: &str) -> Self {
            let dir =
                std::env::temp_dir().join(format!("fastsh  route {tag} {}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("a.txt"), "hello\n").unwrap();
            Self(dir)
        }

        fn has(&self, name: &str) -> bool {
            self.0.join(name).exists()
        }
    }

    impl Drop for Folder {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn call(cwd: &Path) -> RouteCall<'_> {
        RouteCall {
            cwd,
            env: runner_win::cached_process_env(),
            root: None,
            stdin: None,
            timeout_ms: Some(120_000),
            cancel: None,
            ephemeral: false,
            start: Instant::now(),
        }
    }

    async fn go(script: &str, call: RouteCall<'_>) -> RunOutput {
        let dialect = classify(script).unwrap_or_else(|| panic!("not classified: {script}"));
        run(script, &dialect, call).await
    }

    #[tokio::test]
    async fn powershell_forms_run_whole() {
        let dir = Folder::new("ps");
        std::fs::copy(system_dir().join("hostname.exe"), dir.0.join("my tool.exe")).unwrap();
        let tool = format!(
            "& \"{}\"; echo \"after é\"",
            dir.0.join("my tool.exe").display()
        );
        let long = format!(
            "$x = 1 # {}\necho \"long $x\"",
            "é".repeat(MAX_INLINE_POWERSHELL)
        );
        let cases: &[(&str, i32, &str, &str)] = &[
            ("$env:X='0'; cmd.exe /c \"echo [%X%]\"", 0, "[0]", ""),
            (&tool, 0, "after é", ""),
            (&long, 0, "long 1", ""),
            (
                "Get-ChildItem nope -ErrorAction SilentlyContinue; echo end",
                0,
                "end",
                "",
            ),
            // PowerShell holds a table like these back until the pipeline ends.
            ("Get-ChildItem a.txt | Select-Object Name, Length", 0, "a.txt", ""),
            ("[pscustomobject]@{a=1}; echo end", 0, "end", ""),
            ("Get-ChildItem a.txt | Select-Object Name; cmd.exe /c exit 7", 7, "a.txt", ""),
            ("Get-Content a.txt; cmd.exe /c exit 3", 3, "hello", ""),
            ("Get-Content missing.txt", 1, "", "Get-Content"),
            ("throw 'boom'; $x = 1", 1, "", "boom"),
            (
                "Get-Date | Out-Null; New-Item b.txt | Out-Null; if () { 1 }",
                1,
                "",
                "if",
            ),
        ];
        for (script, code, stdout, stderr) in cases {
            let out = go(script, call(&dir.0)).await;
            let shown: String = script.chars().take(60).collect();
            assert_eq!(out.exit_code, *code, "{shown}: {out:?}");
            assert!(out.stdout.contains(stdout), "{shown}: {out:?}");
            assert!(out.stderr.contains(stderr), "{shown}: {out:?}");
            assert!(!out.stderr.contains("CLIXML"), "{shown}: {out:?}");
            assert_eq!(out.stderr.is_empty(), stderr.is_empty(), "{shown}: {out:?}");
            assert!(
                out.timing_footer().contains("via PowerShell"),
                "{}",
                out.timing_footer()
            );
        }
        assert!(
            !dir.has("b.txt"),
            "a script with a syntax error must not run at all"
        );
    }

    #[tokio::test]
    async fn cmd_forms_run_whole() {
        let dir = Folder::new("cmd");
        std::fs::write(dir.0.join("日é.txt"), "x").unwrap();
        let cases: &[(&str, i32, &str)] = &[
            ("set X=0&& echo [%X%]", 0, "[%X%]"),
            ("set X=0&& cmd.exe /d /c set X", 0, "X=0"),
            ("dir /b", 0, "日é.txt"),
            ("copy a.txt \"b 1.txt\"", 0, "copied"),
            ("type a.txt", 0, "hello"),
            ("del \"b 1.txt\"", 0, ""),
            (
                "if exist a.txt (echo \"a ^& b\" ^& c) else echo n",
                0,
                "\"a ^& b\" & c",
            ),
            ("exit /b 5", 5, ""),
            ("@echo off\nset X=é1\necho [%X%]\nexit /b 7", 7, "[é1]"),
        ];
        for (script, code, stdout) in cases {
            let out = go(script, call(&dir.0)).await;
            assert_eq!(out.exit_code, *code, "{script}: {out:?}");
            assert!(out.stdout.contains(stdout), "{script}: {out:?}");
            assert!(
                out.timing_footer().contains("via cmd.exe"),
                "{}",
                out.timing_footer()
            );
        }
        assert!(!dir.has("b 1.txt"), "`del` ran");
    }

    #[tokio::test]
    async fn cmd_never_sees_the_text_of_a_comment() {
        let dir = Folder::new("hash");
        let cases: &[(&str, &str)] = &[
            ("md q # & echo RAN", ""),
            ("copy a.txt z.txt # backup > keep.txt", "copied"),
            ("rd /s /q gone # but not kept", ""),
            ("rd /s /q \"gone\\\" # but not \"kept\" & echo RAN \"", ""),
            ("# first & echo RAN\ndel old.txt # not keep.txt\n  # last | echo RAN", ""),
            ("md r&echo a#b \"# c\" ^# d# e", "a#b \"# c\" # d# e"),
            ("md s & echo done # & echo RAN", "done"),
        ];
        for (script, stdout) in cases {
            for name in ["gone", "kept"] {
                std::fs::create_dir_all(dir.0.join(name)).unwrap();
            }
            for name in ["old.txt", "keep.txt"] {
                std::fs::write(dir.0.join(name), "x").unwrap();
            }
            let out = go(script, call(&dir.0)).await;
            assert_eq!(out.exit_code, 0, "{script}: {out:?}");
            assert!(out.stdout.contains(stdout) && !out.stdout.contains("RAN"), "{script}: {out:?}");
            assert!(dir.has("kept") && !dir.has("#"), "{script}");
            assert_eq!(std::fs::read(dir.0.join("keep.txt")).unwrap(), b"x", "{script}");
            assert_ne!(script.contains("gone"), dir.has("gone"), "{script}");
            assert_ne!(script.contains("old.txt"), dir.has("old.txt"), "{script}");
        }
        assert!(without_comments("ver & rd \"a # b").is_err(), "an open quote leaves it unclear");
        assert_eq!(without_comments("echo it's & a#b").unwrap(), "echo it's & a#b");
        let out = go("md t & echo # Title > keep.txt", call(&dir.0)).await;
        assert!(out.stderr.contains("nothing ran") && !dir.has("t"), "{out:?}");
    }

    #[tokio::test]
    async fn refusals_run_nothing() {
        let dir = Folder::new("refuse");
        for script in ["copy a.txt b.txt", "Set-Content b.txt x"] {
            let mut fenced = call(&dir.0);
            fenced.root = Some(&dir.0);
            let out = go(script, fenced).await;
            assert_eq!(out.exit_code, 1, "{out:?}");
            assert!(
                out.stderr.contains("--root") && out.stderr.contains("nothing ran"),
                "{out:?}"
            );
            assert_eq!(out.stderr.lines().count(), 1, "{out:?}");
            assert!(!dir.has("b.txt"));
        }
        let message = launch_powershell("Set-Content b.txt x && Get-Date", None)
            .err()
            .unwrap();
        assert!(
            message.contains("5.1") && message.contains("nothing ran"),
            "{message}"
        );
        assert!(launch_powershell("Write-Output 'a && b'", None).is_ok());
        for script in [
            "Set-Content b.txt x; rg x b.txt",
            "set X=1&& copy a.txt b.txt && fd b",
        ] {
            let mut bare = call(&dir.0);
            bare.env.retain(|k, _| !k.eq_ignore_ascii_case("PATH"));
            let out = go(script, bare).await;
            assert!(
                out.exit_code == 1 && out.stderr.contains("only inside fastsh"),
                "{out:?}"
            );
            assert!(!dir.has("b.txt"));
        }
        let long = format!("set X={}", "a".repeat(MAX_CMD_LINE));
        assert!(launch_cmd(&long).err().unwrap().contains("nothing ran"));
    }

    #[tokio::test]
    async fn stdin_timeout_and_cancel_reach_the_shell() {
        let dir = Folder::new("io");
        for (script, want) in [
            ("$x = 1; findstr.exe two", "two"),
            ("$input | ForEach-Object { \"<$_>\" }", "<two>"),
            ("set X=1&& findstr.exe two", "two"),
        ] {
            let mut c = call(&dir.0);
            c.stdin = Some(Box::new(&b"one\ntwo\n"[..]));
            let out = go(script, c).await;
            assert!(out.stdout.contains(want), "{script}: {out:?}");
            assert_eq!(out.exit_code, 0, "{script}: {out:?}");
        }
        for script in ["Start-Sleep 60", "set X=1&& ping.exe -n 60 127.0.0.1"] {
            let mut c = call(&dir.0);
            c.timeout_ms = Some(1500);
            let out = go(script, c).await;
            assert!(
                out.timed_out && out.elapsed_ms < 10_000,
                "{script}: {out:?}"
            );

            let cancel = CancelHandle::new();
            let mut c = call(&dir.0);
            c.cancel = Some(&cancel);
            let (out, ()) = tokio::join!(go(script, c), async {
                tokio::time::sleep(Duration::from_millis(500)).await;
                cancel.cancel();
            });
            assert!(
                out.exit_code != 0 && out.elapsed_ms < 10_000,
                "{script}: {out:?}"
            );
        }
    }

    #[test]
    fn shells_come_from_the_system_folder_and_script_files_are_removed() {
        let env = HashMap::from([
            (
                OsString::from("PATH"),
                OsString::from(r".;relative;C:\proj"),
            ),
            (OsString::from("SystemRoot"), OsString::from(r"C:\evil")),
            (
                OsString::from("COMSPEC"),
                OsString::from(r"C:\evil\cmd.exe"),
            ),
        ]);
        assert_eq!(find_pwsh(Path::new(r"C:\proj"), &env), None);
        let l = launch(
            "copy a b\ndel a",
            &classify("copy a b\ndel a").unwrap(),
            Path::new(r"C:\"),
            &env,
        )
        .unwrap();
        assert_eq!(l.program, system_dir().join("cmd.exe"));
        let file = l._script_file.as_ref().unwrap().0.clone();
        assert!(file.exists());
        drop(l);
        assert!(!file.exists());
        let l = launch(
            "Get-Date",
            &classify("Get-Date").unwrap(),
            Path::new(r"C:\"),
            &env,
        )
        .unwrap();
        assert!(l.program.starts_with(system_dir()) && l.program.exists());
    }

    #[tokio::test]
    #[ignore = "measures time, checks nothing"]
    async fn measure_time_per_call() {
        let dir = Folder::new("time");
        for script in ["set X=0&& echo x", "$x = 1; $x", "Get-ChildItem | Out-Null"] {
            let dialect = classify(script).unwrap();
            let mut ms = Vec::new();
            for _ in 0..15 {
                ms.push(run(script, &dialect, call(&dir.0)).await.elapsed_us as f64 / 1000.0);
            }
            ms.sort_by(f64::total_cmp);
            println!("{script}: best {:.0} ms, median {:.0} ms", ms[0], ms[7]);
        }
        for text in [
            "git status && git diff | head -5",
            "Get-ChildItem x -ErrorAction SilentlyContinue",
        ] {
            let started = Instant::now();
            for _ in 0..10_000 {
                std::hint::black_box(classify(std::hint::black_box(text)));
            }
            println!(
                "classify {text}: {:.2} us",
                started.elapsed().as_micros() as f64 / 10_000.0
            );
        }
    }

    /// Set `FASTSH_TEST_PWSH` to a PowerShell 7 `pwsh.exe` to run this.
    #[tokio::test]
    async fn powershell_7_runs_and_or_lists() {
        let Some(pwsh) = std::env::var_os("FASTSH_TEST_PWSH") else {
            return;
        };
        let dir = Folder::new("ps7");
        let mut c = call(&dir.0);
        c.env
            .insert("PATH".into(), Path::new(&pwsh).parent().unwrap().into());
        c.env
            .retain(|k, _| !k.eq_ignore_ascii_case("PATH") || k == "PATH");
        let out = go("Get-Content a.txt && Write-Output 'é2' || echo no", c).await;
        assert!(
            out.stdout.contains("hello") && out.stdout.contains("é2"),
            "{out:?}"
        );
        assert!(
            out.exit_code == 0 && out.timing_footer().contains("via PowerShell 7"),
            "{out:?}"
        );
    }
}
