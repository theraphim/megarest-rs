//! Password hashing helper (`megarest hash` and `megarest config` interactive prompts).

use std::io::{BufRead, IsTerminal, Read, Write};

pub const DEFAULT_BCRYPT_COST: u32 = 12;
pub const MIN_BCRYPT_COST: u32 = 4;
pub const MAX_BCRYPT_COST: u32 = 31;
pub const MAX_STDIN_PASSWORD_BYTES: usize = 1024;

/// Validates bcrypt cost parameter (`4..=31`).
pub fn validate_bcrypt_cost(cost: u32) -> Result<u32, String> {
    if (MIN_BCRYPT_COST..=MAX_BCRYPT_COST).contains(&cost) {
        Ok(cost)
    } else {
        Err(format!(
            "bcrypt cost must be between {MIN_BCRYPT_COST} and {MAX_BCRYPT_COST}, got {cost}"
        ))
    }
}

#[cfg(unix)]
struct TermiosGuard {
    fd: libc::c_int,
    orig: libc::termios,
}

#[cfg(unix)]
impl TermiosGuard {
    fn disable_echo(fd: libc::c_int) -> Result<Self, String> {
        let mut orig: libc::termios = unsafe { std::mem::zeroed() };
        let rc = unsafe { libc::tcgetattr(fd, &mut orig) };
        if rc != 0 {
            return Err(format!(
                "tcgetattr failed on stdin: {}",
                std::io::Error::last_os_error()
            ));
        }
        let mut no_echo = orig;
        no_echo.c_lflag &= !libc::ECHO;
        let rc2 = unsafe { libc::tcsetattr(fd, libc::TCSAFLUSH, &no_echo) };
        if rc2 != 0 {
            return Err(format!(
                "tcsetattr failed on stdin: {}",
                std::io::Error::last_os_error()
            ));
        }
        Ok(Self { fd, orig })
    }
}

#[cfg(unix)]
impl Drop for TermiosGuard {
    fn drop(&mut self) {
        let _ = unsafe { libc::tcsetattr(self.fd, libc::TCSAFLUSH, &self.orig) };
    }
}

/// Reads a password interactively (two matching prompts when `is_tty`) or up to
/// `MAX_STDIN_PASSWORD_BYTES` (1 KiB) from non-TTY stdin, trimming trailing CR/LF.
pub fn read_password_from_reader<R: BufRead, W: Write + ?Sized>(
    is_tty: bool,
    reader: &mut R,
    prompt_out: &mut W,
) -> Result<String, String> {
    if is_tty {
        prompt_out
            .write_all(b"Password: ")
            .and_then(|()| prompt_out.flush())
            .map_err(|e| format!("write prompt: {e}"))?;
        let mut line1 = String::new();
        let n1 = reader
            .read_line(&mut line1)
            .map_err(|e| format!("read password: {e}"))?;
        let _ = prompt_out.write_all(b"\n");
        let _ = prompt_out.flush();
        if n1 == 0 {
            return Err("password must not be empty".to_string());
        }
        let pw1 = line1.trim_end_matches(['\r', '\n']);
        if pw1.is_empty() {
            return Err("password must not be empty".to_string());
        }

        prompt_out
            .write_all(b"Confirm password: ")
            .and_then(|()| prompt_out.flush())
            .map_err(|e| format!("write confirmation prompt: {e}"))?;
        let mut line2 = String::new();
        let n2 = reader
            .read_line(&mut line2)
            .map_err(|e| format!("read confirmation password: {e}"))?;
        let _ = prompt_out.write_all(b"\n");
        let _ = prompt_out.flush();
        if n2 == 0 {
            return Err("passwords do not match".to_string());
        }
        let pw2 = line2.trim_end_matches(['\r', '\n']);
        if pw1 != pw2 {
            return Err("passwords do not match".to_string());
        }
        Ok(pw1.to_string())
    } else {
        let mut buf = Vec::new();
        reader
            .by_ref()
            .take(MAX_STDIN_PASSWORD_BYTES as u64)
            .read_to_end(&mut buf)
            .map_err(|e| format!("read password from stdin: {e}"))?;
        let text = String::from_utf8(buf)
            .map_err(|e| format!("password from stdin is not valid UTF-8: {e}"))?;
        let pw = text.trim_end_matches(['\r', '\n']);
        if pw.is_empty() {
            return Err("password must not be empty".to_string());
        }
        Ok(pw.to_string())
    }
}

/// Hashes `password` using `bcrypt::hash` after validating `cost` (`4..=31`).
pub fn hash_password_str(password: &str, cost: u32) -> Result<String, String> {
    let cost = validate_bcrypt_cost(cost)?;
    if password.is_empty() {
        return Err("password must not be empty".to_string());
    }
    bcrypt::hash(password, cost).map_err(|e| format!("bcrypt hash failed: {e}"))
}

/// Reads a password from process stdin (with echo suppressed when stdin is a TTY) and hashes it.
pub fn hash_password_stdio(cost: u32) -> Result<String, String> {
    let cost = validate_bcrypt_cost(cost)?;
    let is_tty = std::io::stdin().is_terminal();

    #[cfg(unix)]
    let _termios_guard = if is_tty {
        Some(TermiosGuard::disable_echo(libc::STDIN_FILENO)?)
    } else {
        None
    };

    let mut stdin = std::io::stdin().lock();
    let mut stderr = std::io::stderr().lock();
    let pw = read_password_from_reader(is_tty, &mut stdin, &mut stderr)?;
    drop(_termios_guard);
    hash_password_str(&pw, cost)
}

/// Testable implementation of `megarest hash`.
pub fn run_hash_with_io<R: BufRead, W: Write, E: Write>(
    password_arg: Option<String>,
    cost: u32,
    is_tty: bool,
    reader: &mut R,
    out: &mut W,
    err_out: &mut E,
) -> anyhow::Result<()> {
    let cost = validate_bcrypt_cost(cost).map_err(anyhow::Error::msg)?;
    let pw = match password_arg {
        Some(p) => {
            writeln!(
                err_out,
                "warning: passing password as a CLI argument exposes it in process listings; prefer interactive prompt or stdin"
            )?;
            p
        }
        None => read_password_from_reader(is_tty, reader, err_out).map_err(anyhow::Error::msg)?,
    };
    let hashed = hash_password_str(&pw, cost).map_err(anyhow::Error::msg)?;
    writeln!(out, "{hashed}")?;
    Ok(())
}

/// Entrypoint for `megarest hash [--cost <4..=31>] [<password>]`.
pub fn run_hash(password_arg: Option<String>, cost: u32) -> anyhow::Result<()> {
    let cost = validate_bcrypt_cost(cost).map_err(anyhow::Error::msg)?;
    let hashed = match password_arg {
        Some(p) => {
            eprintln!(
                "warning: passing password as a CLI argument exposes it in process listings; prefer interactive prompt or stdin"
            );
            hash_password_str(&p, cost).map_err(anyhow::Error::msg)?
        }
        None => hash_password_stdio(cost).map_err(anyhow::Error::msg)?,
    };
    println!("{hashed}");
    Ok(())
}
