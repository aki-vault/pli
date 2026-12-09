use clap::{Parser, Subcommand};
use pli_cli::{DropLink, Error, Expiry, Keychain, Link, Member, Received, Verification};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufWriter, Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use tempfile::NamedTempFile;

const MAX_INPUT_BYTES: u64 = 10 * 1024 * 1024;
const MAX_FILE_BYTES: u64 = 5 * 1024 * 1024 * 1024;
const KEY_FILE: &str = "key.age";
const PRIVATE_DIRECTORY: u32 = 0o700;
const PRIVATE_FILE: u32 = 0o600;

#[derive(Parser)]
#[command(
    name = "pli",
    version,
    about = "Share secrets through one-time encrypted links"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    #[command(about = "Log in as a team member through your browser")]
    Login {
        #[arg(long, env = "PLI_SERVER", help = "Address of the Pli server")]
        server: String,
    },
    #[command(about = "Forget the team session kept in the system keychain")]
    Logout {
        #[arg(long, env = "PLI_SERVER", help = "Address of the Pli server")]
        server: String,
    },
    #[command(about = "Encrypt a file or standard input and print its link")]
    Send {
        #[arg(help = "File to send, standard input when absent")]
        file: Option<PathBuf>,
        #[arg(long, env = "PLI_SERVER", help = "Address of the Pli server")]
        server: String,
        #[arg(
            long,
            value_enum,
            default_value = "1h",
            help = "Time before the link expires (1w for members only)"
        )]
        expires: Expiry,
        #[arg(long, help = "Also require a passphrase, asked for interactively")]
        passphrase: bool,
    },
    #[command(about = "Decrypt a share or drop link to standard output or a file")]
    Get {
        link: String,
        #[arg(short, long, help = "Write to this file instead of standard output")]
        output: Option<PathBuf>,
    },
    #[command(about = "Ask a client for a drop and print the link to send them")]
    Request {
        label: String,
        #[arg(long, env = "PLI_SERVER", help = "Address of the Pli server")]
        server: String,
        #[arg(
            long,
            value_enum,
            default_value = "1w",
            help = "Time before the link expires"
        )]
        expires: Expiry,
    },
    #[command(about = "Import your member key from its backup, to read drops")]
    ImportKey {
        #[arg(help = "Backup file, standard input when absent")]
        file: Option<PathBuf>,
    },
}

fn read_input(file: Option<&Path>, limit: u64) -> Result<Vec<u8>, Error> {
    let input: Box<dyn Read> = match file {
        Some(path) => Box::new(File::open(path)?),
        None => Box::new(io::stdin()),
    };
    let mut plaintext = Vec::new();
    input.take(limit + 1).read_to_end(&mut plaintext)?;
    if plaintext.len() as u64 > limit {
        return Err(Error::TooLarge);
    }
    Ok(plaintext)
}

fn ask(prompt: &str) -> Result<String, Error> {
    let passphrase = rpassword::prompt_password(prompt)?;
    if passphrase.is_empty() {
        return Err(io::Error::other("the passphrase is empty").into());
    }
    Ok(passphrase)
}

fn new_passphrase() -> Result<String, Error> {
    let passphrase = ask("Passphrase: ")?;
    if rpassword::prompt_password("Passphrase again: ")? != passphrase {
        return Err(io::Error::other("the passphrases differ").into());
    }
    Ok(passphrase)
}

fn key_path() -> Result<PathBuf, Error> {
    let config = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|home| Path::new(&home).join(".config")))
        .ok_or_else(|| io::Error::other("cannot find a configuration directory"))?;
    Ok(config.join("pli").join(KEY_FILE))
}

fn login(server: &str) -> Result<(), Error> {
    let show = |code: &Verification| {
        let address = code
            .verification_uri_complete
            .as_deref()
            .unwrap_or(&code.verification_uri);
        eprintln!("Open {address} and confirm the code {}.", code.user_code);
    };
    pli_cli::login(server, &Keychain, show)?;
    eprintln!("Logged in. The session is kept in the system keychain.");
    Ok(())
}

fn send_member_file(member: &Member, path: &Path, expires: Expiry) -> Result<String, Error> {
    let file = File::open(path)?;
    if file.metadata()?.len() > MAX_FILE_BYTES {
        return Err(Error::FileTooLarge);
    }
    let name = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    pli_cli::send_file(member, file, &name, expires)
}

fn send(server: &str, file: Option<&Path>, expires: Expiry, protect: bool) -> Result<(), Error> {
    let member = Member::logged_in(server, &Keychain).unwrap_or_else(|e| {
        eprintln!("pli: {e}, sending anonymously");
        None
    });
    let link = match (&member, file) {
        (Some(member), Some(path)) if !protect => send_member_file(member, path, expires)?,
        _ => {
            let plaintext = read_input(file, MAX_INPUT_BYTES)?;
            let passphrase = protect.then(new_passphrase).transpose()?;
            let passphrase = passphrase.as_deref();
            match &member {
                Some(member) => pli_cli::send_as(member, &plaintext, expires, passphrase)?,
                None => pli_cli::send(server, &plaintext, expires, passphrase)?,
            }
        }
    };
    println!("{link}");
    if protect {
        eprintln!("Give the passphrase through another channel than the link.");
    }
    Ok(())
}

fn request(server: &str, label: &str, expires: Expiry) -> Result<(), Error> {
    let link = pli_cli::request(&Member::new(server, &Keychain), label, expires)?;
    println!("{link}");
    Ok(())
}

fn import_key(file: Option<&Path>) -> Result<(), Error> {
    let backup = String::from_utf8(read_input(file, MAX_INPUT_BYTES)?)
        .map_err(|_| io::Error::other("the backup is not text"))?;
    let identity = pli_cli::import_key(&backup, &ask("Key passphrase: ")?)?;
    let path = key_path()?;
    if let Some(directory) = path.parent() {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(PRIVATE_DIRECTORY)
            .create(directory)?;
    }
    OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(PRIVATE_FILE)
        .open(&path)?
        .write_all(backup.trim().as_bytes())?;
    eprintln!("Imported the key {}…", &identity.public[..24]);
    Ok(())
}

fn member_secret() -> Result<String, Error> {
    let backup = fs::read_to_string(key_path()?).map_err(|e| match e.kind() {
        io::ErrorKind::NotFound => io::Error::other("no member key, run pli import-key first"),
        _ => e,
    })?;
    Ok(pli_cli::import_key(&backup, &ask("Key passphrase: ")?)?.secret)
}

fn write_to(
    path: Option<&Path>,
    receive: impl FnOnce(&mut dyn Write) -> Result<Received, Error>,
) -> Result<Received, Error> {
    let Some(path) = path else {
        let mut output = BufWriter::new(io::stdout().lock());
        let received = receive(&mut output)?;
        output.flush()?;
        return Ok(received);
    };
    let directory = path
        .parent()
        .filter(|directory| !directory.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut partial = NamedTempFile::new_in(directory)?;
    let mut output = BufWriter::new(partial.as_file_mut());
    let received = receive(&mut output)?;
    output.flush()?;
    drop(output);
    partial.persist(path).map_err(|e| e.error)?;
    Ok(received)
}

fn get(link: &str, path: Option<&Path>) -> Result<(), Error> {
    let received = match DropLink::parse(link) {
        Some(drop) => {
            let member = Member::new(&drop.server, &Keychain);
            let secret = member_secret()?;
            write_to(path, |mut output| {
                pli_cli::get_drop(&member, &drop, &secret, &mut output)
            })?
        }
        None => {
            let link = Link::parse(link)?;
            let passphrase = link.protected.then(|| ask("Passphrase: ")).transpose()?;
            write_to(path, |mut output| {
                pli_cli::get(&link, passphrase.as_deref(), &mut output)
            })?
        }
    };
    match received {
        Received::File { name, left } => eprintln!("Received {name:?}, {left} download(s) left."),
        Received::DroppedFile { name } => eprintln!("Received {name:?}."),
        Received::Text => {}
    }
    Ok(())
}

fn main() -> ExitCode {
    let outcome = match Cli::parse().command {
        Command::Login { server } => login(&server),
        Command::Logout { server } => pli_cli::logout(&server, &Keychain),
        Command::Send {
            file,
            server,
            expires,
            passphrase,
        } => send(&server, file.as_deref(), expires, passphrase),
        Command::Get { link, output } => get(&link, output.as_deref()),
        Command::Request {
            label,
            server,
            expires,
        } => request(&server, &label, expires),
        Command::ImportKey { file } => import_key(file.as_deref()),
    };
    match outcome {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("pli: {e}");
            ExitCode::FAILURE
        }
    }
}
