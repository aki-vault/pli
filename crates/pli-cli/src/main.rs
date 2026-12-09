use clap::{Parser, Subcommand};
use pli_cli::{Error, Expiry, Link, Received};
use std::fs::File;
use std::io::{self, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use tempfile::NamedTempFile;

const MAX_INPUT_BYTES: u64 = 10 * 1024 * 1024;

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
            help = "Time before the link expires"
        )]
        expires: Expiry,
        #[arg(long, help = "Also require a passphrase, asked for interactively")]
        passphrase: bool,
    },
    #[command(about = "Decrypt a link to standard output or a file")]
    Get {
        link: String,
        #[arg(short, long, help = "Write to this file instead of standard output")]
        output: Option<PathBuf>,
    },
}

fn read_input(file: Option<&Path>) -> Result<Vec<u8>, Error> {
    let input: Box<dyn Read> = match file {
        Some(path) => Box::new(File::open(path)?),
        None => Box::new(io::stdin()),
    };
    let mut plaintext = Vec::new();
    input
        .take(MAX_INPUT_BYTES + 1)
        .read_to_end(&mut plaintext)?;
    if plaintext.len() as u64 > MAX_INPUT_BYTES {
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

fn send(server: &str, file: Option<&Path>, expires: Expiry, protect: bool) -> Result<(), Error> {
    let plaintext = read_input(file)?;
    let passphrase = protect.then(new_passphrase).transpose()?;
    println!(
        "{}",
        pli_cli::send(server, &plaintext, expires, passphrase.as_deref())?
    );
    if protect {
        eprintln!("Give the passphrase through another channel than the link.");
    }
    Ok(())
}

fn write(link: &Link, passphrase: Option<&str>, output: impl Write) -> Result<Received, Error> {
    let mut output = BufWriter::new(output);
    let received = pli_cli::get(link, passphrase, &mut output)?;
    output.flush()?;
    Ok(received)
}

fn get(link: &str, path: Option<&Path>) -> Result<(), Error> {
    let link = Link::parse(link)?;
    let passphrase = link.protected.then(|| ask("Passphrase: ")).transpose()?;
    let passphrase = passphrase.as_deref();
    let received = match path {
        None => write(&link, passphrase, io::stdout().lock())?,
        Some(path) => {
            let directory = path
                .parent()
                .filter(|directory| !directory.as_os_str().is_empty())
                .unwrap_or(Path::new("."));
            let mut partial = NamedTempFile::new_in(directory)?;
            let received = write(&link, passphrase, partial.as_file_mut())?;
            partial.persist(path).map_err(|e| e.error)?;
            received
        }
    };
    if let Received::File { name, left } = received {
        eprintln!("Received {name:?}, {left} download(s) left.");
    }
    Ok(())
}

fn main() -> ExitCode {
    let outcome = match Cli::parse().command {
        Command::Send {
            file,
            server,
            expires,
            passphrase,
        } => send(&server, file.as_deref(), expires, passphrase),
        Command::Get { link, output } => get(&link, output.as_deref()),
    };
    match outcome {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("pli: {e}");
            ExitCode::FAILURE
        }
    }
}
