use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, mpsc};

const WAIT: Duration = Duration::from_secs(5);

pub struct Mail {
    pub to: String,
    pub data: String,
}

pub struct Inbox {
    pub url: String,
    mails: Mutex<mpsc::UnboundedReceiver<Mail>>,
}

impl Inbox {
    pub async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("smtp://{}", listener.local_addr().unwrap());
        let (sender, mails) = mpsc::unbounded_channel();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(session(stream, sender.clone()));
            }
        });
        Inbox {
            url,
            mails: Mutex::new(mails),
        }
    }

    pub async fn next(&self) -> Mail {
        tokio::time::timeout(WAIT, self.mails.lock().await.recv())
            .await
            .expect("no mail arrived")
            .unwrap()
    }
}

#[allow(dead_code)]
pub async fn unreachable_url() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    format!("smtp://{}", listener.local_addr().unwrap())
}

fn decode_quoted_printable(data: &str) -> String {
    let unfolded = data.replace("=\n", "");
    let mut bytes = Vec::new();
    let mut rest = unfolded.as_bytes();
    while let Some((&byte, tail)) = rest.split_first() {
        let hex = tail
            .get(..2)
            .and_then(|pair| std::str::from_utf8(pair).ok());
        match hex.map(|pair| u8::from_str_radix(pair, 16)) {
            Some(Ok(decoded)) if byte == b'=' => {
                bytes.push(decoded);
                rest = &tail[2..];
            }
            _ => {
                bytes.push(byte);
                rest = tail;
            }
        }
    }
    String::from_utf8_lossy(&bytes).into_owned()
}

async fn session(stream: TcpStream, mails: mpsc::UnboundedSender<Mail>) {
    let (reader, mut writer) = stream.into_split();
    let mut lines = BufReader::new(reader).lines();
    let mut to = String::new();
    writer.write_all(b"220 localhost ESMTP\r\n").await.unwrap();
    while let Ok(Some(line)) = lines.next_line().await {
        let command = line.to_ascii_uppercase();
        let reply: &[u8] = if command.starts_with("RCPT TO:") {
            to = line[8..]
                .trim_matches(|c| c == '<' || c == '>' || c == ' ')
                .to_string();
            b"250 OK\r\n"
        } else if command == "DATA" {
            writer.write_all(b"354 go ahead\r\n").await.unwrap();
            let mut data = String::new();
            while let Ok(Some(line)) = lines.next_line().await {
                if line == "." {
                    break;
                }
                data.push_str(&line);
                data.push('\n');
            }
            let _ = mails.send(Mail {
                to: to.clone(),
                data: decode_quoted_printable(&data),
            });
            b"250 queued\r\n"
        } else if command == "QUIT" {
            writer.write_all(b"221 bye\r\n").await.unwrap();
            return;
        } else {
            b"250 localhost\r\n"
        };
        writer.write_all(reply).await.unwrap();
    }
}
