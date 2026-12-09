use crate::report::report;
use crate::store::Notice;
use crate::utc;
use lettre::message::header::{ContentTransferEncoding, ContentType};
use lettre::message::{Body, Mailbox};
use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};
use std::error::Error;

#[derive(Clone)]
pub struct Mailer {
    transport: AsyncSmtpTransport<Tokio1Executor>,
    from: Mailbox,
}

#[derive(Clone, Copy)]
pub(crate) enum Receipt {
    Read,
    Expired,
    Destroyed,
    Received,
}

impl Mailer {
    pub fn new(url: &str, from: &str) -> Result<Self, Box<dyn Error>> {
        Ok(Mailer {
            transport: AsyncSmtpTransport::<Tokio1Executor>::from_url(url)?.build(),
            from: from.parse()?,
        })
    }

    pub(crate) async fn send(&self, notice: &Notice, receipt: Receipt) {
        if let Err(e) = self.try_send(notice, receipt).await {
            report("receipt mail failed", e);
        }
    }

    async fn try_send(
        &self,
        notice: &Notice,
        receipt: Receipt,
    ) -> Result<(), Box<dyn Error + Send + Sync>> {
        let t = notice.language.messages();
        let (subject, body) = match receipt {
            Receipt::Read => (t.mail_read_subject, t.mail_read_body),
            Receipt::Expired => (t.mail_expired_subject, t.mail_expired_body),
            Receipt::Destroyed => (t.mail_destroyed_subject, t.mail_destroyed_body),
            Receipt::Received => (t.mail_received_subject, t.mail_received_body),
        };
        let fill = |text: &str| {
            text.replace("{created}", &utc(notice.created_at))
                .replace("{at}", &utc(notice.at))
                .replace("{name}", &notice.name)
        };
        let body = Body::new_with_encoding(fill(body), ContentTransferEncoding::QuotedPrintable)
            .map_err(|_| "receipt body cannot be encoded")?;
        let message = Message::builder()
            .from(self.from.clone())
            .to(notice.email.parse()?)
            .subject(fill(subject))
            .header(ContentType::TEXT_PLAIN)
            .body(body)?;
        self.transport.send(message).await?;
        Ok(())
    }
}
