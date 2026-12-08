use sentry::protocol::Event;
use sentry::{ClientOptions, Level};
use std::fmt::Display;

const SHORTEST_SECRET_HEX: usize = crate::ID_BYTES * 2;
const REDACTED: &str = "[redacted]";

fn scrub(text: &str) -> String {
    let mut scrubbed = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(start) = rest.find(|c: char| c.is_ascii_hexdigit()) {
        let end = rest[start..]
            .find(|c: char| !c.is_ascii_hexdigit())
            .map_or(rest.len(), |length| start + length);
        let run = &rest[start..end];
        scrubbed.push_str(&rest[..start]);
        scrubbed.push_str(if run.len() >= SHORTEST_SECRET_HEX {
            REDACTED
        } else {
            run
        });
        rest = &rest[end..];
    }
    scrubbed.push_str(rest);
    scrubbed
}

fn scrub_event(mut event: Event<'static>) -> Option<Event<'static>> {
    event.message = event.message.as_deref().map(scrub);
    if let Some(entry) = event.logentry.as_mut() {
        entry.message = scrub(&entry.message);
    }
    for exception in event.exception.values.iter_mut() {
        exception.value = exception.value.as_deref().map(scrub);
    }
    Some(event)
}

pub fn sentry_options() -> ClientOptions {
    let mut options = ClientOptions::new().before_send(scrub_event);
    options.release = sentry::release_name!();
    options
}

pub fn report(context: &str, error: impl Display) {
    let message = scrub(&format!("{context}: {error}"));
    eprintln!("{message}");
    sentry::capture_message(&message, Level::Error);
}
