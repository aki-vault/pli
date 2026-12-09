import init, { decrypt_stream } from "./pkg/pli_crypto.js";

const DOWNLOAD_PATH = "/assets/dl/";
const MAX_BYTES_PER_SECOND = 100 * 1000 * 1000;
const ready = init();
const jobs = new Map();

self.addEventListener("message", (event) => {
  if (event.data.ping) return;
  const job = { ...event.data, port: event.ports[0] };
  jobs.set(job.token, job);
  job.port.postMessage("ready");
});

self.addEventListener("fetch", (event) => {
  const { pathname } = new URL(event.request.url);
  if (!pathname.startsWith(DOWNLOAD_PATH)) return;
  const token = pathname.slice(DOWNLOAD_PATH.length);
  const job = jobs.get(token);
  jobs.delete(token);
  if (!job) {
    event.respondWith(new Response(null, { status: 404 }));
    return;
  }
  job.port.postMessage("started");
  const finished = Promise.withResolvers();
  event.respondWith(serve(job, finished.resolve));
  event.waitUntil(finished.promise);
});

const asciiName = (name) => name.replace(/[^\x20-\x7e]|["\\]/g, "_");
const encodedName = (name) =>
  encodeURIComponent(name).replace(/['()*]/g, (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`);
const attachment = (name) => `attachment; filename="${asciiName(name)}"; filename*=UTF-8''${encodedName(name)}`;

const pace = async (sent, started) => {
  const ahead = sent / MAX_BYTES_PER_SECOND - (performance.now() - started) / 1000;
  if (ahead > 0) await new Promise((resolve) => setTimeout(resolve, ahead * 1000));
};

async function serve(job, finish) {
  const end = (outcome) => {
    job.port.postMessage(outcome);
    finish();
  };
  try {
    await ready;
    const stored = await fetch(job.url);
    if (!stored.ok) throw new Error(`HTTP ${stored.status}`);
    const reader = (await decrypt_stream(job.key, stored.body)).getReader();
    const started = performance.now();
    let sent = 0;
    const body = new ReadableStream({
      async pull(controller) {
        try {
          const { done, value } = await reader.read();
          if (done) {
            controller.close();
            end("done");
            return;
          }
          sent += value.byteLength;
          await pace(sent, started);
          controller.enqueue(value);
        } catch (error) {
          controller.error(error);
          end("failed");
        }
      },
      cancel() {
        reader.cancel();
        end("cancelled");
      },
    });
    return new Response(body, {
      headers: { "content-type": "application/octet-stream", "content-disposition": attachment(job.name) },
    });
  } catch {
    end("failed");
    return new Response(null, { status: 502 });
  }
}
