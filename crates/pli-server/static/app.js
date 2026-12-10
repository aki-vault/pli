import init, {
  generate_identity,
  is_valid_identity,
  encrypt,
  encrypt_for,
  decrypt,
  encrypt_with_passphrase,
  decrypt_with_passphrase,
  passphrase_token,
  token_verifier,
  generate_password,
  encrypt_identity,
  decrypt_identity,
  Encryptor,
} from "./pkg/pli_crypto.js";

const $ = (id) => document.getElementById(id);
const PROTECTED = "p.";
const LANGUAGE_COOKIE_MAX_AGE = 60 * 60 * 24 * 365;
const COPIED_FOR_MS = 1600;
const copiedTimers = new Map();
const messages = JSON.parse($("messages").textContent);
const REFUSALS = { 403: "anonymous_closed", 413: "too_long", 429: "too_many_shares", 507: "storage_full" };
const FILE_REFUSALS = { ...REFUSALS, 413: "anonymous_file_too_large" };
const IN_MEMORY_MAX_BYTES = 500 * 1000 * 1000;
const PART_BYTES = 16 * 1024 * 1024;
const RETRY_FIRST_MS = 1000;
const RETRY_MAX_MS = 30 * 1000;
const REQUEST_TIMEOUT_MS = 5 * 60 * 1000;
const WORKER_PING_MS = 10 * 1000;
const WORKER_START_MS = 30 * 1000;
const UPLOAD_HEADER = "Pli-Upload";
const LABEL_HEADER = "Pli-Label";
const WORKER_SCOPE = "/assets/";
const REVOKE_AFTER_MS = 60 * 1000;
const KEY_STORAGE = "pli.key";
const DUMP_NAME = /\.(sql|dump)(\.(tar|tgz|gz|bz2|xz|zst|zip|7z))*$|dump.*\.(zip|tar|tgz|gz|bz2|xz|zst|7z)$/i;

class Refusal extends Error {}
class Retry extends Error {}
class Closed extends Error {}

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

const lockLanguage = () => {
  document.querySelector("header nav").hidden = true;
};

const showError = (message) => {
  $("error").textContent = message;
  $("error").hidden = false;
};

const toggleProtection = (event) => {
  const protect = event.currentTarget.checked;
  $("passphrase-field").hidden = !protect;
  $("passphrase").required = protect;
};

const isFileMode = (form) => form.elements.kind?.value === "file";

const chooseKind = (event) => {
  const form = event.currentTarget;
  const file = isFileMode(form);
  $("text-field").hidden = file;
  $("file-field").hidden = !file;
  form.elements.secret.required = !file;
  form.elements.file.required = file;
  if (!form.elements.protect) return;
  $("protect-row").hidden = file;
  if (file) {
    form.elements.protect.checked = false;
    $("passphrase-field").hidden = true;
    $("passphrase").required = false;
  }
};

const chooseFile = (event) => {
  const file = event.currentTarget.files[0];
  $("dump-warning").hidden = !(file && DUMP_NAME.test(file.name));
};

const labelHeaders = (label) => (label ? { [LABEL_HEADER]: encodeURIComponent(label) } : {});

const shareText = async (form, secretKey, publicKey, query, labelled) => {
  const plaintext = new TextEncoder().encode(form.elements.secret.value);
  const protect = form.elements.protect.checked;
  const passphrase = form.elements.passphrase.value;
  const ciphertext = protect
    ? encrypt_with_passphrase(publicKey, passphrase, plaintext)
    : encrypt(publicKey, plaintext);
  const headers = protect
    ? { ...labelled, "Pli-Verifier": token_verifier(passphrase_token(secretKey, passphrase)) }
    : labelled;
  const response = await fetch(`/api/secrets?${query}`, { method: "POST", headers, body: ciphertext });
  if (REFUSALS[response.status]) throw new Refusal(messages[REFUSALS[response.status]]);
  if (!response.ok) throw new Error(`HTTP ${response.status}`);
  return response.text();
};

const showUploadStatus = (message) => {
  $("upload-status").textContent = message;
  $("upload-status").hidden = false;
};

const request = async (url, init) => {
  const response = await fetch(url, { ...init, signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS) }).catch(() => {
    throw new Retry();
  });
  if (response.status >= 500) throw new Retry();
  return response;
};

const withRetries = async (attempt) => {
  for (let failures = 0; ; failures += 1) {
    try {
      return await attempt();
    } catch (error) {
      if (!(error instanceof Retry)) throw error;
    }
    showUploadStatus(messages.upload_retrying);
    await sleep(Math.min(RETRY_FIRST_MS * 2 ** failures, RETRY_MAX_MS));
  }
};

const sendPart = (base, token, number, body) =>
  withRetries(async () => {
    const signed = await request(`${base}/parts/${number}?size=${body.size ?? body.byteLength}`, { method: "POST", headers: { [UPLOAD_HEADER]: token } });
    if (!signed.ok) throw new Error(`HTTP ${signed.status}`);
    const stored = await request(await signed.text(), { method: "PUT", body });
    if (!stored.ok) throw new Retry();
  });

const sendEncrypted = async (file, recipients, base, token) => {
  const encryptor = new Encryptor(recipients);
  let parts = 0;
  try {
    for (let offset = 0; offset < file.size || parts === 0; offset += PART_BYTES) {
      const plaintext = new Uint8Array(await file.slice(offset, offset + PART_BYTES).arrayBuffer());
      const last = offset + PART_BYTES >= file.size;
      const ciphertext = last ? new Blob([encryptor.push(plaintext), encryptor.finish()]) : encryptor.push(plaintext);
      parts += 1;
      await sendPart(base, token, parts, ciphertext);
      const percent = file.size ? Math.floor((Math.min(offset + PART_BYTES, file.size) / file.size) * 100) : 100;
      showUploadStatus(messages.uploading.replace("{percent}", percent));
    }
  } finally {
    encryptor.free();
  }
  return parts;
};

const encryptWhole = async (file, publicKey) => {
  const encryptor = new Encryptor([publicKey]);
  try {
    return new Blob([encryptor.push(new Uint8Array(await file.arrayBuffer())), encryptor.finish()]);
  } finally {
    encryptor.free();
  }
};

const sendWhole = async (ciphertext, base, token) => {
  await sendPart(base, token, 1, ciphertext);
  showUploadStatus(messages.uploading.replace("{percent}", 100));
  return 1;
};

const completeUpload = async (base, token, parts) => {
  const completed = await withRetries(() =>
    request(`${base}/complete`, { method: "POST", headers: { [UPLOAD_HEADER]: token }, body: String(parts) }),
  );
  if (completed.status === 413) throw new Refusal(messages.file_too_large);
  if (!completed.ok) throw new Error(`HTTP ${completed.status}`);
  $("upload-status").hidden = true;
};

const shareFile = async (form, publicKey, query, labelled) => {
  const file = form.elements.file.files[0];
  const anonymous = "anonymous" in form.dataset;
  if (file.size > Number(form.elements.file.dataset.max)) {
    throw new Refusal(messages[anonymous ? "anonymous_file_too_large" : "file_too_large"]);
  }
  const whole = anonymous ? await encryptWhole(file, publicKey) : null;
  if (whole) query.set("size", whole.size);
  const name = encrypt(publicKey, new TextEncoder().encode(file.name));
  const response = await fetch(`/api/files?${query}`, { method: "POST", headers: labelled, body: name });
  if (FILE_REFUSALS[response.status]) throw new Refusal(messages[FILE_REFUSALS[response.status]]);
  if (!response.ok) throw new Error(`HTTP ${response.status}`);
  const { id, token } = await response.json();
  const base = `/api/files/${id}`;
  showUploadStatus(messages.uploading.replace("{percent}", 0));
  const parts = whole ? await sendWhole(whole, base, token) : await sendEncrypted(file, [publicKey], base, token);
  await completeUpload(base, token, parts);
  return id;
};

const share = async (event) => {
  event.preventDefault();
  const form = event.currentTarget;
  const button = form.querySelector("button[type=submit]");
  const file = isFileMode(form);
  button.disabled = true;
  try {
    await init();
    const [secretKey, publicKey] = generate_identity();
    const query = new URLSearchParams({ expires: form.elements.expires.value });
    const labelled = labelHeaders(form.elements.label?.value.trim());
    const protect = !file && form.elements.protect.checked;
    const id = file
      ? await shareFile(form, publicKey, query, labelled)
      : await shareText(form, secretKey, publicKey, query, labelled);
    form.hidden = true;
    $("link").value = `${location.origin}/s/${id}#${protect ? PROTECTED : ""}${secretKey}`;
    $("passphrase-reminder").hidden = !protect;
    $("one-time-note").hidden = file;
    $("downloads-note").hidden = !file;
    $("result").hidden = false;
    lockLanguage();
    $("link").select();
  } catch (error) {
    if (file) $("upload-status").hidden = true;
    showError(error instanceof Refusal ? error.message : messages[file ? "upload_failed" : "create_failed"]);
    button.disabled = false;
  }
};

const decodedHash = () => {
  try {
    return decodeURIComponent(location.hash.slice(1));
  } catch {
    return "";
  }
};

const linkFragment = () => {
  const fragment = decodedHash();
  const isProtected = fragment.startsWith(PROTECTED);
  return { isProtected, key: isProtected ? fragment.slice(PROTECTED.length) : fragment };
};

const reveal = async () => {
  const { isProtected, key } = linkFragment();
  const id = location.pathname.split("/").pop();
  const button = $("reveal-button");
  button.disabled = true;
  let read = false;
  try {
    await init();
    if (!is_valid_identity(key)) {
      showError(messages.damaged_link);
      return;
    }
    const passphrase = isProtected ? $("passphrase").value : "";
    if (isProtected && !passphrase) {
      showError(messages.enter_passphrase);
      button.disabled = false;
      return;
    }
    const body = isProtected ? passphrase_token(key, passphrase) : undefined;
    const response = await fetch(`/api/secrets/${encodeURIComponent(id)}/reveal`, { method: "POST", body });
    if (response.status === 403 && !isProtected) {
      showError(messages.damaged_link);
      return;
    }
    if (response.status === 403) {
      showError(messages.wrong_passphrase);
      button.disabled = false;
      return;
    }
    if (response.status === 404 || response.status === 410) {
      $("reveal").hidden = true;
      showError(response.status === 410 ? messages.too_many_attempts : messages.not_found);
      return;
    }
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    read = true;
    const ciphertext = new Uint8Array(await response.arrayBuffer());
    const plaintext = isProtected ? decrypt_with_passphrase(key, passphrase, ciphertext) : decrypt(key, ciphertext);
    $("plaintext").value = new TextDecoder().decode(plaintext);
    history.replaceState(null, "", location.pathname);
    $("error").hidden = true;
    $("reveal").hidden = true;
    $("revealed").hidden = false;
    lockLanguage();
  } catch {
    $("reveal").hidden = read;
    showError(read ? messages.unreadable_destroyed : messages.decrypt_failed);
  }
};

const fromHex = (hex) => Uint8Array.from(hex.match(/../g) ?? [], (pair) => parseInt(pair, 16));

const save = (bytes, name) => {
  const url = URL.createObjectURL(new Blob([bytes], { type: "application/octet-stream" }));
  const link = Object.assign(document.createElement("a"), { href: url, download: name });
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), REVOKE_AFTER_MS);
};

const activated = (worker) =>
  new Promise((resolve, reject) => {
    const settle = () => {
      if (worker.state === "activated") resolve();
      if (worker.state === "redundant") reject(new Error("service worker not installed"));
    };
    worker.addEventListener("statechange", settle);
    settle();
  });

const streamingWorker = async () => {
  if (!navigator.serviceWorker) return null;
  try {
    const registration = await navigator.serviceWorker.register("/assets/sw.js", { type: "module", scope: WORKER_SCOPE });
    await registration.update();
    const worker = registration.installing ?? registration.waiting ?? registration.active;
    await activated(worker);
    return worker;
  } catch {
    return null;
  }
};

const streamToDisk = (worker, job) =>
  new Promise((resolve, reject) => {
    const channel = new MessageChannel();
    const frame = Object.assign(document.createElement("iframe"), { hidden: true });
    const ping = setInterval(() => worker.postMessage({ ping: true }), WORKER_PING_MS);
    let unanswered;
    const finish = (outcome) => {
      clearInterval(ping);
      clearTimeout(unanswered);
      setTimeout(() => frame.remove(), REVOKE_AFTER_MS);
      if (outcome === "done") resolve();
      else reject(new Error(outcome));
    };
    channel.port1.onmessage = ({ data }) => {
      if (data === "ready") {
        frame.src = `${WORKER_SCOPE}dl/${job.token}`;
        document.body.append(frame);
        unanswered = setTimeout(() => finish("unanswered"), WORKER_START_MS);
      } else if (data === "started") {
        clearTimeout(unanswered);
      } else {
        finish(data);
      }
    };
    worker.postMessage(job, [channel.port2]);
  });

const decryptInMemory = async (key, url, name) => {
  const stored = await fetch(url);
  if (!stored.ok) throw new Error(`HTTP ${stored.status}`);
  save(decrypt(key, new Uint8Array(await stored.arrayBuffer())), name);
};

const download = async () => {
  const { key } = linkFragment();
  const id = location.pathname.split("/").pop();
  const button = $("download-button");
  button.disabled = true;
  try {
    await init();
    if (!is_valid_identity(key)) {
      showError(messages.damaged_link);
      return;
    }
    const worker = await streamingWorker();
    if (!worker && Number(button.dataset.size) > IN_MEMORY_MAX_BYTES) {
      showError(messages.browser_unsupported);
      return;
    }
    const response = await fetch(`/api/files/${encodeURIComponent(id)}/download`, { method: "POST" });
    if (response.status === 404) {
      $("reveal").hidden = true;
      showError(messages.file_not_found);
      return;
    }
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    const { url, name, left } = await response.json();
    const filename = new TextDecoder().decode(decrypt(key, fromHex(name)));
    $("error").hidden = true;
    if (worker) {
      $("download-status").textContent = messages.downloading;
      $("download-status").hidden = false;
      await streamToDisk(worker, { token: crypto.randomUUID(), url, key, name: filename });
    } else {
      await decryptInMemory(key, url, filename);
    }
    $("download-status").textContent = messages.downloaded.replace("{left}", left);
    $("download-status").hidden = false;
    button.disabled = left === 0;
  } catch {
    showError(messages.download_failed);
    button.disabled = false;
  }
};

const generatePassword = async () => {
  try {
    await init();
    $("secret").value = generate_password(Number($("password-length").value));
    $("error").hidden = true;
  } catch {
    showError(messages.password_failed);
  }
};

const storedKey = () => {
  try {
    return JSON.parse(localStorage.getItem(KEY_STORAGE));
  } catch {
    return null;
  }
};

const showKey = (key = storedKey()) => {
  const registered = $("key").dataset.public;
  const ready = Boolean(registered) && key?.public === registered;
  $("key-ready").hidden = !ready;
  $("key-import").hidden = ready || !registered;
  $("key-create").hidden = ready;
  $("regenerate-warning").hidden = !registered;
  $("regenerate-confirm").required = Boolean(registered);
  if (ready) {
    $("public-key").value = key.public;
    $("backup").value = key.backup;
  }
};

const keepKey = (key) => {
  try {
    localStorage.setItem(KEY_STORAGE, JSON.stringify(key));
  } catch {
    showError(messages.key_not_stored);
    return;
  }
  $("error").hidden = true;
};

const adoptKey = (form, key) => {
  form.reset();
  keepKey(key);
  showKey(key);
};

const KEY_REFUSALS = { 409: "key_conflict" };

const createKey = async (event) => {
  event.preventDefault();
  const form = event.currentTarget;
  const { passphrase, again } = form.elements;
  if (passphrase.value !== again.value) {
    showError(messages.passphrases_differ);
    return;
  }
  const button = form.querySelector("button[type=submit]");
  button.disabled = true;
  try {
    await init();
    const [secret, publicKey] = generate_identity();
    const backup = encrypt_identity(secret, passphrase.value);
    const replace = $("key").dataset.public ? "?replace=true" : "";
    const response = await fetch(`/api/key${replace}`, { method: "PUT", body: publicKey });
    if (!response.ok) {
      showError(messages[KEY_REFUSALS[response.status] ?? "key_failed"]);
      return;
    }
    $("key").dataset.public = publicKey;
    adoptKey(form, { public: publicKey, backup });
  } catch {
    showError(messages.key_failed);
  } finally {
    button.disabled = false;
  }
};

const importKey = async (event) => {
  event.preventDefault();
  const form = event.currentTarget;
  const backup = form.elements.backup.value.trim();
  const button = form.querySelector("button[type=submit]");
  button.disabled = true;
  try {
    await init();
    const [, publicKey] = decrypt_identity(backup, form.elements.passphrase.value);
    if (publicKey !== $("key").dataset.public) {
      showError(messages.import_other_key);
      return;
    }
    adoptKey(form, { public: publicKey, backup });
  } catch {
    showError(messages.import_failed);
  } finally {
    button.disabled = false;
  }
};

const regenerate = () => {
  $("key-ready").hidden = true;
  $("key-create").hidden = false;
};

const createRequest = async (event) => {
  event.preventDefault();
  const form = event.currentTarget;
  const button = form.querySelector("button[type=submit]");
  button.disabled = true;
  try {
    const query = new URLSearchParams({ expires: form.elements.expires.value });
    const headers = labelHeaders(form.elements.label.value.trim());
    const response = await fetch(`/api/requests?${query}`, { method: "POST", headers });
    if (response.status === 409) throw new Refusal(messages.key_missing);
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    form.hidden = true;
    $("link").value = `${location.origin}/d/${await response.text()}`;
    $("request-result").hidden = false;
    $("error").hidden = true;
    $("link").select();
  } catch (error) {
    showError(error instanceof Refusal ? error.message : messages.request_failed);
    button.disabled = false;
  }
};

const dropText = async (form, base, recipients) => {
  const plaintext = new TextEncoder().encode(form.elements.secret.value);
  const response = await fetch(`${base}/drop`, { method: "POST", body: encrypt_for(recipients, plaintext) });
  if (response.status === 404) throw new Closed();
  if (!response.ok) throw new Error(`HTTP ${response.status}`);
};

const dropFile = async (form, base, recipients) => {
  const file = form.elements.file.files[0];
  if (file.size > Number(form.elements.file.dataset.max)) throw new Refusal(messages.file_too_large);
  const name = encrypt_for(recipients, new TextEncoder().encode(file.name));
  const response = await fetch(`${base}/file`, { method: "POST", body: name });
  if (response.status === 404) throw new Closed();
  if (!response.ok) throw new Error(`HTTP ${response.status}`);
  const { token } = await response.json();
  showUploadStatus(messages.uploading.replace("{percent}", 0));
  await completeUpload(base, token, await sendEncrypted(file, recipients, base, token));
};

const sendDrop = async (event) => {
  event.preventDefault();
  const form = event.currentTarget;
  const button = form.querySelector("button[type=submit]");
  const file = isFileMode(form);
  button.disabled = true;
  try {
    await init();
    const recipients = [form.dataset.memberKey, form.dataset.rescueKey];
    const base = `/api/requests/${encodeURIComponent(location.pathname.split("/").pop())}`;
    await (file ? dropFile : dropText)(form, base, recipients);
    form.hidden = true;
    $("error").hidden = true;
    $("dropped").hidden = false;
    lockLanguage();
  } catch (error) {
    if (error instanceof Closed) {
      location.reload();
      return;
    }
    if (file) $("upload-status").hidden = true;
    showError(error instanceof Refusal ? error.message : messages.drop_failed);
    button.disabled = false;
  }
};

let memberSecret = null;
let pendingOpen = null;

const showDrop = async (id) => {
  const response = await fetch(`/api/requests/${encodeURIComponent(id)}/drop`);
  if (!response.ok) throw new Error(`HTTP ${response.status}`);
  const ciphertext = new Uint8Array(await response.arrayBuffer());
  let plaintext;
  try {
    plaintext = decrypt(memberSecret, ciphertext);
  } catch {
    throw new Refusal(messages.drop_unreadable);
  }
  $("plaintext").value = new TextDecoder().decode(plaintext);
  $("error").hidden = true;
  $("drop-reader").hidden = false;
  $("drop-reader").scrollIntoView({ block: "nearest" });
};

const downloadDrop = async (id, size) => {
  const worker = await streamingWorker();
  if (!worker && size > IN_MEMORY_MAX_BYTES) throw new Refusal(messages.browser_unsupported);
  const response = await fetch(`/api/requests/${encodeURIComponent(id)}/file`);
  if (!response.ok) throw new Error(`HTTP ${response.status}`);
  const { url, name } = await response.json();
  let filename;
  try {
    filename = new TextDecoder().decode(decrypt(memberSecret, fromHex(name)));
  } catch {
    throw new Refusal(messages.drop_unreadable);
  }
  $("error").hidden = true;
  $("download-status").textContent = messages.downloading;
  $("download-status").hidden = false;
  try {
    if (worker) await streamToDisk(worker, { token: crypto.randomUUID(), url, key: memberSecret, name: filename });
    else await decryptInMemory(memberSecret, url, filename);
  } catch {
    throw new Refusal(messages.download_failed);
  } finally {
    $("download-status").hidden = true;
  }
};

const readDrop = async (event) => {
  const { read: id, size } = event.currentTarget.dataset;
  if (!storedKey()) {
    showError(messages.no_local_key);
    return;
  }
  $("drop-reader").hidden = true;
  const open = () => (size === undefined ? showDrop(id) : downloadDrop(id, Number(size)));
  if (!memberSecret) {
    pendingOpen = open;
    $("unlock").hidden = false;
    $("unlock-passphrase").focus();
    return;
  }
  try {
    await open();
  } catch (error) {
    showError(error instanceof Refusal ? error.message : messages.read_failed);
  }
};

const unlock = async (event) => {
  event.preventDefault();
  const form = event.currentTarget;
  const button = form.querySelector("button[type=submit]");
  button.disabled = true;
  try {
    await init();
    try {
      [memberSecret] = decrypt_identity(storedKey().backup, form.elements.passphrase.value);
    } catch {
      throw new Refusal(messages.import_failed);
    }
    form.reset();
    form.hidden = true;
    await pendingOpen();
  } catch (error) {
    showError(error instanceof Refusal ? error.message : messages.read_failed);
  } finally {
    button.disabled = false;
  }
};

const deleteRequest = async (event) => {
  const button = event.currentTarget;
  if (!("armed" in button.dataset)) {
    button.dataset.armed = "";
    button.textContent = messages.confirm_delete;
    return;
  }
  const response = await fetch(`/api/requests/${encodeURIComponent(button.dataset.delete)}`, { method: "DELETE" }).catch(() => null);
  if (response?.ok || response?.status === 404) {
    location.reload();
    return;
  }
  showError(messages.delete_failed);
};

const DELETE_RESULTS = { 204: "deleted", 404: "delete_missing" };

const deleteShare = async (event) => {
  event.preventDefault();
  const id = event.currentTarget.elements.id.value.trim().split("#")[0].split("/").pop();
  const response = await fetch(`/api/secrets/${encodeURIComponent(id)}`, { method: "DELETE" }).catch(() => null);
  $("delete-result").textContent = messages[DELETE_RESULTS[response?.status] ?? "delete_failed"];
  $("delete-result").hidden = false;
};

const copy = async (event) => {
  const button = event.currentTarget;
  const field = $(button.dataset.copy);
  try {
    await navigator.clipboard.writeText(field.value);
  } catch {
    field.select();
    return;
  }
  button.dataset.copied = "";
  clearTimeout(copiedTimers.get(button));
  copiedTimers.set(button, setTimeout(() => delete button.dataset.copied, COPIED_FOR_MS));
};

const chooseLanguage = (event) => {
  const { language } = event.currentTarget.dataset;
  document.cookie = `lang=${language}; path=/; max-age=${LANGUAGE_COOKIE_MAX_AGE}; samesite=strict`;
  location.reload();
};

$("share")?.addEventListener("submit", share);
$("share")?.addEventListener("change", (event) => event.target.name === "kind" && chooseKind(event));
$("file")?.addEventListener("change", chooseFile);
$("download-button")?.addEventListener("click", download);
$("delete")?.addEventListener("submit", deleteShare);
$("generate")?.addEventListener("click", generatePassword);
document.querySelectorAll("[data-copy]").forEach((button) => button.addEventListener("click", copy));
document.querySelectorAll("[data-language]").forEach((button) => button.addEventListener("click", chooseLanguage));
$("protect")?.addEventListener("change", toggleProtection);
$("reveal-button")?.addEventListener("click", reveal);
$("key-create")?.addEventListener("submit", createKey);
$("key-import")?.addEventListener("submit", importKey);
$("regenerate")?.addEventListener("click", regenerate);
$("request")?.addEventListener("submit", createRequest);
$("drop")?.addEventListener("submit", sendDrop);
$("drop")?.addEventListener("change", (event) => event.target.name === "kind" && chooseKind(event));
$("unlock")?.addEventListener("submit", unlock);
document.querySelectorAll("[data-read]").forEach((button) => button.addEventListener("click", readDrop));
document.querySelectorAll("[data-delete]").forEach((button) => button.addEventListener("click", deleteRequest));
if ($("key")) showKey();
if ($("reveal-button") && linkFragment().isProtected) $("passphrase-field").hidden = false;
