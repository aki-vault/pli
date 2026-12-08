import init, {
  generate_identity,
  is_valid_identity,
  encrypt,
  decrypt,
  encrypt_with_passphrase,
  decrypt_with_passphrase,
  passphrase_token,
  token_verifier,
  generate_password,
} from "./pkg/pli_crypto.js";

const $ = (id) => document.getElementById(id);
const PROTECTED = "p.";
const LANGUAGE_COOKIE_MAX_AGE = 60 * 60 * 24 * 365;
const COPIED_FOR_MS = 1600;
const copiedTimers = new Map();
const messages = JSON.parse($("messages").textContent);
const REFUSALS = { 403: "anonymous_closed", 413: "too_long", 429: "too_many_shares" };
const MAX_FILE_BYTES = 500 * 1000 * 1000;
const REVOKE_AFTER_MS = 60 * 1000;
const DUMP_NAME = /\.(sql|dump)(\.(tar|tgz|gz|bz2|xz|zst|zip|7z))*$|dump.*\.(zip|tar|tgz|gz|bz2|xz|zst|7z)$/i;

class Refusal extends Error {}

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
  $("protect-row").hidden = file;
  form.elements.secret.required = !file;
  form.elements.file.required = file;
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

const shareText = async (form, secretKey, publicKey, query) => {
  const plaintext = new TextEncoder().encode(form.elements.secret.value);
  const protect = form.elements.protect.checked;
  const passphrase = form.elements.passphrase.value;
  const ciphertext = protect
    ? encrypt_with_passphrase(publicKey, passphrase, plaintext)
    : encrypt(publicKey, plaintext);
  const headers = protect ? { "Pli-Verifier": token_verifier(passphrase_token(secretKey, passphrase)) } : {};
  const response = await fetch(`/api/secrets?${query}`, { method: "POST", headers, body: ciphertext });
  if (REFUSALS[response.status]) throw new Refusal(messages[REFUSALS[response.status]]);
  if (!response.ok) throw new Error(`HTTP ${response.status}`);
  return response.text();
};

const shareFile = async (form, publicKey, query) => {
  const file = form.elements.file.files[0];
  if (file.size > MAX_FILE_BYTES) throw new Refusal(messages.file_too_large);
  const name = encrypt(publicKey, new TextEncoder().encode(file.name));
  const response = await fetch(`/api/files?${query}`, { method: "POST", body: name });
  if (!response.ok) throw new Error(`HTTP ${response.status}`);
  const { id, upload } = await response.json();
  const ciphertext = encrypt(publicKey, new Uint8Array(await file.arrayBuffer()));
  const stored = await fetch(upload, { method: "PUT", body: ciphertext });
  if (!stored.ok) throw new Error(`HTTP ${stored.status}`);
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
    const label = form.elements.label?.value.trim();
    if (label) query.set("label", label);
    const protect = !file && form.elements.protect.checked;
    const id = file ? await shareFile(form, publicKey, query) : await shareText(form, secretKey, publicKey, query);
    form.hidden = true;
    $("link").value = `${location.origin}/s/${id}#${protect ? PROTECTED : ""}${secretKey}`;
    $("passphrase-reminder").hidden = !protect;
    $("one-time-note").hidden = file;
    $("downloads-note").hidden = !file;
    $("result").hidden = false;
    lockLanguage();
    $("link").select();
  } catch (error) {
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
    const ciphertext = new Uint8Array(await response.arrayBuffer());
    const plaintext = isProtected ? decrypt_with_passphrase(key, passphrase, ciphertext) : decrypt(key, ciphertext);
    $("plaintext").value = new TextDecoder().decode(plaintext);
    history.replaceState(null, "", location.pathname);
    $("error").hidden = true;
    $("reveal").hidden = true;
    $("revealed").hidden = false;
    lockLanguage();
  } catch {
    showError(messages.decrypt_failed);
  }
};

const fromHex = (hex) => Uint8Array.from(hex.match(/../g) ?? [], (pair) => parseInt(pair, 16));

const save = (bytes, name) => {
  const url = URL.createObjectURL(new Blob([bytes], { type: "application/octet-stream" }));
  const link = Object.assign(document.createElement("a"), { href: url, download: name });
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), REVOKE_AFTER_MS);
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
    const response = await fetch(`/api/files/${encodeURIComponent(id)}/download`, { method: "POST" });
    if (response.status === 404) {
      $("reveal").hidden = true;
      showError(messages.file_not_found);
      return;
    }
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    const { url, name, left } = await response.json();
    const stored = await fetch(url);
    if (!stored.ok) throw new Error(`HTTP ${stored.status}`);
    const plaintext = decrypt(key, new Uint8Array(await stored.arrayBuffer()));
    save(plaintext, new TextDecoder().decode(decrypt(key, fromHex(name))));
    $("error").hidden = true;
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
if ($("reveal-button") && linkFragment().isProtected) $("passphrase-field").hidden = false;
