// Browser-side WebAuthn helpers for registration and login.
//
// webauthn-rs emits/consumes base64url for every binary field, so we convert
// between base64url strings and ArrayBuffers around navigator.credentials.

function b64urlToBuf(s) {
  s = s.replace(/-/g, "+").replace(/_/g, "/");
  const pad = s.length % 4 ? "=".repeat(4 - (s.length % 4)) : "";
  const bin = atob(s + pad);
  const buf = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) buf[i] = bin.charCodeAt(i);
  return buf.buffer;
}

function bufToB64url(buf) {
  const bytes = new Uint8Array(buf);
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

// Convert the JSON `publicKey` options from the server into the binary form
// navigator.credentials expects.
function decodeCreationOptions(opts) {
  opts.challenge = b64urlToBuf(opts.challenge);
  opts.user.id = b64urlToBuf(opts.user.id);
  if (opts.excludeCredentials) {
    opts.excludeCredentials = opts.excludeCredentials.map((c) => ({
      ...c,
      id: b64urlToBuf(c.id),
    }));
  }
  return opts;
}

function decodeRequestOptions(opts) {
  opts.challenge = b64urlToBuf(opts.challenge);
  if (opts.allowCredentials) {
    opts.allowCredentials = opts.allowCredentials.map((c) => ({
      ...c,
      id: b64urlToBuf(c.id),
    }));
  }
  return opts;
}

function encodeAttestation(cred) {
  return {
    id: cred.id,
    rawId: bufToB64url(cred.rawId),
    type: cred.type,
    response: {
      clientDataJSON: bufToB64url(cred.response.clientDataJSON),
      attestationObject: bufToB64url(cred.response.attestationObject),
    },
    // webauthn-rs tolerates an empty extensions object.
    extensions: cred.getClientExtensionResults ? cred.getClientExtensionResults() : {},
  };
}

function encodeAssertion(cred) {
  return {
    id: cred.id,
    rawId: bufToB64url(cred.rawId),
    type: cred.type,
    response: {
      clientDataJSON: bufToB64url(cred.response.clientDataJSON),
      authenticatorData: bufToB64url(cred.response.authenticatorData),
      signature: bufToB64url(cred.response.signature),
      userHandle: cred.response.userHandle ? bufToB64url(cred.response.userHandle) : null,
    },
    extensions: cred.getClientExtensionResults ? cred.getClientExtensionResults() : {},
  };
}

async function postJson(url, body) {
  const res = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
    credentials: "same-origin",
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || `request failed (${res.status})`);
  return data;
}

async function doRegister(handle, displayName, inviteCode) {
  const challenge = await postJson("/auth/register/start", {
    handle,
    display_name: displayName,
    invite_code: inviteCode,
  });
  const publicKey = decodeCreationOptions(challenge.publicKey);
  const cred = await navigator.credentials.create({ publicKey });
  const result = await postJson("/auth/register/finish", encodeAttestation(cred));
  window.location.href = result.redirect || "/";
}

async function doLogin(handle) {
  const challenge = await postJson("/auth/login/start", { handle });
  const publicKey = decodeRequestOptions(challenge.publicKey);
  const cred = await navigator.credentials.get({ publicKey });
  const result = await postJson("/auth/login/finish", encodeAssertion(cred));
  window.location.href = result.redirect || "/";
}

// Sign in without a handle: the challenge names no credentials, so the browser
// offers whatever discoverable passkeys it holds for this site and the chosen
// one tells the server which account it belongs to.
//
// `mediation: "conditional"` keeps the request pending in the background and
// surfaces the passkeys in the handle field's autofill menu instead of a modal;
// the default mediation opens the browser's picker immediately.
async function doDiscoverableLogin(mediation, signal) {
  const challenge = await postJson("/auth/login/discoverable/start", {});
  const publicKey = decodeRequestOptions(challenge.publicKey);
  const cred = await navigator.credentials.get({ publicKey, mediation, signal });
  // An aborted conditional request resolves with null in some browsers.
  if (!cred) return;
  const result = await postJson("/auth/login/finish", encodeAssertion(cred));
  window.location.href = result.redirect || "/";
}

// The in-flight conditional request, so submitting the form can abort it (only
// one credential request may be outstanding at a time).
let conditionalAbort = null;

function abortConditionalLogin() {
  if (conditionalAbort) {
    conditionalAbort.abort();
    conditionalAbort = null;
  }
}

// Arm autofill-driven sign-in on page load, where the browser supports it. The
// request sits pending until the user picks a passkey, so most sign-ins need no
// handle typed at all.
async function armConditionalLogin() {
  if (!window.PublicKeyCredential || !PublicKeyCredential.isConditionalMediationAvailable) return;
  try {
    if (!(await PublicKeyCredential.isConditionalMediationAvailable())) return;
  } catch (e) {
    return;
  }
  abortConditionalLogin();
  conditionalAbort = new AbortController();
  const signal = conditionalAbort.signal;
  let cred;
  try {
    const challenge = await postJson("/auth/login/discoverable/start", {});
    const publicKey = decodeRequestOptions(challenge.publicKey);
    cred = await navigator.credentials.get({ publicKey, mediation: "conditional", signal });
  } catch (e) {
    // Aborts and cancellations are routine, and a failed start still leaves the
    // handle flow available, so nothing is reported here.
    return;
  }
  if (!cred) return;
  conditionalAbort = null;
  // Past this point the user picked a passkey, so failures are worth showing.
  try {
    const result = await postJson("/auth/login/finish", encodeAssertion(cred));
    window.location.href = result.redirect || "/";
  } catch (e) {
    const err = document.getElementById("login-error");
    if (err) err.textContent = e.message;
    // That ceremony is spent (the server-side state expires after a few
    // minutes); re-arm so a second pick works.
    armConditionalLogin();
  }
}

// Enroll an additional passkey onto the signed-in account.
async function doAddPasskey() {
  const challenge = await postJson("/account/passkeys/add/start", {});
  const publicKey = decodeCreationOptions(challenge.publicKey);
  const cred = await navigator.credentials.create({ publicKey });
  await postJson("/auth/register/finish", encodeAttestation(cred));
  window.location.href = "/account";
}

// Bind a new passkey to an existing account using an admin recovery code.
async function doRecover(handle, code) {
  const challenge = await postJson("/auth/recover/start", { handle, code });
  const publicKey = decodeCreationOptions(challenge.publicKey);
  const cred = await navigator.credentials.create({ publicKey });
  const result = await postJson("/auth/register/finish", encodeAttestation(cred));
  window.location.href = result.redirect || "/";
}

function wire() {
  const reg = document.getElementById("register-form");
  if (reg) {
    reg.addEventListener("submit", async (e) => {
      e.preventDefault();
      const err = document.getElementById("register-error");
      err.textContent = "";
      try {
        const inviteEl = document.getElementById("reg-invite");
        await doRegister(
          document.getElementById("reg-handle").value.trim(),
          document.getElementById("reg-display").value.trim(),
          inviteEl ? inviteEl.value.trim() : ""
        );
      } catch (e) {
        err.textContent = e.message;
      }
    });
  }
  const login = document.getElementById("login-form");
  if (login) {
    armConditionalLogin();
    login.addEventListener("submit", async (e) => {
      e.preventDefault();
      const err = document.getElementById("login-error");
      err.textContent = "";
      // Only one credential request may be in flight, so the pending autofill
      // one has to go before this explicit attempt starts.
      abortConditionalLogin();
      try {
        const handle = document.getElementById("login-handle").value.trim();
        // No handle typed: let the browser's own picker choose the passkey.
        if (handle) await doLogin(handle);
        else await doDiscoverableLogin();
      } catch (e) {
        err.textContent = e.message;
        armConditionalLogin();
      }
    });
  }
  const addBtn = document.getElementById("add-passkey-btn");
  if (addBtn) {
    addBtn.addEventListener("click", async () => {
      const err = document.getElementById("add-passkey-error");
      err.textContent = "";
      try {
        await doAddPasskey();
      } catch (e) {
        err.textContent = e.message;
      }
    });
  }
  const recover = document.getElementById("recover-form");
  if (recover) {
    recover.addEventListener("submit", async (e) => {
      e.preventDefault();
      const err = document.getElementById("recover-error");
      err.textContent = "";
      try {
        await doRecover(
          document.getElementById("recover-handle").value.trim(),
          document.getElementById("recover-code").value.trim()
        );
      } catch (e) {
        err.textContent = e.message;
      }
    });
  }
  // Add-server form: show stdio vs http fields based on the transport select.
  const transport = document.getElementById("transport-select");
  if (transport) {
    const sync = () => {
      const isHttp = transport.value === "http";
      document.querySelectorAll(".stdio-only").forEach((el) => el.classList.toggle("hidden", isHttp));
      document.querySelectorAll(".http-only").forEach((el) => el.classList.toggle("hidden", !isHttp));
    };
    transport.addEventListener("change", sync);
    sync();
  }
  // Server form, http only: choose how the hub authenticates. The radios show
  // the settings that go with each choice; "Detect authentication" asks the hub
  // what the URL advertises and preselects the matching radio — unless the
  // user has already picked one, which always stands.
  const authRadios = document.querySelectorAll('input[name="auth_mode"]');
  if (authRadios.length) {
    const form = authRadios[0].form;
    const urlInput = document.getElementById("remote-url");
    const detectBtn = document.getElementById("detect-auth");
    const result = document.getElementById("detect-result");
    let userChose = false;
    let lastDetected = "";
    const syncAuth = () => {
      const mode = (form.querySelector('input[name="auth_mode"]:checked') || {}).value;
      form.querySelectorAll(".auth-oauth").forEach((el) => el.classList.toggle("hidden", mode !== "oauth"));
      form.querySelectorAll(".auth-manual").forEach((el) => el.classList.toggle("hidden", mode !== "manual"));
    };
    authRadios.forEach((r) =>
      r.addEventListener("change", () => {
        userChose = true;
        syncAuth();
      })
    );
    syncAuth();
    const detect = async (explicit) => {
      const url = urlInput.value.trim();
      if (!url || (!explicit && url === lastDetected)) return;
      lastDetected = url;
      result.textContent = "Checking…";
      detectBtn.disabled = true;
      try {
        const csrf = form.querySelector('input[name="csrf"]');
        const resp = await fetch("/servers/detect-auth", {
          method: "POST",
          headers: { "Content-Type": "application/x-www-form-urlencoded" },
          body: new URLSearchParams({ csrf: csrf ? csrf.value : "", url }),
        });
        const data = await resp.json();
        if (!resp.ok) throw new Error(data.error || "detection failed");
        // A slow answer for a URL the user has since changed is stale.
        if (urlInput.value.trim() !== url) return;
        result.textContent = data.summary;
        if (!userChose || explicit) {
          const pick = form.querySelector(`input[name="auth_mode"][value="${data.recommended}"]`);
          if (pick) pick.checked = true;
          syncAuth();
        }
      } catch (e) {
        result.textContent = e.message;
      } finally {
        detectBtn.disabled = false;
      }
    };
    if (urlInput && detectBtn) {
      detectBtn.addEventListener("click", () => detect(true));
      // On the add form, check as soon as a URL has been entered. The edit
      // form keeps its saved choice until Detect is clicked.
      if (document.getElementById("transport-select")) {
        urlInput.addEventListener("change", () => detect(false));
      }
    }
  }
  // Confirm-before-submit for forms marked with data-confirm (replaces the
  // inline onsubmit handlers that a strict CSP would block).
  document.querySelectorAll("form[data-confirm]").forEach((f) => {
    f.addEventListener("submit", (e) => {
      if (!window.confirm(f.getAttribute("data-confirm"))) e.preventDefault();
    });
  });
  // Copy-to-clipboard buttons ([data-copy], emitted by web.rs's copy_btn).
  // navigator.clipboard needs a secure context; the hidden-textarea path
  // covers plain-http origins. Feedback (the checkmark) only on success.
  document.querySelectorAll("button[data-copy]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const text = btn.getAttribute("data-copy");
      try {
        if (navigator.clipboard && window.isSecureContext) {
          await navigator.clipboard.writeText(text);
        } else {
          const ta = document.createElement("textarea");
          ta.value = text;
          ta.style.position = "fixed";
          ta.style.opacity = "0";
          document.body.appendChild(ta);
          ta.select();
          const ok = document.execCommand("copy");
          ta.remove();
          if (!ok) return;
        }
      } catch (e) {
        return;
      }
      btn.classList.add("copied");
      setTimeout(() => btn.classList.remove("copied"), 1500);
    });
  });
}

document.addEventListener("DOMContentLoaded", wire);
