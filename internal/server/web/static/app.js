// IdPify browser helpers: WebAuthn ceremonies, copy buttons, the
// confirmation dialog for destructive actions, the theme button and
// auto-submitting forms. No dependencies.
(function () {
  "use strict";

  const b64u = {
    encode(buf) {
      const bytes = new Uint8Array(buf);
      let s = "";
      for (const b of bytes) s += String.fromCharCode(b);
      return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
    },
    decode(str) {
      str = str.replace(/-/g, "+").replace(/_/g, "/");
      while (str.length % 4) str += "=";
      const bin = atob(str);
      const out = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
      return out.buffer;
    },
  };

  const csrf = () => (document.querySelector('meta[name="csrf-token"]') || {}).content || "";

  async function post(url, body) {
    const res = await fetch(url, {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf() },
      body: JSON.stringify(body || {}),
    });
    let data = {};
    try { data = await res.json(); } catch (_) { /* not JSON */ }
    // A refusal that names a local page to go first (the step-up before a
    // change to a second factor) is followed rather than shown.
    if (res.status === 403 && typeof data.redirect === "string" && /^\/(?![/\\])/.test(data.redirect)) {
      location.assign(data.redirect);
      return new Promise(() => {});
    }
    if (!res.ok) throw new Error(data.error || "Request failed (" + res.status + ")");
    return data;
  }

  function creationOptions(o) {
    o.challenge = b64u.decode(o.challenge);
    o.user.id = b64u.decode(o.user.id);
    o.excludeCredentials = (o.excludeCredentials || []).map((c) => ({ ...c, id: b64u.decode(c.id) }));
    return o;
  }

  function requestOptions(o) {
    o.challenge = b64u.decode(o.challenge);
    o.allowCredentials = (o.allowCredentials || []).map((c) => ({ ...c, id: b64u.decode(c.id) }));
    return o;
  }

  function serializeAttestation(cred) {
    return {
      id: cred.id,
      rawId: b64u.encode(cred.rawId),
      type: cred.type,
      response: {
        clientDataJSON: b64u.encode(cred.response.clientDataJSON),
        attestationObject: b64u.encode(cred.response.attestationObject),
        transports: cred.response.getTransports ? cred.response.getTransports() : [],
      },
    };
  }

  function serializeAssertion(cred) {
    return {
      id: cred.id,
      rawId: b64u.encode(cred.rawId),
      type: cred.type,
      response: {
        clientDataJSON: b64u.encode(cred.response.clientDataJSON),
        authenticatorData: b64u.encode(cred.response.authenticatorData),
        signature: b64u.encode(cred.response.signature),
        userHandle: cred.response.userHandle ? b64u.encode(cred.response.userHandle) : "",
      },
    };
  }

  function showError(btn, err) {
    const box = btn.parentElement.querySelector(".js-error") || document.querySelector(".js-error");
    let msg = err && err.message ? err.message : String(err);
    if (err && err.name === "NotAllowedError") msg = "The passkey request was cancelled or timed out.";
    if (err && err.name === "InvalidStateError") msg = "This authenticator is already registered.";
    if (err && err.name === "SecurityError") msg = "The browser refused the request. Check that webauthn.rp_id matches this site's hostname and that you're on https or localhost.";
    if (!box) { console.error(msg); return; }
    (box.querySelector(".js-error-text") || box).textContent = msg;
    box.hidden = false;
  }

  function supported(btn) {
    if (window.PublicKeyCredential && navigator.credentials) return true;
    showError(btn, new Error("This browser doesn't support passkeys, or the page isn't in a secure context (https or localhost)."));
    return false;
  }

  async function run(btn, fn) {
    if (!supported(btn)) return;
    btn.disabled = true;
    try { await fn(); } catch (e) { showError(btn, e); } finally { btn.disabled = false; }
  }

  // Sign in with a passkey (first factor or second factor).
  document.querySelectorAll("[data-passkey-login]").forEach((btn) =>
    btn.addEventListener("click", () => run(btn, async () => {
      const flow = btn.dataset.flow;
      const opts = await post("/login/passkey/begin", { flow });
      const cred = await navigator.credentials.get({ publicKey: requestOptions(opts) });
      const res = await post("/login/passkey/finish", { flow, credential: serializeAssertion(cred) });
      location.assign(res.redirect);
    })));

  // Create a passkey during a login that requires MFA.
  document.querySelectorAll("[data-passkey-enroll]").forEach((btn) =>
    btn.addEventListener("click", () => run(btn, async () => {
      const flow = btn.dataset.flow;
      const opts = await post("/login/enroll/passkey/begin", { flow });
      const cred = await navigator.credentials.create({ publicKey: creationOptions(opts) });
      const res = await post("/login/enroll/passkey/finish", { flow, credential: serializeAttestation(cred) });
      location.assign(res.redirect);
    })));

  // Add a passkey from the account page.
  document.querySelectorAll("[data-passkey-register]").forEach((btn) =>
    btn.addEventListener("click", () => run(btn, async () => {
      const opts = await post("/account/passkeys/begin");
      const cred = await navigator.credentials.create({ publicKey: creationOptions(opts) });
      const nameInput = document.getElementById("passkey-name");
      const body = { credential: { ...serializeAttestation(cred), name: nameInput ? nameInput.value.trim() : "" } };
      const res = await post("/account/passkeys/finish", body);
      location.assign(res.redirect);
    })));

  // Copy buttons.
  document.querySelectorAll("[data-copy]").forEach((btn) =>
    btn.addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText(btn.dataset.copy);
        // The label is the button's last node; an icon may come before it.
        const label = btn.lastChild;
        const t = label.textContent;
        label.textContent = "Copied";
        setTimeout(() => (label.textContent = t), 1200);
      } catch (_) { /* clipboard unavailable */ }
    }));

  // Destructive forms ask first, in the design system's modal: the title is
  // the question, the text is the consequence, and the danger button names
  // the action. The modal's markup is in the layout; without it (or without
  // JavaScript) the form submits directly.
  const overlay = document.querySelector("[data-modal]");
  if (overlay) {
    const title = overlay.querySelector(".ma-modal-title");
    const desc = overlay.querySelector(".ma-modal-desc");
    const confirmBtn = overlay.querySelector("[data-modal-confirm]");
    const cancelBtn = overlay.querySelector("[data-modal-cancel]");
    let pending = null; // the form waiting for an answer
    let pendingAction = null; // the formaction of the button that asked, if any
    let opener = null; // where focus returns to

    const close = () => {
      overlay.hidden = true;
      pending = null;
      pendingAction = null;
      if (opener && opener.focus) opener.focus();
      opener = null;
    };

    // The question is on the form, or on the submit button that was used
    // (a form with two actions, only one of them destructive).
    document.querySelectorAll("form[data-confirm], form:has(button[data-confirm])").forEach((f) =>
      f.addEventListener("submit", (e) => {
        const src = e.submitter && e.submitter.dataset.confirm ? e.submitter : f.dataset.confirm ? f : null;
        if (!src) return;
        e.preventDefault();
        pending = f;
        pendingAction = e.submitter && e.submitter.hasAttribute("formaction") ? e.submitter.formAction : null;
        opener = e.submitter || document.activeElement;
        title.textContent = src.dataset.confirm;
        desc.textContent = src.dataset.confirmText || "";
        confirmBtn.textContent = src.dataset.confirmAction || "Continue";
        confirmBtn.className = "ma-btn ma-btn--danger";
        overlay.hidden = false;
        cancelBtn.focus();
      }));

    confirmBtn.addEventListener("click", () => {
      const f = pending;
      if (!f) return;
      confirmBtn.disabled = true;
      if (pendingAction) f.action = pendingAction;
      // submit() does not fire the submit event, so this does not ask again.
      f.submit();
    });
    overlay.querySelectorAll("[data-modal-close]").forEach((b) => b.addEventListener("click", close));
    overlay.addEventListener("click", (e) => { if (e.target === overlay) close(); });
    document.addEventListener("keydown", (e) => {
      if (overlay.hidden) return;
      if (e.key === "Escape") { close(); return; }
      // Keep keyboard focus inside the dialog.
      if (e.key === "Tab") {
        const items = overlay.querySelectorAll("button:not([disabled])");
        const first = items[0], last = items[items.length - 1];
        if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last.focus(); }
        else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
      }
    });
  }

  // Theme button: flip between light and dark and remember the choice.
  // theme.js applies it on the next page before anything is drawn.
  document.querySelectorAll("[data-theme-toggle]").forEach((btn) =>
    btn.addEventListener("click", () => {
      const root = document.documentElement;
      const next = root.getAttribute("data-theme") === "dark" ? "light" : "dark";
      root.setAttribute("data-theme", next);
      try { localStorage.setItem("idpify-theme", next); } catch (_) { /* storage unavailable */ }
    }));

  // Front-channel logout: go on once every frame has loaded (or failed),
  // or after 5 seconds, to the Continue link the server put on the page.
  const onward = document.querySelector("a[data-logout-continue]");
  if (onward) {
    const frames = document.querySelectorAll("iframe[data-frontchannel]");
    let left = frames.length;
    let gone = false;
    const go = () => {
      if (gone) return;
      gone = true;
      location.assign(onward.href);
    };
    const loaded = () => { if (--left <= 0) go(); };
    frames.forEach((f) => {
      f.addEventListener("load", loaded, { once: true });
      f.addEventListener("error", loaded, { once: true });
    });
    if (left === 0) go();
    setTimeout(go, 5000);
  }

  // On a phone the navigation is one row that scrolls sideways: centre the
  // current page's item in it, without scrolling the page.
  const navRow = document.querySelector(".ma-sidebar-nav");
  const here = navRow && navRow.querySelector('[aria-current="page"]');
  if (here && navRow.scrollWidth > navRow.clientWidth) {
    const row = navRow.getBoundingClientRect();
    const item = here.getBoundingClientRect();
    navRow.scrollLeft += item.left - row.left - (row.width - item.width) / 2;
  }

  // OIDC response_mode=web_message (Auth0 profile): post the response to
  // the window that opened this popup, else the page that framed it, at
  // exactly the redirect URI's origin. The browser drops the message if
  // that window is on another origin.
  const wm = document.querySelector("form[data-web-message]");
  if (wm) {
    const origin = wm.dataset.targetOrigin;
    const response = {};
    for (const input of wm.querySelectorAll("input[type=hidden]")) response[input.name] = String(input.value);
    let target = null;
    if (window.opener && !window.opener.closed) target = window.opener;
    else if (window.parent && window.parent !== window) target = window.parent;
    if (target && origin && !target.closed) target.postMessage({ type: "authorization_response", response }, origin);
  }

  // OIDC form_post / SAML HTTP-POST auto-submit.
  // On a narrow screen the navigation is a row that scrolls sideways:
  // keep the current page's item in view.
  const current = document.querySelector(".ma-sidebar-nav [aria-current]");
  if (current) current.scrollIntoView({ block: "nearest", inline: "nearest" });

  // The outage form shows only the selected mode's settings. Without
  // JavaScript every field is shown, and the server reads the mode's own.
  document.querySelectorAll("select[data-outage-mode]").forEach((sel) => {
    const show = () =>
      sel.form.querySelectorAll("[data-outage-for]").forEach((el) => {
        el.hidden = el.dataset.outageFor !== sel.value;
      });
    sel.addEventListener("change", show);
    show();
  });

  const auto = document.querySelector("form[data-autosubmit]");
  if (auto) auto.submit();
})();
