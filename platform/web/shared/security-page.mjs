// "Security" page of the portal and the administrator dashboard: authenticator (TOTP) enrollment, verification, recovery codes shown once, recovery-code sign-in.
// The QR image is drawn locally with the vendored MIT encoder (shared/vendor/qrcodegen); the
// otpauth link and the manual key work in Google Authenticator and every RFC 6238 app.
import { h, replaceChildren } from "/shared/dom.mjs";
import { toast, toastError, badge, copyText } from "/shared/ui.mjs";
import { describeError } from "/shared/api.mjs";
import { renderQrSvg } from "/shared/qr.mjs";
import { groupSecret, normalizeTotp, normalizeRecovery, isOtpauthUri, mfaStage } from "./mfa-logic.mjs";

// onDone: called when this session has passed the second step. embedded: without the page heading. status: a fresh answer
// of GET /me/mfa, when the caller has it.
export async function securityPage(api, { onDone, embedded = false, status } = {}) {
  const body = h("div", { class: "stack" });

  async function draw() {
    let st;
    try { st = status ?? await api.get("/me/mfa"); status = null; } catch (e) { replaceChildren(body, h("div", { class: "alert bad", role: "alert" }, describeError(e))); return; }
    if (st.source === "keycloak") { // the server refuses platform enrollment in this mode
      replaceChildren(body, h("section", { class: "card stack", "aria-label": "Authenticator" }, h("h2", {}, "Authenticator"), h("p", {}, "Your second step is managed by the company sign-in. To change or replace your authenticator, use your sign-in account settings or ask the service desk to reset it.")));
      return;
    }
    const stage = mfaStage(st);
    replaceChildren(body, stage === "enrolled" ? enrolledCard(st) : stage === "pending" ? confirmCard() : startCard());
  }

  const onEnter = (buttonId) => (e) => { if (e.key === "Enter") { e.preventDefault(); body.querySelector(`#${buttonId}`)?.click(); } };
  const codeField = (id, label, help) => {
    const input = h("input", { id, type: "text", inputmode: "numeric", autocomplete: "one-time-code", maxlength: "7", "aria-describedby": `${id}-help`, onkeydown: onEnter(id.replace(/-code$/, "")) });
    return { input, el: h("div", { class: "field" }, h("label", { for: id }, label), input, h("p", { id: `${id}-help`, class: "small muted" }, help)) };
  };
  const errLine = () => h("div", { class: "alert bad hidden", role: "alert" });
  const showErr = (el, e) => { el.textContent = describeError(e); el.classList.remove("hidden"); };

  function startCard() {
    const err = errLine();
    return h("section", { class: "card stack", "aria-label": "Set up authenticator" }, h("h2", {}, "Set up your authenticator app"), badge("not set up", "warn"),
      h("p", {}, "Use Google Authenticator or any app that supports time-based codes. You will need your phone."), err,
      h("button", { type: "button", id: "mfa-start", class: "btn primary", onclick: async () => {
        try { const r = await api.post("/me/mfa/enroll"); replaceChildren(body, confirmCard(r)); } catch (e) { showErr(err, e); }
      } }, "Start setup"));
  }

  // h() rightly drops non-web URL schemes, so the allow-listed otpauth URI is set explicitly after validation.
  function otpauthLink(uri) {
    const a = h("a", { id: "mfa-otpauth", class: "btn sm" }, "Open in authenticator app");
    a.setAttribute("href", uri);
    return a;
  }

  // The QR encodes the same otpauth URI (and secret) as the setup key below; it is drawn locally and only inside this card.
  function qrBlock(uri) {
    try { return h("div", { id: "mfa-qr", class: "qr" }, renderQrSvg(uri, { label: "Authenticator setup QR code" })); } catch { return h("p", { class: "small muted" }, "(QR code unavailable; use the setup key.)"); }
  }

  function confirmCard(enroll) {
    const err = errLine();
    const f = codeField("mfa-confirm-code", "6-digit code from the app", "Enter the code now showing in the app, then confirm.");
    const key = enroll ? [
      h("p", {}, "1. In the app choose Add account, then Enter a setup key (or open the link on your phone)."),
      isOtpauthUri(enroll.otpauthUri) ? h("div", { class: "stack" }, qrBlock(enroll.otpauthUri), h("p", {}, otpauthLink(enroll.otpauthUri))) : null,
      h("p", {}, "Setup key (shown once): ", h("code", { id: "mfa-secret", "aria-label": "Setup key" }, groupSecret(enroll.secret)), " ", h("button", { type: "button", class: "btn sm", onclick: async () => { await copyText(enroll.secret); toast("Key copied."); } }, "Copy")),
      h("p", { class: "small muted" }, "Time-based, 6 digits, 30 seconds, SHA-1."),
    ] : [h("p", { class: "muted" }, "Setup is in progress. Start again if you lost the key.")];
    return h("section", { class: "card stack", "aria-label": "Confirm authenticator" }, h("h2", {}, "Confirm your authenticator"), key, err, f.el,
      h("button", { type: "button", id: "mfa-confirm", class: "btn primary", onclick: async () => {
        const code = normalizeTotp(f.input.value); if (!code) return showErr(err, new Error("Enter the 6-digit code from the app."));
        try { const r = await api.post("/me/mfa/confirm", { code }); replaceChildren(body, recoveryView(r.recoveryCodes)); } catch (e) { showErr(err, e); }
      } }, "Confirm"),
      !enroll ? h("button", { type: "button", class: "btn", onclick: async () => { try { replaceChildren(body, confirmCard(await api.post("/me/mfa/enroll"))); } catch (e) { toastError(e); } } }, "Start again") : null);
  }

  // Recovery codes are shown once: after acknowledgement they are removed from the page and not kept anywhere.
  function recoveryView(codes) {
    let list = [...codes];
    const ack = h("input", { id: "mfa-ack", type: "checkbox" });
    const done = h("button", { type: "button", id: "mfa-done", class: "btn primary", disabled: true, onclick: () => { list = []; if (onDone) onDone(); else draw(); toast("Recovery codes hidden. Authenticator is on."); } }, "Done");
    ack.addEventListener("change", () => { done.disabled = !ack.checked; });
    return h("section", { class: "card stack", "aria-label": "Recovery codes" }, h("h2", {}, "Save your recovery codes"), badge("shown once", "warn"),
      h("p", {}, "Each code signs you in once if you lose your phone. Store them somewhere safe and offline. They will not be shown again."),
      h("ul", { id: "mfa-codes" }, list.map((c) => h("li", {}, h("code", {}, c)))),
      h("button", { type: "button", class: "btn sm", onclick: async () => { await copyText(list.join("\n")); toast("Codes copied."); } }, "Copy all"),
      h("label", { class: "inline-field", for: "mfa-ack" }, ack, "I have saved these codes"), done);
  }

  function enrolledCard(st) {
    const err = errLine(); const rerr = errLine();
    const f = codeField("mfa-verify-code", "6-digit code", "Verify this session with a current code.");
    const rf = h("input", { id: "mfa-recovery-code", type: "text", autocomplete: "off", placeholder: "XXXXX-XXXXX", maxlength: "12", onkeydown: onEnter("mfa-recover") });
    return h("div", { class: "stack" },
      h("section", { class: "card stack", "aria-label": "Authenticator verification" }, h("h2", {}, "Authenticator"), badge("on", "ok"),
        h("p", { class: "muted" }, `${st.recoveryCodesRemaining} recovery code(s) left.`), err, f.el,
        h("button", { type: "button", id: "mfa-verify", class: "btn primary", onclick: async () => {
          const code = normalizeTotp(f.input.value); if (!code) return showErr(err, new Error("Enter the 6-digit code from the app."));
          try { await api.post("/me/mfa/verify", { code }); err.classList.add("hidden"); f.input.value = ""; toast("Verified. This session is confirmed."); onDone?.(); } catch (e) { showErr(err, e); }
        } }, "Verify")),
      h("section", { class: "card stack", "aria-label": "Lost your authenticator" }, h("h2", {}, "Lost your phone?"),
        h("p", {}, "Sign in with one of your recovery codes. Your old authenticator and the other codes stop working and you set up a new one."), rerr,
        h("div", { class: "field" }, h("label", { for: "mfa-recovery-code" }, "Recovery code"), rf),
        h("button", { type: "button", id: "mfa-recover", class: "btn", onclick: async () => {
          const rc = normalizeRecovery(rf.value); if (!rc) return showErr(rerr, new Error("Recovery codes look like XXXXX-XXXXX."));
          try { const r = await api.post("/me/mfa/recover", { recoveryCode: rc }); toast(r.reenrollRequired ? "Signed in. Set up a new authenticator now." : "Signed in."); draw(); } catch (e) { showErr(rerr, e); }
        } }, "Use recovery code")));
  }

  await draw();
  return embedded ? body : h("div", { class: "stack" }, h("div", { class: "page-head" }, h("div", {}, h("h1", {}, "Security"), h("p", { class: "muted" }, "Protect your account with a second step at sign-in."))), body);
}
