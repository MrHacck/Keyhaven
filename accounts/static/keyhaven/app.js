"use strict";

for (const button of document.querySelectorAll("[data-reveal]")) {
  button.addEventListener("click", () => {
    const input = document.getElementById(button.dataset.reveal);
    const reveal = input.type === "password";
    input.type = reveal ? "text" : "password";
    button.setAttribute("aria-pressed", String(reveal));
    button.setAttribute(
      "aria-label",
      reveal ? "Hide password" : "Show password",
    );
    button
      .querySelector("use")
      .setAttribute("href", reveal ? "#i-hide" : "#i-eye");
  });
}

const tips = {
  passkey: [
    "Sign in with your device.",
    "Use your fingerprint, face, or screen lock with a passkey.",
  ],
  otp: [
    "Open your authenticator.",
    "Your app generates a new six-digit code every 30 seconds.",
  ],
  backup: [
    "Keep a way back in.",
    "Save your recovery codes somewhere safe in case you lose your device.",
  ],
};
for (const button of document.querySelectorAll("[data-tip]")) {
  button.addEventListener("click", () => {
    for (const item of document.querySelectorAll("[data-tip]"))
      item.setAttribute("aria-pressed", String(item === button));
    const [title, body] = tips[button.dataset.tip];
    document.getElementById("tip-title").textContent = title;
    document.getElementById("tip-body").textContent = body;
  });
}

for (const button of document.querySelectorAll("[data-dialog]")) {
  button.addEventListener("click", () =>
    document.getElementById(button.dataset.dialog).showModal(),
  );
}
for (const button of document.querySelectorAll("[data-close]")) {
  button.addEventListener("click", () => button.closest("dialog").close());
}
for (const form of document.querySelectorAll("[data-confirm]")) {
  form.addEventListener("submit", (event) => {
    if (!window.confirm(form.dataset.confirm)) event.preventDefault();
  });
}
for (const stamp of document.querySelectorAll("time[datetime]")) {
  const date = new Date(stamp.dateTime);
  if (!Number.isNaN(date.getTime())) {
    stamp.textContent = new Intl.DateTimeFormat(undefined, {
      dateStyle: "medium",
      timeStyle: "short",
    }).format(date);
  }
}

const save = document.querySelector("[data-download]");
if (save)
  save.addEventListener("click", () => {
    const codes = Array.from(
      document.querySelectorAll(".codes code"),
      (item) => item.textContent,
    );
    const file = new Blob(
      [
        "Keyhaven recovery codes\nEach code can be used once. Store privately.\n\n" +
          codes.join("\n") +
          "\n",
      ],
      { type: "text/plain" },
    );
    const url = URL.createObjectURL(file);
    const link = document.createElement("a");
    link.href = url;
    link.download = "keyhaven-recovery-codes.txt";
    link.click();
    setTimeout(() => URL.revokeObjectURL(url), 2000);
  });

async function sendJSON(url, data) {
  const response = await fetch(url, {
    method: "POST",
    credentials: "same-origin",
    headers: {
      "Content-Type": "application/json",
      "X-CSRFToken": document.querySelector("meta[name=csrf-token]").content,
    },
    body: JSON.stringify(data),
  });
  if (!response.headers.get("content-type")?.includes("application/json"))
    throw new Error("Refresh this page and try again.");
  const payload = await response.json();
  if (payload.redirect) {
    window.location.assign(payload.redirect);
    return null;
  }
  if (!response.ok)
    throw new Error(
      payload.error || "The passkey request could not be completed.",
    );
  return payload;
}

for (const button of document.querySelectorAll("[data-passkey]")) {
  button.addEventListener("click", async () => {
    const mode = button.dataset.passkey;
    const status = document.querySelector("[data-key-status]");
    status.hidden = false;
    status.textContent = "Follow the prompt on your device.";
    button.disabled = true;
    try {
      const pk = window.PublicKeyCredential;
      if (
        !window.isSecureContext ||
        !pk?.parseCreationOptionsFromJSON ||
        !pk?.prototype.toJSON
      ) {
        throw new Error(
          "Passkeys need an up-to-date browser on HTTPS or localhost. You can also use your password and authenticator.",
        );
      }
      const url = "/passkeys/" + mode + "/";
      const options = await sendJSON(url + "options/", {
        label: document.getElementById("key-label")?.value,
      });
      if (!options) return;
      let credential;
      if (mode === "add") {
        credential = await navigator.credentials.create({
          publicKey: pk.parseCreationOptionsFromJSON(options.publicKey),
        });
      } else {
        credential = await navigator.credentials.get({
          publicKey: pk.parseRequestOptionsFromJSON(options.publicKey),
        });
      }
      if (!credential) throw new Error("No passkey was selected.");
      await sendJSON(url + "finish/", {
        ticket: options.ticket,
        credential: credential.toJSON(),
      });
    } catch (err) {
      status.textContent =
        err.name === "NotAllowedError"
          ? "The passkey prompt closed or no matching passkey was available. Try again or use your password."
          : err.message;
    } finally {
      button.disabled = false;
    }
  });
}
