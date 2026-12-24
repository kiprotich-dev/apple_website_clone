const formLabels = {
  contact: "Contact us",
  "trade-in": "Trade-in estimate",
  "product-inquiry": "Product inquiry",
  newsletter: "Email updates",
  account: "Your account",
};
const desktopOrTablet = window.matchMedia("(min-width: 761px)");
let fragmentRequest;

function setStatus(element, message, isError = false) {
  if (!element) return;
  element.textContent = message;
  element.classList.toggle("error", isError);
}

async function submitJson(url, payload) {
  const response = await fetch(url, {
    method: "POST",
    credentials: "same-origin",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  let result;
  try {
    result = await response.json();
  } catch {
    throw new Error("The server returned an unreadable response. Please try again.");
  }
  if (!response.ok) throw new Error(result.message || "The request could not be completed.");
  return result;
}

function getFormFragment() {
  if (!fragmentRequest) {
    fragmentRequest = fetch("/forms-content.html")
      .then(async (response) => {
        if (!response.ok) throw new Error("Forms could not be loaded.");
        return response.text();
      })
      .then((html) => new DOMParser().parseFromString(html, "text/html"));
  }
  return fragmentRequest;
}

function setAccountView(panel, view) {
  panel.querySelector("#account-forms").hidden = false;
  panel.querySelector("#account-welcome").hidden = true;
  const forms = {
    login: panel.querySelector("#login-form"),
    register: panel.querySelector("#register-form"),
    "reset-request": panel.querySelector("#reset-request-form"),
    "reset-confirm": panel.querySelector("#reset-confirm-form"),
  };
  for (const [name, form] of Object.entries(forms)) form.hidden = name !== view;
  panel.querySelectorAll("[data-account-view]").forEach((button) => {
    button.classList.toggle("active", button.dataset.accountView === view);
  });
  setStatus(panel.querySelector("#account-status"), "");
}

function showSignedIn(panel, user) {
  panel.querySelector("#account-forms").hidden = true;
  const welcome = panel.querySelector("#account-welcome");
  welcome.hidden = false;
  setStatus(welcome.querySelector(".form-status"), `Signed in as ${user.name} (${user.email}).`);
}

function showSignedOut(panel) {
  panel.querySelector("#account-forms").hidden = false;
  panel.querySelector("#account-welcome").hidden = true;
  setAccountView(panel, "login");
}

async function loadAccount(panel) {
  try {
    const response = await fetch("/api/auth/me", { credentials: "same-origin" });
    if (!response.ok) throw new Error("Account service is unavailable.");
    const result = await response.json();
    if (result.user) showSignedIn(panel, result.user);
    else showSignedOut(panel);
  } catch {
    setStatus(panel.querySelector("#account-status"), "Account service is unavailable. Please try again later.", true);
  }
}

function bindAccountControls(panel) {
  panel.querySelectorAll("[data-account-view]").forEach((button) => {
    button.addEventListener("click", () => setAccountView(panel, button.dataset.accountView));
  });
  panel.querySelector('[data-action="logout"]').addEventListener("click", async () => {
    try {
      const result = await submitJson("/api/auth/logout", {});
      showSignedOut(panel);
      setStatus(panel.querySelector("#account-status"), result.message);
    } catch (error) {
      setStatus(panel.querySelector("#account-welcome .form-status"), error.message, true);
    }
  });
}

function bindForms(container) {
  container.querySelectorAll("form[data-api]").forEach((form) => {
    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      const accountPanel = form.closest('[data-form-panel="account"]');
      const status = accountPanel
        ? accountPanel.querySelector("#account-status")
        : form.querySelector(".form-status");
      const payload = Object.fromEntries(new FormData(form).entries());
      form.querySelectorAll('input[type="checkbox"]').forEach((checkbox) => {
        payload[checkbox.name] = checkbox.checked;
      });
      if (form.dataset.token) payload.token = form.dataset.token;
      if (form.id === "register-form") {
        const password = form.elements.password.value;
        if (password.length < 12 || password.length > 128) {
          setStatus(status, "Use a password between 12 and 128 characters.", true);
          return;
        }
      }

      const submitButton = form.querySelector('[type="submit"]');
      submitButton.disabled = true;
      setStatus(status, "Sending…");
      try {
        const result = await submitJson(form.dataset.api, payload);
        setStatus(status, result.message || "Done.");
        form.reset();
        if (form.id === "login-form") {
          const response = await fetch("/api/auth/me", { credentials: "same-origin" });
          if (!response.ok) throw new Error("Account service is unavailable.");
          const account = await response.json();
          if (account.user) showSignedIn(accountPanel, account.user);
        } else if (form.id === "register-form") {
          setAccountView(accountPanel, "login");
          setStatus(status, result.message || "Check your email to verify your account.");
        } else if (form.id === "reset-confirm-form") {
          form.dataset.token = "";
          setAccountView(accountPanel, "login");
          setStatus(status, result.message || "Your password was reset.");
        }
      } catch (error) {
        setStatus(status, error.message || "The request could not be completed. Please try again.", true);
      } finally {
        submitButton.disabled = false;
      }
    });
  });
}

async function handleEmailAction(panel, type) {
  const params = new URLSearchParams(window.location.hash.slice(1));
  const status = document.querySelector("#email-action-status");
  const actions = [
    ["verify", "/api/auth/verify-email", "Your email is verified. You can now sign in."],
    ["newsletter", "/api/auth/newsletter/confirm", "Your newsletter signup is confirmed."],
    ["unsubscribe", "/api/auth/newsletter/unsubscribe", "You have been unsubscribed from email updates."],
  ];
  for (const [key, endpoint, fallback] of actions) {
    const token = params.get(key);
    if (!token) continue;
    setStatus(status, "Confirming…");
    try {
      const result = await submitJson(endpoint, { token });
      setStatus(status, result.message || fallback);
      if (key === "verify" && type === "account") setAccountView(panel, "login");
    } catch (error) {
      setStatus(status, error.message || "This link is invalid or expired.", true);
    }
    params.delete(key);
  }

  const resetToken = params.get("reset");
  if (resetToken && type === "account") {
    const resetForm = panel.querySelector("#reset-confirm-form");
    resetForm.dataset.token = resetToken;
    setAccountView(panel, "reset-confirm");
    params.delete("reset");
  }
  const cleanUrl = `${window.location.pathname}${window.location.search}`;
  window.history.replaceState({}, "", cleanUrl);
}

function applyProduct(panel, product) {
  if (!product) return;
  const select = panel.querySelector('select[name="product"]');
  if (select && [...select.options].some((option) => option.value === product || option.text === product)) {
    select.value = product;
  }
}

async function mountStandaloneForm(type, product) {
  const content = document.querySelector("#standalone-form-content");
  const title = document.querySelector("#form-page-title");
  const label = formLabels[type] ? type : "contact";
  title.textContent = formLabels[label];
  document.title = `${formLabels[label]} | Apple`;
  try {
    const fragment = await getFormFragment();
    const panel = fragment.querySelector(`[data-form-panel="${label}"]`);
    if (!panel) throw new Error("That form is unavailable.");
    const clone = panel.cloneNode(true);
    content.replaceChildren(clone);
    applyProduct(clone, product);
    if (label === "account") {
      bindAccountControls(clone);
      await loadAccount(clone);
    }
    bindForms(clone);
    await handleEmailAction(clone, label);
  } catch (error) {
    content.textContent = error.message || "The form could not be loaded.";
  }
}

async function openFormDialog(type, product, trigger) {
  const dialog = document.querySelector(".forms-dialog");
  const content = dialog.querySelector(".dialog-form-content");
  const label = formLabels[type] ? type : "contact";
  try {
    const fragment = await getFormFragment();
    const panel = fragment.querySelector(`[data-form-panel="${label}"]`);
    if (!panel) throw new Error("That form is unavailable.");
    const clone = panel.cloneNode(true);
    content.replaceChildren(clone);
    dialog.querySelector(".dialog-title").textContent = formLabels[label];
    applyProduct(clone, product);
    if (label === "account") {
      bindAccountControls(clone);
      await loadAccount(clone);
    }
    bindForms(clone);
    dialog.showModal();
    dialog.dataset.formType = label;
    dialog.dataset.returnFocus = trigger;
  } catch {
    const url = new URL("/forms.html", window.location.origin);
    url.searchParams.set("type", label);
    if (product) url.searchParams.set("product", product);
    window.location.assign(url);
  }
}

document.querySelectorAll("[data-form]").forEach((trigger) => {
  trigger.addEventListener("click", (event) => {
    if (!desktopOrTablet.matches) return;
    event.preventDefault();
    openFormDialog(trigger.dataset.form, trigger.dataset.product, trigger.href);
  });
});

const dialog = document.querySelector(".forms-dialog");
if (dialog) {
  dialog.querySelector(".dialog-close").addEventListener("click", () => dialog.close());
  dialog.addEventListener("click", (event) => {
    if (event.target === dialog) dialog.close();
  });
  dialog.addEventListener("close", () => {
    dialog.querySelector(".dialog-form-content").replaceChildren();
    const previousFocus = dialog.dataset.returnFocus;
    if (previousFocus) {
      const matchingLink = [...document.querySelectorAll("[data-form]")].find((link) => link.href === previousFocus);
      matchingLink?.focus();
    }
  });
  desktopOrTablet.addEventListener("change", (event) => {
    if (event.matches || !dialog.open) return;
    const url = new URL("/forms.html", window.location.origin);
    url.searchParams.set("type", dialog.dataset.formType || "contact");
    const product = dialog.querySelector('select[name="product"]')?.value;
    if (product) url.searchParams.set("product", product);
    window.location.assign(url);
  });
}

if (document.body.classList.contains("forms-page")) {
  const params = new URLSearchParams(window.location.search);
  mountStandaloneForm(params.get("type") || "contact", params.get("product"));
}
