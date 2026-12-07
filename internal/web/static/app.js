// Ask before submitting a form that carries data-confirm; without script the form submits as is.
// With data-confirm-typed, the user must type that value, which goes into the form's confirm
// field; without script that field stays empty and the server refuses the request.
document.addEventListener("submit", function (ev) {
  "use strict";
  var form = ev.target;
  var message = form.getAttribute("data-confirm");
  var typed = form.getAttribute("data-confirm-typed");
  if (typed) {
    var answer = window.prompt(message || "Type " + typed + " to confirm.");
    if (answer === null || answer.trim() !== typed) {
      ev.preventDefault();
      if (answer !== null) {
        window.alert("That does not match " + typed + ", so nothing was done.");
      }
      return;
    }
    form.elements.namedItem("confirm").value = typed;
    return;
  }
  if (message && !window.confirm(message)) {
    ev.preventDefault();
  }
}, true);

// Copy a data-copy value to the clipboard. The buttons stay hidden where the clipboard API is
// missing, which includes pages not served over HTTPS.
if (navigator.clipboard) {
  document.querySelectorAll("button[data-copy]").forEach(function (button) {
    "use strict";
    var label = button.textContent;
    button.hidden = false;
    button.addEventListener("click", function () {
      navigator.clipboard.writeText(button.getAttribute("data-copy")).then(function () {
        button.textContent = "Copied";
        setTimeout(function () { button.textContent = label; }, 1500);
      });
    });
  });
}

// Live notifications: count new ones in the header and list them on the notifications page.
(function () {
  "use strict";
  var badge = document.getElementById("unread");
  if (!badge || !window.EventSource) {
    return;
  }
  var source = new EventSource(badge.getAttribute("data-stream"));
  source.addEventListener("notification", function (ev) {
    var n = JSON.parse(ev.data);
    badge.textContent = String((parseInt(badge.textContent, 10) || 0) + 1);
    var list = document.getElementById("notifications");
    if (list) {
      var item = document.createElement("li");
      item.className = "unread";
      item.textContent = n.time + " · " + n.message;
      list.insertBefore(item, list.firstChild);
    }
  });
})();

// Submit a form marked data-autosubmit once the page loads; without script its button does it.
document.querySelectorAll("form[data-autosubmit]").forEach(function (form) {
  "use strict";
  form.submit();
});

// Switch the theme at once and keep it in the cookie the server renders pages from; without
// script the buttons post the choice instead.
document.querySelectorAll(".theme-switch").forEach(function (form) {
  "use strict";
  var buttons = form.querySelectorAll("button[name=theme]");
  buttons.forEach(function (button) {
    button.addEventListener("click", function (ev) {
      ev.preventDefault();
      var theme = button.value;
      if (theme === "system") {
        document.documentElement.removeAttribute("data-theme");
        document.cookie = "theme=; Path=/; Max-Age=0; Secure; SameSite=Lax";
      } else {
        document.documentElement.setAttribute("data-theme", theme);
        document.cookie = "theme=" + theme + "; Path=/; Max-Age=31536000; Secure; SameSite=Lax";
      }
      buttons.forEach(function (b) { b.setAttribute("aria-pressed", String(b === button)); });
    });
  });
});

// Show only the chosen kind's fields on the New vhost form; without script both show, and the
// server reads only the chosen kind's.
document.querySelectorAll("form.kind-form").forEach(function (form) {
  "use strict";
  function show() {
    var redirect = form.querySelector("input[name=kind][value=redirect]").checked;
    form.querySelectorAll(".site-only").forEach(function (el) { el.hidden = redirect; });
    form.querySelectorAll(".redirect-only").forEach(function (el) { el.hidden = !redirect; });
  }
  form.querySelectorAll("input[name=kind]").forEach(function (radio) {
    radio.addEventListener("change", show);
  });
  show();
});
