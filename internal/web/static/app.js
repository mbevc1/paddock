// Ask before submitting a form that carries data-confirm, or whose clicked button does, which
// then wins; without script the form submits as is.
// With data-confirm-typed, the user must type that value, which goes into the form's confirm
// field; without script that field stays empty and the server refuses the request.
document.addEventListener("submit", function (ev) {
  "use strict";
  var form = ev.target;
  var message = (ev.submitter && ev.submitter.getAttribute("data-confirm")) || form.getAttribute("data-confirm");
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
        if (button.classList.contains("copy-icon")) {
          button.classList.add("copied");
          button.title = "Copied";
          setTimeout(function () { button.classList.remove("copied"); button.title = "Copy"; }, 1500);
          return;
        }
        button.textContent = "Copied";
        setTimeout(function () { button.textContent = label; }, 1500);
      });
    });
  });
}

// A data-check-all box ticks or clears every box of that name in its form, and shows whether
// all, some or none are ticked. It stays hidden without script.
document.querySelectorAll("input[data-check-all]").forEach(function (all) {
  "use strict";
  var boxes = all.form.querySelectorAll('input[type="checkbox"][name="' + all.getAttribute("data-check-all") + '"]');
  var sync = function () {
    var ticked = 0;
    boxes.forEach(function (b) { if (b.checked) { ticked++; } });
    all.checked = ticked > 0 && ticked === boxes.length;
    all.indeterminate = ticked > 0 && ticked < boxes.length;
  };
  all.hidden = false;
  all.addEventListener("change", function () {
    boxes.forEach(function (b) { b.checked = all.checked; });
    sync();
  });
  boxes.forEach(function (b) { b.addEventListener("change", sync); });
  sync();
});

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

// Follow a log: stream its new lines into the page until the user stops, the server ends the
// stream, or the session goes. Without script the page keeps its Refresh link.
(function () {
  "use strict";
  var section = document.querySelector("section[data-follow]");
  var button = document.querySelector("button[data-follow-toggle]");
  if (!section || !button || !window.EventSource) {
    return;
  }
  var status = section.querySelector("[data-follow-status]");
  var maxLines = 2000;
  var source = null;
  var cursor = section.getAttribute("data-cursor");
  var code = section.querySelector("pre.log code");

  function setStatus(text) {
    status.textContent = text;
    status.hidden = text === "";
  }

  function stop(text) {
    if (source) {
      source.close();
      source = null;
    }
    button.textContent = "Follow";
    button.setAttribute("aria-pressed", "false");
    setStatus(text);
  }

  // One node per line, so old lines can be dropped from the top.
  function ensureLog() {
    if (!code) {
      var pre = document.createElement("pre");
      pre.className = "log";
      code = document.createElement("code");
      pre.appendChild(code);
      var empty = section.querySelector("[data-follow-empty]");
      if (empty) {
        empty.replaceWith(pre);
      } else {
        section.appendChild(pre);
      }
    } else if (code.childNodes.length === 1 && code.firstChild.nodeType === Node.TEXT_NODE) {
      var lines = code.textContent.replace(/\n$/, "").split("\n");
      code.textContent = "";
      lines.forEach(function (l) { code.appendChild(document.createTextNode(l + "\n")); });
    }
    return code.parentNode;
  }

  function add(node) {
    code.appendChild(node);
    while (code.childNodes.length > maxLines) {
      code.removeChild(code.firstChild);
    }
  }

  function marker(text) {
    var span = document.createElement("span");
    span.className = "marker";
    span.textContent = text + "\n";
    return span;
  }

  function start() {
    var pre = ensureLog();
    pre.scrollTop = pre.scrollHeight;
    var url = section.getAttribute("data-follow");
    url += (url.indexOf("?") < 0 ? "?" : "&") + "cursor=" + encodeURIComponent(cursor);
    source = new EventSource(url);
    button.textContent = "Stop following";
    button.setAttribute("aria-pressed", "true");
    setStatus("Following: new lines appear as they are written.");
    source.addEventListener("open", function () {
      setStatus("Following: new lines appear as they are written.");
    });
    source.addEventListener("lines", function (ev) {
      var d = JSON.parse(ev.data);
      var atEnd = pre.scrollHeight - pre.scrollTop - pre.clientHeight < 40;
      cursor = ev.lastEventId || cursor;
      if (d.rotated) {
        add(marker("[the log was rotated; it continues from its start]"));
      }
      if (d.skipped) {
        add(marker("[more lines arrived than one read takes; the oldest of them are left out]"));
      }
      d.lines.forEach(function (l) { add(document.createTextNode(l + "\n")); });
      if (atEnd) {
        pre.scrollTop = pre.scrollHeight;
      }
    });
    source.addEventListener("end", function (ev) {
      stop(JSON.parse(ev.data) + " Follow again to go on.");
    });
    source.addEventListener("failed", function (ev) {
      stop(JSON.parse(ev.data));
    });
    source.addEventListener("error", function () {
      if (source && source.readyState === EventSource.CLOSED) {
        stop("Following stopped: the panel did not answer. Follow again to retry.");
      } else if (source) {
        setStatus("Reconnecting...");
      }
    });
  }

  button.hidden = false;
  button.addEventListener("click", function () {
    if (source) {
      stop("");
    } else {
      start();
    }
  });
})();

// Apply a list filter's dropdown as soon as it changes when it was picked with the mouse or by
// touch. A dropdown changed from the keyboard applies on Enter or once focus leaves it, since
// arrow keys on a closed dropdown change it one option at a time. The Find button stays for the
// search box and for pages without script.
document.querySelectorAll("form[data-filter]").forEach(function (form) {
  "use strict";
  var submit = function () {
    if (form.requestSubmit) {
      form.requestSubmit();
    } else {
      form.submit();
    }
  };
  form.querySelectorAll("select").forEach(function (select) {
    var initial = select.value;
    var keyboard = false;
    select.addEventListener("pointerdown", function () { keyboard = false; });
    select.addEventListener("keydown", function (ev) {
      keyboard = true;
      if (ev.key === "Enter") {
        ev.preventDefault();
        submit();
      }
    });
    select.addEventListener("change", function () {
      if (!keyboard) {
        submit();
      }
    });
    select.addEventListener("blur", function () {
      if (keyboard && select.value !== initial) {
        submit();
      }
    });
  });
});
