/* HiddenForge setup wizard: the page. Builds DOM with textContent only (no
 * innerHTML of anything a user typed), keeps nothing between visits, and makes
 * no network request (the page's CSP refuses them anyway). The files come from
 * render.js, which produces exactly what `hiddenforge setup` writes. */
(function () {
  "use strict";
  var R = window.HFRender;
  var state = {
    services: [{ name: "myapp", onion: "80", host: "", port: "80" }],
    runtime: "docker", noRoot: false, encryptKeys: false, passphraseFile: "./key-passphrase.txt",
    keys: "./tor-keys", container: "tor", image: "sambent.dev/sam/hiddenforge:latest",
    out: "hiddenforge-deploy"
  };
  var STEPS = ["Services", "Engine", "Hardening", "Paths", "Generate"];
  var step = 0;
  var app = document.getElementById("app");
  var errors = {};   // "<service index>.<field>" -> plain-language message, step 1 only
  var uid = 0;
  var reduceMotion = !!(window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches);

  function el(tag, attrs, kids) {
    var e = document.createElement(tag);
    Object.keys(attrs || {}).forEach(function (k) {
      if (k === "text") e.textContent = attrs[k];
      else if (k === "class") e.className = attrs[k];
      else if (k.slice(0, 2) === "on") e.addEventListener(k.slice(2), attrs[k]);
      else e.setAttribute(k, attrs[k]);
    });
    (kids || []).forEach(function (c) { if (c) e.appendChild(c); });
    return e;
  }

  function typeText(node, text, delay, done) {
    var i = 0, cur = el("span", { class: "cursor" });
    node.appendChild(cur);
    (function tick() {
      if (i < text.length) {
        node.insertBefore(document.createTextNode(text[i++]), cur);
        setTimeout(tick, delay + Math.random() * 20);
      } else if (done) { done(cur); }
    })();
  }

  // Any pixel in view is enough (threshold 0, no inset): a card taller than the
  // window never reaches a fraction of itself, and must not stay invisible.
  var io = typeof IntersectionObserver === "function" ? new IntersectionObserver(function (entries) {
    entries.forEach(function (en) { if (en.isIntersecting) en.target.classList.add("visible"); });
  }, { threshold: 0 }) : null;
  function reveal(node) {
    node.classList.add("reveal");
    if (io) io.observe(node); else node.classList.add("visible");
    return node;
  }
  // After a render, show whatever is already on screen (or about to be) without
  // waiting for the observer or a scroll.
  function revealInView() {
    window.requestAnimationFrame(function () {
      Array.prototype.forEach.call(app.querySelectorAll(".reveal"), function (n) {
        if (n.getBoundingClientRect().top < window.innerHeight + 120) n.classList.add("visible");
      });
    });
  }

  function labelled(text, inp, errKey) {
    var id = "f" + (++uid);
    inp.id = id;
    var kids = [el("label", { for: id, text: text }), inp];
    if (errKey && errors[errKey]) {
      var eid = id + "-err";
      inp.setAttribute("aria-invalid", "true");
      inp.setAttribute("aria-describedby", eid);
      kids.push(el("div", { class: "fielderr", id: eid, text: errors[errKey] }));
    }
    return el("div", {}, kids);
  }
  function field(label, key, type) {
    var inp = el("input", { type: type || "text", value: state[key], spellcheck: "false", autocomplete: "off",
      oninput: function () { state[key] = inp.value; } });
    return labelled(label, inp);
  }
  function opt(type, name, checked, title, desc, onchange) {
    var inp = el("input", { type: type, name: name, onchange: onchange });
    inp.checked = checked;
    return el("label", { class: "opt" }, [inp, el("div", {}, [el("b", { text: title }), el("span", { text: desc })])]);
  }
  function card(tag, title, desc, kids) {
    return reveal(el("div", { class: "card" }, [el("div", { class: "tag", text: tag }), el("h2", { text: title, tabindex: "-1" }),
      el("p", { text: desc })].concat(kids)));
  }

  function servicesStep() {
    var list = el("div");
    state.services.forEach(function (s, i) {
      function inp(label, k, ph) {
        var key = i + "." + k;
        var x = el("input", { type: "text", value: s[k], placeholder: ph, spellcheck: "false", autocomplete: "off",
          "data-svc": i, "data-key": k,
          oninput: function () {
            s[k] = x.value;
            if (errors[key]) {   // the message goes away as soon as the user edits the field
              delete errors[key];
              x.removeAttribute("aria-invalid"); x.removeAttribute("aria-describedby");
              var m = x.parentNode.querySelector(".fielderr");
              if (m) m.remove();
            }
          } });
        return labelled(label, x, key);
      }
      list.appendChild(el("div", { class: "row" }, [
        inp("service name", "name", "myapp"),
        inp("onion port", "onion", "80"),
        inp("backend host", "host", "e.g. web"),
        inp("backend port", "port", "80"),
        state.services.length > 1 ? el("button", { class: "act ghost rm", text: "remove",
          "aria-label": "remove service " + (i + 1) + (s.name.trim() ? " (" + s.name.trim() + ")" : ""),
          onclick: function () {
            state.services.splice(i, 1); errors = {};
            render("svc:" + Math.min(i, state.services.length - 1));
          } }) : null
      ]));
    });
    return card("step 1", "What should the .onion serve?",
      "Each service gets its own .onion address. The backend host is the service name from your compose file (for example web); it is reached on an internal network with no internet access.",
      [list, el("div", { class: "nav" }, [el("button", { class: "act ghost", text: "+ add a service",
        onclick: function () {
          state.services.push({ name: "", onion: "80", host: "", port: "80" });
          render("svc:" + (state.services.length - 1));
        } })])]);
  }

  function engineStep() {
    function set(v) { return function () { state.runtime = v; }; }
    return card("step 2", "Which engine runs it?", "Rootless Podman is the recommended runtime for high-risk deployments: container root is your own unprivileged user on the host.",
      [opt("radio", "rt", state.runtime === "podman", "Podman (rootless)", "Recommended. A container escape lands in your user account, not root.", set("podman")),
       opt("radio", "rt", state.runtime === "docker", "Docker", "Supported. Needs two more capabilities than rootless Podman.", set("docker"))]);
  }

  function hardeningStep() {
    var ppWrap = el("div", { class: state.encryptKeys ? "" : "hidden" }, [field("passphrase file (on the host)", "passphraseFile"),
      el("div", { class: "warnbox", text: "deploy.sh creates a random passphrase if this file does not exist. Back it up separately from the key directory: without it the address is lost for good. Kept on the same disk it only protects backups." })]);
    return card("step 3", "How hard?", "Both are opt-in. The defaults are already hardened; these remove the last root process and keep the key encrypted on disk.",
      [opt("checkbox", "nr", state.noRoot, "No-root mode", "The container runs as the tor user (100:101) with zero capabilities, even at start. deploy.sh hands the key directory to 100:101 once.", function (e) { state.noRoot = e.target.checked; }),
       opt("checkbox", "ek", state.encryptKeys, "Encrypt the key at rest", "The onion key is stored only as an AES-256-GCM envelope (scrypt passphrase) and decrypted into RAM at each start.", function (e) { state.encryptKeys = e.target.checked; ppWrap.className = e.target.checked ? "" : "hidden"; }),
       ppWrap]);
  }

  function pathsStep() {
    return card("step 4", "Where things live", "Paths are written into the compose fragment and deploy.sh exactly as typed, safely quoted.",
      [field("key directory (host)", "keys"), field("container name", "container"), field("image", "image"),
       field("output folder name (where you will save these files)", "out")]);
  }

  // Step 1 is checked when the user leaves it, with messages for a person. The
  // CLI-worded errors from render.js stay as the last gate at Generate.
  var PORT_MSG = "Use a whole number from 1 to 65535.";
  function validateServices() {
    var found = {}, first = null;
    function bad(i, k, msg) { found[i + "." + k] = msg; if (!first) first = "svc:" + i + ":" + k; }
    state.services.forEach(function (s, i) {
      var name = (s.name || "").trim(), host = (s.host || "").trim();
      if (!name) bad(i, "name", "Give this service a name.");
      else {
        try { R.validateName(name); } catch (e) {
          bad(i, "name", "Use only lowercase letters, digits and hyphens (a-z, 0-9, -). Start with a letter or digit. Up to 63 characters.");
        }
      }
      if (!R.portOk((s.onion || "").trim())) bad(i, "onion", PORT_MSG);
      if (!host) bad(i, "host", "Enter your app's service name from your compose file, for example web.");
      else {
        try { R.parseBackend(host + ":80"); } catch (e) {
          bad(i, "host", "Use only letters, digits, dots, hyphens and underscores, with no spaces or colons.");
        }
      }
      if (!R.portOk((s.port || "").trim())) bad(i, "port", PORT_MSG);
    });
    return { errors: found, first: first };
  }

  // Focus a control after a render, so keyboard and screen-reader users are not
  // dropped on <body>. "svc:<i>[:<key>]" is a service field; anything else is
  // the step's heading.
  function focusAfter(target) {
    var node = null;
    if (target && target.indexOf("svc:") === 0) {
      var p = target.split(":");
      node = app.querySelector('input[data-svc="' + p[1] + '"][data-key="' + (p[2] || "name") + '"]');
    }
    node = node || app.querySelector(".card h2");
    if (node) node.focus();
  }

  function go(to) {
    if (step === 0 && to > 0) {
      var v = validateServices();
      if (v.first) { errors = v.errors; render(v.first); return; }
    }
    errors = {};
    step = to;
    render("heading");
  }

  function collect() {
    var services = {};
    state.services.forEach(function (s) {
      var name = (s.name || "").trim();
      R.validateName(name);
      if (!R.portOk((s.onion || "").trim())) throw new Error("bad onion port for " + name);
      var hp = R.parseBackend((s.host || "").trim() + ":" + (s.port || "").trim());
      (services[name] = services[name] || []).push(s.onion.trim() + ":" + hp[0] + ":" + hp[1]);
    });
    return R.generate({ services: services, image: state.image.trim(), keys: state.keys, container: state.container.trim(),
      runtime: state.runtime, noRoot: state.noRoot, encryptKeys: state.encryptKeys, passphraseFile: state.passphraseFile,
      onionPort: 80, out: state.out.trim() || "hiddenforge-deploy", outputDir: state.out.trim() || "hiddenforge-deploy" });
  }

  function download(name, text) {
    var blob = new Blob([text], { type: "application/octet-stream" });
    var a = el("a", { href: URL.createObjectURL(blob), download: name });
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(function () { URL.revokeObjectURL(a.href); }, 1000);
  }

  function generateStep() {
    var err = el("div", { class: "err" }), files = el("div", { class: "files" });
    try {
      var out = collect().files;
      var instant = reduceMotion;
      Object.keys(out).forEach(function (name, i) {
        var node = el("div", { class: "file reveal" }, [
          el("div", { class: "fhead" }, [el("span", { text: name }),
            el("button", { class: "act", text: "download", onclick: function () { download(name, out[name]); } })]),
          el("pre", { text: out[name] })]);
        // Staggered, not scroll-gated: all four files must be visible at once.
        if (instant) node.classList.add("visible");
        else setTimeout(function () { node.classList.add("visible"); }, 80 + i * 120);
        files.appendChild(node);
      });
      err.className = "err ok"; err.textContent = "Generated. Save all four files in one folder. Put your own compose.yml, with your backend service in it, in that same folder: hiddenforge does not write it, and deploy.sh reads it from there. Then run ./deploy.sh (chmod +x it first).";
    } catch (e) { err.textContent = "error: " + e.message; }
    return card("step 5", "Your files", "Identical to what `hiddenforge setup` writes for the same answers.",
      [err, files, el("div", { class: "warnbox", text: "Before trusting this page, check its SHA-256 against signatures/ in the signed release. A tampered copy could write a different deploy.sh." })]);
  }

  function render(focusTarget) {
    app.textContent = "";
    var bar = el("div", { class: "steps" });
    STEPS.forEach(function (s, i) {
      bar.appendChild(el("button", { class: "stepbtn" + (i === step ? " on" : ""), text: (i + 1) + " " + s,
        "aria-current": i === step ? "step" : "false",
        onclick: function () { go(i); } }));
    });
    app.appendChild(bar);
    app.appendChild([servicesStep, engineStep, hardeningStep, pathsStep, generateStep][step]());
    app.appendChild(el("div", { class: "nav" }, [
      step > 0 ? el("button", { class: "act ghost", text: "back", onclick: function () { go(step - 1); } }) : el("span"),
      step < STEPS.length - 1 ? el("button", { class: "act", text: "next", onclick: function () { go(step + 1); } }) : el("span")]));
    // Same step redrawn (add, remove, a message): no fade-in again.
    if (focusTarget && focusTarget.indexOf("svc:") === 0) {
      Array.prototype.forEach.call(app.querySelectorAll(".reveal"), function (n) { n.classList.add("visible"); });
    } else revealInView();
    if (focusTarget) focusAfter(focusTarget);
  }

  var line = document.getElementById("typed");
  if (reduceMotion) line.textContent = "hiddenforge setup --offline";
  else typeText(line, "hiddenforge setup --offline", 38, function (cur) { cur.remove(); });
  render();
})();
