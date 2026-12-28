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

  // label, input, then a plain line saying what the field is (hint), then the error if any.
  function labelled(text, inp, errKey, hint) {
    var id = "f" + (++uid), described = [];
    inp.id = id;
    var kids = [el("label", { for: id, text: text }), inp];
    if (hint) {
      kids.push(el("div", { class: "hint", id: id + "-hint", text: hint }));
      described.push(id + "-hint");
    }
    if (errKey && errors[errKey]) {
      var eid = id + "-err";
      inp.setAttribute("aria-invalid", "true");
      described.push(eid);
      kids.push(el("div", { class: "fielderr", id: eid, text: errors[errKey] }));
    }
    if (described.length) inp.setAttribute("aria-describedby", described.join(" "));
    return el("div", {}, kids);
  }
  function field(label, key, type, hint) {
    var inp = el("input", { type: type || "text", value: state[key], spellcheck: "false", autocomplete: "off",
      oninput: function () { state[key] = inp.value; } });
    return labelled(label, inp, null, hint);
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
      // A host that is the Tor container itself is allowed, with a warning that follows the typing.
      var loop = el("div");
      function setLoopWarning() {
        loop.textContent = "";
        var m = R.warn.host(s.host);
        if (m) loop.appendChild(el("div", { class: "warnbox", role: "note", text: "Warning: " + m }));
      }
      setLoopWarning();
      function inp(label, k, ph, hint) {
        var key = i + "." + k;
        var x = el("input", { type: "text", value: s[k], placeholder: ph, spellcheck: "false", autocomplete: "off",
          "data-svc": i, "data-key": k,
          oninput: function () {
            s[k] = x.value;
            if (k === "host") setLoopWarning();
            if (errors[key]) {   // the message goes away as soon as the user edits the field
              delete errors[key];
              x.removeAttribute("aria-invalid");
              var m = x.parentNode.querySelector(".fielderr");
              if (m) m.remove();
              var h = x.parentNode.querySelector(".hint");
              if (h) x.setAttribute("aria-describedby", h.id); else x.removeAttribute("aria-describedby");
            }
          } });
        return labelled(label, x, key, hint);
      }
      list.appendChild(el("div", { class: "row" }, [
        inp("service name", "name", "myapp", "Names this address and its key folder."),
        inp("onion port", "onion", "80", "The port visitors use. Normally 80."),
        inp("backend host", "host", "e.g. web", "Your app's service name in your compose file."),
        inp("backend port", "port", "80", "The port your app listens on inside its container."),
        state.services.length > 1 ? el("button", { class: "act ghost rm", text: "remove",
          "aria-label": "remove service " + (i + 1) + (s.name.trim() ? " (" + s.name.trim() + ")" : ""),
          onclick: function () {
            state.services.splice(i, 1); errors = {};
            render("svc:" + Math.min(i, state.services.length - 1));
          } }) : null
      ]));
      list.appendChild(loop);
    });
    return card("step 1", "What should the .onion serve?",
      "Each service gets its own .onion address. A visitor connects to the onion port; Tor passes the traffic on to your app (the backend) over an internal network with no internet access. Your compose file is the compose.yml you already use to start your app.",
      [list, el("div", { class: "nav" }, [el("button", { class: "act ghost", text: "+ add a service",
        onclick: function () {
          state.services.push({ name: "", onion: "80", host: "", port: "80" });
          render("svc:" + (state.services.length - 1));
        } })])]);
  }

  // What each engine needs on this computer, from what deploy.sh looks for.
  function prereqBox(runtime) {
    if (runtime === "podman") {
      return el("div", { class: "warnbox" }, [el("h3", { text: "What Podman needs on this computer" }), list([
        ["Podman itself, run as your own user (rootless), not as root."],
        ["Docker Compose v2 (the docker compose plugin; on Ubuntu: ", { c: "sudo apt install --no-install-recommends docker-compose-v2" },
          ") and Podman's socket switched on: ", { c: "systemctl --user enable --now podman.socket" }, ". deploy.sh uses them when it finds both."],
        ["Or podman-compose instead. It works, but it skips two of the limits (the memory-swap cap, and the process cap before version 1.1), so Docker Compose is the better choice."],
        ["To come back after a reboot: ", { c: "loginctl enable-linger $USER" }, " and ", { c: "systemctl --user enable podman-restart.service" }, "."],
        ["deploy.sh checks for these and stops with a message if it finds neither Docker Compose nor podman-compose."]])]);
    }
    return el("div", { class: "warnbox" }, [el("h3", { text: "What Docker needs on this computer" }), list([
      ["Docker Engine with its compose plugin (the docker compose command). deploy.sh stops with a message if docker is missing."]])]);
  }
  function engineStep() {
    var prereq = el("div");
    function showPrereq() { prereq.textContent = ""; prereq.appendChild(prereqBox(state.runtime)); }
    function set(v) { return function () { state.runtime = v; showPrereq(); }; }
    showPrereq();
    return card("step 2", "Which engine runs it?", "Pick the one you already use. Docker is selected because it is the usual one; Podman gives stronger isolation, which matters most for high-risk deployments.",
      [opt("radio", "rt", state.runtime === "podman", "Podman (rootless)", "Containers run as your own user, not as root, so an escape from the container lands in your user account.", set("podman")),
       opt("radio", "rt", state.runtime === "docker", "Docker", "The usual setup. The container starts as root for a moment and then gives that up, so it is allowed two more system privileges than under Podman.", set("docker")),
       prereq]);
  }

  function hardeningStep() {
    var ppWrap = el("div", { class: state.encryptKeys ? "" : "hidden" }, [field("passphrase file (on the host)", "passphraseFile", "text", "Where the passphrase is kept."),
      el("div", { class: "warnbox", text: "The deploy script you get at the end creates a random passphrase in this file if it does not exist. Back it up separately from the key folder: without it the address is lost for good. Kept on the same disk, it only protects backups." })]);
    return card("step 3", "Extra hardening (optional)", "Both are off by default, and the defaults are already hardened. Turn them on to go further.",
      [opt("checkbox", "nr", state.noRoot, "No-root mode", "Nothing in the container ever runs as root, and it holds no special system privileges at all. The one cost: the key folder must be handed to the container's unprivileged user once. The deploy script does that for you: under Docker it asks for your sudo password, under Podman it needs no password.", function (e) { state.noRoot = e.target.checked; }),
       opt("checkbox", "ek", state.encryptKeys, "Encrypt the key on disk", "The onion key is stored only in encrypted form, locked with a passphrase, and unlocked in memory each time the service starts. A copy of the disk or a backup is then useless without the passphrase.", function (e) { state.encryptKeys = e.target.checked; ppWrap.className = e.target.checked ? "" : "hidden"; }),
       ppWrap]);
  }

  function pathsStep() {
    return card("step 4", "Where things live", "Names and paths are written into the generated files exactly as typed, safely quoted. The defaults are fine for most setups.",
      [field("key folder (on this computer)", "keys", "text", "Where the onion key is kept. It IS your address: back it up, and never delete it by accident."),
       field("container name", "container", "text", "What the Tor container is called in the compose file."),
       field("image", "image", "text", "The HiddenForge image to run. Change it only to pin a specific version."),
       field("output folder name", "out", "text", "The folder you will save these files in. It only appears in hiddenforge.json, whose start command runs cd into it; no other file changes.")]);
  }

  // Step 1 is checked when the user leaves it, with messages for a person. The rules and
  // their wording live in render.js (R.check), beside the patterns generate() enforces;
  // the CLI-worded errors from there stay as the last gate at Generate.
  function validateServices() {
    var found = {}, first = null;
    state.services.forEach(function (s, i) {
      [["name", s.name], ["onion", s.onion, "port"], ["host", s.host], ["port", s.port]].forEach(function (f) {
        var msg = R.check[f[2] || f[0]](f[1]);
        if (msg) { found[i + "." + f[0]] = msg; if (!first) first = "svc:" + i + ":" + f[0]; }
      });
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

  // What to do with the files, in order; a string is text, {c: "..."} is a command.
  function list(items) {
    return el("ol", { class: "next" }, items.map(function (parts) {
      return el("li", {}, parts.map(function (p) {
        return typeof p === "string" ? document.createTextNode(p) : el("code", { text: p.c });
      }));
    }));
  }
  function afterSteps() {
    var keys = state.keys, name = state.services[0].name.trim(), podman = state.runtime === "podman";
    var asOwner = podman ? "podman unshare" : "sudo";
    return [el("h3", { text: "After you save the files" }), list([
      ["Save all four files in one folder (the output folder from step 4)."],
      ["Put your own compose.yml, the one that starts your app, in that same folder. HiddenForge does not write it."],
      ["Your app must be on the ", { c: "tor-internal" }, " network and must not publish any ports: in compose.yml give its service ", { c: "networks: [tor-internal]" }, " and no ", { c: "ports:" }, " line."],
      ["In that folder run ", { c: "chmod +x deploy.sh && ./deploy.sh" }, ". It prints your .onion address once Tor has created it; the site opens in Tor Browser once the service is reachable, usually within a few minutes."],
      ["Read the address again any time, from that folder, with no install: ",
        { c: R.composeExec(state.runtime) + " " + R.shlexQuote(state.container.trim()) + " hiddenforge show --name " + name }],
      ["For the backup (next step) you need the hiddenforge command-line tool: one Python 3.10+ file with nothing else to install (backups also need age or gpg). Download it, then install it where sudo also finds it: ",
        { c: "curl -O " + R.CLI_URL }, " then ", { c: R.CLI_INSTALL }],
      ["Back up the key folder (", { c: keys }, "). It is your address: if it is lost, so is the address, for good. Copying the folder does not work, because your own account cannot read the keys in it" +
        (podman ? "; they belong to a helper user ID that Podman gives the container, and podman unshare runs the command as that user. Run: " : ". Run, from that folder: "),
        { c: asOwner + " hiddenforge backup --keys " + R.shlexQuote(keys) + " --out ./keys-backup.tar.age" },
        ". It asks for a passphrase and writes one encrypted file. Keep that file and the passphrase somewhere other than this computer."],
      ["To remove everything later, see \"Uninstall\" below (it is also in README.txt)."]
    ])];
  }
  // Commands as README.txt gives them, for the engine chosen in step 2.
  function uninstallBox() {
    var podman = state.runtime === "podman", keys = R.shlexQuote(state.keys);
    return el("div", { class: "warnbox" }, [
      el("h3", { text: "Uninstall" }),
      el("div", { text: "From the folder holding the files, stop and remove the containers (the key folder stays):" }),
      el("pre", { class: "cmd", text: podman ?
        "DOCKER_HOST=unix://$XDG_RUNTIME_DIR/podman/podman.sock docker compose -f compose.yml -f compose.service.yml down" :
        "docker compose -f compose.yml -f compose.service.yml down" }),
      podman ? el("div", { text: "That is what deploy.sh uses. If you brought it up with podman-compose, use podman-compose -f compose.yml -f compose.service.yml down instead: the two tools name containers differently, so the one that started it must stop it. podman-compose also leaves the two networks it made, so remove them too (their names start with the folder's name, or the -p project name):" }) : null,
      podman ? el("pre", { class: "cmd", text: 'podman network rm "$(basename "$PWD")_tor-internal" "$(basename "$PWD")_tor-external"' }) : null,
      el("div", { class: "err", text: "WARNING: deleting the key folder deletes your .onion address for ever. Nothing can bring it back. Back it up first (see the backup step above) if you may want it again." }),
      el("div", { text: podman ?
        "Under rootless Podman the keys belong to a helper user ID that Podman gives your account, not to you, so an ordinary delete is refused. podman unshare runs the command as that helper user, which is allowed to delete them:" :
        "The keys belong to the container's tor user (uid 100), so deleting them takes sudo:" }),
      el("pre", { class: "cmd", text: (podman ? "podman unshare rm -r " : "sudo rm -r ") + keys })]);
  }
  // Shown at the top of every step. The page cannot carry its own hash, so it is compared with the copy
  // at the release tag; that exists only once the release is published, and the text says so.
  function trustBox() {
    var v = R.VERSION, tag = "v" + v;
    var url = "https://sambent.dev/sam/HiddenForge/raw/tag/" + tag + "/wizard/hiddenforge-wizard.html";
    return el("details", { class: "warnbox trust" }, [
      el("summary", { text: "Check that this page is the released one (needs bash and curl; works once " + v + " is published)" }),
      el("div", { text: "This page writes deploy.sh, a script you then run, and a tampered copy could write a different one. Save this page as hiddenforge-wizard.html, then in the same folder run:" }),
      el("pre", { class: "cmd", text: "diff <(sha256sum < hiddenforge-wizard.html) <(curl -fsS " + url + " | sha256sum) && echo same" }),
      el("div", { text: "It prints same when the page is identical to the copy at the release tag " + tag + ". Anything else (a difference, or an error) means do not use this page. Until " + v + " is published the tag does not exist, so there is nothing to compare with: treat a page you got before then as unchecked. signatures/ in the repository holds the signed image digest, not a hash of this page." }),
      el("div", { text: "With git instead of curl, in a clone of the repository (git clone https://sambent.dev/sam/HiddenForge.git): git -C HiddenForge show " + tag + ":wizard/hiddenforge-wizard.html | sha256sum, compared with sha256sum hiddenforge-wizard.html." })]);
  }

  function generateStep() {
    var err = el("div", { class: "err" }), files = el("div", { class: "files" }), after = [], warns = [];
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
      err.className = "err ok"; err.textContent = "Generated: four files, below.";
      state.services.forEach(function (s) {
        if (R.isLoopback(s.host)) {
          warns.push(el("div", { class: "warnbox", role: "note", text: "Warning: " + R.loopbackWarning(s.host.trim(), s.name.trim()) }));
        }
      });
      after = afterSteps();
    } catch (e) { err.textContent = "error: " + e.message; }
    return card("step 5", "Your files", "The same four files the hiddenforge setup command writes for the same answers. The one difference is in hiddenforge.json, a file for other programs: it holds the output folder name you typed in step 4, where the command writes the full path.",
      [err].concat(warns, after, [files, after.length ? uninstallBox() : null,
        el("div", { class: "hint", text: "Before you run deploy.sh, check this page against the released copy: the box at the top of the page says how." })]));
  }

  function render(focusTarget) {
    app.textContent = "";
    app.appendChild(trustBox());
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
