/* HiddenForge setup wizard: file generation.
 *
 * Pure functions, no DOM, no network. They produce exactly the files
 * `hiddenforge setup` writes (scripts/hiddenforge render_*), byte for byte;
 * each release runs them under Node against the CLI to prove it.
 */
(function (root) {
  "use strict";

  var VERSION = "3.0.3";
  var CONTRACT_VERSION = 1;
  var SECRET_FILE = "hs_ed25519_secret_key";

  // ── validators (scripts/hiddenforge) ─────────────────────────────────────
  // Each rule is stated once, as constants. The patterns, the CLI-worded errors that
  // generate() throws and the plain-language messages the page shows (check, below)
  // are all built from them, so they cannot disagree.
  var NAME_MAX = 63;
  var HOST_MAX = 253;
  var PORT_MIN = 1, PORT_MAX = 65535;
  var NAME_RE = new RegExp("^[a-z0-9][a-z0-9-]{0," + (NAME_MAX - 1) + "}$");
  var CONTAINER_RE = /^[a-zA-Z0-9][a-zA-Z0-9_.-]*$/;
  var IMAGE_RE = /^[a-zA-Z0-9][a-zA-Z0-9._/:@-]{0,254}$/;
  var HOST_RE = new RegExp("^[a-zA-Z0-9._-]{1," + HOST_MAX + "}$");

  function pyRepr(s) {
    var q = (s.indexOf("'") >= 0 && s.indexOf('"') < 0) ? '"' : "'";
    var out = q;
    for (var i = 0; i < s.length; i++) {
      var c = s[i], cp = s.charCodeAt(i);
      if (c === "\\") out += "\\\\";
      else if (c === "\n") out += "\\n";
      else if (c === "\r") out += "\\r";
      else if (c === "\t") out += "\\t";
      else if (c === q) out += "\\" + c;
      else if (cp < 0x20 || cp === 0x7f) out += "\\x" + ("0" + cp.toString(16)).slice(-2);
      else out += c;
    }
    return out + q;
  }

  function validateName(n) {
    if (!NAME_RE.test(n)) {
      throw new Error("invalid service name " + pyRepr(n) + ": lowercase letters, digits and hyphens " +
        "only, must start alphanumeric, max " + NAME_MAX + " chars (it becomes a directory under the key volume)");
    }
    return n;
  }
  function validateContainer(n) {
    if (!CONTAINER_RE.test(n)) throw new Error("invalid container name " + pyRepr(n));
    return n;
  }
  function validateImage(v) {
    if (!IMAGE_RE.test(v || "")) {
      throw new Error("invalid image reference " + pyRepr(v) + ": expected registry/name[:tag]" +
        "[@sha256:...] with no spaces, newlines, or leading '-'");
    }
    return v;
  }
  function validateKeysDir(v) {
    if (!v || Array.from(v).length > 4096) throw new Error("key directory path must be 1-4096 characters");
    var chars = Array.from(v);
    for (var i = 0; i < chars.length; i++) {
      var cp = chars[i].codePointAt(0);
      if (cp < 0x20 || cp === 0x7f) {
        throw new Error("key directory path contains a control character (" + pyRepr(chars[i]) +
          "); it is written into a compose file and a shell script");
      }
    }
    return v;
  }
  function portOk(s) { return /^[0-9]+$/.test(s) && +s >= PORT_MIN && +s <= PORT_MAX; }
  function parseBackend(b) {
    var i = b.lastIndexOf(":");
    if (i < 0) throw new Error("--backend must be host:port, got " + pyRepr(b));
    var host = b.slice(0, i), port = b.slice(i + 1);
    if (!host || !portOk(port)) {
      throw new Error("--backend must be host:port with port " + PORT_MIN + "-" + PORT_MAX + ", got " + pyRepr(b));
    }
    if (!HOST_RE.test(host)) throw new Error("invalid backend host " + pyRepr(host));
    return [host, port];
  }

  // The same rules for a person filling in a field: null when the value is fine, otherwise
  // a plain sentence that says what is allowed. The page (ui.js) shows these as they are.
  var check = {
    name: function (v) {
      v = (v || "").trim();
      if (!v) return "Give this service a name.";
      if (!NAME_RE.test(v)) {
        return "Use only lowercase letters, digits and hyphens (a-z, 0-9, -). Start with a letter or digit. " +
          "Up to " + NAME_MAX + " characters.";
      }
      return null;
    },
    host: function (v) {
      v = (v || "").trim();
      if (!v) return "Enter your app's service name from your compose file, for example web.";
      if (!HOST_RE.test(v)) {
        return "Use only letters, digits, dots, hyphens and underscores, with no spaces or colons. " +
          "Up to " + HOST_MAX + " characters.";
      }
      return null;
    },
    port: function (v) {
      return portOk((v || "").trim()) ? null : "Use a whole number from " + PORT_MIN + " to " + PORT_MAX + ".";
    }
  };

  // A backend on the Tor container's own loopback is valid and is written, but Tor will not find an
  // app that runs in another container there. Not an error: the person is told (the CLI's `setup`
  // warns on stderr, in the same words).
  function isLoopback(host) {
    var h = (host || "").trim().replace(/^\[|\]$/g, "").toLowerCase();
    if (h === "localhost" || h === "::1") return true;
    var p = h.split(".");
    return p.length === 4 && p[0] === "127" && p.every(function (x) { return /^[0-9]+$/.test(x) && +x <= 255; });
  }
  function loopbackWarning(host, name) {
    return "backend host " + host + (name ? " (service " + name + ")" : "") + " is the Tor container itself, " +
      "not your app. Tor looks for the backend inside its own container, so it will not find an app that " +
      "runs in another one. Use your app's service name from compose.yml, for example web.";
  }
  var warn = {
    host: function (v) { v = (v || "").trim(); return isLoopback(v) ? loopbackWarning(v) : null; }
  };

  // ── quoting ───────────────────────────────────────────────────────────────
  function shlexQuote(s) {
    if (s === "") return "''";
    if (/^[A-Za-z0-9@%+=:,./_-]+$/.test(s)) return s;
    return "'" + s.split("'").join("'\"'\"'") + "'";
  }
  function yamlDq(v) {
    var out = '"';
    for (var ch of v) {
      var cp = ch.codePointAt(0);
      if (ch === '"' || ch === "\\") out += "\\" + ch;
      else if (cp >= 0x20 && cp < 0x7f) out += ch;
      else if (cp <= 0xffff) out += "\\u" + ("000" + cp.toString(16)).slice(-4);
      else out += "\\U" + ("0000000" + cp.toString(16)).slice(-8);
    }
    return out + '"';
  }
  // " --keys <dir>" for the commands setup prints, empty for the default directory.
  function keysFlag(keys) { return keys === "./tor-keys" ? "" : " --keys " + shlexQuote(keys); }
  function envVar(n) { return n.toUpperCase().split("-").join("_") + "_TOR_SERVICE_HOSTS"; }
  function isIpLiteral(h) {
    if (/^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/.test(h)) return true;
    return h.indexOf(":") >= 0 && /^[0-9a-fA-F:.]+$/.test(h);
  }

  // ── Python json.dumps(indent=2, sort_keys=True), ensure_ascii ─────────────
  function jsonStr(s) {
    var out = '"';
    for (var i = 0; i < s.length; i++) {
      var c = s[i], cp = s.charCodeAt(i);
      if (c === '"') out += '\\"';
      else if (c === "\\") out += "\\\\";
      else if (c === "\n") out += "\\n";
      else if (c === "\r") out += "\\r";
      else if (c === "\t") out += "\\t";
      else if (c === "\b") out += "\\b";
      else if (c === "\f") out += "\\f";
      else if (cp < 0x20 || cp > 0x7e) out += "\\u" + ("000" + cp.toString(16)).slice(-4);
      else out += c;
    }
    return out + '"';
  }
  function pyDumps(v, level) {
    level = level || 0;
    var pad = function (n) { return "\n" + " ".repeat(n * 2); };
    if (v === null) return "null";
    if (v === true) return "true";
    if (v === false) return "false";
    if (typeof v === "number") return String(v);
    if (typeof v === "string") return jsonStr(v);
    if (Array.isArray(v)) {
      if (!v.length) return "[]";
      return "[" + v.map(function (x) { return pad(level + 1) + pyDumps(x, level + 1); }).join(",") + pad(level) + "]";
    }
    var keys = Object.keys(v).sort();
    if (!keys.length) return "{}";
    return "{" + keys.map(function (k) { return pad(level + 1) + jsonStr(k) + ": " + pyDumps(v[k], level + 1); }).join(",") + pad(level) + "}";
  }

  function sortedServices(services) {
    return Object.keys(services).sort().map(function (n) { return [n, services[n]]; });
  }

  // ── the three files + descriptor ──────────────────────────────────────────
  function renderCompose(services, o) {
    var svc = sortedServices(services);
    var envLines = svc.map(function (s) { return "      " + envVar(s[0]) + ': "' + s[1].join(",") + '"\n'; }).join("");
    var secretUse = "", secretDef = "";
    if (o.passphraseFile !== null) {
      envLines += "      HIDDENFORGE_KEY_PASSPHRASE_FILE: /run/secrets/hiddenforge_key_passphrase\n";
      secretUse = "    secrets:\n      - hiddenforge_key_passphrase\n";
      secretDef = "\nsecrets:\n  hiddenforge_key_passphrase:\n    file: " + yamlDq(o.passphraseFile) + "\n";
    }
    var hostSet = {};
    svc.forEach(function (s) {
      s[1].forEach(function (m) { var p = m.split(":"); if (p.length === 3 && p[1]) hostSet[p[1]] = 1; });
    });
    var hosts = Object.keys(hostSet).sort().filter(function (h) { return CONTAINER_RE.test(h) && !isIpLiteral(h); });
    var depBlock = hosts.length ? "    depends_on:\n" + hosts.map(function (h) { return "      - " + h + "\n"; }).join("") : "";
    var docker = o.runtime === "docker";
    var apparmor = docker ? "      - apparmor=docker-default\n" : "";
    var torTmpfs = "- /var/lib/tor:rw,noexec,nosuid,nodev,size=64m";
    var etcTmpfs = "- /etc/tor:rw,noexec,nosuid,nodev,size=8m";
    if (docker) torTmpfs += ",uid=100,gid=101,mode=0700";
    if (o.noRoot) {
      if (docker) etcTmpfs += ",uid=100,gid=101";
      else { torTmpfs += ",mode=0700,U"; etcTmpfs += ",U"; }
    }
    var composeCmd = o.runtime === "podman" ? "podman-compose" : "docker compose";
    var restart = o.runtime === "podman" ? "always" : "unless-stopped";
    var healthcheck = o.runtime === "podman" ? "" :
      '    healthcheck:\n      test: ["CMD", "hiddenforge", "healthcheck"]\n' +
      "      interval: 60s\n      timeout: 10s\n      start_period: 120s\n      retries: 3\n";
    var header = "# hiddenforge compose fragment (hiddenforge v" + VERSION + ", contract " + CONTRACT_VERSION + ").";
    if (o.noRoot) header += "\n# No-root mode: the container runs as the tor user (100:101) with no capabilities at all.";
    var userLine = o.noRoot ? '    user: "100:101"\n' : "";
    var caps = o.noRoot ? "    cap_drop: [ALL]\n" : "    cap_drop: [ALL]\n    cap_add: [CHOWN, DAC_OVERRIDE, FOWNER, SETUID, SETGID]\n";
    var keysMount = yamlDq(o.keys + ":/var/lib/tor/hidden_service");
    return header + "\n" +
      "# Merge it into YOUR compose file; do not edit it:\n#\n" +
      "#   " + composeCmd + " -f compose.yml -f compose.service.yml up -d\n#\n" +
      "# Your backend service must join the `tor-internal` network below and must NOT\n" +
      "# publish any ports. hiddenforge reaches it by service name; the resolved IP is\n" +
      "# pinned into the torrc at container start.\n#\n" +
      "# Address:  hiddenforge show --json --name " + svc[0][0] + "\n" +
      "# Ready:    hiddenforge status --json   (poll the `ready` field)\n#\n" +
      "# Do not remove these flags.\n\n" +
      "networks:\n  tor-internal:\n    internal: true\n  tor-external: {}\n\n" +
      "services:\n  " + o.container + ":\n    image: " + o.image + "\n    restart: " + restart + "\n" +
      userLine + caps +
      "    security_opt:\n      - no-new-privileges:true\n" + apparmor +
      "    read_only: true\n    pids_limit: 256\n    mem_limit: 512m\n    memswap_limit: 512m\n    cpus: 1.0\n" +
      "    ulimits:\n      nofile:\n        soft: 8192\n        hard: 8192\n" +
      "    tmpfs:\n      - /tmp:rw,noexec,nosuid,nodev,size=64m\n      " + etcTmpfs + "\n      " + torTmpfs + "\n" +
      "    logging:\n      driver: none\n    environment:\n" + envLines +
      "    volumes:\n      - " + keysMount + "\n    networks:\n      - tor-internal\n      - tor-external\n" +
      "    # No DNS leaves the container: backend names still resolve on the internal\n" +
      "    # network, but a name that does not (a backend down or not up yet) is never\n" +
      "    # forwarded upstream. Tor itself needs no DNS.\n    dns: 127.0.0.1\n" +
      secretUse + healthcheck + depBlock + secretDef;
  }

  function renderDeploy(services, o) {
    var names = sortedServices(services).map(function (s) { return shlexQuote(s[0]); }).join(" ");
    var keysQ = shlexQuote(o.keys);
    var disp = o.keys.split("\\").join("\\\\").split('"').join("'").split("$").join("\\$").split("`").join("'");
    var engineCheck, up, bringUp;
    if (o.runtime === "podman") {
      engineCheck = 'COMPOSE=""\n' +
        'SOCK="${XDG_RUNTIME_DIR:-/run/user/$(id -u)}/podman/podman.sock"\n' +
        "for p in /usr/libexec/docker/cli-plugins/docker-compose \\\n" +
        "         /usr/lib/docker/cli-plugins/docker-compose \\\n" +
        "         /usr/local/lib/docker/cli-plugins/docker-compose \\\n" +
        '         "$HOME/.docker/cli-plugins/docker-compose"; do\n' +
        '    if [ -x "$p" ] && [ -S "$SOCK" ]; then\n' +
        '        COMPOSE="$p"\n        export DOCKER_HOST="unix://$SOCK"\n        break\n    fi\ndone\n' +
        'if [ -z "$COMPOSE" ]; then\n    if command -v podman-compose >/dev/null 2>&1; then\n' +
        "        COMPOSE=podman-compose\n" +
        '        echo "note: podman-compose does not apply pids_limit (before 1.1) or" >&2\n' +
        '        echo "memswap_limit; Docker Compose on the Podman socket does (README)." >&2\n' +
        "    else\n" +
        '        echo "Neither Docker Compose (with podman.socket) nor podman-compose found." >&2\n' +
        "        exit 1\n    fi\nfi";
      up = '"$COMPOSE"';
      bringUp = "SERVICES=\"\"\n" +
        "RUNNING=\"\"\n" +
        "if [ \"$COMPOSE\" != podman-compose ]; then\n" +
        "    SERVICES=$(\"$COMPOSE\" -f \"$BASE\" -f compose.service.yml config --services 2>/dev/null | sort || :)\n" +
        "    RUNNING=$(\"$COMPOSE\" -f \"$BASE\" -f compose.service.yml ps --services --status running 2>/dev/null | sort || :)\n" +
        "fi\n" +
        "if [ -n \"$SERVICES\" ] && [ \"$SERVICES\" = \"$RUNNING\" ]; then\n" +
        "    echo \"The stack is already running, so it is left as it is: Docker Compose on Podman's\"\n" +
        "    echo \"socket would restart every container (it takes a network's name for a change).\"\n" +
        "    echo \"To apply an edited compose file or a newer image, run this instead:\"\n" +
        "    printf '%s\\n' '  DOCKER_HOST=unix://$XDG_RUNTIME_DIR/podman/podman.sock docker compose -f compose.yml -f compose.service.yml up -d --force-recreate'\n" +
        "else\n" +
        "    \"$COMPOSE\" -f \"$BASE\" -f compose.service.yml up -d\n" +
        "fi";
    } else {
      engineCheck = "if ! command -v docker >/dev/null 2>&1; then\n" +
        '    echo "docker not installed. Install Docker Engine first." >&2\n    exit 1\nfi';
      up = "docker compose";
      bringUp = 'docker compose -f "$BASE" -f compose.service.yml up -d';
    }
    var containerQ = shlexQuote(o.container);
    var ownStep = "";
    if (o.noRoot) {
      ownStep = o.runtime === "podman" ?
        'echo "==> Handing the key directory to the tor user (100:101)"\npodman unshare chown -R 100:101 ' + keysQ + "\n" :
        'if [ "$(stat -c %u:%g ' + keysQ + ')" != "100:101" ]; then\n' +
        '    echo "==> Handing the key directory to the tor user (100:101); sudo asks once"\n' +
        "    sudo chown -R 100:101 " + keysQ + "\nfi\n";
    }
    if (o.passphraseFile !== null) {
      var ppQ = shlexQuote(o.passphraseFile);
      ownStep += "if [ ! -s " + ppQ + " ]; then\n" +
        '    echo "==> Creating a random key passphrase (keys are encrypted at rest)"\n' +
        "    (umask 077; head -c 32 /dev/urandom | base64 > " + ppQ + ")\n" +
        '    echo "    BACK IT UP, separately from the key directory: without it the"\n' +
        '    echo "    address is lost. Kept on this disk it protects backups only."\nfi\n';
      if (o.noRoot) {
        ownStep += o.runtime === "podman" ? "podman unshare chown 100:101 " + ppQ + "\n" :
          'if [ "$(stat -c %u:%g ' + ppQ + ')" != "100:101" ]; then\n    sudo chown 100:101 ' + ppQ + "\nfi\n";
      }
    }
    // 0751 for the default (root) container, whose tor user (uid 100) must traverse the
    // directory; 0700 in no-root mode, where the directory is handed to tor.
    var keyMode = o.noRoot ? "chmod 700 " + keysQ + " 2>/dev/null || :\n" :
      "# Traverse-only for the container's tor user (uid 100), as the container sets it;\n" +
      "# never 0700, which would lock a running container out of its keys.\n" +
      "chmod 751 " + keysQ + " 2>/dev/null || :\n";
    var statusLine = shlexQuote("  hiddenforge status --container " + o.container + " --keys " + keysQ);
    var persisted;
    if (o.runtime === "podman") {
      var showCmd = shlexQuote("  hiddenforge show --container " + o.container + " --keys " + keysQ + " --name ");
      persisted = '        echo "Address files: ' + disp + '/$svc.onion, written once the service is reachable."\n' +
        '        echo "(' + disp + '/$svc/hostname belongs to the tor user; the host cannot read it)."\n' +
        '        echo "Read the address now with:"\n' +
        "        printf '%s\\n' " + showCmd + '"$svc"\n';
    } else {
      persisted = '        echo "Address files: ' + disp + '/$svc/hostname now, ' + disp +
        '/$svc.onion once the service is reachable."\n';
    }
    return "#!/usr/bin/env bash\n" +
      "# hiddenforge, one-shot deploy. Generated by `hiddenforge setup`.\n" +
      "# Usage: ./deploy.sh [path/to/your-compose.yml]\nset -euo pipefail\n" +
      'cd "$(dirname "$0")"\n\nBASE="${1:-compose.yml}"\n' + engineCheck + "\n" +
      'if [ ! -f "$BASE" ]; then\n' +
      '    echo "error: $BASE not found. Put your own compose.yml, with your backend service," >&2\n' +
      '    echo "in $(pwd), next to compose.service.yml, or give its path: ./deploy.sh <path>" >&2\n' +
      "    exit 1\nfi\n\n" +
      'echo "==> Preparing key directory ' + disp + '"\nmkdir -p ' + keysQ + "\n" + keyMode +
      ownStep + "\n" +
      'echo "==> Bringing the stack up"\n' + bringUp + "\n\n" +
      'echo "==> Waiting for the .onion address(es) (up to 600s each)"\n' +
      "for svc in " + names + "; do\n" +
      '    onion=""\n    for _ in $(seq 1 600); do\n' +
      "        onion=$(" + up + ' -f "$BASE" -f compose.service.yml exec -T ' + containerQ + " \\\n" +
      "            hiddenforge show --name \"$svc\" 2>/dev/null | awk '/\\.onion$/{print $2}' || true)\n" +
      '        if [ -n "$onion" ]; then break; fi\n        sleep 1\n    done\n    echo\n' +
      '    echo "================================================================="\n' +
      '    if [ -n "$onion" ]; then\n        echo "$svc .onion: $onion"\n' +
      persisted + "    else\n" +
      '        echo "$svc: no address yet. Container logging is off by design; run"\n' +
      "        printf '%s\\n' " + statusLine + "\n    fi\ndone\n" +
      "echo \"The address WORKS only once 'hiddenforge status' reports ready: true (Tor\"\n" +
      'echo "must publish it to the network first; a few minutes on a first boot)."\n' +
      'echo "BACK UP THE ENTIRE ' + disp + ' DIRECTORY. It IS your address."\n' +
      'echo "Copying it copies nothing you can read; README.txt has the command that works."\n' +
      'echo "================================================================="\n';
  }

  // What starts a command inside the running tor container, for the engine (README.txt and the page).
  function composeExec(runtime) {
    return (runtime === "podman" ? "DOCKER_HOST=unix://$XDG_RUNTIME_DIR/podman/podman.sock " : "") +
      "docker compose -f compose.yml -f compose.service.yml exec";
  }
  var CLI_URL = "https://sambent.dev/sam/HiddenForge/raw/tag/v" + VERSION + "/scripts/hiddenforge";
  var CLI_INSTALL = "sudo install -m 0755 hiddenforge /usr/local/bin/hiddenforge";

  function renderReadme(services, o) {
    var svc = sortedServices(services);
    var block = svc.map(function (s) { return "  " + s[0] + ": " + envVar(s[0]) + '="' + s[1].join(",") + '"'; }).join("\n");
    var names = svc.map(function (s) { return s[0]; }).join(", ");
    var composeCmd = o.runtime === "podman" ? "podman-compose" : "docker compose";
    var down = o.runtime === "podman" ?
      "DOCKER_HOST=unix://$XDG_RUNTIME_DIR/podman/podman.sock docker compose -f compose.yml -f compose.service.yml down\n" +
      "(That is what deploy.sh uses. If you brought it up with podman-compose, use\n  podman-compose -f compose.yml -f compose.service.yml down\n" +
      "instead, and then remove the two networks it leaves behind (their names start with\n" +
      "this folder's name, or the -p project name):\n" +
      '  podman network rm "$(basename "$PWD")_tor-internal" "$(basename "$PWD")_tor-external")' :
      "docker compose -f compose.yml -f compose.service.yml down";
    var podman = o.runtime === "podman";
    var execCmd = composeExec(o.runtime);
    var backUpHow = podman ?
      "Do not copy the folder: its service folders belong to one of your subordinate uids\n" +
      "(the container's tor user), so your own account copies nothing from them. `podman\n" +
      "unshare` runs the command in the user namespace where you own them; it writes one\n" +
      "encrypted file (it asks for a passphrase):" :
      "Do not copy the folder: its service folders belong to the container's tor user\n" +
      "(uid 100), so your own account copies nothing from them. This command can read them\n" +
      "and writes one encrypted file (it asks for a passphrase):";
    var asOwner = podman ? "podman unshare" : "sudo";
    var deleteKeys = o.runtime === "podman" ?
      "The keys belong to a subordinate uid of yours, not to you, so `podman unshare`\n" +
      "(which enters the user namespace where you own them) deletes them:\n  podman unshare rm -r " + shlexQuote(o.keys) :
      "The keys belong to the container's tor user (uid 100), so deleting them needs sudo:\n  sudo rm -r " + shlexQuote(o.keys);
    return "hiddenforge, your setup\n=========================\n\nServices:\n" + block + "\n" +
      "Image:     " + o.image + "\nKeys:      " + o.keys + "\n\n" +
      "How to bring it up\n------------------\n" +
      "1. Put your own compose.yml, with your backend service in it, in this folder next\n   to compose.service.yml. hiddenforge does not write it; deploy.sh and the\n   command in step 3 read it from here.\n" +
      "2. Make sure every backend service joins the `tor-internal` network and has no\n   published ports.\n" +
      "3. ./deploy.sh   (or: " + composeCmd + " -f compose.yml -f compose.service.yml up -d)\n\n" +
      "Where the addresses live\n------------------------\n" +
      "  " + o.keys + "/<service>/hostname   <- Tor's own hostname file\n" +
      "  " + o.keys + "/<service>.onion      <- world-readable copy, written once the service is reachable\n\n" +
      "Read one any time, from this folder:\n  " + execCmd + " " + shlexQuote(o.container) + " hiddenforge show --name <service>\n" +
      'or with the hiddenforge command (see "The hiddenforge command" below):\n' +
      "  hiddenforge show --keys " + shlexQuote(o.keys) + " --name <service> --json\n\n" +
      "Services: " + names + "\n\n" +
      "Back up the keys\n----------------\n" +
      "BACK UP THE ENTIRE " + o.keys + " DIRECTORY. A key IS a .onion address.\n" +
      "Losing it loses that address permanently.\n\n" +
      backUpHow + "\n" +
      "  " + asOwner + " hiddenforge backup --keys " + shlexQuote(o.keys) + " --out ./keys-backup.tar.age\n" +
      "Keep that file, and the passphrase, somewhere other than this machine. To bring the\n" +
      "address back (after an uninstall, or on a new machine), put the folder back and restore:\n" +
      "  mkdir -p " + shlexQuote(o.keys) + "\n" +
      "  hiddenforge restore --keys " + shlexQuote(o.keys) + " --input ./keys-backup.tar.age\n" +
      "(If a container already used that folder, put " + asOwner + " in front of the restore command.)\n\n" +
      "The hiddenforge command\n-----------------------\n" +
      "The hiddenforge commands that run on this machine (backup, restore, show --keys) need\n" +
      "its command-line tool: one Python 3.10+ file with nothing else to install (backups also\n" +
      "need age or gpg). Install it where sudo also finds it:\n" +
      "  curl -O " + CLI_URL + "\n" +
      "  " + CLI_INSTALL + "\n" +
      "Check the release keys before trusting it: https://sambent.dev/sam/HiddenForge/src/branch/master/signatures/README.md\n\n" +
      "If a backend is recreated on a different IP, hiddenforge notices and restarts\n" +
      "itself to follow it (this needs the restart policy the fragment sets).\n\n" +
      "Uninstall\n---------\n" +
      "From this folder, stop and remove the containers (the key directory stays):\n" +
      "  " + down + "\n\n" +
      "WARNING: deleting the key directory deletes your .onion address(es) for ever.\n" +
      "Nothing can bring one back. Back up " + o.keys + ' first (see "Back up the keys" above) if\n' +
      "you may want it again.\n" +
      deleteKeys + "\n";
  }

  function renderDescriptor(services, o) {
    var svc = sortedServices(services);
    var composeCmd = o.runtime === "podman" ? "podman-compose" : "docker compose";
    // The user's compose.yml sits in the output folder beside the fragment, so the command
    // starts there and works from any current directory.
    var merge = "cd " + shlexQuote(o.out) + " && " + composeCmd + " -f compose.yml -f compose.service.yml up -d";
    var list = svc.map(function (s) {
      return {
        name: s[0], env_var: envVar(s[0]), env_value: s[1].join(","),
        address_command: "hiddenforge show --json --name " + s[0] + keysFlag(o.keys),
        address_file: o.keys + "/" + s[0] + ".onion",
        key_path: o.keys + "/" + s[0] + "/" + SECRET_FILE
      };
    });
    var first = list[0];
    var d = {
      name: first.name, env_var: first.env_var, env_value: first.env_value, services: list,
      backend: svc[0][1][0].split(":")[1], image: o.image, keys: o.keys, container: o.container,
      runtime: o.runtime, onion_port: parseInt(svc[0][1][0].split(":")[0], 10), output_dir: o.outputDir, merge: merge,
      address_command: first.address_command,
      ready_command: "hiddenforge status --json" + keysFlag(o.keys), bare_command: merge,
      address_file: first.address_file, key_path: first.key_path,
      contract_version: CONTRACT_VERSION, hiddenforge_version: VERSION
    };
    if (o.noRoot) d.no_root = true;
    if (o.passphraseFile !== null) { d.encrypt_keys = true; d.passphrase_file = o.passphraseFile; }
    return pyDumps(d) + "\n";
  }

  /* opts: {services: {name: ["onion:host:port", ...]}, image, keys, container,
   *        runtime, noRoot, encryptKeys, passphraseFile, onionPort, out, outputDir}
   * Returns {files: {name: text}} or throws Error(message) exactly as setup would. */
  function generate(opts) {
    var services = {};
    Object.keys(opts.services || {}).forEach(function (n) {
      validateName(n);
      services[n] = [];
      opts.services[n].forEach(function (m) {
        if (services[n].indexOf(m) < 0) services[n].push(m);
      });
    });
    if (!Object.keys(services).length) throw new Error("--backend service:port is required (or --service/--services)");
    var o = {
      image: validateImage(opts.image),
      keys: validateKeysDir(opts.keys),
      container: validateContainer(opts.container),
      runtime: opts.runtime === "podman" ? "podman" : "docker",
      noRoot: !!opts.noRoot,
      passphraseFile: opts.encryptKeys ? validateKeysDir(opts.passphraseFile || "./key-passphrase.txt") : null,
      onionPort: opts.onionPort || 80,
      out: opts.out || "hiddenforge-deploy",
      outputDir: opts.outputDir || opts.out || "hiddenforge-deploy"
    };
    if (!(o.onionPort >= 1 && o.onionPort <= 65535)) {
      throw new Error("--onion-port must be 1-65535, got " + o.onionPort + ". Emitting it anyway would write a " +
        "compose file whose service the container drops at boot, with the reason only in the container log.");
    }
    return {
      files: {
        "compose.service.yml": renderCompose(services, o),
        "deploy.sh": renderDeploy(services, o),
        "README.txt": renderReadme(services, o),
        "hiddenforge.json": renderDescriptor(services, o)
      }
    };
  }

  var api = {
    VERSION: VERSION, generate: generate, parseBackend: parseBackend, portOk: portOk,
    validateName: validateName, check: check, warn: warn, isLoopback: isLoopback,
    loopbackWarning: loopbackWarning, shlexQuote: shlexQuote, yamlDq: yamlDq, pyDumps: pyDumps,
    composeExec: composeExec, CLI_URL: CLI_URL, CLI_INSTALL: CLI_INSTALL
  };
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  else root.HFRender = api;
})(this);
