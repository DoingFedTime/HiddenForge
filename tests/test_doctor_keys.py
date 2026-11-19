"""doctor and show against a key volume the host user may not enter.

On a running Docker deployment every service directory is 0700 and owned by the
container's `tor` user, so from the host `lstat` inside it fails with EACCES.
That is the correct state, and it used to make `doctor` FAIL every service, on
the project's own recommended deployment, via the command docs/INTEGRATION.md
gives for verifying one. These tests reproduce the directory with mode 000 on a
directory the test user owns, which gives the same EACCES.
"""
import json
import os
import subprocess

import pytest

from loader import load_file, repo_root

REPO = repo_root(__file__)

pytestmark = pytest.mark.skipif(
    os.geteuid() == 0,
    reason="root bypasses directory permissions, so EACCES cannot be reproduced")


@pytest.fixture(scope="module")
def hf():
    return load_file(REPO / "scripts" / "hiddenforge", "hf_cli_doctor_keys")


@pytest.fixture
def closed_keys(tmp_path):
    keys = tmp_path / "tor-keys"
    (keys / "app").mkdir(parents=True)
    (keys / "app" / "hs_ed25519_secret_key").write_bytes(b"\x00" * 96)
    os.chmod(keys, 0o751)  # noqa: S103 - the mode the entrypoint really sets
    os.chmod(keys / "app", 0o000)
    yield keys
    os.chmod(keys / "app", 0o700)


def _doctor(hf, monkeypatch, capsys, keys, in_container, torrc_services=("app",),
            health=None, config_user="", mounts=None, pass_keys=True, engine="docker"):
    info = {"HostConfig": {"CapDrop": ["ALL"],
                           "CapAdd": ["CHOWN", "DAC_OVERRIDE", "FOWNER", "SETUID", "SETGID"],
                           "SecurityOpt": ["no-new-privileges:true"],
                           "ReadonlyRootfs": True, "PidsLimit": 256,
                           "Memory": 1, "MemorySwap": 1, "LogConfig": {"Type": "none"},
                           "RestartPolicy": {"Name": "unless-stopped"}},
            "NetworkSettings": {"Ports": {}}, "State": {"Running": True},
            "Config": {"User": config_user}}
    if health:
        info["State"]["Health"] = {"Status": health}
    if mounts is not None:
        info["Mounts"] = mounts
    asked = []

    def exec_json(container, argv):
        asked.append((container, argv))
        return in_container

    monkeypatch.setattr(hf, "_docker_inspect", lambda c: (info, None))
    monkeypatch.setattr(hf, "_resolve_container", lambda c: "cid")
    monkeypatch.setattr(hf, "_engine", lambda: engine)
    monkeypatch.setattr(hf, "_is_rootless", lambda: False)
    monkeypatch.setattr(hf, "_docker_exec_json", exec_json)
    monkeypatch.setattr(hf, "_inspect", lambda c: {
                        "torrc": "ClientOnly 1\nExitPolicy reject *:*\nSafeLogging 1\n"
                        "AvoidDiskWrites 1\nDisableDebuggerAttachment 1\n"
                        "FetchUselessDescriptors 0\nVanguardsLiteEnabled 1\n"
                        "HiddenServicePoWDefensesEnabled 1\n"
                        "HiddenServiceEnableIntroDoSDefense 1\nHiddenServiceVersion 3\n"
                        + "".join(f"HiddenServiceDir /var/lib/tor/hidden_service/{n}\n"
                                  for n in torrc_services)})
    monkeypatch.setattr(hf, "_run", lambda cmd, **kw: subprocess.CompletedProcess(
        cmd, 1, "", ""))
    rc = hf.main(["doctor", "--container", "tor", *(["--keys", str(keys)] if pass_keys else []),
                  "--json"])
    doc = json.loads(capsys.readouterr().out)
    return rc, doc, {c["check"]: c for c in doc["checks"]}, asked


def _inner(secret_mode_ok=True):
    return {"checks": [
        {"check": "key dir app is 0700", "ok": True, "detail": "mode=0o700",
         "severity": "fail"},
        {"check": "secret key app is 0600", "ok": secret_mode_ok,
         "detail": "mode=0o600" if secret_mode_ok else "mode=0o644", "severity": "fail"},
        {"check": "key volume is not group/world writable or world readable",
         "ok": False, "detail": "mode=0o770", "severity": "warn"},
    ]}


def test_a_tor_owned_service_directory_is_not_a_failure(hf, monkeypatch, capsys,
                                                         closed_keys):
    rc, doc, checks, asked = _doctor(hf, monkeypatch, capsys, closed_keys, _inner())
    assert "key modes for app" not in checks
    assert rc == 0, doc["failures"]
    assert checks["secret key app is 0600 (checked in container)"]["ok"] is True
    # Asked through the in-image doctor, which reads as the tor user who owns
    # the directory; and only about key checks for the service the host could
    # not see, not the whole in-container report.
    assert asked and asked[0][1] == [hf.HF_IN_IMAGE, "doctor", "--keys-only", "--json"]
    assert not any("(checked in container)" in k and "volume" in k for k in checks)


def test_a_bad_mode_seen_from_inside_still_fails(hf, monkeypatch, capsys, closed_keys):
    """Delegating must not soften anything: a wrong mode inside is a failure."""
    rc, doc, _checks, _ = _doctor(hf, monkeypatch, capsys, closed_keys,
                                  _inner(secret_mode_ok=False))
    assert rc == hf.EXIT_FAIL
    assert "secret key app is 0600 (checked in container)" in doc["failures"]


def test_a_container_that_cannot_be_asked_is_said_not_passed(hf, monkeypatch, capsys,
                                                              closed_keys):
    """Not a FAIL (nothing is known to be wrong) and not silence (nothing was
    checked): a named warning."""
    _rc, doc, checks, _ = _doctor(hf, monkeypatch, capsys, closed_keys, None)
    assert checks["key modes for app"]["severity"] == "warn"
    assert "key modes for app" in doc["warnings"]


def test_keys_only_on_the_host_reports_what_it_could_not_inspect(hf, capsys,
                                                                 closed_keys):
    rc = hf.main(["doctor", "--keys-only", "--keys", str(closed_keys), "--json"])
    doc = json.loads(capsys.readouterr().out)
    checks = {c["check"]: c for c in doc["checks"]}
    assert checks["key modes for app"]["severity"] == "warn"
    assert rc == 0


def test_show_says_why_there_is_no_address(hf, capsys, closed_keys):
    """"Not generated yet" was false for a key that exists but cannot be read,
    and under rootless Podman a caller told that would wait for ever."""
    rc = hf.main(["show", "--keys", str(closed_keys), "--name", "app", "--json"])
    doc = json.loads(capsys.readouterr().out)
    assert rc == hf.EXIT_NOT_READY
    assert "not readable by this user" in doc["error"]
    assert "--container" in doc["error"]


def test_show_still_says_not_generated_when_nothing_is_there(hf, capsys, tmp_path):
    (tmp_path / "k").mkdir()
    rc = hf.main(["show", "--keys", str(tmp_path / "k"), "--name", "app", "--json"])
    doc = json.loads(capsys.readouterr().out)
    assert rc == hf.EXIT_NOT_READY
    assert "not generated yet" in doc["error"]


def test_a_missing_key_reported_from_inside_fails_the_host_doctor(hf, monkeypatch,
                                                                  capsys, closed_keys):
    """Inside, a service with no secret key is reported as `key modes for <n>`.
    The host used to take only checks named `key dir`/`secret key`/`<n>:`, so
    that failure was dropped and the host said ok with nothing checked."""
    inner = {"checks": [{"check": "key modes for app", "ok": False,
                         "detail": "cannot stat: no such file", "severity": "fail"}]}
    rc, doc, _checks, _ = _doctor(hf, monkeypatch, capsys, closed_keys, inner)
    assert rc == hf.EXIT_FAIL
    assert "key modes for app (checked in container)" in doc["failures"]


def test_a_service_the_container_says_nothing_about_is_not_a_pass(hf, monkeypatch,
                                                                  capsys, closed_keys):
    inner = {"checks": [{"check": "key dir other is 0700", "ok": True,
                         "detail": "mode=0o700", "severity": "fail"}]}
    rc, _doc, checks, _ = _doctor(hf, monkeypatch, capsys, closed_keys, inner)
    assert rc == hf.EXIT_FAIL
    assert "reported nothing" in checks["key modes for app"]["detail"]


def test_show_with_container_reads_what_the_host_cannot(hf, monkeypatch, capsys,
                                                        closed_keys):
    """The documented flow -- poll status until ready, then `show` -- dead-ended
    under rootless Podman: the host can never read the address there."""
    onion = "atdorl67o6q7anir2qm3sly4expi3ywvs2ltw3wl53zezgycohzi2zqd.onion"
    asked = []

    def inspect(container):
        asked.append(container)
        return {"hostnames": {"app": onion}}

    monkeypatch.setattr(hf, "_resolve_container", lambda c: "cid")
    monkeypatch.setattr(hf, "_inspect", inspect)
    rc = hf.main(["show", "--keys", str(closed_keys), "--name", "app",
                  "--container", "tor", "--json"])
    doc = json.loads(capsys.readouterr().out)
    assert rc == 0 and doc["onion"] == onion and doc["source"] == "container"
    assert asked == ["cid"]


def test_show_container_output_is_validated_not_trusted(hf, monkeypatch, capsys,
                                                        closed_keys):
    monkeypatch.setattr(hf, "_resolve_container", lambda c: "cid")
    monkeypatch.setattr(hf, "_inspect", lambda c: {"hostnames": {"app": "not-an-onion"}})
    rc = hf.main(["show", "--keys", str(closed_keys), "--name", "app",
                  "--container", "tor", "--json"])
    doc = json.loads(capsys.readouterr().out)
    assert rc == hf.EXIT_NOT_READY and doc["onion"] is None


def test_show_container_never_overrules_an_inconsistent_key_set(hf, monkeypatch,
                                                                capsys, tmp_path):
    """Only an address the host could not read at all is filled from inside."""
    keys = tmp_path / "k"
    (keys / "app").mkdir(parents=True)
    (keys / "app" / "hs_ed25519_public_key").write_bytes(
        b"== ed25519v1-public: type0 ==\x00\x00\x00"
        + bytes.fromhex("8f4f9d3cd2d8163dffbc2437bd62e15e75fbd279c12a33c3dafd4ef75a00b05f"))
    (keys / "app" / "hostname").write_text("b" * 56 + ".onion\n")
    called = []
    monkeypatch.setattr(hf, "_resolve_container", lambda c: "cid")
    monkeypatch.setattr(hf, "_inspect", lambda c: called.append(c) or {})
    rc = hf.main(["show", "--keys", str(keys), "--name", "app", "--container", "tor",
                  "--json"])
    assert rc == hf.EXIT_FAIL and not called
    capsys.readouterr()


# ─────────────────────────────────────────────────────────────────────────────
# doctor measures the running container, not the engine's description of it
# ─────────────────────────────────────────────────────────────────────────────

def _runtime_doctor(hf, monkeypatch, capsys, keys, runtime_text, cap_add, cap_drop):
    info = {"HostConfig": {"CapDrop": cap_drop, "CapAdd": cap_add,
                           "SecurityOpt": ["no-new-privileges:true"],
                           "ReadonlyRootfs": True, "PidsLimit": 99999,
                           "Memory": 1, "MemorySwap": 2, "LogConfig": {"Type": "none"}},
            "NetworkSettings": {"Ports": {}}, "State": {"Running": True}}

    # `hiddenforge inspect --json` carries what the container measures itself.
    fields = dict(line.split("=", 1) for line in runtime_text.splitlines())
    measured = {"swap_max": fields["swap"], "pids_max": fields["pids"],
                "capbnd": fields["capbnd"], "host_swaps": int(fields["hostswap"])}

    monkeypatch.setattr(hf, "_docker_inspect", lambda c: (info, None))
    monkeypatch.setattr(hf, "_resolve_container", lambda c: "cid")
    monkeypatch.setattr(hf, "_engine", lambda: "podman")
    monkeypatch.setattr(hf, "_is_rootless", lambda: True)
    monkeypatch.setattr(hf, "_docker_exec_json", lambda c, a: None)
    monkeypatch.setattr(hf, "_inspect", lambda c: measured)
    monkeypatch.setattr(hf, "_run", lambda cmd, **kw: subprocess.CompletedProcess(
        cmd, 1, "", ""))
    hf.main(["doctor", "--container", "tor", "--keys", str(keys), "--json"])
    doc = json.loads(capsys.readouterr().out)
    return {c["check"]: c for c in doc["checks"]}


def test_podmans_way_of_reporting_caps_is_not_a_failure(hf, monkeypatch, capsys,
                                                        tmp_path):
    """Measured on a rootless Podman container from the shipped compose file:
    Podman lists every DROPPED capability and an empty CapAdd, so reading engine
    config reported CHOWN/SETUID/SETGID as missing on a correct container.
    CapBnd 0xc1 is CHOWN|SETGID|SETUID, what the container really holds."""
    checks = _runtime_doctor(hf, monkeypatch, capsys, tmp_path,
                             "swap=0\npids=256\ncapbnd=00000000000000c1\nhostswap=0\n",
                             cap_add=[], cap_drop=["DAC_OVERRIDE", "FOWNER", "KILL"])
    assert checks["cap_add includes every required capability"]["ok"] is True
    assert checks["cap_add stays within the allowed set"]["ok"] is True
    assert "cap_drop includes ALL" not in checks


def test_a_capability_beyond_the_allowed_set_is_caught_from_inside(hf, monkeypatch,
                                                                   capsys, tmp_path):
    # 0x2000c1: CHOWN|SETGID|SETUID plus SYS_ADMIN (bit 21)
    checks = _runtime_doctor(hf, monkeypatch, capsys, tmp_path,
                             "swap=0\npids=256\ncapbnd=00000000002000c1\nhostswap=0\n",
                             cap_add=["CHOWN"], cap_drop=["ALL"])
    check = checks["cap_add stays within the allowed set"]
    assert check["ok"] is False and "SYS_ADMIN" in check["detail"]


def test_an_unapplied_pids_limit_is_caught_even_when_config_claims_one(
        hf, monkeypatch, capsys, tmp_path):
    """podman-compose before 1.1 drops pids_limit silently; the cgroup says so."""
    checks = _runtime_doctor(hf, monkeypatch, capsys, tmp_path,
                             "swap=0\npids=max\ncapbnd=00000000000000c1\nhostswap=0\n",
                             cap_add=[], cap_drop=["ALL"])
    assert checks["process count is capped at 512 or fewer"]["ok"] is False


@pytest.mark.parametrize("hostswap,severity", [("0", "warn"), ("1", "fail")])
def test_unlimited_swap_is_judged_by_whether_the_host_can_swap(
        hf, monkeypatch, capsys, tmp_path, hostswap, severity):
    checks = _runtime_doctor(hf, monkeypatch, capsys, tmp_path,
                             f"swap=max\npids=256\ncapbnd=00000000000000c1\n"
                             f"hostswap={hostswap}\n", cap_add=[], cap_drop=["ALL"])
    swap = checks["swap is disabled (process memory cannot be paged to disk)"]
    assert swap["ok"] is False and swap["severity"] == severity


def test_a_retired_service_is_a_warning_not_a_failure(hf, monkeypatch, capsys,
                                                      closed_keys):
    """Its keys kept in the volume, but no longer configured: the container's own
    check sees only configured services, so it cannot vouch for it. Flagged, not
    passed -- but failing `doctor` for ever over it teaches people to ignore it."""
    inner = {"checks": [{"check": "key dir other is 0700", "ok": True,
                         "detail": "mode=0o700", "severity": "fail"}]}
    _rc, _doc, checks, _ = _doctor(hf, monkeypatch, capsys, closed_keys, inner,
                                  torrc_services=("other",))
    c = checks["key modes for app"]
    assert c["ok"] is False and c["severity"] == "warn"
    assert "not configured in the running container" in c["detail"]


def test_a_configured_service_the_container_is_silent_about_still_fails(
        hf, monkeypatch, capsys, closed_keys):
    inner = {"checks": [{"check": "key dir other is 0700", "ok": True,
                         "detail": "mode=0o700", "severity": "fail"}]}
    rc, _doc, checks, _ = _doctor(hf, monkeypatch, capsys, closed_keys, inner)
    assert rc == hf.EXIT_FAIL
    assert checks["key modes for app"]["severity"] == "fail"


def test_a_key_directory_the_container_cannot_enter_fails_doctor(hf, monkeypatch, capsys,
                                                                  closed_keys):
    """Re-running deploy.sh used to chmod the directory to 0700. The container's tor
    user (uid 100) could no longer traverse it, nothing was published and the
    container went unhealthy, while doctor said PASS."""
    os.chmod(closed_keys, 0o700)
    rc, doc, checks, _ = _doctor(hf, monkeypatch, capsys, closed_keys, _inner())
    name = "the container's tor user can enter the key directory"
    assert rc == hf.EXIT_FAIL and name in doc["failures"]
    assert "chmod 751" in checks[name]["detail"]


def test_a_traversable_key_directory_passes_that_check(hf, monkeypatch, capsys, closed_keys):
    _rc, _doc, checks, _ = _doctor(hf, monkeypatch, capsys, closed_keys, _inner())
    assert checks["the container's tor user can enter the key directory"]["ok"] is True


def test_a_no_root_container_is_the_tor_user_so_0700_is_right(hf, monkeypatch, capsys,
                                                               closed_keys):
    os.chmod(closed_keys, 0o700)
    _rc, _doc, checks, _ = _doctor(hf, monkeypatch, capsys, closed_keys, _inner(),
                                   config_user="100:101")
    assert "the container's tor user can enter the key directory" not in checks


def test_an_unhealthy_container_fails_doctor(hf, monkeypatch, capsys, closed_keys):
    rc, doc, checks, _ = _doctor(hf, monkeypatch, capsys, closed_keys, _inner(),
                                 health="unhealthy")
    assert rc == hf.EXIT_FAIL and "the container is healthy" in doc["failures"]
    assert "hiddenforge status" in checks["the container is healthy"]["detail"]


def test_a_starting_container_is_a_warning_and_a_healthy_one_passes(hf, monkeypatch, capsys,
                                                                     closed_keys):
    rc, doc, _checks, _ = _doctor(hf, monkeypatch, capsys, closed_keys, _inner(),
                                  health="starting")
    assert rc == 0 and "the container is healthy" in doc["warnings"]
    _rc, _doc, checks, _ = _doctor(hf, monkeypatch, capsys, closed_keys, _inner(),
                                   health="healthy")
    assert checks["the container is healthy"]["ok"] is True


def test_doctor_reads_the_keys_the_container_mounts_when_no_keys_were_given(
        hf, monkeypatch, capsys, closed_keys, tmp_path):
    """After the "several stacks" error says to pass --container, the user is in some
    other folder: doctor failed for a ./tor-keys that was never this container's."""
    monkeypatch.chdir(tmp_path.parent)  # no ./tor-keys here; closed_keys is tmp_path/tor-keys
    mounts = [{"Destination": "/var/lib/tor/hidden_service", "Source": str(closed_keys)}]
    rc, doc, checks, _ = _doctor(hf, monkeypatch, capsys, closed_keys, _inner(),
                                 mounts=mounts, pass_keys=False)
    assert "key directory exists" not in doc["failures"], doc["failures"]
    assert checks["secret key app is 0600 (checked in container)"]["ok"] is True
    assert rc == 0


def test_doctor_says_to_pass_keys_when_it_cannot_find_the_directory(
        hf, monkeypatch, capsys, tmp_path):
    monkeypatch.chdir(tmp_path)
    rc, doc, checks, _ = _doctor(hf, monkeypatch, capsys, tmp_path / "nowhere", _inner(),
                                 mounts=[], pass_keys=False)
    assert rc == hf.EXIT_FAIL and "key directory exists" in doc["failures"]
    assert "pass --keys" in checks["key directory exists"]["detail"]


def test_the_advice_names_the_engine_in_use(hf, monkeypatch, capsys, closed_keys):
    os.chmod(closed_keys / "app", 0o000)
    _rc, _doc, checks, _ = _doctor(hf, monkeypatch, capsys, closed_keys, None,
                                   engine="podman")
    assert "podman exec" in checks["key modes for app"]["detail"]
