"""The browser wizard's file generation (wizard/render.js, run under Node)
must produce exactly the files `hiddenforge setup` writes."""

import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
NODE = shutil.which("node")
FILES = ("compose.service.yml", "deploy.sh", "README.txt", "hiddenforge.json")

CASES = [
    dict(services={"myapp": ["80:web:80"]}),
    dict(services={"a": ["80:web:80", "81:web:81"], "b": ["443:api:8443"]}, runtime="podman"),
    dict(services={"x": ["80:10.0.0.5:80"], "y": ["80:db.internal:5432"]}),
    dict(
        services={"myapp": ["80:web:80"]}, keys="/srv/keys with space/k'q\"$x`", container="onion.1"
    ),
    dict(services={"myapp": ["80:web:80"]}, keys="./tor-keys/📁é"),
    dict(services={"myapp": ["80:web:80"]}, no_root=True),
    dict(services={"myapp": ["80:web:80"]}, no_root=True, runtime="podman"),
    dict(services={"myapp": ["80:web:80"]}, encrypt=True),
    dict(
        services={"myapp": ["80:web:80"]},
        encrypt=True,
        no_root=True,
        runtime="podman",
        pp="/srv/pp'x",
    ),
    dict(services={"app": ["8080:web:80"]}),   # the mapping's port, not the default 80
    dict(
        services={"my-app": ["443:web:8080"]},
        onion_port=443,
        image="sambent.dev/sam/hiddenforge@sha256:" + "a" * 64,
    ),
]


def cli_args(c):
    a = []
    for n, maps in c["services"].items():
        for m in maps:
            a += ["--service", f"{n}:{m}"]
    for k, flag in (
        ("keys", "--keys"),
        ("container", "--container"),
        ("runtime", "--runtime"),
        ("image", "--image"),
    ):
        if k in c:
            a += [flag, c[k]]
    if c.get("onion_port"):
        a += ["--onion-port", str(c["onion_port"])]
    if c.get("no_root"):
        a += ["--no-root"]
    if c.get("encrypt"):
        a += ["--encrypt-keys"] + (["--passphrase-file", c["pp"]] if "pp" in c else [])
    return a


@pytest.mark.skipif(NODE is None, reason="node not installed")
@pytest.mark.parametrize("case", CASES, ids=[str(i) for i in range(len(CASES))])
def test_wizard_matches_setup(case):
    with tempfile.TemporaryDirectory() as tmp:
        out = os.path.join(tmp, "deploy")
        env = {
            "PATH": os.environ["PATH"],
            "HOME": tmp,
            "HIDDENFORGE_IMAGE": "sambent.dev/sam/hiddenforge:latest",
        }
        subprocess.run(
            [
                sys.executable,
                str(REPO / "scripts/hiddenforge"),
                "setup",
                "-o",
                out,
                "--non-interactive",
                *cli_args(case),
            ],
            check=True,
            capture_output=True,
            env=env,
            stdin=subprocess.DEVNULL,
            timeout=60,
        )
        opts = dict(
            services=case["services"],
            image=case.get("image", "sambent.dev/sam/hiddenforge:latest"),
            keys=case.get("keys", "./tor-keys"),
            container=case.get("container", "tor"),
            runtime=case.get("runtime", "docker"),
            noRoot=case.get("no_root", False),
            encryptKeys=case.get("encrypt", False),
            passphraseFile=case.get("pp"),
            onionPort=case.get("onion_port", 80),
            out=out,
            outputDir=os.path.realpath(out),
        )
        js = (
            "const r=require(process.argv[1]);const o=JSON.parse(process.argv[2]);"
            "process.stdout.write(JSON.stringify(r.generate(o).files));"
        )
        got = json.loads(
            subprocess.run(
                [NODE, "-e", js, str(REPO / "wizard/render.js"), json.dumps(opts)],
                check=True,
                capture_output=True,
                text=True,
                timeout=60,
            ).stdout
        )
        for f in FILES:
            assert got[f] == Path(out, f).read_text(), f


# ── the page's field checks come from render.js, beside the rules ───────────

def _node(js, *args):
    return json.loads(subprocess.run(
        [NODE, "-e", js, str(REPO / "wizard/render.js"), *args],
        check=True, capture_output=True, text=True, timeout=60).stdout)


FIELD_VALUES = ["", "  ", "web", "my-app", "My-App", "-app", "a b", "a:b", "a.b_c", "x" * 63,
                "x" * 64, "x" * 253, "x" * 254, "é", "app\n", "0", "1", "80", "65535", "65536",
                "8o", "-1", " 80 ", "1.5"]


@pytest.mark.skipif(NODE is None, reason="node not installed")
def test_a_value_the_page_accepts_is_one_generate_accepts_and_the_reverse():
    """check.name/host/port say null exactly when the CLI-worded validator passes, for
    the same value, so the page and generate() cannot disagree."""
    js = (
        "const R=require(process.argv[1]);const out={};"
        "for(const v of JSON.parse(process.argv[2])){"
        " const ok=f=>{try{f();return true}catch(e){return false}};"
        " out[v]={name:[R.check.name(v)===null, ok(()=>R.validateName(v.trim()))],"
        "  host:[R.check.host(v)===null, v.trim()!==''&&ok(()=>R.parseBackend(v.trim()+':80'))],"
        "  port:[R.check.port(v)===null, R.portOk(v.trim())]};}"
        "process.stdout.write(JSON.stringify(out));"
    )
    for value, kinds in _node(js, json.dumps(FIELD_VALUES)).items():
        for kind, (page, gen) in kinds.items():
            assert page == gen, (kind, repr(value))


@pytest.mark.skipif(NODE is None, reason="node not installed")
def test_the_page_messages_are_built_from_the_rule_constants():
    js = ("const R=require(process.argv[1]);process.stdout.write(JSON.stringify("
          "[R.check.name('Bad Name'),R.check.host('a b'),R.check.port('0'),R.check.name('')]))")
    name, host, port, empty = _node(js)
    assert "63 characters" in name and "253 characters" in host
    assert "from 1 to 65535" in port and empty == "Give this service a name."
    render = (REPO / "wizard/render.js").read_text()
    assert "max 63" not in render and "{0,62}" not in render and "{1,253}" not in render


def test_ui_js_holds_no_copy_of_the_validation_rules():
    ui = (REPO / "wizard/ui.js").read_text()
    for stale in ("lowercase letters", "65535", "parseBackend(host", "digits, dots"):
        assert stale not in ui, stale
    assert "R.check.name" in ui or "R.check[" in ui


def test_the_remove_button_is_aligned_by_the_grid_not_by_a_magic_margin():
    css = (REPO / "wizard/style.css").read_text()
    assert "37px" not in css and "subgrid" in css
    assert ".row .rm { grid-column: 5; grid-row: 2; align-self: stretch; }" in css
    assert "37px" not in (REPO / "wizard/ui.js").read_text()


@pytest.mark.skipif(NODE is None, reason="node not installed")
@pytest.mark.parametrize(
    "host",
    ["localhost", "LOCALHOST", "127.0.0.1", "127.255.255.255", "[::1]", "::1", "web", "127.0.0.256",
     "127.0.0", "10.0.0.1", "localhost.x", "1127.0.0.1", ""],
)
def test_wizard_and_cli_agree_on_a_loopback_backend_host(host):
    """The page warns about the same hosts, in the same words, as `hiddenforge setup`."""
    from loader import load_file

    hf = load_file(REPO / "scripts/hiddenforge", "hf_wizard_loopback")
    js = (
        "const r=require(process.argv[1]);const h=process.argv[2];"
        "process.stdout.write(JSON.stringify([r.isLoopback(h), r.loopbackWarning(h,'svc')]));"
    )
    loopback, text = json.loads(
        subprocess.run(
            [NODE, "-e", js, str(REPO / "wizard/render.js"), host],
            check=True,
            capture_output=True,
            text=True,
            timeout=60,
        ).stdout
    )
    assert loopback == hf._is_loopback_host(host)
    assert "warning: " + text == hf._loopback_warning("svc", host)
