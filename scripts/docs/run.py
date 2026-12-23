#!/usr/bin/env python3
"""Runs the examples that the documentation marks as runnable.

A marker is an HTML comment right before a fenced block:

    <!-- runnable: installation background ready=http://localhost:8080/readyz -->
    ```bash
    ./tugra
    ```

The words after `runnable:` are the session and its options. The blocks of a
session run in order, in one bash, in an empty directory, so what an earlier
block exported is there for the next one, as it is for a reader who types them.
A session is a fresh instance: its own database, port and containers, and
nothing of an earlier run. Options:

  background        start the block and go on (a server); killed at the end
  ready=URL         with background: wait until curl gets 200 from the URL
  expect=REGEX      the output of the block must match (grep -E)
  retry=N           run the block again every 2 seconds, up to N times, until it
                    succeeds (and matches `expect`): for a start that takes a moment
  file=NAME         a yaml block: write it to the file NAME and check it with
                    `tugra config check`, with a placeholder for each ${VARIABLE}

`<!-- runnable-step: NAME -->` on its own line is a place where a person does
something that is not a command (open the panel in a browser). The session
defines what NAME does (STEPS below), so that the text around it stays what the
reader sees.

The environment of a session is made here (SESSIONS): the few differences from
a reader's machine (a free port, the address of the test database, the image
of this checkout) are listed in its `notes`, and the text of the documentation
is not changed except by `substitute`, which is printed.

  scripts/docs/run.py --list                 the sessions and their blocks
  scripts/docs/run.py installation           run one session
  scripts/docs/run.py                        run all

Needs bash, curl, jq, openssl, and for the sessions with containers Docker with
compose 2.24 or newer. PostgreSQL: PGHOST, PGPORT and PGUSER (default
127.0.0.1, 5432, postgres), a server that trusts the user. TUGRA_BIN is the
binary (default ./tugra, built with `go build -o tugra ./cmd/tugra`), TUGRA_IMAGE
the image of this checkout (default: built from the Dockerfile).
"""

from __future__ import annotations

import argparse
import os
import re
import shlex
import shutil
import socket
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

MARKER = re.compile(
    r"<!--[ \t]*runnable:[ \t]*(?P<opts>[^\n]*?)[ \t]*-->[ \t]*\n```(?P<lang>\w*)\n(?P<body>.*?)\n```[ \t]*\n",  # NOSONAR
    re.S,
)
STEP = re.compile(r"<!--\s*runnable-step:\s*(?P<name>[\w-]+)\s*-->")


@dataclass
class Block:
    file: str
    line: int
    lang: str
    body: str
    session: str
    options: dict[str, str] = field(default_factory=dict)
    step: str | None = None


def parse(path: Path) -> list[Block]:
    text = path.read_text()
    found: list[tuple[int, Block]] = []
    for m in MARKER.finditer(text):
        words = shlex.split(m.group("opts"))
        if not words:
            raise SystemExit(f"{path}: a marker without a session")
        options = {}
        for w in words[1:]:
            k, _, v = w.partition("=")
            options[k] = v
        found.append(
            (m.start(), Block(str(path.relative_to(ROOT)), text.count("\n", 0, m.start()) + 1, m.group("lang"), m.group("body"), words[0], options))
        )
    for m in STEP.finditer(text):
        # A step belongs to the session of the blocks around it: filled in later.
        found.append((m.start(), Block(str(path.relative_to(ROOT)), text.count("\n", 0, m.start()) + 1, "", "", "", {}, m.group("name"))))
    found.sort(key=lambda x: x[0])
    blocks = [b for _, b in found]
    last = ""
    for b in blocks:  # a step takes the session of the block before it
        if b.step is None:
            last = b.session
        else:
            b.session = last
    return blocks


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@dataclass
class Session:
    files: list[str]
    notes: str
    prologue: str  # bash; {port}, {https_port}, {root} are filled in
    substitute: dict[str, str] = field(default_factory=dict)
    needs_image: bool = False


COMMON = r"""
export PGHOST="${PGHOST:-127.0.0.1}" PGPORT="${PGPORT:-5432}" PGUSER="${PGUSER:-postgres}"
"""

SESSIONS: dict[str, Session] = {
    "installation": Session(
        files=["docs/installation.md"],
        notes=(
            "docs/installation.md, steps 2 to 7, with the binary: createdb, the settings, the file, the server, a user, a sign-in. "
            "Differences from a reader: a free port instead of 8080, the PostgreSQL of PGHOST/PGPORT/PGUSER (reached with a "
            "container where createdb is not installed), and a database that is dropped first."
        ),
        substitute={"localhost:8080": "localhost:{port}"},
        prologue=COMMON
        + r"""
export TUGRA_LISTEN_ADDR=127.0.0.1:{port}
cp "$TUGRA_BIN" ./tugra
if ! command -v createdb >/dev/null; then
  createdb() { docker run --rm --network host -e PGHOST -e PGPORT -e PGUSER mirror.gcr.io/library/postgres:18-alpine createdb "$@"; }
  dropdb() { docker run --rm --network host -e PGHOST -e PGPORT -e PGUSER mirror.gcr.io/library/postgres:18-alpine dropdb "$@"; }
fi
dropdb --if-exists tugra
cleanup_extra() { dropdb --if-exists --force tugra >/dev/null 2>&1 || true; }
""",
    ),
    "config": Session(
        files=["README.md", "docs/declarative-config.md", "docs/social-login.md"],
        notes="The YAML of the README, checked as the guide says (`tugra config check`), and the command of the guide.",
        prologue=COMMON
        + r"""
mkdir bin && cp "$TUGRA_BIN" bin/tugra && export PATH="$PWD/bin:$PATH"
# The check needs the variables of the file present, as the guide says; a throwaway value of a valid length.
export BACKEND_CLIENT_SECRET=placeholder-placeholder-placeholder-1
# The guide of social sign-in has an Apple key, and the check parses it: a throwaway EC P-256 key in PKCS#8, as Apple's .p8 file is.
export APPLE_PRIVATE_KEY="$(openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256)"
""",
    ),
    "compose": Session(
        files=["docs/guides/docker-compose.md"],
        notes=(
            "docs/guides/docker-compose.md, steps 1 to 4 and the backup. Differences from a reader: the domain is `localhost` "
            "(Caddy makes its own certificate for it), the proxy is published on a free loopback port and curl is told to "
            "connect there and to trust that certificate, `git clone` copies examples/compose of this checkout, and the "
            "image is the one built from this checkout."
        ),
        substitute={"id.example.com": "localhost"},
        needs_image=True,
        prologue=COMMON
        + r"""
export COMPOSE_PROJECT_NAME=tugra-docs-compose
export HTTPS_PORT={https_port}
git() {
  if [ "${1:-}" = clone ]; then
    mkdir -p tugra/examples
    cp -r "{root}/examples/compose" tugra/examples/compose
    # Only HTTPS, on a loopback port: the host may use 80 and 443 already.
    printf 'services:\n  caddy:\n    ports: !override ["127.0.0.1:%s:443"]\n' "$HTTPS_PORT" > tugra/examples/compose/compose.override.yaml
  else
    command git "$@"
  fi
}
curl() { command curl -k --connect-to "localhost:443:127.0.0.1:$HTTPS_PORT" "$@"; }
cleanup_extra() { (cd "$WORK/tugra-compose" && docker compose down -v --remove-orphans) >/dev/null 2>&1 || true; }
""",
    ),
    "quickstart": Session(
        files=["README.md"],
        notes=(
            "The quick start of the README, the fresh-install journey: Docker Compose, then a browser (Playwright, in the pinned "
            "image) for the panel, then the sign-in of the user with the client. Same differences as the session compose."
        ),
        needs_image=True,
        prologue=COMMON
        + r"""
export COMPOSE_PROJECT_NAME=tugra-docs-quickstart
export HTTPS_PORT={https_port}
git() {
  if [ "${1:-}" = clone ]; then
    mkdir -p tugra/examples
    cp -r "{root}/examples/compose" tugra/examples/compose
    printf 'services:\n  caddy:\n    ports: !override ["127.0.0.1:%s:443"]\n' "$HTTPS_PORT" > tugra/examples/compose/compose.override.yaml
  else
    command git "$@"
  fi
}
curl() { command curl -k --connect-to "localhost:443:127.0.0.1:$HTTPS_PORT" "$@"; }
panel_journey() {
  # What the reader does in the browser. The test reads the README, too: every name that it
  # shows in bold must be one that the test used.
  # No set -e here: the function runs in a list with ||, where the shell ignores it, so a
  # failed journey would go on and the next block would run without its variables.
  TUGRA_JOURNEY_PORT="$HTTPS_PORT" TUGRA_JOURNEY_WORK="$WORK" "{root}/scripts/e2e/playwright.sh" journey || return 1
  set -a; . "$WORK/journey.env" || return 1; set +a
}
cleanup_extra() { (cd "$WORK/tugra-compose" && docker compose down -v --remove-orphans) >/dev/null 2>&1 || true; }
""",
    ),
}

STEPS = {"quickstart": {"panel": "panel_journey"}}


def sh_quote(s: str) -> str:
    return shlex.quote(s)


def build_script(name: str, sess: Session, blocks: list[Block], work: Path, out: Path, port: int, https_port: int, image: str | None) -> str:
    def fill(s: str) -> str:
        return s.replace("{port}", str(port)).replace("{https_port}", str(https_port)).replace("{root}", str(ROOT))

    def sub(s: str) -> str:
        for a, b in sess.substitute.items():
            s = s.replace(a, fill(b))
        return s

    lines = [
        "set -euo pipefail",
        "set -m",
        "exec 4>&2",
        f"SESSION={sh_quote(name)}",
        f"WORK={sh_quote(str(work))}; OUT={sh_quote(str(out))}; cd \"$WORK\"",
        f"export TUGRA_BIN={sh_quote(os.environ.get('TUGRA_BIN') or str(ROOT / 'tugra'))}",
    ]
    if image:
        lines.append(f"export TUGRA_IMAGE={sh_quote(image)}")
    # Tokens of the run are throwaway, but a log is not the place for them.
    lines.append("show() { sed -E 's/eyJ[A-Za-z0-9._-]{20,}/<token>/g' \"$1\"; }")
    lines.append("BG=(); CUR=0")
    lines.append(fill(sess.prologue))
    lines.append(
        r"""
finish() {
  status=$?
  if [ "$status" -ne 0 ]; then
    # A block that fails leaves its redirection in place, so the report goes to the saved stderr (fd 4).
    echo "--- the block that failed: $LABEL" >&4
    echo "FAIL docs-$SESSION $LABEL" >&4
    show "$OUT/$CUR.txt" >&4 2>/dev/null || true
  fi
  for pid in "${BG[@]:-}"; do [ -n "$pid" ] && kill -- -"$pid" 2>/dev/null || true; done
  if declare -F cleanup_extra >/dev/null; then cleanup_extra; fi
  exit "$status"
}
trap finish EXIT
"""
    )
    n = 0
    for b in blocks:
        n += 1
        if b.step is not None:
            fn = STEPS.get(name, {}).get(b.step)
            if fn is None:
                raise SystemExit(f"{b.file}:{b.line}: the session {name} has no step {b.step}")
            lines += [f"CUR={n}; LABEL={sh_quote(f'{b.file}:{b.line} (step {b.step})')}", f"echo '=== {b.file}:{b.line} step {b.step}'", f"{fn} > \"$OUT/{n}.txt\" 2>&1 || {{ show \"$OUT/{n}.txt\"; exit 1; }}", f"show \"$OUT/{n}.txt\""]
            continue
        body = sub(b.body)
        label = f"{b.file}:{b.line}"
        lines.append(f"CUR={n}; LABEL={sh_quote(label)}; echo {sh_quote('=== ' + label)}")
        o = b.options
        if b.lang in ("yaml", "yml"):
            fname = o.get("file", f"block{n}.yaml")
            vars_ = sorted(set(re.findall(r"\$\{([A-Z][A-Z0-9_]*)\}", body)))
            exports = "".join(f"export {v}=\"${{{v}:-placeholder-placeholder-placeholder-{v}}}\"; " for v in vars_)
            lines.append(f"cat > {sh_quote(fname)} <<'__DOCS_EOF__'\n{body}\n__DOCS_EOF__")
            lines.append(f"( {exports}tugra config check {sh_quote(fname)} ) > \"$OUT/{n}.txt\" 2>&1; show \"$OUT/{n}.txt\"")
            continue
        expect = sub(o["expect"]) if "expect" in o else None
        if "background" in o:
            lines.append(f"{{\n{body}\n}} > \"$OUT/{n}.txt\" 2>&1 &\nBG+=($!)\npid=$!")
            if "ready" in o:
                url = sh_quote(sub(o["ready"]))
                lines.append(
                    f"for _ in $(seq 60); do curl -fs {url} >/dev/null 2>&1 && break; kill -0 \"$pid\" 2>/dev/null || {{ echo 'the process stopped' >&2; exit 1; }}; sleep 1; done\n"
                    f"curl -fs {url} >/dev/null 2>&1 || {{ echo 'not ready: {o['ready']}' >&2; exit 1; }}"
                )
            continue
        if "retry" in o:
            tries = int(o["retry"])
            check = f" && grep -Eq -- {sh_quote(expect)} \"$OUT/{n}.txt\"" if expect else ""
            lines.append(
                f"ok=0\nfor _ in $(seq {tries}); do\n  if {{\n{body}\n  }} > \"$OUT/{n}.txt\" 2>&1{check}; then ok=1; break; fi\n  sleep 2\ndone\n"
                f"show \"$OUT/{n}.txt\"; [ \"$ok\" = 1 ] || {{ echo 'no success after {tries} tries' >&2; exit 1; }}"
            )
            continue
        lines.append(f"{{\n{body}\n}} > \"$OUT/{n}.txt\" 2>&1\nshow \"$OUT/{n}.txt\"")
        if expect:
            lines.append(f"grep -Eq -- {sh_quote(expect)} \"$OUT/{n}.txt\" || {{ echo 'the output does not match: {expect}' >&2; exit 1; }}")
    lines.append("echo '=== all blocks ran'")
    return "\n".join(lines) + "\n"


def collect(name: str) -> list[Block]:
    sess = SESSIONS[name]
    blocks: list[Block] = []
    for f in sess.files:
        blocks += [b for b in parse(ROOT / f) if b.session == name]
    return blocks


def image_for_tests() -> str:
    if os.environ.get("TUGRA_IMAGE"):
        return os.environ["TUGRA_IMAGE"]
    tag = "tugra:docs-check"
    subprocess.run(["docker", "build", "-q", "-t", tag, str(ROOT)], check=True, stdout=subprocess.DEVNULL)
    return tag


def run(name: str) -> bool:
    sess = SESSIONS[name]
    blocks = collect(name)
    if not blocks:
        print(f"{name}: no runnable block found in {', '.join(sess.files)}", file=sys.stderr)
        return False
    work = Path(tempfile.mkdtemp(prefix=f"tugra-docs-{name}-"))
    out = work / ".out"
    out.mkdir()
    port, https_port = free_port(), free_port()
    image = image_for_tests() if sess.needs_image else None
    script = build_script(name, sess, blocks, work, out, port, https_port, image)
    (work / ".script.sh").write_text(script)
    print(f"##### session {name}: {len(blocks)} blocks in {work}")
    print(f"##### {sess.notes}")
    for a, b in sess.substitute.items():
        if a != b:
            print(f"##### text replaced in the blocks: {a} -> {b.replace('{port}', str(port))}")
    t = subprocess.run(["bash", str(work / ".script.sh")])
    if t.returncode == 0:
        shutil.rmtree(work, ignore_errors=True)
    else:
        print(f"##### session {name} FAILED, the script is kept in {work}/.script.sh", file=sys.stderr)
    return t.returncode == 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("sessions", nargs="*")
    ap.add_argument("--list", action="store_true")
    args = ap.parse_args()
    names = args.sessions or list(SESSIONS)
    for n in names:
        if n not in SESSIONS:
            print(f"unknown session {n}; known: {', '.join(SESSIONS)}", file=sys.stderr)
            return 2
    if args.list:
        for n in names:
            print(f"{n}: {SESSIONS[n].notes}")
            for b in collect(n):
                what = f"step {b.step}" if b.step else (b.body.strip().splitlines()[0][:70] if b.body.strip() else "")
                print(f"  {b.file}:{b.line}  {' '.join(f'{k}={v}' if v else k for k, v in b.options.items())}  {what}")
        return 0
    failed = [n for n in names if not run(n)]
    if failed:
        print(f"FAILED: {', '.join(failed)}", file=sys.stderr)
        return 1
    print(f"all sessions passed: {', '.join(names)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
