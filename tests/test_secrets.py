"""A secret given to this demo does not come out of it (2026-11-28).

The demo has no program of its own: its only input that is a secret is the job token GitHub gives every run
(`github.token`). This test reads .github/workflows/installable.yml and fixes, with a closed list, how that token may
be used: only as `GH_TOKEN: ${{ github.token }}` in the env of a step that runs nothing but `gh` (and `cd`/`sha256sum`
on the downloaded files), never in a `run:` text, never in the env of a step that runs `cra`, `docker` or `python`,
never at workflow or job level; no other `${{ }}` expression than the listed ones (so no `secrets.*`), no action other
than the pinned ones, `docker run` without -e/--env, checkout without persisted credentials, no `set -x`, `printenv`,
`env` dump or uploaded artifact. Anything new fails with its reason.

Positive control: each of those leaks, written into a copy of the workflow, is rejected.

    python3 tests/test_secrets.py
"""
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WORKFLOW = ROOT / ".github" / "workflows" / "installable.yml"
TOKEN_LINE = "GH_TOKEN: ${{ github.token }}"
EXPRESSIONS = {"github.token", "steps.cra.outputs.image", "steps.cra.outputs.exit-code", "matrix.os",
               "matrix.python"}
USES = {"actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0",
        "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1",
        "robertolocatelli81-dev/omega-cra-evol@v0.10.0"}
TOKEN_COMMANDS = {"gh", "cd", "sha256sum"}     # what a step holding the token may run
FORBIDDEN = re.compile(r"\bset -[A-Za-z]*x|set -o xtrace|printenv|\benv\s*(\||>|$)|ACTIONS_STEP_DEBUG|ACTIONS_RUNNER_DEBUG|"
                       r"upload-artifact|(?<![\w/])secrets\.|GITHUB_ENV|::add-mask::|::set-env")


def steps(text):
    """(job, step text) for every step; the step text is its own lines, from `- ` to the next step or job."""
    out, job, cur = [], None, None
    for line in text.splitlines():
        m = re.match(r"^  ([A-Za-z0-9_-]+):\s*$", line)
        if m:
            job, cur = m.group(1), None
            continue
        if re.match(r"^      - ", line):
            cur = [line]
            out.append((job, cur))
        elif cur is not None and (line.startswith("        ") or not line.strip()):
            cur.append(line)
        else:
            cur = None
    return [(j, "\n".join(s)) for j, s in out]


def commands(step):
    """First word of each command of the step's run block (continuations joined, split on && ; |)."""
    m = re.search(r"^        run: \|\n((?:          .*\n?|\s*\n)*)", step + "\n", re.M)
    if not m:
        m2 = re.search(r"^        run: (.+)$", step, re.M)
        body = m2.group(1) if m2 else ""
    else:
        body = m.group(1)
    body = re.sub(r"\\\n", " ", body)
    out = []
    for line in body.splitlines():
        for part in re.split(r"&&|;|\|\||\|", line):
            w = part.split()
            if w and not w[0].startswith("#"):
                out.append(w[0])
    return out


def problems(text):
    bad = []
    for e in re.findall(r"\$\{\{\s*([^}]*?)\s*\}\}", text):
        if e not in EXPRESSIONS:
            bad.append(f"expression not in the closed list: {e}")
    for m in FORBIDDEN.finditer(text):
        bad.append(f"forbidden: {m.group(0)!r}")
    for line in text.splitlines():
        if "github.token" in line and line.strip() != TOKEN_LINE:
            bad.append(f"github.token outside a GH_TOKEN env line: {line.strip()}")
        if "GH_TOKEN" in line and line.strip() != TOKEN_LINE:
            bad.append(f"GH_TOKEN used, not set: {line.strip()}")
        if TOKEN_LINE in line and not line.startswith("          GH_TOKEN"):
            bad.append("GH_TOKEN set outside a step env (workflow or job level)")
    for u in re.findall(r"^\s+(?:- )?uses:\s*(\S+)", text, re.M):
        if u not in USES:
            bad.append(f"action not in the closed list: {u}")
    for job, s in steps(text):
        cmds = commands(s)
        if TOKEN_LINE in s and not set(cmds) <= TOKEN_COMMANDS:
            bad.append(f"{job}: the token is in the env of a step that runs {sorted(set(cmds) - TOKEN_COMMANDS)}")
        if TOKEN_LINE in s and "uses:" in s:
            bad.append(f"{job}: the token is given to an action")
        if "actions/checkout" in s and "persist-credentials: false" not in s:
            bad.append(f"{job}: checkout persists the token in .git/config")
        for d in re.findall(r"docker run[^\n]*", s):
            if re.search(r"\s(-e|--env|--env-file)(\s|=)", d):
                bad.append(f"{job}: docker run passes environment: {d}")
    return bad


class Secrets(unittest.TestCase):
    def setUp(self):
        self.text = WORKFLOW.read_text(encoding="utf-8")

    def test_workflow_gives_the_token_only_to_gh(self):
        self.assertEqual(problems(self.text), [])

    def test_the_parser_sees_every_step_and_token(self):
        st = steps(self.text)
        self.assertEqual(sum(TOKEN_LINE in s for _, s in st), self.text.count(TOKEN_LINE))
        self.assertEqual(len(st), len(re.findall(r"^      - ", self.text, re.M)))
        self.assertGreaterEqual(self.text.count(TOKEN_LINE), 4)
        self.assertIn("cra", [c for _, s in st for c in commands(s)])
        self.assertIn("docker", [c for _, s in st for c in commands(s)])

    def test_only_workflow_and_no_program(self):
        files = sorted(p.relative_to(ROOT).as_posix() for p in ROOT.rglob("*")
                       if p.is_file() and ".git" not in p.relative_to(ROOT).parts and "__pycache__" not in p.parts)
        self.assertEqual(files, [".github/workflows/installable.yml", "LICENSE", "README.md", "tests/test_secrets.py"])

    def test_positive_control(self):
        t = self.text
        pip_verify = "          set -euo pipefail\n          cd rel\n          cra verify"
        assert pip_verify in t
        mutants = {
            "secret expression": t.replace('V: "0.10.0"', 'V: "0.10.0"\n  K: ${{ secrets.SIGNING_KEY }}'),
            "token in run text": t.replace("gh release download \"v$V\" -R \"$SRC\" -D rel",
                                           "gh release download \"v$V\" -R \"$SRC\" -D rel --token ${{ github.token }}", 1),
            "token echoed": t.replace("cd rel && sha256sum -c SHA256SUMS", "echo $GH_TOKEN; cd rel && sha256sum -c SHA256SUMS", 1),
            "token to cra": t.replace("        shell: bash\n        run: |\n" + pip_verify,
                                      "        shell: bash\n        env:\n          " + TOKEN_LINE + "\n        run: |\n" + pip_verify),
            "token at workflow level": t.replace('  SRC: robertolocatelli81-dev/omega-cra-evol',
                                                 '  SRC: robertolocatelli81-dev/omega-cra-evol\n  ' + TOKEN_LINE),
            "token to the action": t.replace("      - id: cra\n", "      - id: cra\n        env:\n          " + TOKEN_LINE + "\n"),
            "docker -e": t.replace("docker run --rm", "docker run --rm -e GH_TOKEN"),
            "set -x": t.replace("set -euo pipefail", "set -euxo pipefail", 1),
            "printenv": t.replace("cd rel && sha256sum -c SHA256SUMS", "printenv | sort", 1),
            "artifact": t + "      - uses: actions/upload-artifact@v4\n        with:\n          path: rel\n",
            "checkout keeps token": t + "      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1\n",
            "unpinned action": t.replace("actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0",
                                         "actions/setup-python@v6"),
        }
        for name, m in mutants.items():
            self.assertNotEqual(m, t, name)
            self.assertTrue(problems(m), name)


if __name__ == "__main__":
    sys.exit(unittest.main())
