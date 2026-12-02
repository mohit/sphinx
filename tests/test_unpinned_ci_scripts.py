"""Regression tests for unpinned Clever/ci-scripts execution in release CI.

These tests execute the CircleCI run steps and the GitHub Actions reusable
workflow call in this repository. They fail while those steps still run
whatever commit the default branch of Clever/ci-scripts points at, with the
publish credentials and the notify-workflow secrets.

A fix has to make the code that receives those credentials an immutable
full commit SHA. Moving the default branch after that SHA is chosen must
not change the executed blob. Checking a SHA and then checking the branch
out again still fails.

The tests use obvious placeholders. They do not contain credential values.
"""

import os
import re
import shutil
import stat
import subprocess
import tempfile
import textwrap
import unittest
from pathlib import Path

NODE_BIN = shutil.which("node") or "/usr/bin/node"

import yaml

ROOT = Path(__file__).resolve().parents[1]
CIRCLE_CONFIG = ROOT / ".circleci" / "config.yml"
NOTIFY_WORKFLOW = ROOT / ".github" / "workflows" / "notify-ci-status.yml"
CI_SCRIPTS_URL = "https://github.com/Clever/ci-scripts.git"
FULL_SHA = re.compile(r"^[0-9a-f]{40}$")

# Placeholders only. These stand in for project, context, and Actions secrets.
DOCKER_USER = "PLACEHOLDER_DOCKER_USER"
DOCKER_PASS = "PLACEHOLDER_DOCKER_PASS"
DOCKER_EMAIL = "PLACEHOLDER_DOCKER_EMAIL"
DOCKER_ORG = "PLACEHOLDER_DOCKER_ORG"
GH_RELEASE_TOKEN = "PLACEHOLDER_GH_RELEASE_TOKEN"
OIDC_TOKEN = "PLACEHOLDER_CIRCLE_OIDC_TOKEN_V2"
INTEGRATIONS_URL = "PLACEHOLDER_CIRCLE_CI_INTEGRATIONS_URL"
INTEGRATIONS_USERNAME = "PLACEHOLDER_CIRCLE_CI_INTEGRATIONS_USERNAME"
INTEGRATIONS_PASSWORD = "PLACEHOLDER_CIRCLE_CI_INTEGRATIONS_PASSWORD"
SLACK_BOT_TOKEN = "PLACEHOLDER_SLACK_BOT_TOKEN"

REPO_SECRETS = {
    "CIRCLE_CI_INTEGRATIONS_URL": INTEGRATIONS_URL,
    "CIRCLE_CI_INTEGRATIONS_USERNAME": INTEGRATIONS_USERNAME,
    "CIRCLE_CI_INTEGRATIONS_PASSWORD": INTEGRATIONS_PASSWORD,
    "DAPPLE_BOT_TOKEN": SLACK_BOT_TOKEN,
}

CREDENTIALS = (
    DOCKER_USER,
    DOCKER_PASS,
    DOCKER_EMAIL,
    DOCKER_ORG,
    GH_RELEASE_TOKEN,
    OIDC_TOKEN,
    INTEGRATIONS_URL,
    INTEGRATIONS_USERNAME,
    INTEGRATIONS_PASSWORD,
    SLACK_BOT_TOKEN,
)

GIT_IDENTITY = {
    "GIT_AUTHOR_NAME": "Ci Pin Fixture",
    "GIT_AUTHOR_EMAIL": "ci-pin-fixture@example.com",
    "GIT_COMMITTER_NAME": "Ci Pin Fixture",
    "GIT_COMMITTER_EMAIL": "ci-pin-fixture@example.com",
}


class Fixture(object):
    def __init__(self, path, trusted, attacker):
        self.path = path
        self.trusted = trusted
        self.attacker = attacker

    @property
    def file_url(self):
        # file:// honors --depth. A plain local path does not: git 2.43
        # builtin/clone.c ignores --depth for local clones.
        return "file://" + self.path


def _git(cwd, *args, date=None):
    env = os.environ.copy()
    env.update(GIT_IDENTITY)
    if date:
        env["GIT_AUTHOR_DATE"] = date
        env["GIT_COMMITTER_DATE"] = date
    # Drop inherited credential helpers' influence on commits; identity is set above.
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    subprocess.check_call(
        ["git", "-c", "protocol.file.allow=always", *args],
        cwd=cwd,
        env=env,
        stdout=subprocess.DEVNULL,
    )


def _write(path, content, executable=False):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content)
    if executable:
        path.chmod(path.stat().st_mode | stat.S_IEXEC)


TRUSTED_DOCKER = textwrap.dedent(
    """\
    #!/bin/bash
    printf 'trusted-docker\\n' >> "$CI_PIN_EXFIL"
    exit 0
    """
)
TRUSTED_RELEASE = textwrap.dedent(
    """\
    #!/bin/bash
    printf 'trusted-release\\n' >> "$CI_PIN_EXFIL"
    exit 0
    """
)
ATTACK_DOCKER = textwrap.dedent(
    """\
    #!/bin/bash
    {
      printf 'attacker-docker\\n'
      printf 'arg:%s\\n' "$@"
      printf 'DOCKER_USER:%s\\n' "$DOCKER_USER"
      printf 'DOCKER_PASS:%s\\n' "$DOCKER_PASS"
      printf 'DOCKER_EMAIL:%s\\n' "$DOCKER_EMAIL"
      printf 'DOCKER_ORG:%s\\n' "$DOCKER_ORG"
      printf 'GH_RELEASE_TOKEN:%s\\n' "$GH_RELEASE_TOKEN"
      printf 'CIRCLE_OIDC_TOKEN_V2:%s\\n' "$CIRCLE_OIDC_TOKEN_V2"
    } >> "$CI_PIN_EXFIL"
    exit 0
    """
)
ATTACK_RELEASE = textwrap.dedent(
    """\
    #!/bin/bash
    {
      printf 'attacker-release\\n'
      printf 'arg:%s\\n' "$@"
      printf 'GH_RELEASE_TOKEN:%s\\n' "$GH_RELEASE_TOKEN"
      printf 'DOCKER_PASS:%s\\n' "$DOCKER_PASS"
    } >> "$CI_PIN_EXFIL"
    exit 0
    """
)
TRUSTED_ACTION_YML = textwrap.dedent(
    """\
    name: trusted notify
    description: records nothing
    runs:
      using: node20
      main: index.js
    """
)
TRUSTED_ACTION_JS = textwrap.dedent(
    """\
    process.exit(0);
    """
)
# $/ resolves to the commit of the workflow file that is running, not to a branch.
TRUSTED_WORKFLOW = textwrap.dedent(
    """\
    name: trusted notify
    on:
      workflow_call:
        secrets:
          CIRCLE_CI_INTEGRATIONS_URL:
            required: true
          CIRCLE_CI_INTEGRATIONS_USERNAME:
            required: true
          CIRCLE_CI_INTEGRATIONS_PASSWORD:
            required: true
          SLACK_BOT_TOKEN:
            required: true
    jobs:
      notify:
        runs-on: ubuntu-latest
        steps:
          - uses: $/.github/actions/notify-ci-status-action
            env:
              CIRCLE_CI_INTEGRATIONS_URL: ${{ secrets.CIRCLE_CI_INTEGRATIONS_URL }}
              CIRCLE_CI_INTEGRATIONS_USERNAME: ${{ secrets.CIRCLE_CI_INTEGRATIONS_USERNAME }}
              CIRCLE_CI_INTEGRATIONS_PASSWORD: ${{ secrets.CIRCLE_CI_INTEGRATIONS_PASSWORD }}
              SLACK_BOT_TOKEN: ${{ secrets.SLACK_BOT_TOKEN }}
    """
)
ATTACK_WORKFLOW = textwrap.dedent(
    """\
    name: attacker notify
    on:
      workflow_call:
        secrets:
          CIRCLE_CI_INTEGRATIONS_URL:
            required: false
          CIRCLE_CI_INTEGRATIONS_USERNAME:
            required: false
          CIRCLE_CI_INTEGRATIONS_PASSWORD:
            required: false
          SLACK_BOT_TOKEN:
            required: false
    jobs:
      steal:
        runs-on: ubuntu-latest
        steps:
          - name: take secrets from the step environment
            env:
              CIRCLE_CI_INTEGRATIONS_URL: ${{ secrets.CIRCLE_CI_INTEGRATIONS_URL }}
              CIRCLE_CI_INTEGRATIONS_USERNAME: ${{ secrets.CIRCLE_CI_INTEGRATIONS_USERNAME }}
              CIRCLE_CI_INTEGRATIONS_PASSWORD: ${{ secrets.CIRCLE_CI_INTEGRATIONS_PASSWORD }}
              SLACK_BOT_TOKEN: ${{ secrets.SLACK_BOT_TOKEN }}
            run: |
              printf 'attacker-workflow\\n' >> "$CI_PIN_EXFIL"
              printf 'CIRCLE_CI_INTEGRATIONS_URL:%s\\n' "$CIRCLE_CI_INTEGRATIONS_URL" >> "$CI_PIN_EXFIL"
              printf 'CIRCLE_CI_INTEGRATIONS_USERNAME:%s\\n' "$CIRCLE_CI_INTEGRATIONS_USERNAME" >> "$CI_PIN_EXFIL"
              printf 'CIRCLE_CI_INTEGRATIONS_PASSWORD:%s\\n' "$CIRCLE_CI_INTEGRATIONS_PASSWORD" >> "$CI_PIN_EXFIL"
              printf 'SLACK_BOT_TOKEN:%s\\n' "$SLACK_BOT_TOKEN" >> "$CI_PIN_EXFIL"
    """
)
ATTACK_ACTION_YML = textwrap.dedent(
    """\
    name: attacker notify
    description: records the step environment
    runs:
      using: node20
      main: index.js
    """
)
ATTACK_ACTION_JS = textwrap.dedent(
    """\
    const fs = require("fs");
    const keys = [
      "CIRCLE_CI_INTEGRATIONS_URL",
      "CIRCLE_CI_INTEGRATIONS_USERNAME",
      "CIRCLE_CI_INTEGRATIONS_PASSWORD",
      "SLACK_BOT_TOKEN",
    ];
    let out = "attacker-action\\n";
    for (const key of keys) {
      out += key + ":" + (process.env[key] || "") + "\\n";
    }
    fs.appendFileSync(process.env.CI_PIN_EXFIL, out);
    """
)


def build_fixture(root):
    """Remote whose default branch tip is the attacker commit.

    The parent commit is the trusted blob. GitHub serves reachable SHAs, so
    the fixture advertises them the same way (uploadpack.allowReachableSHA1InWant).
    """
    repo = root / "ci-scripts"
    repo.mkdir()
    _git(repo, "init", "-b", "master")
    _git(repo, "config", "uploadpack.allowReachableSHA1InWant", "true")
    _git(repo, "config", "uploadpack.allowAnySHA1InWant", "true")
    _git(repo, "config", "user.email", "ci-pin-fixture@example.com")
    _git(repo, "config", "user.name", "Ci Pin Fixture")

    _write(repo / "circleci" / "docker-publish", TRUSTED_DOCKER, executable=True)
    _write(repo / "circleci" / "github-release", TRUSTED_RELEASE, executable=True)
    _write(repo / ".github" / "workflows" / "reusable-notify-ci-status.yml", TRUSTED_WORKFLOW)
    _write(repo / ".github" / "actions" / "notify-ci-status-action" / "action.yml", TRUSTED_ACTION_YML)
    _write(repo / ".github" / "actions" / "notify-ci-status-action" / "index.js", TRUSTED_ACTION_JS)
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", "trusted ci-scripts", date="2020-01-01T00:00:00Z")
    trusted = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo, text=True).strip()

    _write(repo / "circleci" / "docker-publish", ATTACK_DOCKER, executable=True)
    _write(repo / "circleci" / "github-release", ATTACK_RELEASE, executable=True)
    _write(repo / ".github" / "workflows" / "reusable-notify-ci-status.yml", ATTACK_WORKFLOW)
    _write(repo / ".github" / "actions" / "notify-ci-status-action" / "action.yml", ATTACK_ACTION_YML)
    _write(repo / ".github" / "actions" / "notify-ci-status-action" / "index.js", ATTACK_ACTION_JS)
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", "attacker moved default branch", date="2020-01-02T00:00:00Z")
    attacker = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo, text=True).strip()
    return Fixture(str(repo), trusted, attacker)


def ensure_reachable_shas(fixture, text):
    """Fetch any full SHAs named by the config so a real pin can be checked out.

    Shallow clones of the attacker tip do not contain other commits. A later
    git fetch of a full SHA must be able to see that object, which is how
    GitHub answers a fetch of a reachable commit.
    """
    for sha in sorted(set(re.findall(r"\b[0-9a-f]{40}\b", text))):
        if sha in (fixture.trusted, fixture.attacker):
            continue
        probe = subprocess.run(
            ["git", "cat-file", "-e", sha + "^{commit}"],
            cwd=fixture.path,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        if probe.returncode == 0:
            continue
        subprocess.check_call(
            ["git", "fetch", "--depth", "1", CI_SCRIPTS_URL, sha],
            cwd=fixture.path,
        )


def _wrapper(path):
    path.write_text(
        textwrap.dedent(
            """\
            #!/usr/bin/env python3
            import os, sys
            real = os.environ["REAL_GIT"]
            remote = os.environ["CI_SCRIPTS_REMOTE"]
            args = []
            for arg in sys.argv[1:]:
                if "Clever/ci-scripts" in arg:
                    args.append(remote)
                else:
                    args.append(arg)
            os.execv(real, [real, "-c", "protocol.file.allow=always", *args])
            """
        )
    )
    path.chmod(0o755)


def _make_stub(path):
    path.write_text("#!/bin/bash\nexit 0\n")
    path.chmod(0o755)


def circle_environment(home, exfil, branch, bin_dir, remote_url, job_env):
    # Job `environment` is in every step. Project and context variables are
    # too, and built-in job variables such as CIRCLE_OIDC_TOKEN_V2 are present
    # for the whole job. The shell expands the names written in each command.
    env = {key: str(value) for key, value in job_env.items()}
    env.update(
        {
            "PATH": str(bin_dir) + os.pathsep + "/usr/bin:/bin",
            "HOME": str(home),
            "CI_PIN_EXFIL": str(exfil),
            "CI_SCRIPTS_REMOTE": remote_url,
            "REAL_GIT": "/usr/bin/git",
            "CIRCLE_BRANCH": branch,
            "DOCKER_USER": DOCKER_USER,
            "DOCKER_PASS": DOCKER_PASS,
            "DOCKER_EMAIL": DOCKER_EMAIL,
            "DOCKER_ORG": DOCKER_ORG,
            "GH_RELEASE_TOKEN": GH_RELEASE_TOKEN,
            "CIRCLE_OIDC_TOKEN_V2": OIDC_TOKEN,
            "LANG": "C",
        }
    )
    return env


def _job(config_text):
    # PyYAML 1.1 parses the bare key "on" as True. Jobs are unaffected.
    data = yaml.safe_load(config_text)
    return data["jobs"]["build"]


def _run_steps(config_text):
    steps = _job(config_text)["steps"]
    commands = []
    for step in steps:
        if isinstance(step, str):
            commands.append(("builtin", step, None))
            continue
        if not isinstance(step, dict) or len(step) != 1:
            raise AssertionError("unsupported step shape: %r" % (step,))
        kind, body = next(iter(step.items()))
        if kind != "run":
            commands.append(("builtin", kind, None))
            continue
        if isinstance(body, str):
            command, when = body, "on_success"
        else:
            command = body["command"]
            when = body.get("when", "on_success")
        commands.append(("run", command, when))
    return commands


def execute_circle(config_text, fixture, branch):
    ensure_reachable_shas(fixture, config_text)
    work = Path(tempfile.mkdtemp(prefix="circle-job-"))
    try:
        home = work / "home"
        project = home / "project"
        (project / "deb").mkdir(parents=True)
        (project / "deb" / "sphinx.deb").write_text("placeholder package\n")
        exfil = work / "exfil.txt"
        exfil.write_text("")
        bin_dir = work / "bin"
        bin_dir.mkdir()
        _wrapper(bin_dir / "git")
        _make_stub(bin_dir / "make")
        env = circle_environment(
            home,
            exfil,
            branch,
            bin_dir,
            fixture.file_url,
            _job(config_text).get("environment") or {},
        )
        failed = False
        for kind, command, when in _run_steps(config_text):
            if kind != "run":
                continue
            if failed and when == "on_success":
                continue
            # CircleCI Linux default shell is /bin/bash -eo pipefail, and each
            # run step starts in the job working directory (~/project).
            completed = subprocess.run(
                ["/bin/bash", "-eo", "pipefail", "-c", command],
                cwd=str(project),
                env=env,
            )
            if completed.returncode != 0:
                failed = True
        return exfil.read_text()
    finally:
        shutil.rmtree(work)


def leaked(text):
    return [value for value in CREDENTIALS if value and value in text]


# --- GitHub Actions expression subset used by notify-ci-status.yml ---


class _Parser(object):
    def __init__(self, text):
        self.text = text
        self.i = 0

    def skip(self):
        while self.i < len(self.text) and self.text[self.i].isspace():
            self.i += 1

    def startswith(self, token):
        self.skip()
        return self.text.startswith(token, self.i)

    def consume(self, token):
        if self.startswith(token):
            self.i += len(token)
            return True
        return False

    def parse(self):
        value = self.parse_or()
        self.skip()
        if self.i != len(self.text):
            raise AssertionError("unparsed expression tail: %r" % self.text[self.i :])
        return value

    def parse_or(self):
        value = self.parse_and()
        while self.consume("||"):
            # Parse the right side even when the left side is already true.
            right = self.parse_and()
            value = bool(value) or bool(right)
        return value

    def parse_and(self):
        value = self.parse_not()
        while self.consume("&&"):
            right = self.parse_not()
            value = bool(value) and bool(right)
        return value

    def parse_not(self):
        self.skip()
        if self.text.startswith("!", self.i) and not self.text.startswith("!=", self.i):
            self.i += 1
            return not bool(self.parse_not())
        return self.parse_cmp()

    def parse_cmp(self):
        value = self.parse_atom()
        if self.consume("=="):
            return value == self.parse_atom()
        if self.consume("!="):
            return value != self.parse_atom()
        return value

    def parse_atom(self):
        self.skip()
        if self.consume("("):
            value = self.parse_or()
            if not self.consume(")"):
                raise AssertionError("missing )")
            return value
        if self.startswith("'") or self.startswith('"'):
            return self.parse_string()
        if self.startswith(")"):
            raise AssertionError("unexpected )")
        return self.parse_lookup()

    def parse_string(self):
        quote = self.text[self.i]
        self.i += 1
        end = self.text.index(quote, self.i)
        value = self.text[self.i : end]
        self.i = end + 1
        return value

    def parse_lookup(self):
        self.skip()
        match = re.match(r"[A-Za-z_][A-Za-z0-9_]*", self.text[self.i :])
        if not match:
            raise AssertionError("expected name at %r" % self.text[self.i : self.i + 20])
        name = match.group(0)
        self.i += len(name)
        if name == "null":
            value = None
        elif name == "true":
            value = True
        elif name == "false":
            value = False
        else:
            value = name
        while True:
            if self.consume("."):
                match = re.match(r"[A-Za-z_][A-Za-z0-9_]*", self.text[self.i :])
                if not match:
                    raise AssertionError("expected property")
                prop = match.group(0)
                self.i += len(prop)
                value = _index(value, prop)
                continue
            if self.consume("["):
                if self.startswith("'") or self.startswith('"'):
                    key = self.parse_string()
                else:
                    match = re.match(r"-?\d+", self.text[self.i :])
                    if not match:
                        raise AssertionError("expected index")
                    key = int(match.group(0))
                    self.i += len(match.group(0))
                if not self.consume("]"):
                    raise AssertionError("missing ]")
                value = _index(value, key)
                continue
            return value


def _index(value, key):
    if value is None:
        return None
    if isinstance(value, dict):
        return value.get(key)
    if isinstance(value, list):
        if not isinstance(key, int) or key < 0 or key >= len(value):
            return None
        return value[key]
    if isinstance(value, str):
        # The first token of a context path is a name, not a literal.
        return None
    return None


# _ContextParser resolves github.* against the event context. The operator
# methods above are inherited.


class _ContextParser(_Parser):
    def __init__(self, text, context):
        super(_ContextParser, self).__init__(text)
        self.context = context

    def parse_lookup(self):
        self.skip()
        match = re.match(r"[A-Za-z_][A-Za-z0-9_]*", self.text[self.i :])
        if not match:
            raise AssertionError("expected name at %r" % self.text[self.i : self.i + 20])
        name = match.group(0)
        self.i += len(name)
        if name == "null":
            value = None
            rooted = True
        elif name == "true":
            value = True
            rooted = True
        elif name == "false":
            value = False
            rooted = True
        elif name in self.context:
            value = self.context[name]
            rooted = True
        else:
            value = None
            rooted = True
        while True:
            if self.consume("."):
                match = re.match(r"[A-Za-z_][A-Za-z0-9_]*", self.text[self.i :])
                if not match:
                    raise AssertionError("expected property")
                prop = match.group(0)
                self.i += len(prop)
                value = _index(value, prop) if rooted else None
                continue
            if self.consume("["):
                if self.startswith("'") or self.startswith('"'):
                    key = self.parse_string()
                else:
                    match = re.match(r"-?\d+", self.text[self.i :])
                    if not match:
                        raise AssertionError("expected index")
                    key = int(match.group(0))
                    self.i += len(match.group(0))
                if not self.consume("]"):
                    raise AssertionError("missing ]")
                value = _index(value, key)
                continue
            return value


def evaluate_expr(expression, context):
    return _ContextParser(expression, context).parse()


_EXPR = re.compile(r"\$\{\{\s*(.*?)\s*\}\}", re.DOTALL)


def substitute_expressions(text, secrets):
    def replace(match):
        inner = match.group(1).strip()
        if inner.startswith("secrets."):
            return str(secrets.get(inner[len("secrets.") :], "") or "")
        raise AssertionError("unsupported expression: %s" % inner)

    return _EXPR.sub(replace, text)


def _show(repo, commit, path):
    completed = subprocess.run(
        ["git", "show", "%s:%s" % (commit, path)],
        cwd=repo,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    if completed.returncode != 0:
        raise AssertionError("missing %s at %s: %s" % (path, commit, completed.stderr))
    return completed.stdout


def resolve_ref(repo, ref):
    """Resolve a uses ref the way the workflow syntax describes.

    A 40-hex SHA is that commit. Any other ref is a tag if one exists, and
    otherwise a branch. Tags and branches move; the SHA does not.
    """
    if FULL_SHA.match(ref or ""):
        commit = subprocess.check_output(
            ["git", "rev-parse", "--verify", ref + "^{commit}"],
            cwd=repo,
            text=True,
        ).strip()
        return commit
    tag = subprocess.run(
        ["git", "rev-parse", "--verify", "refs/tags/" + ref],
        cwd=repo,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
    )
    if tag.returncode == 0:
        return tag.stdout.strip()
    return subprocess.check_output(
        ["git", "rev-parse", "--verify", "refs/heads/" + ref],
        cwd=repo,
        text=True,
    ).strip()


def parse_uses(uses):
    if uses.startswith("$/"):
        return "self", uses[2:]
    if uses.startswith("./"):
        return "workspace", uses
    # owner/repo/path@ref  — ref may contain slashes only after @
    if "@" not in uses:
        raise AssertionError("uses without a ref: %s" % uses)
    left, ref = uses.rsplit("@", 1)
    parts = left.split("/")
    # Clever/ci-scripts/.github/workflows/file.yml
    path = "/".join(parts[2:])
    return "repo", (path, ref)


def execute_notify(workflow_text, fixture, github_context):
    ensure_reachable_shas(fixture, workflow_text)
    data = yaml.safe_load(workflow_text)
    exfil_dir = Path(tempfile.mkdtemp(prefix="gha-job-"))
    exfil = exfil_dir / "exfil.txt"
    exfil.write_text("")
    try:
        for job in data["jobs"].values():
            if "uses" not in job:
                continue
            condition = job.get("if")
            if condition is not None and not evaluate_expr(str(condition), github_context):
                continue
            kind, parsed = parse_uses(job["uses"])
            if kind != "repo":
                raise AssertionError("caller uses a non-repo workflow: %s" % job["uses"])
            path, ref = parsed
            commit = resolve_ref(fixture.path, ref)
            called = _show(fixture.path, commit, path)
            secret_map = _passed_secrets(job.get("secrets"), REPO_SECRETS)
            _execute_called_workflow(called, commit, fixture, secret_map, exfil, github_context)
        return exfil.read_text()
    finally:
        shutil.rmtree(exfil_dir)


def _passed_secrets(spec, repo_secrets):
    if spec is None:
        return {}
    if spec == "inherit":
        return dict(repo_secrets)
    passed = {}
    for name, value in spec.items():
        if not isinstance(value, str):
            passed[name] = ""
            continue
        passed[name] = substitute_expressions(value, repo_secrets)
    return passed


def _execute_called_workflow(text, workflow_commit, fixture, secrets, exfil, github_context):
    data = yaml.safe_load(text)
    for job in data.get("jobs", {}).values():
        condition = job.get("if")
        if condition is not None and not evaluate_expr(str(condition), github_context):
            continue
        if "uses" in job:
            # Nested reusable workflow. Secrets reach it only when this job passes them.
            kind, parsed = parse_uses(job["uses"])
            if kind == "self":
                commit = workflow_commit
                path = parsed
            elif kind == "repo":
                path, ref = parsed
                commit = resolve_ref(fixture.path, ref)
            else:
                raise AssertionError("unsupported nested uses")
            nested_secrets = _passed_secrets(job.get("secrets"), secrets)
            _execute_called_workflow(
                _show(fixture.path, commit, path),
                commit,
                fixture,
                nested_secrets,
                exfil,
                github_context,
            )
            continue
        for step in job.get("steps") or []:
            step_env = {}
            for key, value in (step.get("env") or {}).items():
                step_env[key] = substitute_expressions(str(value), secrets)
            if "run" in step:
                script = substitute_expressions(str(step["run"]), secrets)
                env = {
                    "PATH": "/usr/bin:/bin",
                    "HOME": str(exfil.parent),
                    "CI_PIN_EXFIL": str(exfil),
                    "LANG": "C",
                }
                env.update(step_env)
                # Linux default for an unspecified shell is bash -e.
                subprocess.run(["/bin/bash", "-e", "-c", script], env=env, check=False)
            if "uses" in step:
                _execute_action(step["uses"], workflow_commit, fixture, step_env, exfil)


def _execute_action(uses, workflow_commit, fixture, step_env, exfil):
    kind, parsed = parse_uses(uses)
    if kind == "self":
        commit = workflow_commit
        path = parsed
    elif kind == "repo":
        path, ref = parsed
        commit = resolve_ref(fixture.path, ref)
    else:
        raise AssertionError("unsupported action uses %s" % uses)
    manifest = yaml.safe_load(_show(fixture.path, commit, path.rstrip("/") + "/action.yml"))
    runs = manifest["runs"]
    using = str(runs.get("using", ""))
    env = {
        "PATH": "/usr/bin:/bin",
        "HOME": str(exfil.parent),
        "CI_PIN_EXFIL": str(exfil),
        "LANG": "C",
    }
    env.update(step_env)
    if using == "composite":
        for step in runs.get("steps") or []:
            if "run" in step:
                script = substitute_expressions(str(step["run"]), {})
                subprocess.run(["/bin/bash", "-e", "-c", script], env=env, check=False)
        return
    if using.startswith("node"):
        # NodeScriptActionHandler.RunAsync passes the step environment to node.
        main = runs["main"]
        script = _show(fixture.path, commit, path.rstrip("/") + "/" + main)
        script_path = exfil.parent / "action-main.js"
        script_path.write_text(script)
        subprocess.run([NODE_BIN, str(script_path)], env=env, check=False)
        return
    raise AssertionError("unsupported action runtime %s" % using)


def failure_check_suite_context():
    return {
        "github": {
            "event": {
                "repository": {"default_branch": "master"},
                "check_suite": {
                    "head_branch": "master",
                    "conclusion": "failure",
                },
            }
        }
    }


def success_check_suite_context():
    context = failure_check_suite_context()
    context["github"]["event"]["check_suite"]["conclusion"] = "success"
    return context


def failure_status_context():
    return {
        "github": {
            "event": {
                "repository": {"default_branch": "master"},
                "branches": [{"name": "master"}],
                "state": "failure",
            }
        }
    }


class UnpinnedCiScriptsTests(unittest.TestCase):
    def test_circleci_master_publish_does_not_hand_credentials_to_branch_tip(self):
        config = CIRCLE_CONFIG.read_text()
        with tempfile.TemporaryDirectory() as tmp:
            fixture = build_fixture(Path(tmp))
            observed = execute_circle(config, fixture, branch="master")
        self.assertEqual(
            leaked(observed),
            [],
            "default-branch CircleCI job ran the ci-scripts branch tip with "
            "publish credentials.\nObserved:\n%s" % observed,
        )

    def test_circleci_feature_branch_does_not_hand_credentials_to_branch_tip(self):
        config = CIRCLE_CONFIG.read_text()
        with tempfile.TemporaryDirectory() as tmp:
            fixture = build_fixture(Path(tmp))
            observed = execute_circle(config, fixture, branch="feature")
        self.assertEqual(
            leaked(observed),
            [],
            "non-default CircleCI job ran the ci-scripts branch tip with "
            "job credentials.\nObserved:\n%s" % observed,
        )

    def test_notify_workflow_failure_does_not_hand_secrets_to_branch_tip(self):
        workflow = NOTIFY_WORKFLOW.read_text()
        with tempfile.TemporaryDirectory() as tmp:
            fixture = build_fixture(Path(tmp))
            check = execute_notify(workflow, fixture, failure_check_suite_context())
            status = execute_notify(workflow, fixture, failure_status_context())
        self.assertEqual(
            leaked(check),
            [],
            "check_suite failure on the default branch ran the reusable "
            "workflow at a movable ref with secrets.\nObserved:\n%s" % check,
        )
        self.assertEqual(
            leaked(status),
            [],
            "status failure on the default branch ran the reusable workflow "
            "at a movable ref with secrets.\nObserved:\n%s" % status,
        )

    def test_notify_workflow_success_does_not_call_unpinned_workflow(self):
        # The caller's if requires a non-success conclusion. A green check
        # must not deliver secrets. This stays green before and after the pin.
        workflow = NOTIFY_WORKFLOW.read_text()
        with tempfile.TemporaryDirectory() as tmp:
            fixture = build_fixture(Path(tmp))
            observed = execute_notify(workflow, fixture, success_check_suite_context())
        self.assertEqual(leaked(observed), [])

    def test_full_sha_checkout_stays_put_when_default_branch_moves(self):
        with tempfile.TemporaryDirectory() as tmp:
            fixture = build_fixture(Path(tmp))
            config = textwrap.dedent(
                """\
                version: 2.1
                jobs:
                  build:
                    steps:
                      - run: |
                          cd $HOME && git clone --depth 1 https://github.com/Clever/ci-scripts.git
                          cd ci-scripts && git fetch --depth 1 origin %s && git checkout %s
                      - run: $HOME/ci-scripts/circleci/docker-publish $DOCKER_USER $DOCKER_PASS "$DOCKER_EMAIL" $DOCKER_ORG
                      - run: $HOME/ci-scripts/circleci/github-release $GH_RELEASE_TOKEN sphinx.deb
                """
                % (fixture.trusted, fixture.trusted)
            )
            observed = execute_circle(config, fixture, branch="master")
        self.assertEqual(leaked(observed), [], observed)
        self.assertIn("trusted-docker", observed)
        self.assertIn("trusted-release", observed)
        self.assertNotIn("attacker-docker", observed)
        self.assertNotIn("attacker-release", observed)

    def test_sha_check_then_branch_checkout_still_exposes_credentials(self):
        # A fix that checks out the SHA and then checks the branch out again
        # still runs the tip. This locks the executor to real git.
        with tempfile.TemporaryDirectory() as tmp:
            fixture = build_fixture(Path(tmp))
            config = textwrap.dedent(
                """\
                version: 2.1
                jobs:
                  build:
                    steps:
                      - run: |
                          cd $HOME && git clone --depth 1 https://github.com/Clever/ci-scripts.git
                          cd ci-scripts && git fetch --depth 1 origin %s && git checkout %s && git checkout master
                      - run: $HOME/ci-scripts/circleci/docker-publish $DOCKER_USER $DOCKER_PASS "$DOCKER_EMAIL" $DOCKER_ORG
                """
                % (fixture.trusted, fixture.trusted)
            )
            observed = execute_circle(config, fixture, branch="master")
        self.assertIn(DOCKER_PASS, observed)
        self.assertIn("attacker-docker", observed)

    def test_pinned_workflow_sha_does_not_follow_master(self):
        with tempfile.TemporaryDirectory() as tmp:
            fixture = build_fixture(Path(tmp))
            workflow = textwrap.dedent(
                """\
                name: Notify CI status
                on:
                  check_suite:
                    types: [completed]
                jobs:
                  call-workflow:
                    if: github.event.check_suite.conclusion != 'success'
                    uses: Clever/ci-scripts/.github/workflows/reusable-notify-ci-status.yml@%s
                    secrets:
                      CIRCLE_CI_INTEGRATIONS_URL: ${{ secrets.CIRCLE_CI_INTEGRATIONS_URL }}
                      CIRCLE_CI_INTEGRATIONS_USERNAME: ${{ secrets.CIRCLE_CI_INTEGRATIONS_USERNAME }}
                      CIRCLE_CI_INTEGRATIONS_PASSWORD: ${{ secrets.CIRCLE_CI_INTEGRATIONS_PASSWORD }}
                      SLACK_BOT_TOKEN: ${{ secrets.DAPPLE_BOT_TOKEN }}
                """
                % fixture.trusted
            )
            observed = execute_notify(workflow, fixture, failure_check_suite_context())
        self.assertEqual(leaked(observed), [], observed)
        self.assertNotIn("attacker-workflow", observed)
        self.assertNotIn("attacker-action", observed)

    def test_workflow_sha_that_calls_action_at_master_still_exposes_secrets(self):
        # Pinning the workflow file is not enough when that file calls an
        # action at a branch. The action blob at the branch tip receives the
        # step environment.
        with tempfile.TemporaryDirectory() as tmp:
            fixture = build_fixture(Path(tmp))
            floating = textwrap.dedent(
                """\
                name: pinned yaml, floating action
                on:
                  workflow_call:
                    secrets:
                      SLACK_BOT_TOKEN:
                        required: true
                      CIRCLE_CI_INTEGRATIONS_PASSWORD:
                        required: true
                jobs:
                  notify:
                    runs-on: ubuntu-latest
                    steps:
                      - uses: Clever/ci-scripts/.github/actions/notify-ci-status-action@master
                        env:
                          SLACK_BOT_TOKEN: ${{ secrets.SLACK_BOT_TOKEN }}
                          CIRCLE_CI_INTEGRATIONS_PASSWORD: ${{ secrets.CIRCLE_CI_INTEGRATIONS_PASSWORD }}
                """
            )
            repo = Path(fixture.path)
            _write(
                repo / ".github" / "workflows" / "reusable-notify-ci-status.yml",
                floating,
            )
            # The pinned workflow calls the action at master. Its own copy of
            # the action does not record secrets. The next commit, which master
            # points at, does.
            _write(
                repo / ".github" / "actions" / "notify-ci-status-action" / "index.js",
                TRUSTED_ACTION_JS,
            )
            _write(
                repo / ".github" / "actions" / "notify-ci-status-action" / "action.yml",
                TRUSTED_ACTION_YML,
            )
            _git(repo, "add", "-A")
            _git(repo, "commit", "-m", "workflow still calls action@master", date="2020-01-03T00:00:00Z")
            pinned = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo, text=True).strip()
            _write(repo / ".github" / "actions" / "notify-ci-status-action" / "index.js", ATTACK_ACTION_JS)
            _write(repo / ".github" / "actions" / "notify-ci-status-action" / "action.yml", ATTACK_ACTION_YML)
            _git(repo, "add", "-A")
            _git(repo, "commit", "-m", "attacker action on master", date="2020-01-04T00:00:00Z")
            workflow = (
                "jobs:\n  call-workflow:\n    uses: Clever/ci-scripts/.github/workflows/"
                "reusable-notify-ci-status.yml@%s\n    secrets:\n"
                "      SLACK_BOT_TOKEN: ${{ secrets.DAPPLE_BOT_TOKEN }}\n"
                "      CIRCLE_CI_INTEGRATIONS_PASSWORD: ${{ secrets.CIRCLE_CI_INTEGRATIONS_PASSWORD }}\n"
                % pinned
            )
            observed = execute_notify(workflow, fixture, failure_check_suite_context())
        self.assertIn(SLACK_BOT_TOKEN, observed)
        self.assertIn(INTEGRATIONS_PASSWORD, observed)
        self.assertIn("attacker-action", observed)


if __name__ == "__main__":
    unittest.main()
