"""Tests for the rollout gate: scripts/check-rollout.py and the rollout-stage preflight."""
import itertools
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BOT = "vuln-sentinel-fix-bot[bot]"


def executable(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    path.chmod(0o755)


class CheckRollout(unittest.TestCase):
    def run_check(self, repo, number, author=BOT, merged_by="owner", pages=()):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            pr = {"user": {"login": author}, "auto_merge": None, "merged": True, "merged_by": {"login": merged_by},
                  "state": "closed", "html_url": "u", "head": {"sha": "head"}}
            responses = {f"repos/{repo}/pulls/{number}": pr,
                         f"repos/{repo}/pulls/{number}/reviews?per_page=100": list(pages)}
            executable(tmp / "bin/gh", f"#!{sys.executable}\nimport json, sys\nprint(json.dumps(json.loads({json.dumps(json.dumps(responses))})[sys.argv[2]]))\n")
            state = {"findings": {"k": {"finding": {"repo": repo}, "pr": {"number": number}, "status": "resolved"}}, "days": {}}
            (tmp / "state").mkdir()
            (tmp / "state/findings.json").write_text(json.dumps(state))
            env = {**os.environ, "PATH": f"{tmp / 'bin'}{os.pathsep}{os.environ['PATH']}"}
            env.pop("GITHUB_STEP_SUMMARY", None)
            return subprocess.run([sys.executable, str(ROOT / "scripts/check-rollout.py"), "fix"],
                                  cwd=tmp, env=env, capture_output=True, text=True)

    def test_qasm_25_is_excepted(self):
        result = self.run_check("dennislee928/QASM", 25)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_any_other_unapproved_merge_fails(self):
        for repo, number in [("dennislee928/QASM", 26), ("dennislee928/QASM", 2), ("dennislee928/other", 25)]:
            with self.subTest(repo=repo, number=number):
                result = self.run_check(repo, number)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("merged without human approval", result.stderr)

    def test_only_the_reviewers_approval_of_the_merged_head_counts(self):
        def review(state="APPROVED", sha="head", login="dennislee928"):
            return {"user": {"login": login, "type": "User"}, "state": state, "commit_id": sha}

        for name, pages, ok in [
            ("approved", [[review()]], True),
            ("approved on a later page", [[review("COMMENTED")], [review()]], True),
            ("older head", [[review(sha="old")]], False),
            ("changes requested later", [[review()], [review("CHANGES_REQUESTED")]], False),
            ("someone else", [[review(login="other")]], False),
        ]:
            with self.subTest(name):
                result = self.run_check("dennislee928/other", 1, pages=pages)
                self.assertEqual(result.returncode == 0, ok, result.stderr)

    def test_the_exception_covers_only_the_missing_approval(self):
        for kwargs, error in [({"author": "owner"}, "author owner"), ({"merged_by": BOT}, "merged by the Bot")]:
            with self.subTest(error=error):
                result = self.run_check("dennislee928/QASM", 25, **kwargs)
                self.assertIn(error, result.stderr)


def step_script(workflow, name):
    """The shell script of the step with `id: name`."""
    text = (ROOT / ".github/workflows" / workflow).read_text()
    step = next(s for s in re.split(r"\n(?=      - )", text) if re.search(rf"\bid: {name}\n", s))
    lines = step.split("run: |\n", 1)[1].splitlines()
    body = [l for l in itertools.takewhile(lambda l: not l.strip() or l.startswith("          "), lines)]
    return textwrap.dedent("\n".join(body))


class DailyTargets(unittest.TestCase):
    """The owner's four repositories, and nothing else, can get a daily fix PR."""

    FOUR = ["Jest-Test-Team/HOMELAB", "Jest-Test-Team/Snow-talk",
            "dennislee928/QASM", "dennislee928/firmware-research-demo"]

    def listed(self):
        out = subprocess.run(["python3", "-I", "scripts/rollout-targets.py"], cwd=ROOT, check=True,
                             capture_output=True, text=True).stdout
        return [line.split()[0] for line in out.splitlines()]

    def run_step(self, workflow, name, env):
        with tempfile.TemporaryDirectory() as tmp:
            # Every repository is public to this fake `gh`.
            executable(Path(tmp) / "bin/gh", "#!/usr/bin/env bash\necho public\n")
            out = Path(tmp) / "out"
            out.touch()
            env = {**os.environ, "PATH": f"{tmp}/bin:{os.environ['PATH']}", "GITHUB_OUTPUT": str(out), **env}
            result = subprocess.run(["bash", "-c", step_script(workflow, name)], cwd=ROOT, env=env,
                                    capture_output=True, text=True)
            return result.returncode, out.read_text()

    def test_the_daily_run_selects_the_four(self):
        code, out = self.run_step("fix-bot.yml", "list", {"ONE": ""})
        self.assertEqual((code, json.loads(out.split("list=", 1)[1])), (0, self.FOUR))

    def test_a_scan_only_repository_cannot_be_fixed_by_hand_either(self):
        for repo in self.listed():
            code, _ = self.run_step("fix-target.yml", "target", {"TARGET": repo})
            self.assertEqual(code == 0, repo in self.FOUR, repo)

    def run_rollout(self, lines, workflow, step, env):
        """Run a workflow step on a rollout of its own: (succeeded, outputs)."""
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "rollout").mkdir()
            (Path(tmp) / "scripts").mkdir()
            shutil.copy(ROOT / "scripts/rollout-targets.py", Path(tmp) / "scripts")
            (Path(tmp) / "rollout/stage0.txt").write_text("dennislee928/lab scan-only\n")
            (Path(tmp) / "rollout/stage1.txt").write_text(lines)
            executable(Path(tmp) / "bin/gh", "#!/usr/bin/env bash\necho public\n")
            out = Path(tmp) / "out"
            out.touch()
            env = {**os.environ, "PATH": f"{tmp}/bin:{os.environ['PATH']}", "GITHUB_OUTPUT": str(out), **env}
            result = subprocess.run(["bash", "-c", step_script(workflow, step)], cwd=tmp, env=env,
                                    capture_output=True, text=True)
            return result.returncode == 0, out.read_text()

    def test_every_reader_of_the_rollout_reads_every_field(self):
        qasm = "dennislee928/QASM"
        # (what follows the name, None = refused; may be fixed; the go version)
        for extra, fixed, go in [("", True, ""), ("go=1.26", True, "1.26"), ("go=1.26.3 # ci", True, "1.26.3"),
                                 ("# go=1.26 scan-only", True, ""), ("scan-only", False, ""),
                                 ("go=1.26 scan-only", False, ""), ("scan-only go=1.26", False, ""),
                                 ("go=stable", None, ""), ("go=1.26;x", None, ""), ("scan_only", None, ""),
                                 ("go=1.26 go=1.27", None, "")]:
            lines = f"{qasm} {extra}\ndennislee928/other\n"
            ok, out = self.run_rollout(lines, "fix-target.yml", "target", {"TARGET": qasm})
            self.assertEqual(ok, bool(fixed), extra)
            if fixed:
                self.assertIn(f"max-go={go}\n", out, extra)
            ok, out = self.run_rollout(lines, "fix-bot.yml", "list", {"ONE": ""})
            self.assertEqual(ok, fixed is not None, extra)
            if ok:
                self.assertEqual(qasm in json.loads(out.split("list=", 1)[1]), fixed, extra)
            ok, _ = self.run_rollout(lines, "merge-gate-e2e.yml", "target", {"REPO": qasm})
            self.assertEqual(ok, bool(fixed), extra)
            stage = {"STAGE": "1", "OWNER": "dennislee928"}
            ok, out = self.run_rollout(lines, "rollout-stage.yml", "targets", stage)
            self.assertEqual(ok, fixed is not None, extra)
            if ok:
                fix = out.split("fix=", 1)[1].splitlines()[0].split(",")
                self.assertEqual(qasm in fix, fixed, extra)
        ok, _ = self.run_rollout("", "merge-gate-e2e.yml", "target", {"REPO": "dennislee928/lab"})
        self.assertTrue(ok, "the lab takes probes")

    def test_a_repository_listed_twice_is_scan_only_if_either_line_says_so(self):
        lines = "o/r go=1.26\no/r scan-only\n"
        ok, _ = self.run_rollout(lines, "merge-gate-e2e.yml", "target", {"REPO": "o/r"})
        self.assertFalse(ok)
        ok, _ = self.run_rollout("o/r scan-only\no/r\n", "merge-gate-e2e.yml", "target", {"REPO": "o/r"})
        self.assertFalse(ok, "in either order")
        ok, _ = self.run_rollout("o/r go=1.26\no/r go=1.25\n", "merge-gate-e2e.yml", "target", {"REPO": "dennislee928/lab"})
        self.assertFalse(ok, "two versions for one repository")

    def test_a_name_that_looks_like_an_option_is_only_a_name(self):
        script = step_script("merge-gate-e2e.yml", "target")
        result = subprocess.run(["bash", "-c", script], cwd=ROOT, capture_output=True, text=True,
                                env={**os.environ, "REPO": "-v/x", "GITHUB_OUTPUT": os.devnull})
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stderr, "")

    def test_probe_pull_requests_stay_off_scan_only_repositories_but_the_lab(self):
        lab = "dennislee928/vuln-sentinel-e2e-lab"
        for repo in self.listed():
            code, _ = self.run_step("merge-gate-e2e.yml", "target", {"REPO": repo})
            self.assertEqual(code == 0, repo in self.FOUR or repo == lab, repo)


class RolloutPreflight(unittest.TestCase):
    workflow = (ROOT / ".github/workflows/rollout-stage.yml").read_text()

    def steps(self):
        return re.split(r"\n(?=      - )", self.workflow)

    def test_merge_gate_runs_for_every_fix_target_and_stops_on_failure(self):
        gate = [i for i, s in enumerate(self.steps()) if "check-merge-gate.sh" in s]
        phase = [i for i, s in enumerate(self.steps()) if "name: Run phase" in s]
        self.assertEqual(len(gate), 1, "rollout-stage.yml does not run the merge-gate check")
        self.assertLess(gate[0], phase[0])
        step = self.steps()[gate[0]]
        self.assertIn("inputs.phase == 'fix'", step)
        self.assertIn("STATIC_ONLY: '1'", step)
        script = textwrap.dedent(step.split("run: |\n", 1)[1])
        with tempfile.TemporaryDirectory() as tmp:
            executable(Path(tmp) / "scripts/check-merge-gate.sh",
                       '#!/usr/bin/env bash\necho "$REPO" >> seen\n[[ "$REPO" != o/weak ]]\n')
            result = subprocess.run(["bash", "-c", script], cwd=tmp, env={**os.environ, "FIX": "o/good,o/weak,o/later"})
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual((Path(tmp) / "seen").read_text().split(), ["o/good", "o/weak"])

    def test_fix_phase_is_refused_before_anything_else_happens(self):
        first = self.workflow.split("    steps:\n", 1)[1].split("\n      - ")[0]
        self.assertIn("if: inputs.phase == 'fix'", first)
        self.assertIn("exit 1", first)
        fixes = [line for line in self.workflow.splitlines() if "vs fix " in line]
        self.assertTrue(all("--dry-run" in line for line in fixes), fixes)


class IdentityJobTest(unittest.TestCase):
    """The first step of the trial writes nothing, and could not."""

    def test_the_identity_token_can_only_read_contents(self):
        workflow = (ROOT / ".github/workflows/remediation-e2e.yml").read_text()
        job = re.split(r"\n(?=  \w+:\n)", workflow.split("\n  identity:\n", 1)[1])[0]
        # Without any `permission-` input the token gets everything the App holds.
        self.assertEqual(re.findall(r"permission-[\w-]+:.*", job), ["permission-contents: read"])
        self.assertEqual(job.count("create-github-app-token"), 1)
        self.assertNotIn(": write", job)
        self.assertNotIn(": write", workflow.split("\njobs:\n", 1)[0])


class ProposedCommitsTest(unittest.TestCase):
    """check-remediation-e2e.py proposed, against a fake gh."""

    BOT = "vuln-sentinel-fix-bot[bot]"
    EMAIL = "358770742+vuln-sentinel-fix-bot[bot]@users.noreply.github.com"

    def check(self, **change):
        repo = "dennislee928/vuln-sentinel-e2e-lab"
        pr = {"user": {"login": self.BOT}, "auto_merge": None, "assignees": [{"login": "dennislee928"}], "merged": False,
              "state": "open", "requested_reviewers": [{"login": "dennislee928"}], "html_url": "u", "head": {"sha": "abc"}}
        who = {"name": self.BOT, "email": self.EMAIL}
        commit = {"author": dict(who), "committer": dict(who)}
        for role, fields in change.items():
            commit[role].update(fields)
        answers = {f"repos/{repo}/pulls/1": pr, f"repos/{repo}/pulls/1/commits?per_page=100": [{"commit": commit}],
                   f"repos/{repo}/issues/2": {"state": "open"}}
        finding = {"finding": {"repo": repo, "package": "minimist"}, "status": "fix_proposed", "pr": {"number": 1},
                   "issue": {"number": 2}}
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            (tmp / "state").mkdir()
            (tmp / "state/findings.json").write_text(json.dumps({"findings": {"k": finding}, "days": {}}))
            (tmp / "answers.json").write_text(json.dumps(answers))
            (tmp / "gh").write_text(f"#!{sys.executable}\nimport json,sys\n"
                                    f"print(json.dumps(json.load(open('{tmp}/answers.json'))[sys.argv[2]]))\n")
            (tmp / "gh").chmod(0o755)
            env = {"PATH": f"{tmp}:/usr/bin:/bin", "TEST_REPO": repo, "TARGET_PACKAGE": "minimist", "HOME": str(tmp)}
            return subprocess.run([sys.executable, str(ROOT / "scripts/check-remediation-e2e.py"), "proposed"],
                                  cwd=tmp, env=env, capture_output=True, text=True)

    def test_only_the_apps_own_name_and_address_pass(self):
        result = self.check()
        self.assertEqual(result.returncode, 0, result.stderr)
        for role in ("author", "committer"):
            for field, value in (("name", "someone"), ("email", "someone@example.org"),
                                 ("email", "1+vuln-sentinel-fix-bot[bot]@users.noreply.github.com")):
                result = self.check(**{role: {field: value}})
                self.assertNotEqual(result.returncode, 0, f"{role} {field} {value}")
                self.assertIn("not authored and committed by the App", result.stderr)


class SeparatedJobsTest(unittest.TestCase):
    """The job that runs repository code gets no secret and can only read."""

    def test_build_jobs_hold_no_write_access(self):
        for name in ("fix-target.yml", "remediation-e2e.yml"):
            workflow = (ROOT / ".github/workflows" / name).read_text()
            build = re.split(r"\n(?=  \w+:\n)", workflow.split("\n  build:\n", 1)[1])[0]
            self.assertIn("permissions:\n      contents: read\n    steps:", build, name)
            for forbidden in ("secrets.", "create-github-app-token", ": write", "rust-cache"):
                self.assertNotIn(forbidden, build, name)
            self.assertIn("fix-build", build, name)
            self.assertNotIn("fix-push", build, name)
            self.assertNotIn("vuln-sentinel fix ", workflow, name)


if __name__ == "__main__":
    unittest.main()
