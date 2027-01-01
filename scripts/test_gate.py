"""Tests for the rollout gate: scripts/check-rollout.py and the rollout-stage preflight."""
import json
import os
import re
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
