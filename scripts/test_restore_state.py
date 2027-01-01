"""restore-state.sh against a fake gh and a fake verifier; nothing is reached."""
import os
import pathlib
import shutil
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent

# Runs 30, 20, 10, newest first. Only PUBLISHED ran the signed upload.
GH = r"""#!/usr/bin/env bash
case "$1 $2" in
  "run list") printf '30\n20\n10\n' ;;
  "api --paginate")
    # Each run has the publish job of this target and of another one; the
    # script's own filter reads them.
    ran=skipped
    for id in $PUBLISHED; do [[ "$3" == *"/runs/$id/jobs"* ]] && ran=success; done
    job() { printf '{"name":"remediation (%s) / %s","steps":[{"name":"Upload the signed state","conclusion":"%s"}]}' "$@"; }
    printf '{"jobs":[%s,%s,%s]}' "$(job o/r publish $ran)" "$(job o/other publish success)" "$(job o/r build success)" |
      jq -r "$5" ;;
  "run download")
    [[ "$ARTIFACT" == missing ]] && exit 1
    while [[ "$1" != -D ]]; do shift; done
    echo "state of the run" > "$2/findings.json"; echo extra > "$2/extra" ;;
esac
"""
VERIFY = r"""#!/usr/bin/env bash
echo "$*" >> calls
[[ "$ARTIFACT" == good ]]
"""


class RestoreState(unittest.TestCase):
    def restore(self, published, artifact):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = pathlib.Path(tmp)
            for name, text in (("gh", GH), ("verifier", VERIFY)):
                (tmp / name).write_text(text)
                (tmp / name).chmod(0o755)
            env = {"PATH": f"{tmp}:{os.path.dirname(shutil.which('jq'))}:/usr/bin:/bin", "TARGET": "o/r", "GITHUB_REPOSITORY": "o/ops", "VS_BIN": str(tmp / "verifier"),
                   "PUBLISHED": published, "ARTIFACT": artifact, "HOME": str(tmp)}
            out = subprocess.run(["bash", str(ROOT / "scripts/restore-state.sh")], cwd=tmp, env=env,
                                 capture_output=True, text=True, check=True).stdout
            restored = sorted(p.name for p in (tmp / "state").glob("*")) if (tmp / "state").exists() else []
            calls = (tmp / "calls").read_text() if (tmp / "calls").exists() else ""
            return out, restored, calls

    def test_a_signed_state_is_taken_from_the_last_publishing_run(self):
        out, restored, calls = self.restore("20 10", "good")
        self.assertEqual(restored, ["findings.json"])
        self.assertIn("--run-id 20 ", calls)
        self.assertNotIn("::warning::", out)

    def test_a_refused_or_missing_state_is_reported_and_no_older_one_is_taken(self):
        for artifact in ("forged", "missing"):
            out, restored, calls = self.restore("20 10", artifact)
            self.assertEqual(restored, [], artifact)
            self.assertIn("::warning::o/r", out)
            self.assertNotIn("--run-id 10 ", calls)

    def test_unsigned_state_of_earlier_runs_is_not_used(self):
        out, restored, calls = self.restore("", "good")
        self.assertEqual((restored, calls), ([], ""))
        self.assertIn("no run has published a signed state", out)


class TheWorkflowAndTheScriptAgree(unittest.TestCase):
    def test_the_script_looks_for_the_upload_step_by_its_name(self):
        text = (ROOT / ".github/workflows/fix-target.yml").read_text()
        self.assertIn("- name: Upload the signed state\n        if: always() && steps.sign.outcome == 'success'\n", text)


class OnlyTrustedJobsHoldTheKey(unittest.TestCase):
    def test_the_build_job_never_gets_the_app_key(self):
        text = (ROOT / ".github/workflows/fix-target.yml").read_text()
        build = text[text.index("\n  build:\n"):text.index("\n  publish:\n")]
        self.assertNotIn("private-key", build)
        self.assertNotIn("PRIVATE_KEY", build)
        self.assertNotIn("state-sign", build)


if __name__ == "__main__":
    unittest.main()
