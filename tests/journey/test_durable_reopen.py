"""Separate-process reopen of one retained ruling through the shipped la CLI."""
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


FIXTURE = Path(__file__).resolve().parents[2] / "fixtures" / "dev" / "account-dev-01"
REPO = Path(__file__).resolve().parents[2]


def la_executable():
    name = "la.exe" if os.name == "nt" else "la"
    candidate = Path(os.environ.get("LA_EXE", "")) if os.environ.get("LA_EXE") else None
    if candidate and candidate.is_file():
        return candidate
    beside = Path(sys.executable).with_name(name)
    if beside.is_file():
        return beside
    raise AssertionError("shipped la console script is not installed beside this interpreter")


def run_la(root, *args):
    completed = subprocess.run(
        [str(la_executable()), "--root", str(root), *args],
        cwd=str(REPO),
        check=False,
        capture_output=True,
        text=True,
        encoding="utf-8",
    )
    if completed.returncode != 0:
        raise AssertionError(
            f"la {' '.join(args)} exited {completed.returncode}\n{completed.stdout}\n{completed.stderr}"
        )
    return json.loads(completed.stdout)


class DurableRulingReopenTests(unittest.TestCase):
    def test_new_process_reads_the_same_ruling(self):
        """what_bug_this_catches: a ruling written by la is absent after the process exits."""
        self.assertTrue((FIXTURE / "source.dat").is_file())
        self.assertTrue((FIXTURE / "brief.md").is_file())
        self.assertTrue((FIXTURE / "samples.json").is_file())
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "runs"
            ingested = run_la(
                root, "ingest", "source.dat",
                "--input-root", str(FIXTURE),
                "--brief", "brief.md",
                "--samples", "samples.json",
            )
            run_id = ingested["run"]
            self.assertEqual(len(run_id), 64)
            run_la(root, "hypothesize", run_id, "--mode", "rules")
            questions = run_la(root, "questions", run_id)["questions"]
            self.assertTrue(questions)
            question = questions[0]
            option = next(item["id"] for item in question["options"] if item["id"] != "unknown")
            answered = run_la(
                root, "answer", run_id, question["id"], option,
                "--actor", "synthetic-reopen",
                "--reason", "local synthetic policy selection",
                "--revision", "0",
                "--request-id", "sfconv-reopen-1",
            )
            event_id = answered["event_id"]
            reread = run_la(root, "history", run_id)
            events = reread["events"]
            self.assertEqual([event["event_id"] for event in events], [event_id])
            self.assertEqual(events[0]["option_id"], option)
            self.assertEqual(events[0]["question_id"], question["id"])
            self.assertEqual(events[0]["request_id"], "sfconv-reopen-1")
            status = run_la(root, "status", run_id)
            self.assertEqual(status["run"], run_id)


if __name__ == "__main__":
    unittest.main()
