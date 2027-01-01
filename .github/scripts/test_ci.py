#!/usr/bin/env python3
"""What ci_summary.py and ci_caches.py decide, on small made-up runs."""

from __future__ import annotations

import unittest
from datetime import datetime, timezone

import ci_caches
import ci_summary


def job(name: str, conclusion: str, minutes: int, step: str = "") -> dict:
    steps = [{"name": step, "conclusion": "failure"}] if step else []
    return {"name": name, "conclusion": conclusion, "steps": steps,
            "started_at": "2027-01-01T00:00:00Z", "completed_at": f"2027-01-01T00:{minutes:02d}:00Z"}


def cache(number: int, key: str, ref: str, day: int) -> dict:
    date = f"2027-01-{day:02d}T00:00:00Z"
    return {"id": number, "key": key, "ref": ref, "created_at": date, "last_accessed_at": date, "size_in_bytes": 1}


class Summary(unittest.TestCase):
    def test_a_run_that_passed(self) -> None:
        text = ci_summary.summary([job("changes", "success", 1), job("cpp / linux", "success", 9)],
                                  {"changes": {"result": "success"}, "cpp": {"result": "success"},
                                   "go": {"result": "skipped"}})
        self.assertTrue(text.startswith("## ✅ CI passed · 2 jobs · 9 min 00 s"))
        self.assertIn("Nothing changed for: go.", text)

    def test_the_failure_comes_first_and_a_job_that_may_fail_does_not_fail_the_run(self) -> None:
        jobs = [job("cpp / linux", "failure", 5, "Test"), job("c / macos", "failure", 2, "Build")]
        text = ci_summary.summary(jobs, {"cpp": {"result": "failure"}, "c": {"result": "success"}})
        self.assertTrue(text.startswith("## ❌ CI failed: 1 check"))
        self.assertIn("- cpp / linux: `Test`", text.split("not required")[0])
        self.assertIn("- c / macos: `Build`", text.split("not required")[1])


class Caches(unittest.TestCase):
    def test_only_the_newest_of_mains_ccaches_stays(self) -> None:
        old, new = "a" * 40, "b" * 40
        caches = [cache(1, f"ccache-cpp-dev-{old}", "refs/heads/main", 1),
                  cache(2, f"ccache-cpp-dev-{new}", "refs/heads/main", 2),
                  cache(3, f"ccache-c-dev-{old}", "refs/heads/main", 1),
                  cache(4, "setup-go-Linux-x", "refs/pull/1/merge", 1),
                  cache(5, "setup-go-Linux-x", "refs/heads/main", 1),
                  cache(6, "Linux-nuget-x", "refs/pull/1/merge", 3)]
        now = datetime(2027, 1, 3, 1, tzinfo=timezone.utc)
        self.assertEqual({one["id"] for one in ci_caches.stale(caches, now)}, {1, 4})


if __name__ == "__main__":
    unittest.main()
